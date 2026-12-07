// SPDX-License-Identifier: Apache-2.0
//! Hypervisor.framework backend (macOS, Apple Silicon).
//!
//! The framework provides the GICv3, its MSI frame and the virtual timer.
//! Everything else leaves the guest as an exception exit that is decoded
//! here from the syndrome register: data aborts become MMIO, `hvc` becomes a
//! hypercall, and trapped system registers are answered in place.
//!
//! A process holds at most one VM, and every register access must come from
//! the thread that created the vCPU.

use crate::{Error, Exit, Kicker, Result, Vcpu, Vm, VmConfig};
use spark_core::irq::IrqChip;
use std::ffi::c_void;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

#[path = "hvf_debug.rs"]
mod debug;
#[path = "hvf_snapshot.rs"]
mod snapshot;

#[allow(non_camel_case_types)]
type hv_return_t = i32;
const HV_SUCCESS: hv_return_t = 0;
const HV_MEMORY_READ: u64 = 1;
const HV_MEMORY_WRITE: u64 = 2;
const HV_MEMORY_EXEC: u64 = 4;

const REG_X0: u32 = 0;
const REG_PC: u32 = 31;
const REG_CPSR: u32 = 34;

const SYS_MPIDR_EL1: u16 = 0xc005;
const SYS_SCTLR_EL1: u16 = 0xc080;
const SYS_ELR_EL1: u16 = 0xc201;
const SYS_ESR_EL1: u16 = 0xc290;

const EXIT_CANCELED: u32 = 0;
const EXIT_EXCEPTION: u32 = 1;

const EC_HVC: u64 = 0x16;
const EC_SYSREG: u64 = 0x18;
const EC_DATA_ABORT: u64 = 0x24;

#[repr(C)]
struct ExitInfo {
    reason: u32,
    syndrome: u64,
    virtual_address: u64,
    physical_address: u64,
}

#[link(name = "Hypervisor", kind = "framework")]
unsafe extern "C" {
    fn hv_vm_create(config: *mut c_void) -> hv_return_t;
    fn hv_vm_destroy() -> hv_return_t;
    fn hv_vm_map(addr: *mut c_void, ipa: u64, size: usize, flags: u64) -> hv_return_t;
    fn hv_vm_unmap(ipa: u64, size: usize) -> hv_return_t;
    fn hv_vcpu_create(
        vcpu: *mut u64,
        exit: *mut *const ExitInfo,
        config: *mut c_void,
    ) -> hv_return_t;
    fn hv_vcpu_destroy(vcpu: u64) -> hv_return_t;
    fn hv_vcpu_run(vcpu: u64) -> hv_return_t;
    fn hv_vcpus_exit(vcpus: *const u64, count: u32) -> hv_return_t;
    fn hv_vcpu_get_reg(vcpu: u64, reg: u32, value: *mut u64) -> hv_return_t;
    fn hv_vcpu_set_reg(vcpu: u64, reg: u32, value: u64) -> hv_return_t;
    fn hv_vcpu_get_sys_reg(vcpu: u64, reg: u16, value: *mut u64) -> hv_return_t;
    fn hv_vcpu_set_sys_reg(vcpu: u64, reg: u16, value: u64) -> hv_return_t;
    fn hv_vcpu_set_vtimer_offset(vcpu: u64, offset: u64) -> hv_return_t;
    fn mach_absolute_time() -> u64;
    fn hv_gic_config_create() -> *mut c_void;
    fn hv_gic_config_set_distributor_base(config: *mut c_void, ipa: u64) -> hv_return_t;
    fn hv_gic_config_set_redistributor_base(config: *mut c_void, ipa: u64) -> hv_return_t;
    fn hv_gic_config_set_msi_region_base(config: *mut c_void, ipa: u64) -> hv_return_t;
    fn hv_gic_config_set_msi_interrupt_range(
        config: *mut c_void,
        base: u32,
        count: u32,
    ) -> hv_return_t;
    fn hv_gic_create(config: *mut c_void) -> hv_return_t;
    fn hv_gic_set_spi(intid: u32, level: bool) -> hv_return_t;
    fn hv_gic_send_msi(address: u64, intid: u32) -> hv_return_t;
    fn os_release(object: *mut c_void);
}

fn check(call: &'static str, code: hv_return_t) -> Result<()> {
    if code == HV_SUCCESS {
        Ok(())
    } else {
        // The codes are 0xfae94xxx: show them as the unsigned value Apple documents.
        Err(Error {
            call,
            code: i64::from(code as u32),
        })
    }
}

/// The process's single VM is alive.
static VM_ALIVE: AtomicBool = AtomicBool::new(false);

struct Gic;

impl IrqChip for Gic {
    fn set_line(&self, line: u32, level: bool) {
        if !VM_ALIVE.load(Ordering::Acquire) {
            return;
        }
        // SAFETY: no pointers; the framework validates the INTID.
        let r = unsafe { hv_gic_set_spi(line, level) };
        if r != HV_SUCCESS {
            eprintln!("hvf: hv_gic_set_spi({line}) failed with {:#x}", r as u32);
        }
    }
    fn send_msi(&self, addr: u64, data: u32) {
        if !VM_ALIVE.load(Ordering::Acquire) {
            return;
        }
        // SAFETY: no pointers; the framework validates address and INTID.
        let r = unsafe { hv_gic_send_msi(addr, data) };
        if r != HV_SUCCESS {
            eprintln!(
                "hvf: hv_gic_send_msi({addr:#x}, {data}) failed with {:#x}",
                r as u32
            );
        }
    }
}

/// The guest's virtual counter is the host's (`mach_absolute_time`) minus an
/// offset every vCPU applies. It starts at the time of VM creation, so the
/// guest counts from zero, and grows by the length of each pause, so paused
/// time does not exist for the guest.
struct Clock {
    offset: AtomicU64,
    /// Host time at which the current pause began.
    paused_at: Mutex<Option<u64>>,
    /// Restore: host time that passed since the capture, by which the
    /// physical timer's deadline moves.
    physical_delta: AtomicU64,
    /// Restore: the interrupt controller's state, applied once every vCPU
    /// has been restored.
    gic_restore: Mutex<Option<Vec<u8>>>,
}

pub struct HvfVm {
    clock: Arc<Clock>,
    /// Guest memory stays mapped for the life of the VM.
    mapped: Vec<(u64, usize)>,
    _memory: spark_core::mem::GuestMemory,
    chip: Arc<Gic>,
}

impl HvfVm {
    pub fn new(config: &VmConfig) -> Result<Self> {
        if VM_ALIVE.swap(true, Ordering::AcqRel) {
            return Err(Error {
                call: "hv_vm_create (a process holds one VM)",
                code: 0,
            });
        }
        // SAFETY: a null configuration asks for the defaults.
        if let Err(e) = check("hv_vm_create", unsafe {
            hv_vm_create(std::ptr::null_mut())
        }) {
            VM_ALIVE.store(false, Ordering::Release);
            return Err(e);
        }
        let mut vm = Self {
            clock: Arc::new(Clock {
                // SAFETY: no arguments, no side effects.
                offset: AtomicU64::new(unsafe { mach_absolute_time() }),
                paused_at: Mutex::new(None),
                physical_delta: AtomicU64::new(0),
                gic_restore: Mutex::new(None),
            }),
            mapped: Vec::new(),
            _memory: config.memory.clone(),
            chip: Arc::new(Gic),
        };
        // From here on, dropping `vm` undoes what was done.
        for (base, ptr, len) in config.memory.host_regions() {
            // SAFETY: `ptr` is a page-aligned host mapping of `len` bytes
            // that `_memory` keeps alive until after the unmap in `drop`.
            check("hv_vm_map", unsafe {
                hv_vm_map(
                    ptr.cast(),
                    base,
                    len,
                    HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC,
                )
            })?;
            vm.mapped.push((base, len));
        }
        // SAFETY: the configuration object is created, used and released here.
        unsafe {
            let gic = hv_gic_config_create();
            let result = (|| {
                check(
                    "hv_gic_config_set_distributor_base",
                    hv_gic_config_set_distributor_base(gic, config.gic.distributor),
                )?;
                check(
                    "hv_gic_config_set_redistributor_base",
                    hv_gic_config_set_redistributor_base(gic, config.gic.redistributor),
                )?;
                check(
                    "hv_gic_config_set_msi_region_base",
                    hv_gic_config_set_msi_region_base(gic, config.gic.msi_frame),
                )?;
                check(
                    "hv_gic_config_set_msi_interrupt_range",
                    hv_gic_config_set_msi_interrupt_range(
                        gic,
                        config.gic.msi_base,
                        config.gic.msi_count,
                    ),
                )?;
                check("hv_gic_create", hv_gic_create(gic))
            })();
            os_release(gic);
            result?;
        }
        Ok(vm)
    }
}

impl Drop for HvfVm {
    fn drop(&mut self) {
        // Devices may still hold the interrupt controller: make it inert first.
        VM_ALIVE.store(false, Ordering::Release);
        for &(base, len) in &self.mapped {
            // SAFETY: exactly the ranges mapped in `new`.
            unsafe { hv_vm_unmap(base, len) };
        }
        // SAFETY: every vCPU was destroyed by its own thread before the VM
        // is dropped; the VMM joins them first.
        unsafe { hv_vm_destroy() };
    }
}

impl Vm for HvfVm {
    fn clock_paused(&self) {
        let mut paused_at = self.clock.paused_at.lock().unwrap();
        if paused_at.is_none() {
            // SAFETY: no arguments, no side effects.
            *paused_at = Some(unsafe { mach_absolute_time() });
        }
    }

    fn clock_resumed(&self) {
        if let Some(since) = self.clock.paused_at.lock().unwrap().take() {
            // SAFETY: no arguments, no side effects.
            let now = unsafe { mach_absolute_time() };
            self.clock
                .offset
                .fetch_add(now.saturating_sub(since), Ordering::AcqRel);
        }
    }

    fn supports_snapshots(&self) -> bool {
        true
    }

    fn save_irqchip(&self) -> Result<Vec<u8>> {
        snapshot::save_vm(&self.clock)
    }

    fn prepare_restore(&self, state: &[u8]) -> Result<()> {
        snapshot::prepare_restore(&self.clock, state)
    }

    fn restore_irqchip(&self) -> Result<()> {
        snapshot::restore_gic(&self.clock)
    }

    fn irqchip(&self) -> Arc<dyn IrqChip> {
        self.chip.clone()
    }

    fn create_vcpu(&self, index: u32) -> Result<Box<dyn Vcpu>> {
        let mut id = 0u64;
        let mut exit: *const ExitInfo = std::ptr::null();
        // SAFETY: both out-pointers are valid; a null configuration asks for
        // the defaults.
        check("hv_vcpu_create", unsafe {
            hv_vcpu_create(&mut id, &mut exit, std::ptr::null_mut())
        })?;
        let vcpu = HvfVcpu {
            id,
            index,
            exit,
            clock: self.clock.clone(),
            // Differs from any real offset, so the first `run` applies it.
            clock_applied: u64::MAX,
            pending_read: None,
            debugging: false,
            step_masks: None,
            os_lock: 0,
            os_double_lock: 0,
        };
        vcpu.set_sys(SYS_MPIDR_EL1, 0x8000_0000 | u64::from(index))?;
        // EL1h with every interrupt masked; SCTLR_EL1 at its reset value
        // (RES1 bits only): MMU and caches off.
        vcpu.set(REG_CPSR, 0x3c5)?;
        vcpu.set_sys(SYS_SCTLR_EL1, 0x3090_0180)?;
        Ok(Box::new(vcpu))
    }
}

struct HvfKicker(u64);

impl Kicker for HvfKicker {
    fn kick(&self) {
        // SAFETY: one valid element. The call is allowed from any thread and
        // makes the vCPU's current or next `hv_vcpu_run` return.
        unsafe { hv_vcpus_exit(&self.0, 1) };
    }
}

struct HvfVcpu {
    id: u64,
    index: u32,
    exit: *const ExitInfo,
    clock: Arc<Clock>,
    /// The counter offset this vCPU last gave the framework.
    clock_applied: u64,
    /// Register that receives the value of the MMIO read being emulated.
    pending_read: Option<u32>,
    /// Debug exceptions are routed to the debugger.
    debugging: bool,
    /// Interrupt masks to restore after a step that ran with them set.
    step_masks: Option<u64>,
    os_lock: u64,
    os_double_lock: u64,
}

impl HvfVcpu {
    fn get(&self, reg: u32) -> Result<u64> {
        let mut value = 0;
        // SAFETY: valid out-pointer; called on the owning thread.
        check("hv_vcpu_get_reg", unsafe {
            hv_vcpu_get_reg(self.id, reg, &mut value)
        })?;
        Ok(value)
    }
    fn set(&self, reg: u32, value: u64) -> Result<()> {
        // SAFETY: called on the owning thread.
        check("hv_vcpu_set_reg", unsafe {
            hv_vcpu_set_reg(self.id, reg, value)
        })
    }
    fn get_sys(&self, reg: u16) -> Result<u64> {
        let mut value = 0;
        // SAFETY: valid out-pointer; called on the owning thread.
        check("hv_vcpu_get_sys_reg", unsafe {
            hv_vcpu_get_sys_reg(self.id, reg, &mut value)
        })?;
        Ok(value)
    }
    fn set_sys(&self, reg: u16, value: u64) -> Result<()> {
        // SAFETY: called on the owning thread.
        check("hv_vcpu_set_sys_reg", unsafe {
            hv_vcpu_set_sys_reg(self.id, reg, value)
        })
    }
    /// General-purpose register `n`, where 31 is the zero register.
    fn gpr(&self, n: u32) -> Result<u64> {
        if n == 31 { Ok(0) } else { self.get(REG_X0 + n) }
    }
    fn set_gpr(&self, n: u32, value: u64) -> Result<()> {
        if n == 31 {
            Ok(())
        } else {
            self.set(REG_X0 + n, value)
        }
    }
    fn advance(&self) -> Result<()> {
        self.set(REG_PC, self.get(REG_PC)? + 4)
    }

    /// A trapped `mrs`/`msr`. Returns false when the register is unknown.
    fn sysreg(&mut self, esr: u64) -> Result<bool> {
        let rt = ((esr >> 5) & 31) as u32;
        let read = esr & 1 != 0;
        let (op0, op2, op1) = ((esr >> 20) & 3, (esr >> 17) & 7, (esr >> 14) & 7);
        let (crn, crm) = ((esr >> 10) & 15, (esr >> 1) & 15);
        let mut value = if read { 0 } else { self.gpr(rt)? };
        if op0 == 2 && op1 == 0 && crn == 1 && op2 == 4 && matches!(crm, 0 | 1 | 3) {
            // The debug OS lock: OSLAR_EL1 (write), OSLSR_EL1 (read) and
            // OSDLR_EL1. Kernels touch them at boot; nothing depends on them.
            match (crm, read) {
                (0, false) => self.os_lock = value & 1,
                (1, true) => value = 8 | (self.os_lock << 1),
                (3, true) => value = self.os_double_lock,
                (3, false) => self.os_double_lock = value & 1,
                _ => return Ok(false),
            }
        } else {
            let reg = ((op0 << 14) | (op1 << 11) | (crn << 7) | (crm << 3) | op2) as u16;
            // SAFETY: valid out-pointer; called on the owning thread.
            let r = unsafe {
                if read {
                    hv_vcpu_get_sys_reg(self.id, reg, &mut value)
                } else {
                    hv_vcpu_set_sys_reg(self.id, reg, value)
                }
            };
            if r != HV_SUCCESS {
                return Ok(false);
            }
        }
        if read {
            self.set_gpr(rt, value)?;
        }
        self.advance()?;
        Ok(true)
    }
}

impl Vcpu for HvfVcpu {
    fn run(&mut self) -> Result<Exit> {
        loop {
            // The offset only changes while every vCPU is stopped for a
            // pause, so checking it on the way into the guest is enough.
            let offset = self.clock.offset.load(Ordering::Acquire);
            if offset != self.clock_applied {
                // SAFETY: called on the owning thread.
                check("hv_vcpu_set_vtimer_offset", unsafe {
                    hv_vcpu_set_vtimer_offset(self.id, offset)
                })?;
                self.clock_applied = offset;
            }
            // SAFETY: called on the owning thread.
            check("hv_vcpu_run", unsafe { hv_vcpu_run(self.id) })?;
            // SAFETY: the framework filled the exit structure it gave us in
            // `hv_vcpu_create`; it lives as long as the vCPU.
            let info = unsafe { &*self.exit };
            let (reason, esr, ipa) = (info.reason, info.syndrome, info.physical_address);
            if reason == EXIT_CANCELED {
                return Ok(Exit::Kicked);
            }
            let ec = esr >> 26;
            if reason != EXIT_EXCEPTION {
                return Ok(Exit::Unhandled(format!("exit reason {reason}")));
            }
            self.end_masked_step()?;
            if self.debugging
                && let Some(stop) = debug::stop_for(ec, info.virtual_address)
            {
                return Ok(Exit::Debug(stop));
            }
            match ec {
                // A data abort the syndrome fully describes (ISV set).
                EC_DATA_ABORT if esr & (1 << 24) != 0 => {
                    let reg = ((esr >> 16) & 31) as u32;
                    let size = 1u8 << ((esr >> 22) & 3);
                    if esr & (1 << 6) != 0 {
                        let mut value = self.gpr(reg)?;
                        if size < 8 {
                            value &= (1u64 << (size * 8)) - 1;
                        }
                        self.advance()?;
                        return Ok(Exit::MmioWrite {
                            addr: ipa,
                            size,
                            value,
                        });
                    }
                    if esr & (1 << 21) != 0 {
                        return Ok(Exit::Unhandled(format!(
                            "sign-extending MMIO read at {ipa:#x}"
                        )));
                    }
                    self.pending_read = Some(reg);
                    return Ok(Exit::MmioRead { addr: ipa, size });
                }
                EC_SYSREG => {
                    if !self.sysreg(esr)? {
                        return Ok(Exit::Unhandled(format!(
                            "system register access, syndrome {esr:#x}"
                        )));
                    }
                }
                // The preferred return address of `hvc` is already the next
                // instruction.
                EC_HVC => {
                    return Ok(Exit::Hypercall {
                        function: self.get(REG_X0)?,
                        args: [
                            self.get(REG_X0 + 1)?,
                            self.get(REG_X0 + 2)?,
                            self.get(REG_X0 + 3)?,
                        ],
                    });
                }
                _ => {
                    return Ok(Exit::Unhandled(format!(
                        "exception class {ec:#x}, syndrome {esr:#x}, address {ipa:#x}"
                    )));
                }
            }
        }
    }

    fn kicker(&self) -> Arc<dyn Kicker> {
        Arc::new(HvfKicker(self.id))
    }

    fn complete_read(&mut self, value: u64) -> Result<()> {
        if let Some(reg) = self.pending_read.take() {
            self.set_gpr(reg, value)?;
            self.advance()?;
        }
        Ok(())
    }

    fn complete_hypercall(&mut self, result: u64) -> Result<()> {
        self.set(REG_X0, result)
    }

    fn set_entry(&mut self, pc: u64, arg: u64) -> Result<()> {
        self.set(REG_PC, pc)?;
        self.set(REG_X0, arg)?;
        for n in 1..=3 {
            self.set(REG_X0 + n, 0)?;
        }
        Ok(())
    }

    fn debug_read_registers(&mut self) -> Result<Vec<u8>> {
        self.read_registers()
    }

    fn debug_write_registers(&mut self, registers: &[u8]) -> Result<()> {
        self.write_registers(registers)
    }

    fn debug_translation_registers(&mut self) -> Result<[u64; 4]> {
        self.translation_registers()
    }

    fn debug_capacity(&mut self) -> (usize, usize) {
        self.debug_slots()
    }

    fn set_debug(&mut self, config: &crate::DebugConfig) -> Result<()> {
        self.apply_debug(config)
    }

    fn save_state(&mut self) -> Result<Vec<u8>> {
        self.save_snapshot(self.index)
    }

    fn restore_state(&mut self, state: &[u8]) -> Result<()> {
        self.restore_snapshot(self.index, state)
    }

    fn describe(&mut self) -> String {
        let pc = self.get(REG_PC).unwrap_or(0);
        let esr = self.get_sys(SYS_ESR_EL1).unwrap_or(0);
        let elr = self.get_sys(SYS_ELR_EL1).unwrap_or(0);
        format!("pc={pc:#x} ESR_EL1={esr:#x} ELR_EL1={elr:#x}")
    }
}

impl Drop for HvfVcpu {
    fn drop(&mut self) {
        // SAFETY: dropped on the owning thread, as the trait requires.
        unsafe { hv_vcpu_destroy(self.id) };
    }
}
