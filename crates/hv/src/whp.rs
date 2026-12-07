// SPDX-License-Identifier: Apache-2.0
//! Windows Hypervisor Platform backend (Windows, x86_64).
//!
//! Spark talks to `WinHvPlatform.dll` directly: no Hyper-V virtual machine,
//! no WSL and no service sit in between, and the process needs no
//! administrator rights. The hypervisor emulates the local APIC of every
//! vCPU (and with it the APIC timer, `hlt` and the INIT/SIPI start of
//! secondary processors); everything else leaves the guest as an exit that
//! is translated here.
//!
//! # Local APIC mode
//!
//! The partition uses `X2Apic` emulation: the guest finds the APIC already
//! in x2APIC mode and reaches it through MSRs, which is what the contract
//! asks for ("x2APIC where the hypervisor offers it") and what the kernel
//! uses on KVM. This is the mode that has run (Windows Server 2025, four
//! vCPUs). In `XApic` mode CPUID does not offer x2APIC and the guest must
//! use the page at `0xfee0_0000`.
//!
//! # MMIO and string I/O
//!
//! A memory-access exit only says which guest-physical address faulted; the
//! instruction still has to be decoded and executed. That is the job of the
//! instruction emulator in `WinHvEmulation.dll`, which calls back for every
//! memory and port access the instruction makes. The emulator is
//! synchronous and [`Vcpu`] is exit based (a read is reported, the machine
//! answers it, the vCPU continues), so each instruction is emulated in up to
//! two passes:
//!
//! 1. The first pass runs with nothing known. A device read has no value
//!    yet: the callback records what was asked and fails, which makes the
//!    emulator give up before it commits any register. `run` returns the
//!    read to the machine.
//! 2. `complete_read` stores the value and emulates the same instruction
//!    again; this time the callback can answer and the instruction
//!    completes.
//!
//! Device writes are collected while the emulator runs and are reported, in
//! order, only when the instruction has completed, so an abandoned first
//! pass has no effect outside the vCPU. A device is therefore read exactly
//! once and written exactly once per access, whatever the number of passes.
//! Plain `in` and `out` do not need the emulator: the exit carries
//! everything, and they are handled directly.
//!
//! # Secondary vCPUs
//!
//! A secondary is created in the *startup suspended* state. Its thread
//! calls `run` straight away, without `set_entry`; the call blocks inside
//! the hypervisor until the guest sends INIT and SIPI through the boot
//! processor's APIC, and the vCPU then starts in real mode at the SIPI
//! vector, exactly as on hardware.
//!
//! # Snapshots
//!
//! `whp_snapshot.rs` saves and restores vCPUs (registers, XSAVE state,
//! local APIC, counter, event state, and the emulation in progress) and
//! keeps the guest's clock still while the VM is paused.

// The platform's constants keep the names of its headers.
#![allow(non_upper_case_globals)]

#[path = "whp_snapshot.rs"]
mod snapshot;

use crate::{Error, Exit, Kicker, Result, Vcpu, Vm, VmConfig};
use spark_core::irq::IrqChip;
use spark_core::mem::GuestMemory;
use std::collections::VecDeque;
use std::ffi::c_void;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use windows_sys::Win32::Foundation::{E_FAIL, S_OK};
use windows_sys::Win32::System::Hypervisor::*;
use windows_sys::core::HRESULT;

// The layouts come from `windows-sys`; these are the offsets this file
// relies on when it hands buffers to the platform.
const _: () = {
    assert!(size_of::<WHV_REGISTER_VALUE>() == 16);
    assert!(size_of::<WHV_VP_EXIT_CONTEXT>() == 40);
    assert!(std::mem::offset_of!(WHV_RUN_VP_EXIT_CONTEXT, Anonymous) == 48);
    assert!(std::mem::offset_of!(WHV_MEMORY_ACCESS_CONTEXT, Gpa) == 24);
    assert!(std::mem::offset_of!(WHV_X64_IO_PORT_ACCESS_CONTEXT, Rax) == 32);
    assert!(size_of::<WHV_INTERRUPT_CONTROL>() == 16);
};

/// `WHV_EXTENDED_VM_EXITS`: exit on the CPUID leaves of the exit list, and
/// on MSRs the hypervisor does not implement.
const EXIT_ON_CPUID: u64 = 1 << 0;
const EXIT_ON_MSR: u64 = 1 << 1;
/// `WHV_X64_MSR_EXIT_BITMAP.UnhandledMsrs`.
const MSR_EXIT_UNHANDLED: u64 = 1 << 0;

const CPUID_FEATURES: u32 = 1;
const CPUID_HYPERVISOR: u32 = 0x4000_0000;
const CPUID_FREQUENCIES: u32 = 0x4000_0010;

/// `WHV_EMULATOR_STATUS.EmulationSuccessful`.
const EMULATION_SUCCESSFUL: u32 = 1 << 0;

/// `WHV_INTERNAL_ACTIVITY_REGISTER.StartupSuspend`.
const STARTUP_SUSPEND: u64 = 1 << 0;

const RFLAGS_IF: u64 = 1 << 9;

fn check(call: &'static str, hr: HRESULT) -> Result<()> {
    if hr >= 0 {
        Ok(())
    } else {
        Err(Error {
            call,
            code: i64::from(hr as u32),
        })
    }
}

fn mask(size: u8) -> u64 {
    if size >= 8 {
        u64::MAX
    } else {
        (1u64 << (size * 8)) - 1
    }
}

fn reg64(value: u64) -> WHV_REGISTER_VALUE {
    // SAFETY: every bit pattern is a valid WHV_REGISTER_VALUE.
    let mut v: WHV_REGISTER_VALUE = unsafe { std::mem::zeroed() };
    v.Reg64 = value;
    v
}

fn segment(selector: u16, limit: u32, attributes: u16) -> WHV_REGISTER_VALUE {
    // SAFETY: every bit pattern is a valid WHV_REGISTER_VALUE.
    let mut v: WHV_REGISTER_VALUE = unsafe { std::mem::zeroed() };
    v.Segment = WHV_X64_SEGMENT_REGISTER {
        Base: 0,
        Limit: limit,
        Selector: selector,
        Anonymous: WHV_X64_SEGMENT_REGISTER_0 {
            Attributes: attributes,
        },
    };
    v
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetModuleHandleA(name: *const u8) -> *mut c_void;
    fn GetProcAddress(module: *mut c_void, name: *const u8) -> *mut c_void;
}

/// An entry point of `WinHvPlatform.dll` that older hosts lack, looked up
/// rather than linked so that Spark still starts on them. Null when absent.
fn platform_export(name: &std::ffi::CStr) -> *mut c_void {
    // SAFETY: NUL-terminated names; the library is loaded (this program
    // links against it) and is never unloaded.
    unsafe {
        let module = GetModuleHandleA(c"WinHvPlatform.dll".as_ptr().cast());
        if module.is_null() {
            return std::ptr::null_mut();
        }
        GetProcAddress(module, name.as_ptr().cast())
    }
}

/// Reads one capability of the platform into `T`.
fn capability<T: Copy>(code: WHV_CAPABILITY_CODE, call: &'static str) -> Result<T> {
    // The buffer is the full capability union: the platform refuses smaller
    // ones on some versions.
    // SAFETY: every bit pattern is a valid WHV_CAPABILITY.
    let mut buffer: WHV_CAPABILITY = unsafe { std::mem::zeroed() };
    let mut written = 0u32;
    assert!(size_of::<T>() <= size_of::<WHV_CAPABILITY>());
    // SAFETY: `buffer` is valid for writes of the size passed.
    check(call, unsafe {
        WHvGetCapability(
            code,
            (&raw mut buffer).cast(),
            size_of::<WHV_CAPABILITY>() as u32,
            &mut written,
        )
    })?;
    // SAFETY: `T` is plain data no larger than the buffer, which is aligned
    // for any of its members.
    Ok(unsafe { (&raw const buffer).cast::<T>().read() })
}

/// The partition, and with it everything the hypervisor holds for the VM.
/// The VM, its vCPUs, their kickers and the interrupt controller share it;
/// it is deleted when the last of them goes away.
struct Partition {
    handle: WHV_PARTITION_HANDLE,
    /// Guest memory stays mapped for the life of the partition.
    memory: GuestMemory,
    cpus: u32,
    tsc_khz: u32,
    apic_khz: u32,
    warned_line: AtomicBool,
}

impl Partition {
    fn set_property<T>(
        &self,
        call: &'static str,
        code: WHV_PARTITION_PROPERTY_CODE,
        value: &T,
    ) -> Result<()> {
        // SAFETY: `value` is valid for reads of its own size.
        check(call, unsafe {
            WHvSetPartitionProperty(
                self.handle,
                code,
                std::ptr::from_ref(value).cast(),
                size_of_val(value) as u32,
            )
        })
    }

    fn get(&self, vp: u32, names: &[WHV_REGISTER_NAME]) -> Result<Vec<WHV_REGISTER_VALUE>> {
        // SAFETY: every bit pattern is a valid WHV_REGISTER_VALUE.
        let mut values = vec![unsafe { std::mem::zeroed::<WHV_REGISTER_VALUE>() }; names.len()];
        // SAFETY: both arrays hold `names.len()` elements.
        check("WHvGetVirtualProcessorRegisters", unsafe {
            WHvGetVirtualProcessorRegisters(
                self.handle,
                vp,
                names.as_ptr(),
                names.len() as u32,
                values.as_mut_ptr(),
            )
        })?;
        Ok(values)
    }

    fn set(
        &self,
        vp: u32,
        names: &[WHV_REGISTER_NAME],
        values: &[WHV_REGISTER_VALUE],
    ) -> Result<()> {
        assert_eq!(names.len(), values.len());
        // SAFETY: both arrays hold `names.len()` elements.
        check("WHvSetVirtualProcessorRegisters", unsafe {
            WHvSetVirtualProcessorRegisters(
                self.handle,
                vp,
                names.as_ptr(),
                names.len() as u32,
                values.as_ptr(),
            )
        })
    }
}

impl Drop for Partition {
    fn drop(&mut self) {
        // SAFETY: the handle is valid and nothing uses it any more: every
        // user holds a reference to this value. Deleting the partition
        // unmaps guest memory, which `memory` has kept alive until now.
        unsafe { WHvDeletePartition(self.handle) };
    }
}

/// The local APICs the hypervisor emulates.
struct Apic(Arc<Partition>);

impl IrqChip for Apic {
    fn set_line(&self, line: u32, _level: bool) {
        // There is no IOAPIC here: the contract's `v1` profile, the only one
        // offered on Windows, delivers every device interrupt as an MSI.
        if !self.0.warned_line.swap(true, Ordering::Relaxed) {
            eprintln!("whp: wired interrupt {line} ignored: this backend delivers only MSIs");
        }
    }

    fn send_msi(&self, addr: u64, data: u32) {
        // The x86 MSI format (Intel SDM vol. 3, 11.11): the address selects
        // the destination, the data selects vector, delivery and trigger.
        let logical = addr & (1 << 2) != 0;
        let delivery = (data >> 8) & 7;
        let level = data & (1 << 15) != 0;
        let kind = match delivery {
            0 => WHvX64InterruptTypeFixed,
            1 => WHvX64InterruptTypeLowestPriority,
            4 => WHvX64InterruptTypeNmi,
            // SMI, INIT, SIPI and ExtINT are not something a device sends.
            _ => return,
        };
        let mode = if logical {
            WHvX64InterruptDestinationModeLogical
        } else {
            WHvX64InterruptDestinationModePhysical
        };
        let trigger = if level {
            WHvX64InterruptTriggerModeLevel
        } else {
            WHvX64InterruptTriggerModeEdge
        };
        // Type in bits 0-7, destination mode in 8-11, trigger mode in 12-15.
        let control = WHV_INTERRUPT_CONTROL {
            _bitfield: (kind as u64) | ((mode as u64) << 8) | ((trigger as u64) << 12),
            Destination: ((addr >> 12) & 0xff) as u32,
            Vector: data & 0xff,
        };
        // SAFETY: `control` is valid for reads of the size passed.
        let hr = unsafe {
            WHvRequestInterrupt(
                self.0.handle,
                &control,
                size_of::<WHV_INTERRUPT_CONTROL>() as u32,
            )
        };
        if hr < 0 {
            eprintln!(
                "whp: WHvRequestInterrupt({addr:#x}, {data:#x}) failed with {:#x}",
                hr as u32
            );
        }
    }
}

pub struct WhpVm {
    partition: Arc<Partition>,
    chip: Arc<Apic>,
}

impl WhpVm {
    pub fn new(config: &VmConfig) -> Result<Self> {
        let present: i32 = capability(
            WHvCapabilityCodeHypervisorPresent,
            "WHvGetCapability(HypervisorPresent)",
        )?;
        if present == 0 {
            return Err(Error {
                call: "WHvGetCapability (the Windows Hypervisor Platform feature is not enabled)",
                code: 0,
            });
        }
        let tsc_hz: u64 = capability(
            WHvCapabilityCodeProcessorClockFrequency,
            "WHvGetCapability(ProcessorClockFrequency)",
        )?;
        let apic_hz: u64 = capability(
            WHvCapabilityCodeInterruptClockFrequency,
            "WHvGetCapability(InterruptClockFrequency)",
        )?;

        let mut handle: WHV_PARTITION_HANDLE = 0;
        // SAFETY: a valid out-pointer.
        check("WHvCreatePartition", unsafe {
            WHvCreatePartition(&mut handle)
        })?;
        // From here on, dropping `partition` deletes it.
        let partition = Partition {
            handle,
            memory: config.memory.clone(),
            cpus: config.cpus,
            tsc_khz: (tsc_hz / 1000) as u32,
            apic_khz: (apic_hz / 1000) as u32,
            warned_line: AtomicBool::new(false),
        };
        partition.set_property(
            "WHvSetPartitionProperty(ProcessorCount)",
            WHvPartitionPropertyCodeProcessorCount,
            &config.cpus,
        )?;
        partition.set_property(
            "WHvSetPartitionProperty(LocalApicEmulationMode)",
            WHvPartitionPropertyCodeLocalApicEmulationMode,
            &WHvX64LocalApicEmulationModeX2Apic,
        )?;
        partition.set_property(
            "WHvSetPartitionProperty(ExtendedVmExits)",
            WHvPartitionPropertyCodeExtendedVmExits,
            &(EXIT_ON_CPUID | EXIT_ON_MSR),
        )?;
        partition.set_property(
            "WHvSetPartitionProperty(CpuidExitList)",
            WHvPartitionPropertyCodeCpuidExitList,
            &[CPUID_FEATURES, CPUID_HYPERVISOR, CPUID_FREQUENCIES],
        )?;
        // Windows versions that have this property need it to turn the MSR
        // exit on for unimplemented MSRs; older ones do so by default and
        // reject the property, which is why the result is not checked.
        let _ = partition.set_property(
            "WHvSetPartitionProperty(X64MsrExitBitmap)",
            WHvPartitionPropertyCodeX64MsrExitBitmap,
            &MSR_EXIT_UNHANDLED,
        );
        // SAFETY: a valid handle.
        check("WHvSetupPartition", unsafe {
            WHvSetupPartition(partition.handle)
        })?;

        let flags = WHvMapGpaRangeFlagRead | WHvMapGpaRangeFlagWrite | WHvMapGpaRangeFlagExecute;
        for (base, ptr, len) in config.memory.host_regions() {
            // SAFETY: `ptr` is a page-aligned host mapping of `len` bytes
            // that `partition.memory` keeps alive until the partition is
            // deleted.
            check("WHvMapGpaRange", unsafe {
                WHvMapGpaRange(partition.handle, ptr.cast(), base, len as u64, flags)
            })?;
        }

        let partition = Arc::new(partition);
        populate::start(&partition, config.memory.host_regions());
        Ok(Self {
            chip: Arc::new(Apic(partition.clone())),
            partition,
        })
    }
}

impl Vm for WhpVm {
    /// See `whp_snapshot.rs`; false on hosts whose platform lacks the
    /// calls it needs.
    fn supports_snapshots(&self) -> bool {
        snapshot::api().is_some()
    }

    fn save_irqchip(&self) -> Result<Vec<u8>> {
        snapshot::save_vm(&self.partition)
    }

    /// Checks the saved state and stops the new partition's clock: the
    /// vCPUs' counters are set to their saved values while it stands
    /// still, and it starts again when the VM is resumed.
    fn prepare_restore(&self, state: &[u8]) -> Result<()> {
        snapshot::check_vm(&self.partition, state)?;
        snapshot::suspend_time(&self.partition)
    }

    /// The local APICs are each vCPU's own state, restored with it.
    fn restore_irqchip(&self) -> Result<()> {
        Ok(())
    }

    /// The partition's time stands still while the VM is paused, so the
    /// guest's counter does not count the pause and every vCPU reads the
    /// same instant in a capture.
    fn clock_paused(&self) {
        if snapshot::api().is_some()
            && let Err(e) = snapshot::suspend_time(&self.partition)
        {
            eprintln!("spark: whp: {e}; the pause shows in the guest's clock");
        }
    }

    fn clock_resumed(&self) {
        // A partition whose time was not suspended refuses this; there is
        // nothing to undo then.
        if snapshot::api().is_some() {
            let _ = snapshot::resume_time(&self.partition);
        }
    }

    fn irqchip(&self) -> Arc<dyn IrqChip> {
        self.chip.clone()
    }

    /// The hypervisor's local APIC emulation delivers INIT and SIPI itself.
    fn starts_secondary_cpus(&self) -> bool {
        true
    }

    fn create_vcpu(&self, index: u32) -> Result<Box<dyn Vcpu>> {
        let partition = self.partition.clone();
        if index >= partition.cpus {
            return Err(Error {
                call: "WHvCreateVirtualProcessor (index beyond the processor count)",
                code: i64::from(index),
            });
        }
        // SAFETY: a valid handle.
        check("WHvCreateVirtualProcessor", unsafe {
            WHvCreateVirtualProcessor(partition.handle, index, 0)
        })?;
        // From here on, dropping `vcpu` deletes the virtual processor.
        let mut vcpu = Box::new(WhpVcpu {
            index,
            emulator: std::ptr::null_mut(),
            // SAFETY: every bit pattern is a valid exit context.
            exit: unsafe { std::mem::zeroed() },
            pending: None,
            queued: VecDeque::new(),
            idle_halts: 0,
            emu: Emulation {
                partition,
                index,
                supplied: Vec::new(),
                writes: Vec::new(),
                need: None,
            },
        });
        let callbacks = WHV_EMULATOR_CALLBACKS {
            Size: size_of::<WHV_EMULATOR_CALLBACKS>() as u32,
            Reserved: 0,
            WHvEmulatorIoPortCallback: Some(io_port_callback),
            WHvEmulatorMemoryCallback: Some(memory_callback),
            WHvEmulatorGetVirtualProcessorRegisters: Some(get_registers_callback),
            WHvEmulatorSetVirtualProcessorRegisters: Some(set_registers_callback),
            WHvEmulatorTranslateGvaPage: Some(translate_callback),
        };
        // SAFETY: valid pointers; the emulator copies the callback table.
        check("WHvEmulatorCreateEmulator", unsafe {
            WHvEmulatorCreateEmulator(&callbacks, &mut vcpu.emulator)
        })?;
        if index != 0 {
            // A secondary waits for INIT and SIPI instead of running from
            // the reset vector. That is already how the hypervisor creates
            // every processor but the first; saying so explicitly costs
            // nothing, and versions without this register refuse it
            // harmlessly.
            let _ = vcpu.emu.partition.set(
                index,
                &[WHvRegisterInternalActivityState],
                &[reg64(STARTUP_SUSPEND)],
            );
        }
        Ok(vcpu)
    }
}

struct WhpKicker {
    partition: Arc<Partition>,
    index: u32,
}

impl Kicker for WhpKicker {
    fn kick(&self) {
        // SAFETY: a valid handle. The call is allowed from any thread and
        // makes the vCPU's current or next run return `Canceled`.
        unsafe { WHvCancelRunVirtualProcessor(self.partition.handle, self.index, 0) };
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Space {
    Memory,
    Port,
}

/// One device access made by the instruction being emulated.
#[derive(Debug, Clone, Copy)]
struct Access {
    space: Space,
    addr: u64,
    size: u8,
    value: u64,
}

impl Access {
    fn read_exit(&self) -> Exit {
        match self.space {
            Space::Memory => Exit::MmioRead {
                addr: self.addr,
                size: self.size,
            },
            Space::Port => Exit::IoIn {
                port: self.addr as u16,
                size: self.size,
            },
        }
    }
    fn write_exit(&self) -> Exit {
        match self.space {
            Space::Memory => Exit::MmioWrite {
                addr: self.addr,
                size: self.size,
                value: self.value,
            },
            Space::Port => Exit::IoOut {
                port: self.addr as u16,
                size: self.size,
                value: self.value as u32,
            },
        }
    }
}

/// What the emulator's callbacks work on. It is a separate value so that a
/// pointer to it can be handed to the emulator while the rest of the vCPU
/// (the exit context the emulator reads) stays borrowed.
struct Emulation {
    partition: Arc<Partition>,
    index: u32,
    /// Device reads the machine has already answered for this instruction.
    supplied: Vec<Access>,
    /// Device writes the instruction made in the current pass.
    writes: Vec<Access>,
    /// The device read the current pass could not answer.
    need: Option<Access>,
}

impl Emulation {
    /// A device read: answered from what the machine supplied, or recorded
    /// as the reason this pass fails.
    fn device_read(&mut self, space: Space, addr: u64, size: u8) -> Option<u64> {
        let known = self
            .supplied
            .iter()
            .find(|a| a.space == space && a.addr == addr && a.size == size);
        if let Some(access) = known {
            return Some(access.value);
        }
        self.need = Some(Access {
            space,
            addr,
            size,
            value: 0,
        });
        None
    }
}

/// # Safety
///
/// `context` is the `Emulation` passed to `WHvEmulatorTry*Emulation`, which
/// nothing else touches while the emulator runs.
unsafe fn emulation<'a>(context: *const c_void) -> &'a mut Emulation {
    // SAFETY: per the contract above.
    unsafe { &mut *context.cast_mut().cast::<Emulation>() }
}

unsafe extern "system" fn memory_callback(
    context: *const c_void,
    access: *mut WHV_EMULATOR_MEMORY_ACCESS_INFO,
) -> HRESULT {
    // SAFETY: the emulator passes the context it was given and a valid
    // access record.
    let (emu, access) = unsafe { (emulation(context), &mut *access) };
    let size = access.AccessSize;
    if size == 0 || size > 8 {
        return E_FAIL;
    }
    let len = usize::from(size);
    let write = access.Direction != 0;
    // The instruction may also touch ordinary guest memory (the other
    // operand of a string move, or its own bytes).
    let memory = &emu.partition.memory;
    if memory.check(access.GpaAddress, u64::from(size)).is_ok() {
        let done = if write {
            memory.write(access.GpaAddress, &access.Data[..len])
        } else {
            memory.read(access.GpaAddress, &mut access.Data[..len])
        };
        return if done.is_ok() { S_OK } else { E_FAIL };
    }
    if write {
        let mut bytes = [0u8; 8];
        bytes[..len].copy_from_slice(&access.Data[..len]);
        emu.writes.push(Access {
            space: Space::Memory,
            addr: access.GpaAddress,
            size,
            value: u64::from_le_bytes(bytes),
        });
        return S_OK;
    }
    match emu.device_read(Space::Memory, access.GpaAddress, size) {
        Some(value) => {
            access.Data[..len].copy_from_slice(&value.to_le_bytes()[..len]);
            S_OK
        }
        None => E_FAIL,
    }
}

unsafe extern "system" fn io_port_callback(
    context: *const c_void,
    access: *mut WHV_EMULATOR_IO_ACCESS_INFO,
) -> HRESULT {
    // SAFETY: the emulator passes the context it was given and a valid
    // access record.
    let (emu, access) = unsafe { (emulation(context), &mut *access) };
    let size = access.AccessSize as u8;
    if !matches!(size, 1 | 2 | 4) {
        return E_FAIL;
    }
    let port = u64::from(access.Port);
    if access.Direction != 0 {
        emu.writes.push(Access {
            space: Space::Port,
            addr: port,
            size,
            value: u64::from(access.Data) & mask(size),
        });
        return S_OK;
    }
    match emu.device_read(Space::Port, port, size) {
        Some(value) => {
            access.Data = (value & mask(size)) as u32;
            S_OK
        }
        None => E_FAIL,
    }
}

unsafe extern "system" fn get_registers_callback(
    context: *const c_void,
    names: *const WHV_REGISTER_NAME,
    count: u32,
    values: *mut WHV_REGISTER_VALUE,
) -> HRESULT {
    // SAFETY: the emulator passes the context it was given; the arrays are
    // forwarded untouched to the platform, which they were made for.
    unsafe {
        let emu = emulation(context);
        WHvGetVirtualProcessorRegisters(emu.partition.handle, emu.index, names, count, values)
    }
}

unsafe extern "system" fn set_registers_callback(
    context: *const c_void,
    names: *const WHV_REGISTER_NAME,
    count: u32,
    values: *const WHV_REGISTER_VALUE,
) -> HRESULT {
    // SAFETY: as in `get_registers_callback`.
    unsafe {
        let emu = emulation(context);
        WHvSetVirtualProcessorRegisters(emu.partition.handle, emu.index, names, count, values)
    }
}

unsafe extern "system" fn translate_callback(
    context: *const c_void,
    gva: u64,
    flags: WHV_TRANSLATE_GVA_FLAGS,
    result: *mut WHV_TRANSLATE_GVA_RESULT_CODE,
    gpa: *mut u64,
) -> HRESULT {
    let mut translation = WHV_TRANSLATE_GVA_RESULT {
        ResultCode: WHvTranslateGvaResultSuccess,
        Reserved: 0,
    };
    // SAFETY: the emulator passes the context it was given and valid
    // out-pointers.
    unsafe {
        let emu = emulation(context);
        let hr = WHvTranslateGva(
            emu.partition.handle,
            emu.index,
            gva,
            flags,
            &mut translation,
            gpa,
        );
        *result = translation.ResultCode;
        hr
    }
}

/// What `complete_read` has to finish.
enum Pending {
    /// A plain `in`: the value goes to the low `size` bytes of `rax`.
    PortIn { size: u8, rax: u64, next_rip: u64 },
    /// A read made by the instruction under emulation.
    Emulated(Access),
}

/// The exit context, aligned as the platform's headers declare it.
#[repr(C, align(16))]
struct ExitContext(WHV_RUN_VP_EXIT_CONTEXT);

struct WhpVcpu {
    index: u32,
    emulator: *mut c_void,
    exit: ExitContext,
    pending: Option<Pending>,
    /// Exits already decided that `run` reports before entering the guest.
    queued: VecDeque<Exit>,
    /// Consecutive `hlt` exits that found nothing to do.
    idle_halts: u32,
    emu: Emulation,
}

impl WhpVcpu {
    fn partition(&self) -> &Partition {
        &self.emu.partition
    }

    /// Address of the instruction after the one that caused the exit.
    fn next_rip(&self) -> u64 {
        let context = &self.exit.0.VpContext;
        // InstructionLength is the low four bits.
        context.Rip + u64::from(context._bitfield & 0xf)
    }

    fn set_one(&self, name: WHV_REGISTER_NAME, value: u64) -> Result<()> {
        self.partition().set(self.index, &[name], &[reg64(value)])
    }

    /// Emulates the instruction of the current exit with what is known so
    /// far, and queues what the machine has to see: the writes it made when
    /// it completed, or the read it still needs.
    fn emulate(&mut self) -> Result<()> {
        self.emu.writes.clear();
        self.emu.need = None;
        let mut status = WHV_EMULATOR_STATUS { AsUINT32: 0 };
        let context: *const c_void = (&raw mut self.emu).cast();
        let exit = &self.exit.0;
        // SAFETY: the emulator and the exit context are valid; `context`
        // points to `self.emu`, which only the callbacks touch during the
        // call; the union member read is the one the exit reason selects.
        let (call, hr) = unsafe {
            if exit.ExitReason == WHvRunVpExitReasonX64IoPortAccess {
                (
                    "WHvEmulatorTryIoEmulation",
                    WHvEmulatorTryIoEmulation(
                        self.emulator,
                        context,
                        &exit.VpContext,
                        &exit.Anonymous.IoPortAccess,
                        &mut status,
                    ),
                )
            } else {
                (
                    "WHvEmulatorTryMmioEmulation",
                    WHvEmulatorTryMmioEmulation(
                        self.emulator,
                        context,
                        &exit.VpContext,
                        &exit.Anonymous.MemoryAccess,
                        &mut status,
                    ),
                )
            }
        };
        check(call, hr)?;
        // SAFETY: the status is a plain 32-bit value.
        let status = unsafe { status.AsUINT32 };
        if status & EMULATION_SUCCESSFUL != 0 {
            self.emu.supplied.clear();
            self.queued
                .extend(self.emu.writes.drain(..).map(|w| w.write_exit()));
        } else if let Some(need) = self.emu.need.take() {
            // The pass was abandoned for lack of this value; nothing it did
            // is kept.
            self.emu.writes.clear();
            self.queued.push_back(need.read_exit());
            self.pending = Some(Pending::Emulated(need));
        } else {
            self.emu.supplied.clear();
            self.emu.writes.clear();
            self.queued.push_back(Exit::Unhandled(format!(
                "instruction emulation failed with status {status:#x} at rip {:#x}",
                exit.VpContext.Rip
            )));
        }
        Ok(())
    }

    /// A port access exit. Plain `in` and `out` are complete in the exit
    /// context; string and repeated forms go through the emulator.
    fn port_access(&mut self) -> Result<()> {
        // SAFETY: the exit reason selects this union member, whose access
        // information is a plain 32-bit value.
        let (io, info) = unsafe {
            let io = &self.exit.0.Anonymous.IoPortAccess;
            (io, io.AccessInfo.AsUINT32)
        };
        // IsWrite: bit 0. AccessSize: bits 1-3. StringOp: bit 4. RepPrefix: bit 5.
        let size = ((info >> 1) & 7) as u8;
        let next_rip = self.next_rip();
        if info & 0x30 != 0 || !matches!(size, 1 | 2 | 4) || next_rip == self.exit.0.VpContext.Rip {
            return self.emulate();
        }
        if info & 1 != 0 {
            let exit = Exit::IoOut {
                port: io.PortNumber,
                size,
                value: (io.Rax & mask(size)) as u32,
            };
            self.set_one(WHvX64RegisterRip, next_rip)?;
            self.queued.push_back(exit);
        } else {
            self.pending = Some(Pending::PortIn {
                size,
                rax: io.Rax,
                next_rip,
            });
            self.queued.push_back(Exit::IoIn {
                port: io.PortNumber,
                size,
            });
        }
        Ok(())
    }

    fn cpuid(&mut self) -> Result<()> {
        // SAFETY: the exit reason selects this union member.
        let c = unsafe { self.exit.0.Anonymous.CpuidAccess };
        let (mut rax, mut rbx, mut rcx, mut rdx) = (
            c.DefaultResultRax,
            c.DefaultResultRbx,
            c.DefaultResultRcx,
            c.DefaultResultRdx,
        );
        match c.Rax as u32 {
            // "Running under a hypervisor".
            CPUID_FEATURES => rcx |= 1 << 31,
            // The contract asks for the highest hypervisor leaf and nothing
            // else. The vendor is left empty so that a guest does not take
            // the leaves in between for Hyper-V's.
            CPUID_HYPERVISOR => {
                (rax, rbx, rcx, rdx) = (u64::from(CPUID_FREQUENCIES), 0, 0, 0);
            }
            CPUID_FREQUENCIES => {
                let p = self.partition();
                (rax, rbx, rcx, rdx) = (u64::from(p.tsc_khz), u64::from(p.apic_khz), 0, 0);
            }
            _ => {}
        }
        self.partition().set(
            self.index,
            &[
                WHvX64RegisterRax,
                WHvX64RegisterRbx,
                WHvX64RegisterRcx,
                WHvX64RegisterRdx,
                WHvX64RegisterRip,
            ],
            &[
                reg64(rax),
                reg64(rbx),
                reg64(rcx),
                reg64(rdx),
                reg64(self.next_rip()),
            ],
        )
    }

    /// An MSR the hypervisor does not implement: it reads as zero and
    /// ignores writes, instead of faulting a guest that only probes it.
    fn msr(&mut self) -> Result<()> {
        // SAFETY: the exit reason selects this union member, whose access
        // information is a plain 32-bit value.
        let write = unsafe { self.exit.0.Anonymous.MsrAccess.AccessInfo.AsUINT32 } & 1 != 0;
        let next_rip = reg64(self.next_rip());
        if write {
            self.partition()
                .set(self.index, &[WHvX64RegisterRip], &[next_rip])
        } else {
            self.partition().set(
                self.index,
                &[WHvX64RegisterRax, WHvX64RegisterRdx, WHvX64RegisterRip],
                &[reg64(0), reg64(0), next_rip],
            )
        }
    }
}

impl Vcpu for WhpVcpu {
    fn run(&mut self) -> Result<Exit> {
        loop {
            if let Some(exit) = self.queued.pop_front() {
                return Ok(exit);
            }
            // SAFETY: a valid handle and an exit context of the size passed.
            // The virtual processor is only ever run from this thread.
            check("WHvRunVirtualProcessor", unsafe {
                WHvRunVirtualProcessor(
                    self.partition().handle,
                    self.index,
                    (&raw mut self.exit.0).cast(),
                    size_of::<WHV_RUN_VP_EXIT_CONTEXT>() as u32,
                )
            })?;
            let reason = self.exit.0.ExitReason;
            if reason != WHvRunVpExitReasonX64Halt {
                self.idle_halts = 0;
            }
            match reason {
                WHvRunVpExitReasonMemoryAccess => {
                    // SAFETY: the exit reason selects this union member,
                    // whose access information is a plain 32-bit value.
                    let (kind, gpa) = unsafe {
                        let access = &self.exit.0.Anonymous.MemoryAccess;
                        (access.AccessInfo.AsUINT32 & 3, access.Gpa)
                    };
                    // AccessType: 0 read, 1 write, 2 execute.
                    if kind == 2 {
                        return Ok(Exit::Unhandled(format!(
                            "the guest jumped to unmapped memory at {gpa:#x}"
                        )));
                    }
                    self.emulate()?;
                }
                WHvRunVpExitReasonX64IoPortAccess => self.port_access()?,
                WHvRunVpExitReasonX64Cpuid => self.cpuid()?,
                WHvRunVpExitReasonX64MsrAccess => self.msr()?,
                WHvRunVpExitReasonX64Halt => {
                    // With the APIC in the hypervisor `hlt` normally waits
                    // there and never gets here. If it does, running again
                    // is right: the processor resumes once an interrupt is
                    // pending. Back off so that a processor parked with
                    // interrupts off cannot spin a host core.
                    self.idle_halts = self.idle_halts.saturating_add(1);
                    let parked = self.exit.0.VpContext.Rflags & RFLAGS_IF == 0;
                    if parked || self.idle_halts > 16 {
                        std::thread::sleep(std::time::Duration::from_millis(1));
                    }
                }
                WHvRunVpExitReasonCanceled => return Ok(Exit::Kicked),
                // A triple fault.
                WHvRunVpExitReasonUnrecoverableException => return Ok(Exit::Reset),
                WHvRunVpExitReasonInvalidVpRegisterValue => {
                    return Ok(Exit::Unhandled(
                        "the hypervisor rejected the vCPU's register state".into(),
                    ));
                }
                WHvRunVpExitReasonUnsupportedFeature => {
                    // SAFETY: the exit reason selects this union member.
                    let f = unsafe { self.exit.0.Anonymous.UnsupportedFeature };
                    return Ok(Exit::Unhandled(format!(
                        "the guest used an unsupported feature (code {}, parameter {:#x})",
                        f.FeatureCode, f.FeatureParameter
                    )));
                }
                // Nothing to do: the guest is simply entered again.
                WHvRunVpExitReasonNone
                | WHvRunVpExitReasonX64InterruptWindow
                | WHvRunVpExitReasonX64ApicEoi => {}
                other => {
                    return Ok(Exit::Unhandled(format!("exit reason {other:#x}")));
                }
            }
        }
    }

    fn kicker(&self) -> Arc<dyn Kicker> {
        Arc::new(WhpKicker {
            partition: self.emu.partition.clone(),
            index: self.index,
        })
    }

    fn complete_read(&mut self, value: u64) -> Result<()> {
        match self.pending.take() {
            Some(Pending::PortIn {
                size,
                rax,
                next_rip,
            }) => {
                // A 32-bit `in` clears the upper half of rax; the narrower
                // forms leave the rest of it alone.
                let rax = if size == 4 {
                    value & mask(4)
                } else {
                    (rax & !mask(size)) | (value & mask(size))
                };
                self.partition().set(
                    self.index,
                    &[WHvX64RegisterRax, WHvX64RegisterRip],
                    &[reg64(rax), reg64(next_rip)],
                )
            }
            Some(Pending::Emulated(mut access)) => {
                access.value = value & mask(access.size);
                self.emu.supplied.push(access);
                self.emulate()
            }
            None => Ok(()),
        }
    }

    fn complete_hypercall(&mut self, _result: u64) -> Result<()> {
        // This backend never reports `Exit::Hypercall`.
        Ok(())
    }

    fn set_entry(&mut self, pc: u64, arg: u64) -> Result<()> {
        // The PVH entry state: 32-bit protected mode without paging, flat
        // 4 GiB segments, interrupts off, `ebx` pointing to the start
        // information.
        const CODE: u16 = 0xc09b; // execute/read, accessed; present; 32-bit; 4 KiB granularity
        const DATA: u16 = 0xc093; // read/write, accessed; present; 32-bit; 4 KiB granularity
        const TSS: u16 = 0x008b; // busy 32-bit TSS; present
        let data = segment(0x18, 0xffff_ffff, DATA);
        self.partition().set(
            self.index,
            &[
                WHvX64RegisterCs,
                WHvX64RegisterDs,
                WHvX64RegisterEs,
                WHvX64RegisterSs,
                WHvX64RegisterFs,
                WHvX64RegisterGs,
                WHvX64RegisterTr,
                WHvX64RegisterCr0,
                WHvX64RegisterCr3,
                WHvX64RegisterCr4,
                WHvX64RegisterEfer,
                WHvX64RegisterRflags,
                WHvX64RegisterRip,
                WHvX64RegisterRbx,
                WHvX64RegisterRax,
                WHvX64RegisterRcx,
                WHvX64RegisterRdx,
                WHvX64RegisterRsi,
                WHvX64RegisterRdi,
                WHvX64RegisterRbp,
                WHvX64RegisterRsp,
            ],
            &[
                segment(0x10, 0xffff_ffff, CODE),
                data,
                data,
                data,
                data,
                data,
                segment(0, 0x67, TSS),
                // PE, plus ET, which is hard-wired to one.
                reg64(0x11),
                reg64(0),
                reg64(0),
                reg64(0),
                // Only the always-one bit.
                reg64(2),
                reg64(pc),
                reg64(arg),
                reg64(0),
                reg64(0),
                reg64(0),
                reg64(0),
                reg64(0),
                reg64(0),
                reg64(0),
            ],
        )
    }

    fn describe(&mut self) -> String {
        let names = [
            WHvX64RegisterRip,
            WHvX64RegisterRsp,
            WHvX64RegisterRflags,
            WHvX64RegisterCr0,
            WHvX64RegisterCr2,
            WHvX64RegisterCr3,
            WHvX64RegisterCr4,
            WHvX64RegisterEfer,
        ];
        match self.partition().get(self.index, &names) {
            // SAFETY: these registers are all 64-bit values.
            Ok(v) => unsafe {
                format!(
                    "rip={:#x} rsp={:#x} rflags={:#x} cr0={:#x} cr2={:#x} cr3={:#x} cr4={:#x} efer={:#x}",
                    v[0].Reg64,
                    v[1].Reg64,
                    v[2].Reg64,
                    v[3].Reg64,
                    v[4].Reg64,
                    v[5].Reg64,
                    v[6].Reg64,
                    v[7].Reg64
                )
            },
            Err(e) => format!("registers unavailable: {e}"),
        }
    }

    fn save_state(&mut self) -> Result<Vec<u8>> {
        snapshot::save_vcpu(self)
    }

    fn restore_state(&mut self, state: &[u8]) -> Result<()> {
        snapshot::restore_vcpu(self, state)
    }
}

impl Drop for WhpVcpu {
    fn drop(&mut self) {
        // SAFETY: the emulator, if it was created, and the virtual processor
        // belong to this value and are not in use: `run` takes `&mut self`.
        unsafe {
            if !self.emulator.is_null() {
                WHvEmulatorDestroyEmulator(self.emulator);
            }
            WHvDeleteVirtualProcessor(self.emu.partition.handle, self.index);
        }
    }
}

/// Guest memory is mapped lazily: the first access to each page leaves the
/// guest, reaches the host's memory manager for a zeroed page and comes
/// back. Each of those round trips is expensive: about 160 microseconds
/// were measured where Windows itself runs as a guest (EC2), so a program
/// that touches 16 MiB as it starts spent 0.6 s of a 0.85 s boot on them.
///
/// So the hypervisor is asked to populate the mappings ahead of the guest
/// (`WHvAdviseGpaRange`, where the host has it), on a thread of its own,
/// in pieces, while the guest already runs. Measured on the same host,
/// 256 MiB: 92 ms of that thread, and the boot above goes from 846 ms to
/// 266 ms (1 GiB: 457 ms, from 963 ms to 637 ms). The price is that the
/// whole of guest memory is backed by host memory at once instead of as
/// it is touched, so it is done for guests up to [`populate::EAGER_LIMIT`]
/// and left lazy above; `SPARK_WHP_POPULATE=all` or `=0` decide otherwise.
///
/// Measured and dropped: touching the host's pages first (no gain: it is
/// the exit that costs, not the host's page), the advice's prefetch flag
/// (same as waiting), populating only the first MiBs (the guest's heap is
/// not there) and large pages (no gain without populating, 235 ms instead
/// of 266 ms with it, and they need a privilege no confined VMM has).
mod populate {
    use super::Partition;
    use std::ffi::c_void;
    use std::sync::Arc;
    use windows_sys::Win32::System::Hypervisor::{
        WHV_PARTITION_HANDLE, WHvAdviseGpaRangeCodePopulate, WHvMemoryAccessWrite,
    };
    use windows_sys::core::HRESULT;

    /// Guest memory handed to the hypervisor in one call.
    const PIECE: u64 = 8 << 20;

    /// The largest guest whose memory is populated unasked.
    pub const EAGER_LIMIT: u64 = 1 << 30;

    #[repr(C)]
    struct Range {
        guest_address: u64,
        size_in_bytes: u64,
    }

    #[repr(C)]
    struct Populate {
        /// Bit 0: prefetch (do not wait). Bit 1: avoid hard faults.
        flags: u32,
        access_type: i32,
    }

    type Advise = unsafe extern "system" fn(
        WHV_PARTITION_HANDLE,
        *const Range,
        u32,
        i32,
        *const c_void,
        u32,
    ) -> HRESULT;

    /// `WHvAdviseGpaRange`, which older hosts lack.
    fn advise() -> Option<Advise> {
        let entry = super::platform_export(c"WHvAdviseGpaRange");
        // SAFETY: the export has this signature.
        (!entry.is_null()).then(|| unsafe { std::mem::transmute::<*mut c_void, Advise>(entry) })
    }

    /// Host regions as plain numbers, to cross into a thread.
    struct Regions(Vec<(u64, usize, usize)>);

    pub fn start<'a>(
        partition: &Arc<Partition>,
        regions: impl Iterator<Item = (u64, *mut u8, usize)> + 'a,
    ) {
        let regions = Regions(
            regions
                .map(|(base, ptr, len)| (base, ptr as usize, len))
                .collect(),
        );
        let total: u64 = regions.0.iter().map(|&(_, _, len)| len as u64).sum();
        let wanted = match std::env::var("SPARK_WHP_POPULATE").as_deref() {
            Ok("0") => false,
            Ok("all") => true,
            _ => total <= EAGER_LIMIT,
        };
        if !wanted {
            return;
        }
        let partition = partition.clone();
        let spawned = std::thread::Builder::new()
            .name("whp-populate".into())
            .spawn(move || {
                // An older host: memory stays lazy, as it always was.
                let Some(advise) = advise() else { return };
                let advice = Populate {
                    flags: 0,
                    access_type: WHvMemoryAccessWrite,
                };
                for &(base, _, len) in &regions.0 {
                    let mut at = 0u64;
                    while at < len as u64 {
                        let range = Range {
                            guest_address: base + at,
                            size_in_bytes: PIECE.min(len as u64 - at),
                        };
                        // SAFETY: one range and an advice structure of the
                        // size given; the partition is alive.
                        let hr = unsafe {
                            advise(
                                partition.handle,
                                &range,
                                1,
                                WHvAdviseGpaRangeCodePopulate,
                                (&raw const advice).cast(),
                                size_of::<Populate>() as u32,
                            )
                        };
                        if hr < 0 {
                            eprintln!(
                                "spark: whp: populating guest memory at {:#x} failed ({hr:#010x}); the rest stays lazy",
                                base + at
                            );
                            return;
                        }
                        at += PIECE;
                    }
                }
            });
        if let Err(e) = spawned {
            eprintln!("spark: whp: no thread to populate guest memory: {e}");
        }
    }
}
