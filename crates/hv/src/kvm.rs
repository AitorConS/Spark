// SPDX-License-Identifier: Apache-2.0
//! KVM backend (Linux, x86_64 and ARM64).
//!
//! KVM keeps the interrupt controller in the kernel on both architectures:
//! the GICv3 on ARM64, the local APICs, IOAPIC and PIC on x86_64. It also
//! starts secondary vCPUs itself (PSCI on ARM64, INIT/SIPI on x86_64) and
//! halts idle ones, so the only exits that reach the machine are device
//! accesses and the end of the VM.
//!
//! Every vCPU is created when the VM is: the GIC can only be initialised
//! once it knows all of them. [`Vm::create_vcpu`] hands each one to the
//! thread that runs it.
//!
//! A vCPU is kicked out of the guest with a signal that its thread keeps
//! blocked and that `KVM_RUN` alone lets through (`KVM_SET_SIGNAL_MASK`). A
//! kick that arrives while the thread is outside `KVM_RUN` therefore stays
//! pending and ends the next `KVM_RUN` at once: no kick is ever lost, and no
//! signal handler or process-wide state is involved.

use crate::{Error, Exit, Kicker, Result, Vcpu, Vm, VmConfig};
use kvm_bindings::{kvm_userspace_memory_region, *};
use kvm_ioctls::{Kvm, VcpuExit, VcpuFd, VmFd};
use spark_core::irq::IrqChip;
use spark_core::mem::GuestMemory;
use std::os::fd::AsRawFd;
use std::sync::{Arc, Mutex};

/// `_IOW(KVMIO, 0x8b, struct kvm_signal_mask)`.
const KVM_SET_SIGNAL_MASK: u32 = 0x4004_ae8b;

#[path = "kvm_debug.rs"]
mod debug;
#[path = "kvm_snapshot.rs"]
mod snapshot;

fn err(call: &'static str) -> impl FnOnce(kvm_ioctls::Error) -> Error {
    move |e| Error {
        call,
        code: i64::from(e.errno()),
    }
}

fn os_err(call: &'static str) -> Error {
    Error {
        call,
        code: i64::from(std::io::Error::last_os_error().raw_os_error().unwrap_or(0)),
    }
}

/// The signal that interrupts `KVM_RUN`.
fn kick_signal() -> libc::c_int {
    libc::SIGRTMIN()
}

struct Chip {
    vm: Arc<VmFd>,
}

impl Chip {
    fn line(&self, irq: u32, level: bool) {
        if let Err(e) = self.vm.set_irq_line(irq, level) {
            eprintln!("kvm: KVM_IRQ_LINE({irq:#x}) failed: {e}");
        }
    }
}

#[cfg(target_arch = "aarch64")]
impl IrqChip for Chip {
    fn set_line(&self, line: u32, level: bool) {
        // Shared peripheral interrupts are named by INTID.
        self.line(
            (KVM_ARM_IRQ_TYPE_SPI << KVM_ARM_IRQ_TYPE_SHIFT) | line,
            level,
        );
    }
    fn send_msi(&self, _addr: u64, data: u32) {
        // Without an ITS, KVM cannot translate an MSI. The GICv2m model is
        // that the message is the INTID of an edge-triggered SPI, so the
        // interrupt is that line going up and down.
        self.set_line(data, true);
        self.set_line(data, false);
    }
}

#[cfg(target_arch = "x86_64")]
impl IrqChip for Chip {
    fn set_line(&self, line: u32, level: bool) {
        self.line(line, level);
    }
    fn send_msi(&self, addr: u64, data: u32) {
        let msi = kvm_msi {
            address_lo: addr as u32,
            address_hi: (addr >> 32) as u32,
            data,
            ..Default::default()
        };
        if let Err(e) = self.vm.signal_msi(msi) {
            eprintln!("kvm: KVM_SIGNAL_MSI({addr:#x}, {data:#x}) failed: {e}");
        }
    }
}

pub struct KvmVm {
    /// vCPUs not yet handed to their threads.
    vcpus: Mutex<Vec<Option<VcpuFd>>>,
    chip: Arc<Chip>,
    /// For the devices the `legacy` profile adds after creation.
    #[cfg(target_arch = "x86_64")]
    vm: Arc<VmFd>,
    /// The in-kernel GIC lives as long as its device descriptor.
    #[cfg(target_arch = "aarch64")]
    _gic: kvm_ioctls::DeviceFd,
    /// Which GIC `_gic` is: snapshots know only the GICv3's registers.
    #[cfg(target_arch = "aarch64")]
    gic_version: crate::GicVersion,
    /// Guest memory stays mapped for the life of the VM.
    _memory: GuestMemory,
    /// The saved VM state of a restore in progress, applied last.
    restoring: Mutex<Option<Vec<u8>>>,
    /// How far the host's time-stamp counter is from where it was when
    /// the snapshot being restored was taken, negated: what every vCPU's
    /// counter offset moves by.
    #[cfg(target_arch = "x86_64")]
    tsc_shift: Arc<std::sync::atomic::AtomicU64>,
}

impl KvmVm {
    pub fn new(config: &VmConfig) -> Result<Self> {
        let kvm = Kvm::new().map_err(err("open /dev/kvm"))?;
        let vm = Arc::new(kvm.create_vm().map_err(err("KVM_CREATE_VM"))?);

        #[cfg(target_arch = "x86_64")]
        {
            // Three pages for the real-mode TSS and one for the identity
            // map that Intel hosts need, just below the firmware area where
            // no guest RAM or device lives.
            vm.set_identity_map_address(0xfffb_c000)
                .map_err(err("KVM_SET_IDENTITY_MAP_ADDR"))?;
            vm.set_tss_address(0xfffb_d000)
                .map_err(err("KVM_SET_TSS_ADDR"))?;
            vm.create_irq_chip().map_err(err("KVM_CREATE_IRQCHIP"))?;
        }

        for (slot, (base, ptr, len)) in config.memory.host_regions().enumerate() {
            let region = kvm_userspace_memory_region {
                slot: slot as u32,
                flags: 0,
                guest_phys_addr: base,
                memory_size: len as u64,
                userspace_addr: ptr as u64,
            };
            // SAFETY: `ptr` is a page-aligned host mapping of `len` bytes
            // that `_memory` keeps alive for as long as the VM exists.
            unsafe { vm.set_user_memory_region(region) }
                .map_err(err("KVM_SET_USER_MEMORY_REGION"))?;
        }

        let mut vcpus = Vec::new();
        for index in 0..config.cpus {
            let fd = vm
                .create_vcpu(u64::from(index))
                .map_err(err("KVM_CREATE_VCPU"))?;
            vcpus.push(fd);
        }

        #[cfg(target_arch = "x86_64")]
        x86::configure(&kvm, &vcpus)?;
        #[cfg(target_arch = "aarch64")]
        let gic = arm64::configure(&vm, &vcpus, config)?;

        Ok(Self {
            vcpus: Mutex::new(vcpus.into_iter().map(Some).collect()),
            chip: Arc::new(Chip { vm: vm.clone() }),
            #[cfg(target_arch = "x86_64")]
            vm,
            #[cfg(target_arch = "aarch64")]
            _gic: gic,
            #[cfg(target_arch = "aarch64")]
            gic_version: config.gic.version,
            _memory: config.memory.clone(),
            restoring: Mutex::new(None),
            #[cfg(target_arch = "x86_64")]
            tsc_shift: Arc::default(),
        })
    }
}

impl Vm for KvmVm {
    // Both halves have run on real hosts: ARM64 and x86_64 (Intel).
    fn supports_snapshots(&self) -> bool {
        true
    }

    fn save_irqchip(&self) -> Result<Vec<u8>> {
        self.save_snapshot()
    }

    fn prepare_restore(&self, state: &[u8]) -> Result<()> {
        // Applied by `restore_irqchip`: the in-kernel devices it describes
        // are complete only once the machine is wired and its vCPUs set.
        #[cfg(target_arch = "x86_64")]
        self.tsc_shift.store(
            snapshot::saved_host_tsc(state)?.wrapping_sub(snapshot::host_tsc()),
            std::sync::atomic::Ordering::Release,
        );
        *self.restoring.lock().unwrap() = Some(state.to_vec());
        Ok(())
    }

    fn restore_irqchip(&self) -> Result<()> {
        let state = self.restoring.lock().unwrap().take().ok_or(Error {
            call: "restore_irqchip (without prepare_restore)",
            code: 0,
        })?;
        self.restore_snapshot(&state)
    }

    fn irqchip(&self) -> Arc<dyn IrqChip> {
        self.chip.clone()
    }

    fn create_vcpu(&self, index: u32) -> Result<Box<dyn Vcpu>> {
        let fd = self
            .vcpus
            .lock()
            .unwrap()
            .get_mut(index as usize)
            .and_then(Option::take)
            .ok_or(Error {
                call: "create_vcpu (no such vCPU, or created twice)",
                code: i64::from(index),
            })?;
        let kicker = Arc::new(KvmKicker {
            thread: Mutex::new(None),
        });
        let vcpu = KvmVcpu {
            fd,
            kicker,
            pending_read: None,
            io: None,
            debug: crate::DebugConfig::default(),
            #[cfg(target_arch = "x86_64")]
            tsc_shift: self.tsc_shift.clone(),
        };
        vcpu.bind_to_thread()?;
        Ok(Box::new(vcpu))
    }

    fn emulates_msi_frame(&self) -> bool {
        // x86_64 has no frame; ARM64 KVM has a GIC without GICv2m.
        cfg!(target_arch = "x86_64")
    }

    fn starts_secondary_cpus(&self) -> bool {
        true
    }

    #[cfg(target_arch = "x86_64")]
    fn enable_legacy_timer(&self) -> Result<()> {
        // The 8254 in the kernel, with the speaker port answered there too.
        let pit = kvm_pit_config {
            flags: KVM_PIT_SPEAKER_DUMMY,
            ..Default::default()
        };
        self.vm.create_pit2(pit).map_err(err("KVM_CREATE_PIT2"))
    }
}

struct KvmKicker {
    /// Kernel thread ID of the vCPU's thread while the vCPU exists.
    thread: Mutex<Option<libc::pid_t>>,
}

impl Kicker for KvmKicker {
    fn kick(&self) {
        // Holding the lock keeps the vCPU, and with it the thread ID, from
        // going away between the check and the signal.
        if let Some(tid) = *self.thread.lock().unwrap() {
            // SAFETY: plain system calls. The signal is directed at one
            // thread of this process, which keeps it blocked outside KVM_RUN.
            unsafe { libc::syscall(libc::SYS_tgkill, libc::getpid(), tid, kick_signal()) };
        }
    }
}

/// A port access that covers several units (`rep ins`/`rep outs`), served
/// to the machine one unit at a time from KVM's buffer.
struct IoRun {
    port: u16,
    data: *mut u8,
    size: u8,
    remaining: usize,
    write: bool,
}

struct KvmVcpu {
    fd: VcpuFd,
    kicker: Arc<KvmKicker>,
    /// Where in the `kvm_run` area the value of the read being emulated
    /// goes, and how many bytes of it.
    pending_read: Option<(*mut u8, usize)>,
    io: Option<IoRun>,
    /// What the debugger asked this vCPU to stop for.
    debug: crate::DebugConfig,
    /// See [`KvmVm::tsc_shift`].
    #[cfg(target_arch = "x86_64")]
    pub(crate) tsc_shift: Arc<std::sync::atomic::AtomicU64>,
}

impl KvmVcpu {
    /// Makes the calling thread the one that runs this vCPU: the kick
    /// signal is blocked on it and let through only inside `KVM_RUN`.
    fn bind_to_thread(&self) -> Result<()> {
        #[repr(C)]
        struct SignalMask {
            len: u32,
            /// The kernel's 64-bit signal set.
            sigset: [u8; 8],
        }
        // SAFETY: the signal sets are valid for the calls that fill and
        // read them.
        let in_guest = unsafe {
            let mut kick: libc::sigset_t = std::mem::zeroed();
            let mut blocked: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut kick);
            libc::sigaddset(&mut kick, kick_signal());
            let r = libc::pthread_sigmask(libc::SIG_BLOCK, &kick, &mut blocked);
            if r != 0 {
                return Err(Error {
                    call: "pthread_sigmask",
                    code: i64::from(r),
                });
            }
            // Inside the guest: whatever the thread blocked before, without
            // the kick signal.
            let mut bits = 0u64;
            for signal in 1..=64 {
                if signal != kick_signal() && libc::sigismember(&blocked, signal) == 1 {
                    bits |= 1 << (signal - 1);
                }
            }
            bits
        };
        let mask = SignalMask {
            len: 8,
            sigset: in_guest.to_ne_bytes(),
        };
        // SAFETY: a valid vCPU descriptor and a structure of the layout the
        // ioctl reads (`len` bytes of signal set after the length).
        let r = unsafe { libc::ioctl(self.fd.as_raw_fd(), KVM_SET_SIGNAL_MASK as _, &mask) };
        if r != 0 {
            return Err(os_err("KVM_SET_SIGNAL_MASK"));
        }
        // SAFETY: a plain system call.
        let tid = unsafe { libc::syscall(libc::SYS_gettid) } as libc::pid_t;
        *self.kicker.thread.lock().unwrap() = Some(tid);
        Ok(())
    }

    /// Consumes the kick signals pending on this thread.
    fn drain_kicks() {
        // SAFETY: the set and the timeout are valid; a zero timeout makes
        // the call a poll.
        unsafe {
            let mut kick: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut kick);
            libc::sigaddset(&mut kick, kick_signal());
            let zero = libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            while libc::sigtimedwait(&kick, std::ptr::null_mut(), &zero) > 0 {}
        }
    }

    /// The next unit of the port access in progress.
    fn next_io(&mut self) -> Option<Exit> {
        let io = self.io.as_mut()?;
        if io.remaining == 0 {
            self.io = None;
            return None;
        }
        let (port, size, unit) = (io.port, io.size, io.data);
        // SAFETY: `data` points at `remaining * size` bytes inside the
        // `kvm_run` mapping, which lives as long as `self.fd`.
        io.data = unsafe { io.data.add(usize::from(size)) };
        io.remaining -= 1;
        if io.write {
            let mut bytes = [0u8; 4];
            // SAFETY: as above; `size` is 1, 2 or 4.
            unsafe { std::ptr::copy_nonoverlapping(unit, bytes.as_mut_ptr(), usize::from(size)) };
            Some(Exit::IoOut {
                port,
                size,
                value: u32::from_le_bytes(bytes),
            })
        } else {
            self.pending_read = Some((unit, usize::from(size)));
            Some(Exit::IoIn { port, size })
        }
    }

    /// Starts serving the port access KVM just reported.
    fn start_io(&mut self, port: u16, data: *mut u8, len: usize, write: bool) -> Result<()> {
        // SAFETY: the exit reason was KVM_EXIT_IO, so `io` is the active
        // member of the union.
        let size = unsafe { self.fd.get_kvm_run().__bindgen_anon_1.io.size };
        if !matches!(size, 1 | 2 | 4) || !len.is_multiple_of(usize::from(size)) {
            return Err(Error {
                call: "KVM_RUN (malformed port access)",
                code: i64::from(size),
            });
        }
        self.io = Some(IoRun {
            port,
            data,
            size,
            remaining: len / usize::from(size),
            write,
        });
        Ok(())
    }
}

impl Vcpu for KvmVcpu {
    fn save_state(&mut self) -> Result<Vec<u8>> {
        self.save_snapshot()
    }

    fn restore_state(&mut self, state: &[u8]) -> Result<()> {
        self.restore_snapshot(state)
    }

    fn run(&mut self) -> Result<Exit> {
        loop {
            if let Some(exit) = self.next_io() {
                return Ok(exit);
            }
            let exit = match self.fd.run() {
                Ok(exit) => exit,
                Err(e) if matches!(e.errno(), libc::EINTR | libc::EAGAIN) => {
                    Self::drain_kicks();
                    return Ok(Exit::Kicked);
                }
                Err(e) => return Err(err("KVM_RUN")(e)),
            };
            match exit {
                VcpuExit::MmioRead(addr, data) => {
                    let size = data.len() as u8;
                    self.pending_read = Some((data.as_mut_ptr(), data.len()));
                    return Ok(Exit::MmioRead { addr, size });
                }
                VcpuExit::MmioWrite(addr, data) => {
                    let mut bytes = [0u8; 8];
                    let size = data.len().min(8);
                    bytes[..size].copy_from_slice(&data[..size]);
                    return Ok(Exit::MmioWrite {
                        addr,
                        size: size as u8,
                        value: u64::from_le_bytes(bytes),
                    });
                }
                VcpuExit::IoIn(port, data) => {
                    let (ptr, len) = (data.as_mut_ptr(), data.len());
                    self.start_io(port, ptr, len, false)?;
                }
                VcpuExit::IoOut(port, data) => {
                    // KVM does not read the buffer back after an `out`; the
                    // pointer is only read through.
                    let (ptr, len) = (data.as_ptr().cast_mut(), data.len());
                    self.start_io(port, ptr, len, true)?;
                }
                // With the interrupt controller in the kernel a halted vCPU
                // waits there; if one ever surfaces, it simply runs again.
                VcpuExit::Hlt => {}
                VcpuExit::Debug(arch) => {
                    return Ok(Exit::Debug(debug::stop(&arch, &self.debug)));
                }
                // x86: a triple fault.
                VcpuExit::Shutdown => return Ok(Exit::Reset),
                VcpuExit::SystemEvent(KVM_SYSTEM_EVENT_SHUTDOWN, _) => return Ok(Exit::Shutdown),
                VcpuExit::SystemEvent(KVM_SYSTEM_EVENT_RESET, _) => return Ok(Exit::Reset),
                VcpuExit::SystemEvent(kind, _) => {
                    return Ok(Exit::Unhandled(format!("system event {kind}")));
                }
                VcpuExit::FailEntry(reason, cpu) => {
                    return Ok(Exit::Unhandled(format!(
                        "the processor refused to enter the guest: reason {reason:#x} on host CPU {cpu}"
                    )));
                }
                other => return Ok(Exit::Unhandled(format!("{other:?}"))),
            }
        }
    }

    fn kicker(&self) -> Arc<dyn Kicker> {
        self.kicker.clone()
    }

    fn complete_read(&mut self, value: u64) -> Result<()> {
        if let Some((ptr, len)) = self.pending_read.take() {
            let bytes = value.to_le_bytes();
            // SAFETY: `ptr` points at `len` (at most 8) writable bytes of
            // the `kvm_run` mapping, which lives as long as `self.fd`. KVM
            // reads them when the vCPU runs again.
            unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, len.min(8)) };
        }
        Ok(())
    }

    fn complete_hypercall(&mut self, _result: u64) -> Result<()> {
        // KVM answers PSCI itself; no hypercall reaches the machine.
        Ok(())
    }

    fn set_entry(&mut self, pc: u64, arg: u64) -> Result<()> {
        #[cfg(target_arch = "x86_64")]
        return x86::set_entry(&self.fd, pc, arg);
        #[cfg(target_arch = "aarch64")]
        return arm64::set_entry(&self.fd, pc, arg);
    }

    fn debug_read_registers(&mut self) -> Result<Vec<u8>> {
        debug::read_registers(&self.fd)
    }

    fn debug_write_registers(&mut self, registers: &[u8]) -> Result<()> {
        debug::write_registers(&self.fd, registers)
    }

    fn debug_translation_registers(&mut self) -> Result<[u64; 4]> {
        debug::translation_registers(&self.fd)
    }

    fn debug_capacity(&mut self) -> (usize, usize) {
        debug::capacity(&self.fd)
    }

    fn set_debug(&mut self, config: &crate::DebugConfig) -> Result<()> {
        debug::apply(&self.fd, config)?;
        self.debug = config.clone();
        Ok(())
    }

    fn describe(&mut self) -> String {
        #[cfg(target_arch = "x86_64")]
        return x86::describe(&self.fd);
        #[cfg(target_arch = "aarch64")]
        return arm64::describe(&self.fd);
    }
}

impl Drop for KvmVcpu {
    fn drop(&mut self) {
        // After this, a kick is a no-op instead of a signal to whatever
        // thread reuses the ID.
        *self.kicker.thread.lock().unwrap() = None;
        Self::drain_kicks();
    }
}

#[cfg(target_arch = "aarch64")]
pub(crate) use arm64::probe_gic;

#[cfg(target_arch = "aarch64")]
mod arm64 {
    use super::*;
    use crate::GicVersion;
    use kvm_ioctls::DeviceFd;

    /// `KVM_REG_ARM64 | KVM_REG_SIZE_U64 | KVM_REG_ARM_CORE`: a field of
    /// `struct kvm_regs`, addressed in 32-bit words.
    const CORE: u64 = KVM_REG_ARM64 | KVM_REG_SIZE_U64 | KVM_REG_ARM_CORE as u64;
    const REG_X0: u64 = CORE;
    /// `regs.pc` and `regs.pstate` follow x0–x30 and sp.
    const REG_PC: u64 = CORE | (32 * 2);
    const REG_PSTATE: u64 = CORE | (33 * 2);
    /// EL1h with debug, SError, IRQ and FIQ masked.
    const PSTATE_EL1H_MASKED: u64 = 0x3c5;

    fn set(fd: &VcpuFd, reg: u64, value: u64) -> Result<()> {
        fd.set_one_reg(reg, &value.to_le_bytes())
            .map(drop)
            .map_err(err("KVM_SET_ONE_REG"))
    }

    fn get(fd: &VcpuFd, reg: u64) -> u64 {
        let mut bytes = [0u8; 8];
        let _ = fd.get_one_reg(reg, &mut bytes);
        u64::from_le_bytes(bytes)
    }

    /// Whether KVM can give this host's VMs a GICv3, asked of a scratch VM
    /// with `KVM_CREATE_DEVICE_TEST`; a host that cannot (GIC-400) gets a
    /// GICv2. When the question itself fails, the answer is GICv3, and the
    /// VM's creation then says why.
    pub fn probe_gic() -> GicVersion {
        let Some(vm) = Kvm::new().ok().and_then(|kvm| kvm.create_vm().ok()) else {
            return GicVersion::V3;
        };
        let test = |type_| {
            // With KVM_CREATE_DEVICE_TEST no device and no descriptor are
            // made, but kvm-ioctls still wraps the `fd` field (0) in a
            // DeviceFd that would close descriptor 0, the supervisor's
            // channel, when dropped: the wrapper is forgotten instead.
            let mut device = kvm_create_device {
                type_,
                fd: 0,
                flags: KVM_CREATE_DEVICE_TEST,
            };
            vm.create_device(&mut device).map(std::mem::forget).is_ok()
        };
        if !test(kvm_device_type_KVM_DEV_TYPE_ARM_VGIC_V3)
            && test(kvm_device_type_KVM_DEV_TYPE_ARM_VGIC_V2)
        {
            GicVersion::V2
        } else {
            GicVersion::V3
        }
    }

    /// Initialises the vCPUs and creates the GIC they share.
    pub fn configure(vm: &VmFd, vcpus: &[VcpuFd], config: &VmConfig) -> Result<DeviceFd> {
        let mut target = kvm_vcpu_init::default();
        vm.get_preferred_target(&mut target)
            .map_err(err("KVM_ARM_PREFERRED_TARGET"))?;
        target.features[0] |= 1 << KVM_ARM_VCPU_PSCI_0_2;
        for (index, fd) in vcpus.iter().enumerate() {
            let mut init = target;
            if index != 0 {
                // Secondaries wait, powered off, for PSCI CPU_ON.
                init.features[0] |= 1 << KVM_ARM_VCPU_POWER_OFF;
            }
            fd.vcpu_init(&init).map_err(err("KVM_ARM_VCPU_INIT"))?;
        }

        let v2 = config.gic.version == GicVersion::V2;
        if vcpus.len() > config.gic.version.max_cpus() as usize {
            return Err(Error {
                call: "a GICv2 addresses at most 8 vCPUs",
                code: 0,
            });
        }
        let mut device = kvm_create_device {
            type_: if v2 {
                kvm_device_type_KVM_DEV_TYPE_ARM_VGIC_V2
            } else {
                kvm_device_type_KVM_DEV_TYPE_ARM_VGIC_V3
            },
            fd: 0,
            flags: 0,
        };
        let gic = vm.create_device(&mut device).map_err(err(if v2 {
            "KVM_CREATE_DEVICE (GICv2)"
        } else {
            "KVM_CREATE_DEVICE (GICv3)"
        }))?;
        let attr = |call, group, attr, addr: u64| {
            gic.set_device_attr(&kvm_device_attr {
                flags: 0,
                group,
                attr,
                addr,
            })
            .map_err(err(call))
        };
        let (dist, redist, cpu) = (
            config.gic.distributor,
            config.gic.redistributor,
            config.gic.cpu_interface,
        );
        // The attributes are read through pointers to these values.
        if v2 {
            attr(
                "KVM_SET_DEVICE_ATTR (GIC distributor)",
                KVM_DEV_ARM_VGIC_GRP_ADDR,
                u64::from(KVM_VGIC_V2_ADDR_TYPE_DIST),
                &dist as *const u64 as u64,
            )?;
            attr(
                "KVM_SET_DEVICE_ATTR (GIC CPU interface)",
                KVM_DEV_ARM_VGIC_GRP_ADDR,
                u64::from(KVM_VGIC_V2_ADDR_TYPE_CPU),
                &cpu as *const u64 as u64,
            )?;
        } else {
            attr(
                "KVM_SET_DEVICE_ATTR (GIC distributor)",
                KVM_DEV_ARM_VGIC_GRP_ADDR,
                u64::from(KVM_VGIC_V3_ADDR_TYPE_DIST),
                &dist as *const u64 as u64,
            )?;
            attr(
                "KVM_SET_DEVICE_ATTR (GIC redistributors)",
                KVM_DEV_ARM_VGIC_GRP_ADDR,
                u64::from(KVM_VGIC_V3_ADDR_TYPE_REDIST),
                &redist as *const u64 as u64,
            )?;
        }
        // Enough interrupts for every SPI the machine and the MSI frame
        // use; KVM wants a multiple of 32 and at least 64.
        let irqs: u32 = (config.gic.msi_base + config.gic.msi_count)
            .max(64)
            .next_multiple_of(32);
        attr(
            "KVM_SET_DEVICE_ATTR (GIC interrupt count)",
            KVM_DEV_ARM_VGIC_GRP_NR_IRQS,
            0,
            &irqs as *const u32 as u64,
        )?;
        attr(
            "KVM_SET_DEVICE_ATTR (GIC init)",
            KVM_DEV_ARM_VGIC_GRP_CTRL,
            u64::from(KVM_DEV_ARM_VGIC_CTRL_INIT),
            0,
        )?;
        Ok(gic)
    }

    pub fn set_entry(fd: &VcpuFd, pc: u64, arg: u64) -> Result<()> {
        set(fd, REG_PSTATE, PSTATE_EL1H_MASKED)?;
        set(fd, REG_PC, pc)?;
        set(fd, REG_X0, arg)?;
        for n in 1..=3 {
            set(fd, REG_X0 + n * 2, 0)?;
        }
        Ok(())
    }

    pub fn describe(fd: &VcpuFd) -> String {
        format!(
            "pc={:#x} pstate={:#x}",
            get(fd, REG_PC),
            get(fd, REG_PSTATE)
        )
    }
}

#[cfg(target_arch = "x86_64")]
mod x86 {
    use super::*;
    use kvm_ioctls::Cap;

    const MSR_IA32_TSC: u32 = 0x10;
    const MSR_IA32_MISC_ENABLE: u32 = 0x1a0;
    const MSR_MTRR_DEF_TYPE: u32 = 0x2ff;

    const CPUID_HYPERVISOR: u32 = 0x4000_0000;
    /// Timing leaf of `contract/machine.md`: TSC and APIC bus frequency.
    const CPUID_TIMING: u32 = 0x4000_0010;
    /// The in-kernel local APIC timer counts nanoseconds.
    const APIC_BUS_KHZ: u32 = 1_000_000;

    /// Bits needed to tell `count` things apart.
    fn id_bits(count: u32) -> u32 {
        count.next_power_of_two().trailing_zeros()
    }

    /// Gives every vCPU its CPUID, boot MSRs and local APIC wiring.
    pub fn configure(kvm: &Kvm, vcpus: &[VcpuFd]) -> Result<()> {
        let cpus = vcpus.len() as u32;
        // Hosts report more leaves than KVM_MAX_CPUID_ENTRIES (80) allows.
        let supported = kvm
            .get_supported_cpuid(256)
            .map_err(err("KVM_GET_SUPPORTED_CPUID"))?;
        let deadline_timer = kvm.check_extension(Cap::TscDeadlineTimer);

        for (index, fd) in vcpus.iter().enumerate() {
            let id = index as u32;
            let tsc_khz = fd.get_tsc_khz().map_err(err("KVM_GET_TSC_KHZ"))?;
            let mut cpuid = supported.clone();
            for e in cpuid.as_mut_slice() {
                match e.function {
                    1 => {
                        // Initial APIC ID and logical processor count.
                        e.ebx = (e.ebx & 0x0000_ffff) | (cpus << 16) | (id << 24);
                        // Running under a hypervisor.
                        e.ecx |= 1 << 31;
                        if deadline_timer {
                            e.ecx |= 1 << 24;
                        }
                        if cpus > 1 {
                            e.edx |= 1 << 28;
                        }
                    }
                    4 => {
                        // One thread per core, `cpus` cores per package.
                        e.eax = (e.eax & 0x0000_3fff) | ((cpus - 1) << 26);
                    }
                    0xb | 0x1f => {
                        // Topology: no SMT, every vCPU a core of one package.
                        (e.eax, e.ebx, e.ecx) = match e.index {
                            0 => (0, 1, 0x100),
                            1 => (id_bits(cpus), cpus, 0x201),
                            level => (0, 0, level),
                        };
                        e.edx = id;
                    }
                    CPUID_HYPERVISOR => e.eax = e.eax.max(CPUID_TIMING),
                    _ => {}
                }
            }
            cpuid
                .push(kvm_cpuid_entry2 {
                    function: CPUID_TIMING,
                    eax: tsc_khz,
                    ebx: APIC_BUS_KHZ,
                    ..Default::default()
                })
                .map_err(|_| Error {
                    call: "CPUID table (full)",
                    code: 0,
                })?;
            fd.set_cpuid2(&cpuid).map_err(err("KVM_SET_CPUID2"))?;

            let entry = |index, data| kvm_msr_entry {
                index,
                data,
                ..Default::default()
            };
            let msrs = Msrs::from_entries(&[
                entry(MSR_IA32_TSC, 0),
                // Fast string operations, as firmware leaves it.
                entry(MSR_IA32_MISC_ENABLE, 1),
                // MTRRs enabled with write-back as the default type: all of
                // RAM is cacheable without any variable range.
                entry(MSR_MTRR_DEF_TYPE, (1 << 11) | 6),
            ])
            .map_err(|_| Error {
                call: "MSR table",
                code: 0,
            })?;
            let written = fd.set_msrs(&msrs).map_err(err("KVM_SET_MSRS"))?;
            if written != msrs.as_slice().len() {
                return Err(Error {
                    call: "KVM_SET_MSRS (rejected an MSR)",
                    code: written as i64,
                });
            }

            // Local interrupt pins as firmware wires them: LINT0 takes the
            // 8259's output, LINT1 is the NMI.
            let mut lapic = fd.get_lapic().map_err(err("KVM_GET_LAPIC"))?;
            let mut lvt = |offset: usize, mode: u32| {
                let mut bytes = [0u8; 4];
                for (b, r) in bytes.iter_mut().zip(&lapic.regs[offset..offset + 4]) {
                    *b = *r as u8;
                }
                let value = (u32::from_le_bytes(bytes) & !0x700) | (mode << 8);
                for (r, b) in lapic.regs[offset..offset + 4]
                    .iter_mut()
                    .zip(value.to_le_bytes())
                {
                    *r = b as _;
                }
            };
            lvt(0x350, 0b111);
            lvt(0x360, 0b100);
            fd.set_lapic(&lapic).map_err(err("KVM_SET_LAPIC"))?;
        }
        Ok(())
    }

    /// The PVH entry state: 32-bit protected mode, flat segments, paging
    /// and interrupts off, `ebx` pointing at the start information.
    pub fn set_entry(fd: &VcpuFd, pc: u64, arg: u64) -> Result<()> {
        let mut sregs = fd.get_sregs().map_err(err("KVM_GET_SREGS"))?;
        let flat = |selector, type_| kvm_segment {
            base: 0,
            limit: 0xffff_ffff,
            selector,
            type_,
            present: 1,
            dpl: 0,
            db: 1,
            s: 1,
            l: 0,
            g: 1,
            ..Default::default()
        };
        // Execute/read and read/write, both accessed.
        sregs.cs = flat(0x08, 0xb);
        let data = flat(0x10, 0x3);
        (sregs.ds, sregs.es, sregs.ss, sregs.fs, sregs.gs) = (data, data, data, data, data);
        // The processor insists on a task register: a busy 32-bit TSS.
        sregs.tr = kvm_segment {
            base: 0,
            limit: 0x67,
            selector: 0,
            type_: 0xb,
            present: 1,
            ..Default::default()
        };
        // The kernel loads its own descriptor tables before it reloads a
        // segment or takes an interrupt.
        sregs.gdt = kvm_dtable::default();
        sregs.idt = kvm_dtable::default();
        // Protected mode (PE) with the x87 present (ET); nothing else.
        sregs.cr0 = 0x11;
        sregs.cr3 = 0;
        sregs.cr4 = 0;
        sregs.efer = 0;
        fd.set_sregs(&sregs).map_err(err("KVM_SET_SREGS"))?;

        let regs = kvm_regs {
            rip: pc,
            rbx: arg,
            // Only the always-one bit: interrupts and direction clear.
            rflags: 0x2,
            ..Default::default()
        };
        fd.set_regs(&regs).map_err(err("KVM_SET_REGS"))
    }

    pub fn describe(fd: &VcpuFd) -> String {
        let regs = fd.get_regs().unwrap_or_default();
        let sregs = fd.get_sregs().unwrap_or_default();
        format!(
            "rip={:#x} rsp={:#x} cr0={:#x} cr2={:#x} cr3={:#x} efer={:#x}",
            regs.rip, regs.rsp, sregs.cr0, sregs.cr2, sregs.cr3, sregs.efer
        )
    }
}
