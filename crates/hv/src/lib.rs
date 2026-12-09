// SPDX-License-Identifier: Apache-2.0
//! The hypervisor interface.
//!
//! This is the narrow waist between Spark's device model and the three
//! hypervisors it runs on: KVM (Linux), Hypervisor.framework (macOS) and the
//! Windows Hypervisor Platform. A backend creates the VM, maps guest memory,
//! provides the interrupt controller and runs vCPUs; everything a guest can
//! observe beyond that is emulated above this interface, identically on
//! every host.

use spark_core::irq::IrqChip;
use spark_core::mem::GuestMemory;
use std::sync::Arc;

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub mod hvf;
#[cfg(target_os = "linux")]
pub mod kvm;
#[cfg(target_os = "linux")]
pub mod kvm_filter;
#[cfg(all(target_os = "windows", target_arch = "x86_64"))]
pub mod whp;

#[derive(Debug)]
pub struct Error {
    /// The hypervisor call that failed, or, when no call returned a status
    /// (`code` 0), what went wrong.
    pub call: &'static str,
    /// Its status code (`hv_return_t`, `errno` or `HRESULT`); 0 when the
    /// failure is not a status any call returned, which success always is.
    pub code: i64,
}

impl Error {
    /// A failure that is not a call's status: shown as `what` alone.
    pub const fn message(what: &'static str) -> Self {
        Self {
            call: what,
            code: 0,
        }
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.code == 0 {
            f.write_str(self.call)
        } else {
            write!(f, "{} failed with {:#x}", self.call, self.code)
        }
    }
}
impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

/// What the machine needs from the hypervisor at creation.
#[derive(Clone)]
pub struct VmConfig {
    pub cpus: u32,
    pub memory: GuestMemory,
    /// ARM64: which in-kernel GIC, and where it and its MSI frame live.
    pub gic: GicLayout,
}

/// The version of the ARM64 interrupt controller a VM gets.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum GicVersion {
    /// System-register CPU interface and a redistributor per vCPU.
    #[default]
    V3,
    /// Memory-mapped CPU interface, at most 8 vCPUs: what KVM gives on a
    /// host whose own GIC cannot be virtualised as a GICv3 (GIC-400, as on
    /// the Raspberry Pi 4 and 5).
    V2,
}

impl GicVersion {
    /// The most vCPUs this version can address.
    pub fn max_cpus(self) -> u32 {
        match self {
            Self::V3 => u32::MAX,
            Self::V2 => 8,
        }
    }

    /// Its name in `--capabilities`.
    pub fn name(self) -> &'static str {
        match self {
            Self::V3 => "v3",
            Self::V2 => "v2",
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct GicLayout {
    pub version: GicVersion,
    pub distributor: u64,
    /// GICv3 only: the first redistributor; one frame per vCPU follows.
    pub redistributor: u64,
    /// GICv2 only: the memory-mapped CPU interface.
    pub cpu_interface: u64,
    /// GICv2m frame for MSIs, and the INTIDs it hands out.
    pub msi_frame: u64,
    pub msi_base: u32,
    pub msi_count: u32,
}

/// Why a vCPU stopped running guest code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Exit {
    /// The guest read `size` bytes of unmapped memory. Answer with
    /// [`Vcpu::complete_read`] before running again.
    MmioRead { addr: u64, size: u8 },
    /// The guest wrote the low `size` bytes of `value` to unmapped memory.
    MmioWrite { addr: u64, size: u8, value: u64 },
    /// x86: `in` from a port. Answer with [`Vcpu::complete_read`].
    IoIn { port: u16, size: u8 },
    /// x86: `out` to a port.
    IoOut { port: u16, size: u8, value: u32 },
    /// ARM64: `hvc` with the SMCCC function in `function` and `x1`–`x3` in
    /// `args`. Answer with [`Vcpu::complete_hypercall`]. Backends whose
    /// hypervisor implements PSCI itself never report this.
    Hypercall { function: u64, args: [u64; 3] },
    /// The guest powered off through a mechanism the hypervisor implements.
    Shutdown,
    /// The guest asked for a reset (or triple-faulted).
    Reset,
    /// Another thread kicked the vCPU out of the guest.
    Kicked,
    /// The guest stopped for the debugger; only reported after
    /// [`Vcpu::set_debug`] asked for it.
    Debug(DebugStop),
    /// Something the machine does not emulate; the VM cannot continue.
    Unhandled(String),
}

/// Why a vCPU stopped for the debugger.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DebugStop {
    /// One instruction ran after a single-step request.
    Step,
    /// A hardware breakpoint matched the program counter.
    Breakpoint,
    /// A breakpoint instruction ran (`brk` on ARM64, `int3` on x86_64).
    /// The program counter is at that instruction.
    SoftwareBreakpoint,
    /// A watchpoint matched an access to this address.
    Watchpoint(u64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchKind {
    Write,
    Read,
    Access,
}

/// What a debugger wants a vCPU to stop for. Applied as a whole: what is
/// not listed is removed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DebugConfig {
    /// Stop after the next instruction.
    pub single_step: bool,
    /// Keep interrupts from being taken during that step, so that it lands
    /// on the next instruction of the program and not in a handler. Only
    /// valid when the instruction neither reads nor changes the interrupt
    /// masks; backends that cannot do it ignore it.
    pub step_masks_interrupts: bool,
    /// Stop on breakpoint instructions instead of delivering them to the
    /// guest.
    pub software_breakpoints: bool,
    /// Guest virtual addresses of hardware breakpoints.
    pub breakpoints: Vec<u64>,
    /// Watchpoints: virtual address, length in bytes (a power of two up
    /// to 8, the address aligned to it) and kind.
    pub watchpoints: Vec<(u64, u64, WatchKind)>,
}

impl DebugConfig {
    pub fn is_idle(&self) -> bool {
        *self == Self::default()
    }
}

fn no_debugger<T>() -> Result<T> {
    Err(Error::message(
        "this hypervisor backend has no debugger support",
    ))
}

/// Interrupts a vCPU's `run` from another thread.
pub trait Kicker: Send + Sync {
    fn kick(&self);
}

/// One virtual CPU. It is created, used and dropped on a single thread.
pub trait Vcpu {
    fn run(&mut self) -> Result<Exit>;
    fn kicker(&self) -> Arc<dyn Kicker>;
    /// Supplies the value of the last `MmioRead` or `IoIn`.
    fn complete_read(&mut self, value: u64) -> Result<()>;
    /// Supplies the result (`x0`) of the last `Hypercall`.
    fn complete_hypercall(&mut self, result: u64) -> Result<()>;
    /// Sets the registers a kernel is entered with: ARM64 `pc` and `x0`
    /// (EL1h, MMU off, interrupts masked); x86_64 PVH `eip` and `ebx`
    /// (32-bit protected mode, paging off).
    fn set_entry(&mut self, pc: u64, arg: u64) -> Result<()>;
    /// A short description of where the guest is, for fatal exit reports.
    fn describe(&mut self) -> String;
    /// Everything of this vCPU that a snapshot must keep. The vCPU is
    /// stopped between two exits.
    fn save_state(&mut self) -> Result<Vec<u8>> {
        Err(NO_SNAPSHOTS)
    }
    /// Puts a freshly created vCPU in a saved state, after
    /// [`Vm::prepare_restore`] and before it first runs. A state that is
    /// not understood is refused before anything is changed.
    fn restore_state(&mut self, _state: &[u8]) -> Result<()> {
        Err(NO_SNAPSHOTS)
    }

    /// Debugger: the registers in the order and sizes of the target
    /// description the machine gives GDB for this architecture (ARM64:
    /// `x0`–`x30`, `sp`, `pc`, 32-bit `cpsr`, `v0`–`v31`, `fpsr`, `fpcr`;
    /// x86_64: the `i386:x86-64` core and SSE sets), little-endian.
    fn debug_read_registers(&mut self) -> Result<Vec<u8>> {
        no_debugger()
    }
    /// Debugger: writes what [`Vcpu::debug_read_registers`] returns.
    fn debug_write_registers(&mut self, _registers: &[u8]) -> Result<()> {
        no_debugger()
    }
    /// Debugger: what a walk of the guest's page tables needs. ARM64:
    /// `SCTLR_EL1`, `TCR_EL1`, `TTBR0_EL1`, `TTBR1_EL1`; x86_64: `CR0`,
    /// `CR3`, `CR4`, `EFER`.
    fn debug_translation_registers(&mut self) -> Result<[u64; 4]> {
        no_debugger()
    }
    /// Debugger: how many hardware breakpoints and watchpoints
    /// [`Vcpu::set_debug`] accepts.
    fn debug_capacity(&mut self) -> (usize, usize) {
        (0, 0)
    }
    /// Debugger: what this vCPU stops for from its next `run` on.
    fn set_debug(&mut self, _config: &DebugConfig) -> Result<()> {
        no_debugger()
    }
}

const NO_SNAPSHOTS: Error = Error::message("this hypervisor backend cannot take snapshots");

/// A virtual machine. vCPUs are created from the thread that will run them.
pub trait Vm: Send + Sync {
    /// Whether the save and restore methods below, and those of [`Vcpu`],
    /// are implemented.
    fn supports_snapshots(&self) -> bool {
        false
    }
    /// The state of the interrupt controller and of the guest's clock.
    /// Every vCPU is stopped and [`Vm::clock_paused`] was called.
    fn save_irqchip(&self) -> Result<Vec<u8>> {
        Err(NO_SNAPSHOTS)
    }
    /// First step of a restore, before any vCPU is created: takes what
    /// [`Vm::save_irqchip`] returned, sets the guest's clock from it and
    /// leaves the VM paused.
    fn prepare_restore(&self, _state: &[u8]) -> Result<()> {
        Err(NO_SNAPSHOTS)
    }
    /// Last step of a restore, once every vCPU has its state back: the
    /// interrupt controller.
    fn restore_irqchip(&self) -> Result<()> {
        Err(NO_SNAPSHOTS)
    }
    fn irqchip(&self) -> Arc<dyn IrqChip>;
    fn create_vcpu(&self, index: u32) -> Result<Box<dyn Vcpu>>;
    /// ARM64: whether the hypervisor's interrupt controller includes the
    /// GICv2m frame of [`GicLayout`]. When it does not, the machine puts an
    /// emulated frame on the bus and MSIs still arrive through
    /// [`IrqChip::send_msi`].
    fn emulates_msi_frame(&self) -> bool {
        true
    }
    /// Whether the hypervisor starts secondary vCPUs itself (in-kernel PSCI
    /// on ARM64, INIT/SIPI through its local APIC on x86_64). The machine
    /// then only sets the entry state of vCPU 0 and runs the others as they
    /// are; otherwise it implements CPU power-on from hypercalls.
    fn starts_secondary_cpus(&self) -> bool {
        false
    }
    /// Every vCPU has stopped for a pause. Together with
    /// [`Vm::clock_resumed`] this keeps the paused time out of the guest's
    /// monotonic clock on hypervisors whose guest counter follows the
    /// host's; the others need nothing.
    fn clock_paused(&self) {}
    /// The pause is over; called before any vCPU runs again.
    fn clock_resumed(&self) {}
    /// x86_64, `legacy` profile: adds the PC timer (8254) for kernels that
    /// calibrate against it. Called before any vCPU runs. Hypervisors
    /// without one fail the call.
    fn enable_legacy_timer(&self) -> Result<()> {
        Err(Error::message("this hypervisor has no legacy PC timer"))
    }
}

/// Creates a VM on this host's hypervisor.
pub fn create_vm(config: &VmConfig) -> Result<Arc<dyn Vm>> {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    return Ok(Arc::new(hvf::HvfVm::new(config)?));
    #[cfg(target_os = "linux")]
    return Ok(Arc::new(kvm::KvmVm::new(config)?));
    #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
    return Ok(Arc::new(whp::WhpVm::new(config)?));
    #[allow(unreachable_code)]
    {
        let _ = config;
        Err(Error::message("no hypervisor backend for this host"))
    }
}

/// The GIC a VM on this host gets: a GICv3 wherever the hypervisor can
/// give one, else (KVM on a GIC-400 host) a GICv2. Asked of the hypervisor
/// once; x86_64 has no GIC and answers V3, which nothing reads.
pub fn gic_version() -> GicVersion {
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        static VERSION: std::sync::OnceLock<GicVersion> = std::sync::OnceLock::new();
        *VERSION.get_or_init(kvm::probe_gic)
    }
    #[cfg(not(all(target_os = "linux", target_arch = "aarch64")))]
    GicVersion::V3
}

/// The name of this host's backend, for `--capabilities`.
pub fn backend_name() -> &'static str {
    if cfg!(target_os = "macos") {
        "hvf"
    } else if cfg!(target_os = "linux") {
        "kvm"
    } else if cfg!(target_os = "windows") {
        "whp"
    } else {
        "none"
    }
}

#[cfg(test)]
mod tests {
    use super::Error;

    #[test]
    fn an_error_without_a_status_is_its_message() {
        let refused = Error::message("snapshots need a GICv3, and this host's VMs have a GICv2");
        assert_eq!(
            refused.to_string(),
            "snapshots need a GICv3, and this host's VMs have a GICv2"
        );
        let failed = Error {
            call: "KVM_RUN",
            code: 4,
        };
        assert_eq!(failed.to_string(), "KVM_RUN failed with 0x4");
    }
}
