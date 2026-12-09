// SPDX-License-Identifier: Apache-2.0
//! The virtual machine: what is common to every architecture and host.
//!
//! An architecture module lays out memory, loads the kernel and places the
//! platform devices; everything else (the PCI devices of the contract, the
//! vCPU threads, pause, exit and teardown) lives here and is the same on
//! every host.

#[cfg(target_arch = "aarch64")]
#[path = "arm64.rs"]
mod arch;
#[cfg(target_arch = "x86_64")]
#[path = "x86_64.rs"]
mod arch;
#[path = "../control_channel.rs"]
pub mod control_channel;
#[path = "../net/mod.rs"]
pub mod net;
#[path = "../signals.rs"]
pub mod signals;

use crate::config::{Profile, VmSpec};
use crate::os::{FileDisk, OsEntropy};
use crate::{EXIT_OK, EXIT_RESET, EXIT_VMM};
use spark_core::budget::Budget;
use spark_core::bus::{Bus, le_value, put_le};
use spark_core::devices::console::ConsoleRing;
use spark_core::irq::IrqChip;
use spark_core::mem::GuestMemory;
use spark_core::pci::{PciDevice, PciHost};
use spark_core::state::Snapshot;
use spark_core::virtio::VirtioDevice;
use spark_core::virtio::balloon::Balloon;
use spark_core::virtio::blklog::LoggedDisk;
use spark_core::virtio::block::Block;
use spark_core::virtio::fault::FaultPlan;
use spark_core::virtio::pci::VirtioPci;
use spark_core::virtio::rng::Rng;
use spark_hv::{Exit, GicLayout, Kicker, Vcpu, VmConfig};
use std::io::Write;
use std::sync::atomic::{AtomicI32, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

/// PCI slots of `contract/machine.md`.
pub const SLOT_CONTROL: usize = 1;
pub const SLOT_NET: usize = 2;
pub const SLOT_RNG: usize = 3;
pub const SLOT_BALLOON: usize = 4;
/// `legacy` profile only.
pub const SLOT_PVPANIC: usize = 5;
pub const SLOT_ROOT: usize = 8;
pub const SLOT_SHARE: usize = 16;

/// The name `--fault` gives the device in `slot`.
fn device_name(slot: usize) -> String {
    match slot {
        SLOT_CONTROL => "control".into(),
        SLOT_NET => "net".into(),
        SLOT_RNG => "rng".into(),
        SLOT_BALLOON => "balloon".into(),
        s if (SLOT_ROOT..SLOT_SHARE).contains(&s) => format!("disk{}", s - SLOT_ROOT),
        s => format!("share{}", s - SLOT_SHARE),
    }
}
/// Slots 16 to 23.
pub const MAX_SHARES: usize = 8;

// Shared folders (virtio-9p). Declared here until `main.rs` lists it.
#[path = "../fs/mod.rs"]
pub(crate) mod fs;

/// How long a guest asked to shut down by a termination signal gets before
/// the VM is ended for it.
pub const STOP_GRACE: Duration = Duration::from_secs(30);

/// Where one vCPU thread is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CpuState {
    /// Waiting to be turned on by the guest.
    Off,
    Running,
    /// Stopped at a pause checkpoint.
    Parked,
    Exited,
}

struct Cpus {
    state: Vec<CpuState>,
    /// Entry point and argument of each vCPU the machine itself starts.
    start: Vec<Option<(u64, u64)>>,
    pause: bool,
    /// A capture is collecting the state of every vCPU; each thread puts
    /// its own in `captured` from the checkpoint it is stopped at, because
    /// a hypervisor may only let the thread that runs a vCPU read it.
    capturing: bool,
    captured: Vec<Option<Result<Vec<u8>, String>>>,
}

/// One vCPU in a capture.
pub struct SavedCpu {
    /// The entry state it was started with; `None` for one the guest has
    /// not turned on.
    pub start: Option<(u64, u64)>,
    /// The hypervisor's encoding of its registers.
    pub state: Vec<u8>,
}

/// Everything of a paused machine that is not guest memory or a disk.
pub struct MachineState {
    /// Each stateful device by name, in the order the machine builds them.
    pub devices: Vec<(String, Vec<u8>)>,
    pub cpus: Vec<SavedCpu>,
    /// The hypervisor's own state: interrupt controller and clock.
    pub vm: Vec<u8>,
}

/// What a machine is rebuilt from instead of booting.
pub struct Restore {
    /// Guest memory, one region after another; mapped privately, so the
    /// file itself never changes.
    pub ram: std::fs::File,
    pub state: MachineState,
    /// Drives restored onto files of the host's, checked against the
    /// snapshot once they are open and before the machine runs.
    pub drives: Vec<crate::snapshot::DriveCheck>,
}

/// How long a capture waits for the vCPU threads, which are parked and
/// answer at once unless something (a debugger) holds one.
const CAPTURE_WAIT: Duration = Duration::from_secs(10);

/// What every thread of a VM shares to stop, pause and end it.
pub struct Control {
    /// The VM's exit status; negative while it runs.
    result: AtomicI32,
    kickers: Mutex<Vec<Arc<dyn Kicker>>>,
    cpus: Mutex<Cpus>,
    change: Condvar,
    pub exits: Vec<AtomicU64>,
    /// How to ask the guest to shut down, set by whichever device does it
    /// (the control channel, or the power button of the `legacy` profile).
    shutdown: Mutex<Option<Box<dyn Fn() + Send + Sync>>>,
    /// How to deliver a signal to the guest's program (the control
    /// channel, when the VM has one).
    signal: Mutex<Option<SignalFn>>,
    /// The hypervisor, to keep paused time out of the guest's clock.
    clock: std::sync::Weak<dyn spark_hv::Vm>,
}

/// Delivers a signal to the guest's program; see [`Control::send_signal`].
pub type SignalFn = Box<dyn Fn(u8) -> Result<(), &'static str> + Send + Sync>;

impl Control {
    fn new(cpus: u32, clock: std::sync::Weak<dyn spark_hv::Vm>) -> Self {
        Self {
            result: AtomicI32::new(-1),
            kickers: Mutex::new(Vec::new()),
            cpus: Mutex::new(Cpus {
                state: vec![CpuState::Off; cpus as usize],
                start: vec![None; cpus as usize],
                pause: false,
                capturing: false,
                captured: (0..cpus).map(|_| None).collect(),
            }),
            change: Condvar::new(),
            exits: (0..cpus).map(|_| AtomicU64::new(0)).collect(),
            shutdown: Mutex::new(None),
            signal: Mutex::new(None),
            clock,
        }
    }

    /// Registers the way to ask the guest to shut down.
    pub fn set_shutdown(&self, request: Box<dyn Fn() + Send + Sync>) {
        *self.shutdown.lock().unwrap() = Some(request);
    }

    /// Asks the guest to shut down in an orderly way. Returns false when
    /// this VM has no means to ask; the guest decides when it exits.
    pub fn request_shutdown(&self) -> bool {
        match &*self.shutdown.lock().unwrap() {
            Some(request) => {
                request();
                true
            }
            None => false,
        }
    }

    /// Registers the way to deliver a signal to the guest's program.
    pub fn set_signal(&self, deliver: SignalFn) {
        *self.signal.lock().unwrap() = Some(deliver);
    }

    /// Delivers `signal` to the guest's program. `Err` says why it could
    /// not be: no control channel, a guest that has not opened it, or one
    /// that does not accept signals.
    pub fn send_signal(&self, signal: u8) -> Result<(), String> {
        match &*self.signal.lock().unwrap() {
            Some(deliver) => deliver(signal).map_err(str::to_string),
            None => Err("this VM has no control channel".into()),
        }
    }

    pub(crate) fn kick_all(&self) {
        for k in self.kickers.lock().unwrap().iter() {
            k.kick();
        }
    }

    /// Ends the VM with `code`. The first caller wins.
    pub fn finish(&self, code: u8) {
        if self
            .result
            .compare_exchange(-1, i32::from(code), Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            self.kick_all();
            let _cpus = self.cpus.lock().unwrap();
            self.change.notify_all();
        }
    }

    /// The exit status, once the VM has ended.
    pub fn exit_code(&self) -> Option<u8> {
        u8::try_from(self.result.load(Ordering::SeqCst)).ok()
    }

    fn done(&self) -> bool {
        self.result.load(Ordering::SeqCst) >= 0
    }

    /// Stops every vCPU outside the guest. Returns false when the VM ended
    /// first. Devices keep completing requests already in flight.
    pub fn pause(&self) -> bool {
        let mut cpus = self.cpus.lock().unwrap();
        cpus.pause = true;
        loop {
            if self.done() {
                return false;
            }
            if !cpus.state.contains(&CpuState::Running) {
                // Still under the lock: no vCPU can resume in between.
                if let Some(vm) = self.clock.upgrade() {
                    vm.clock_paused();
                }
                return true;
            }
            // A vCPU may enter the guest between a kick and its next
            // checkpoint, so kick until each one has parked.
            self.kick_all();
            cpus = self
                .change
                .wait_timeout(cpus, Duration::from_millis(1))
                .unwrap()
                .0;
        }
    }

    pub fn resume(&self) {
        let mut cpus = self.cpus.lock().unwrap();
        if cpus.pause
            && let Some(vm) = self.clock.upgrade()
        {
            vm.clock_resumed();
        }
        cpus.pause = false;
        drop(cpus);
        self.change.notify_all();
    }

    /// Turns on a vCPU the guest asked for. Returns false when it is
    /// already on. Only Arm guests start vCPUs this way (PSCI `CPU_ON`).
    #[cfg(target_arch = "aarch64")]
    pub fn power_on(&self, index: usize, entry: u64, arg: u64) -> Option<bool> {
        let mut cpus = self.cpus.lock().unwrap();
        let slot = cpus.start.get_mut(index)?;
        if slot.is_some() {
            return Some(false);
        }
        *slot = Some((entry, arg));
        self.change.notify_all();
        Some(true)
    }

    /// Blocks while the VM is paused or, with `wait_start`, until this vCPU
    /// is turned on. Returns its start state the first time, and `Err` when
    /// the VM has ended.
    fn checkpoint(
        &self,
        index: usize,
        wait_start: bool,
        vcpu: &mut dyn Vcpu,
    ) -> Result<Option<(u64, u64)>, ()> {
        let mut cpus = self.cpus.lock().unwrap();
        let mut start = None;
        loop {
            if self.done() {
                cpus.state[index] = CpuState::Exited;
                self.change.notify_all();
                return Err(());
            }
            if cpus.capturing && cpus.captured[index].is_none() {
                cpus.captured[index] = Some(vcpu.save_state().map_err(|e| e.to_string()));
                self.change.notify_all();
            }
            if wait_start && start.is_none() {
                start = cpus.start[index];
            }
            let ready = !wait_start || start.is_some();
            if ready && !cpus.pause {
                cpus.state[index] = CpuState::Running;
                return Ok(start);
            }
            let parked = if ready {
                CpuState::Parked
            } else {
                CpuState::Off
            };
            if cpus.state[index] != parked {
                cpus.state[index] = parked;
                self.change.notify_all();
            }
            cpus = self.change.wait(cpus).unwrap();
        }
    }

    /// The state of every vCPU of a paused VM, each read by its own thread.
    fn capture_cpus(&self) -> Result<Vec<SavedCpu>, String> {
        let mut cpus = self.cpus.lock().unwrap();
        if !cpus.pause || cpus.state.contains(&CpuState::Running) {
            return Err("the VM is not paused".into());
        }
        cpus.captured.iter_mut().for_each(|c| *c = None);
        cpus.capturing = true;
        self.change.notify_all();
        let deadline = std::time::Instant::now() + CAPTURE_WAIT;
        let outcome = loop {
            if self.done() || cpus.state.contains(&CpuState::Exited) {
                break Err("the VM ended during the capture".to_string());
            }
            if cpus.captured.iter().all(Option::is_some) {
                break Ok(());
            }
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                break Err("a vCPU did not answer the capture".to_string());
            }
            cpus = self.change.wait_timeout(cpus, left).unwrap().0;
        };
        cpus.capturing = false;
        let captured: Vec<_> = cpus.captured.iter_mut().map(Option::take).collect();
        outcome?;
        captured
            .into_iter()
            .zip(cpus.start.iter())
            .enumerate()
            .map(|(i, (state, start))| {
                let state = state
                    .unwrap_or_else(|| Err("no state".into()))
                    .map_err(|e| format!("vcpu{i}: {e}"))?;
                Ok(SavedCpu {
                    start: *start,
                    state,
                })
            })
            .collect()
    }

    fn exited(&self, index: usize) {
        self.cpus.lock().unwrap().state[index] = CpuState::Exited;
        self.change.notify_all();
    }
}

/// What an architecture decided before the hypervisor exists.
pub struct Prepared {
    pub mem: GuestMemory,
    /// Entry point and argument register of vCPU 0.
    pub entry: (u64, u64),
    pub gic: GicLayout,
    /// Base of the window that holds every PCI BAR.
    pub pci_mmio: u64,
}

/// What an architecture needs to place its platform devices.
pub struct Wiring<'a> {
    pub spec: &'a VmSpec,
    pub vm: &'a dyn spark_hv::Vm,
    pub chip: Arc<dyn IrqChip>,
    pub console: Arc<ConsoleRing>,
    pub control: Arc<Control>,
    // Only the Arm layout places devices on the MMIO bus or in guest memory.
    #[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
    pub mmio: &'a mut Bus,
    /// x86 I/O ports.
    // Only the x86 layout has an I/O port space.
    #[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
    pub ports: &'a mut Bus,
    // Only the Arm layout places devices on the MMIO bus or in guest memory.
    #[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
    pub mem: &'a GuestMemory,
    pub pci: &'a mut PciHost,
    pub pci_mmio: u64,
    /// Platform devices with state a snapshot must carry, by name.
    pub stateful: &'a mut Vec<(String, Arc<dyn Snapshot>)>,
}

/// One region of guest RAM: fresh zeroed memory, or `len` bytes of a
/// snapshot's memory file from `offset`.
pub fn guest_ram(
    file: Option<&std::fs::File>,
    offset: u64,
    len: u64,
) -> Result<Arc<dyn spark_core::mem::HostMapping>, String> {
    let failed = |e: std::io::Error| format!("guest memory: {e}");
    match file {
        None => Ok(Arc::new(
            crate::os::AnonMapping::new(len as usize).map_err(failed)?,
        )),
        Some(file) => Ok(Arc::new(
            crate::os::FileMapping::private(file, offset, len as usize).map_err(failed)?,
        )),
    }
}

pub fn bar_base(pci_mmio: u64, slot: usize) -> u32 {
    (pci_mmio + slot as u64 * 0x1_0000) as u32
}

/// A running VM.
pub struct Machine {
    control: Arc<Control>,
    threads: Vec<JoinHandle<()>>,
    blocks: Vec<Arc<Block>>,
    balloon: Option<Arc<Balloon>>,
    network: Option<net::Network>,
    console: Arc<ConsoleRing>,
    drain: JoinHandle<()>,
    buses: Arc<(Bus, Bus)>,
    vm: Arc<dyn spark_hv::Vm>,
    channel: Option<Arc<control_channel::Channel>>,
    mem: GuestMemory,
    /// Every device with state outside guest memory, in a fixed order.
    stateful: Vec<(String, Arc<dyn Snapshot>)>,
}

impl Machine {
    /// Builds the VM and starts its vCPUs. The guest's console goes to `out`.
    pub fn start(spec: &VmSpec, out: Box<dyn Write + Send>) -> Result<Self, String> {
        Self::build(spec, out, None)
    }

    /// Builds the VM of `spec` as `restore` captured it and leaves it
    /// paused: the same devices, with their state, the saved memory and the
    /// vCPUs where they stopped.
    pub fn restore(
        spec: &VmSpec,
        out: Box<dyn Write + Send>,
        restore: Restore,
    ) -> Result<Self, String> {
        Self::build(spec, out, Some(restore))
    }

    fn build(
        spec: &VmSpec,
        mut out: Box<dyn Write + Send>,
        restore: Option<Restore>,
    ) -> Result<Self, String> {
        let legacy = spec.profile == Profile::Legacy;
        // Nothing has been opened for the guest yet and no thread exists.
        let mut helper = None;
        let mut gdb_listener = spec
            .gdb
            .map(|gdb| crate::gdb::listen(gdb.addr))
            .transpose()?;
        if let Some(profile) = &spec.sandbox {
            crate::sandbox::detach(profile)?;
            // Where the confinement is a jail the network helper cannot
            // be started from, it is started now, outside it.
            if crate::sandbox::starts_helper_early() {
                helper = net::launch_helper(spec.net.as_ref(), profile.run_as)?;
            }
            crate::sandbox::prepare(profile)?;
        }
        let (ram, saved, checks) = match restore {
            Some(Restore { ram, state, drives }) => (Some(ram), Some(state), drives),
            None => (None, None, Vec::new()),
        };
        if saved
            .as_ref()
            .is_some_and(|s| s.cpus.len() != spec.cpus as usize)
        {
            return Err("the snapshot has a different number of vCPUs".into());
        }
        let prepared = arch::prepare(spec, ram.as_ref())?;
        let mem = prepared.mem;
        let vm = spark_hv::create_vm(&VmConfig {
            cpus: spec.cpus,
            memory: mem.clone(),
            gic: prepared.gic,
        })
        .map_err(|e| format!("hypervisor: {e}"))?;
        if let Some(saved) = &saved {
            // The clock and the interrupt controller first: the vCPUs are
            // restored against them.
            vm.prepare_restore(&saved.vm)
                .map_err(|e| format!("hypervisor: {e}"))?;
        }
        let chip = vm.irqchip();
        let control = Arc::new(Control::new(spec.cpus, Arc::downgrade(&vm)));
        let console = Arc::new(ConsoleRing::new());

        // Development: the faults each device is to inject.
        let mut faults = std::collections::BTreeMap::new();
        for rule in &spec.faults {
            let (device, plan) = FaultPlan::parse(rule)?;
            if faults.insert(device.clone(), Arc::new(plan)).is_some() {
                return Err(format!(
                    "--fault: {device} given twice; join its rules with commas"
                ));
            }
        }
        let mut devices = vec!["rng".to_string()];
        devices.extend((0..spec.disks.len()).map(|i| device_name(SLOT_ROOT + i)));
        devices.extend((0..spec.shares.len()).map(|i| device_name(SLOT_SHARE + i)));
        devices.extend(spec.net.is_some().then(|| "net".to_string()));
        devices.extend((!legacy).then(|| "control".to_string()));
        devices.extend(spec.memory_reclaim.then(|| "balloon".to_string()));
        if let Some(unknown) = faults.keys().find(|d| !devices.contains(d)) {
            return Err(format!(
                "--fault: this VM has no device {unknown} (it has {})",
                devices.join(", ")
            ));
        }
        if spec.disk_log.is_some() && spec.disks.is_empty() {
            return Err("--disk-log needs a disk".into());
        }
        if !faults.is_empty() {
            eprintln!("spark: fault injection is on: {}", spec.faults.join(" "));
        }
        let mut pci = PciHost::new();
        let virtio = |slot: usize, device: Arc<dyn VirtioDevice>| -> Arc<dyn PciDevice> {
            Arc::new(
                VirtioPci::new(
                    device,
                    mem.clone(),
                    chip.clone(),
                    bar_base(prepared.pci_mmio, slot),
                    if legacy { arch::intx(slot) } else { None },
                )
                .with_faults(faults.get(&device_name(slot)).cloned()),
            )
        };
        pci.insert(
            SLOT_RNG,
            virtio(SLOT_RNG, Arc::new(Rng::new(Arc::new(OsEntropy)))),
        )?;
        let balloon = spec
            .memory_reclaim
            .then(|| Arc::new(Balloon::new(Arc::new(crate::os::HostReclaim::new()))));
        if let Some(balloon) = &balloon {
            pci.insert(SLOT_BALLOON, virtio(SLOT_BALLOON, balloon.clone()))?;
        }

        // One budget for every drive of the VM, as `limits` defines it. The
        // burst covers the largest request a drive accepts.
        let budget = Arc::new(Mutex::new(Budget::new(
            spec.limits.disk_bytes_per_second,
            spec.limits.disk_operations_per_second,
            4 << 20,
            32,
        )));
        let mut blocks = Vec::new();
        for (i, disk) in spec.disks.iter().enumerate() {
            let file = FileDisk::open(&disk.path, disk.read_only)
                .map_err(|e| format!("{}: {e}", disk.path.display()))?;
            if let Some(check) = checks.iter().find(|c| c.place == i) {
                check.check(file.file(), &disk.path)?;
            }
            let mut backend: Arc<dyn spark_core::virtio::block::DiskBackend> = Arc::new(file);
            if let (0, Some(log)) = (i, &spec.disk_log) {
                let out = std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .open(log)
                    .map_err(|e| format!("--disk-log {}: {e}", log.display()))?;
                backend = Arc::new(
                    LoggedDisk::new(backend, out)
                        .map_err(|e| format!("--disk-log {}: {e}", log.display()))?,
                );
            }
            let id = if i == 0 {
                "root".to_string()
            } else {
                format!("volume{i}")
            };
            let block = Arc::new(
                Block::new(backend, disk.read_only, &id, budget.clone())
                    .map_err(|e| format!("{}: {e}", disk.path.display()))?,
            );
            if let Some(plan) = faults.get(&device_name(SLOT_ROOT + i)) {
                let weak = Arc::downgrade(&control);
                let name = device_name(SLOT_ROOT + i);
                plan.set_on_cut(Box::new(move || {
                    eprintln!("spark: power cut on {name} (--fault)");
                    if let Some(control) = weak.upgrade() {
                        control.finish(crate::EXIT_CUT);
                    }
                }));
                block.set_faults(plan.clone());
            }
            pci.insert(SLOT_ROOT + i, virtio(SLOT_ROOT + i, block.clone()))?;
            blocks.push(block);
        }

        // [net] The network device goes in SLOT_NET.
        let network = match &spec.net {
            Some(net) => {
                let network = net::Network::start(net, &spec.limits, helper.take())?;
                pci.insert(SLOT_NET, virtio(SLOT_NET, network.device()))?;
                Some(network)
            }
            None => None,
        };

        // [shares] Shared folders go in SLOT_SHARE onwards.
        if spec.shares.len() > MAX_SHARES {
            return Err(format!("at most {MAX_SHARES} shared folders"));
        }
        for (i, share) in spec.shares.iter().enumerate() {
            let device = fs::device(&share.tag, &share.path, share.read_only)?;
            pci.insert(SLOT_SHARE + i, virtio(SLOT_SHARE + i, Arc::new(device)))?;
        }

        // [control] The control channel (`v1`) goes in SLOT_CONTROL.
        let channel = if legacy {
            None
        } else {
            let (channel, device) = control_channel::attach(spec, &control)?;
            pci.insert(SLOT_CONTROL, virtio(SLOT_CONTROL, device))?;
            Some(channel)
        };
        let mut stateful: Vec<(String, Arc<dyn Snapshot>)> = Vec::new();
        if let Some(channel) = &channel {
            stateful.push(("control".into(), channel.clone()));
        }

        let mut mmio = Bus::new();
        let mut ports = Bus::new();
        arch::wire(Wiring {
            spec,
            vm: &*vm,
            chip: chip.clone(),
            console: console.clone(),
            control: control.clone(),
            mmio: &mut mmio,
            ports: &mut ports,
            mem: &mem,
            pci: &mut pci,
            pci_mmio: prepared.pci_mmio,
            stateful: &mut stateful,
        })?;
        let pci = Arc::new(pci);
        arch::attach_pci(pci.clone(), &mut mmio, &mut ports)?;
        // Last: the transports' state refers to nothing but guest memory.
        stateful.push(("pci".into(), pci));
        if let Some(saved) = &saved {
            restore_devices(&stateful, &saved.devices)?;
        }
        let buses = Arc::new((mmio, ports));

        // The console is drained by its own thread: a slow reader must
        // never stall a vCPU.
        let drain = {
            let console = console.clone();
            std::thread::Builder::new()
                .name("console".into())
                .spawn(move || {
                    let mut buf = Vec::new();
                    loop {
                        buf.clear();
                        if console.take(&mut buf, 64 * 1024) == 0 {
                            if !console.wait(Duration::from_secs(3600)) && console.pending() == 0 {
                                break;
                            }
                            continue;
                        }
                        let _ = out.write_all(&buf).and_then(|()| out.flush());
                    }
                })
                .map_err(|e| format!("console thread: {e}"))?
        };

        // Everything the VM needs is open and the guest has not run: from
        // here on the process keeps only what its profile names.
        if let Some(profile) = &spec.sandbox {
            crate::sandbox::enter(profile)?;
        }

        match &saved {
            None => control.cpus.lock().unwrap().start[0] = Some(prepared.entry),
            Some(saved) => {
                let mut cpus = control.cpus.lock().unwrap();
                cpus.start = saved.cpus.iter().map(|c| c.start).collect();
                // A restored VM is paused until it is resumed.
                cpus.pause = true;
            }
        }
        // Each vCPU thread restores its own vCPU and says how it went.
        let (restored, restoring) = std::sync::mpsc::channel::<Result<(), String>>();
        let mut saved_cpus = saved.map(|s| s.cpus.into_iter());
        // With a hypervisor that starts secondaries itself, their threads
        // run them as they are from the beginning.
        let self_starting = vm.starts_secondary_cpus();
        let mut threads = Vec::new();
        let debugger = match spec.gdb {
            Some(gdb) => {
                let hub = Arc::new(crate::gdb::Hub::new(control.clone(), spec.cpus, gdb.wait));
                // Joined with the vCPUs, so that a debugger hears how the
                // VM ended before the process exits.
                let listener = gdb_listener.take().ok_or("--gdb: no listener")?;
                threads.push(crate::gdb::serve(listener, hub.clone(), mem.clone())?);
                Some(hub)
            }
            None => None,
        };
        let confined = spec.sandbox.is_some();
        for index in 0..spec.cpus {
            let (vm, buses, control) = (vm.clone(), buses.clone(), control.clone());
            let debugger = debugger.clone();
            let saved = saved_cpus
                .as_mut()
                .and_then(Iterator::next)
                .map(|cpu| (cpu, restored.clone()));
            let handle = std::thread::Builder::new()
                .name(format!("vcpu{index}"))
                .spawn(move || {
                    // In a confined VMM this thread keeps only what
                    // running the guest takes.
                    if confined && let Err(e) = crate::sandbox::enter_vcpu() {
                        eprintln!("spark: vcpu{index}: {e}");
                        control.finish(EXIT_VMM);
                        control.exited(index as usize);
                        return;
                    }
                    let wait_start = index == 0 || !self_starting;
                    let run = vcpu_thread(
                        index,
                        &*vm,
                        &buses,
                        &control,
                        wait_start,
                        debugger.as_deref(),
                        saved,
                    );
                    if let Err(e) = run {
                        eprintln!("spark: vcpu{index}: {e}");
                        control.finish(EXIT_VMM);
                    }
                    if let Some(hub) = &debugger {
                        hub.exited(index as usize);
                    }
                    control.exited(index as usize);
                })
                .map_err(|e| format!("vcpu thread: {e}"))?;
            threads.push(handle);
        }
        drop(restored);
        if saved_cpus.is_some() {
            let outcome = (0..spec.cpus).try_for_each(|_| {
                restoring
                    .recv()
                    .unwrap_or_else(|_| Err("a vCPU thread ended during the restore".into()))
            });
            // The interrupt controller last, as the hypervisor requires:
            // every vCPU it refers to has its state.
            let outcome =
                outcome.and_then(|()| vm.restore_irqchip().map_err(|e| format!("hypervisor: {e}")));
            if let Err(e) = outcome {
                control.finish(EXIT_VMM);
                for t in threads {
                    let _ = t.join();
                }
                console.close();
                let _ = drain.join();
                return Err(e);
            }
            // The devices came up at rest; with the interrupt controller in
            // place they may work again.
            for (_, device) in &stateful {
                device.thaw();
            }
        }
        // SIGTERM and SIGINT stop the guest in order before they stop the VM.
        if let Err(e) = signals::install(&control, STOP_GRACE) {
            eprintln!("spark: termination signals are not handled: {e}");
        }
        Ok(Self {
            control,
            threads,
            blocks,
            balloon,
            network,
            console,
            drain,
            buses,
            vm,
            channel,
            mem,
            stateful,
        })
    }

    /// Guest memory, for a capture.
    pub fn memory(&self) -> &GuestMemory {
        &self.mem
    }

    /// Takes the state of the paused machine. Every device comes to rest
    /// (nothing touches guest memory or raises an interrupt any more) and
    /// what the guest wrote to its drives is made durable, so that memory
    /// and disks can be copied consistently afterwards. The caller ends the
    /// capture with [`Machine::thaw`], whether or not this succeeds.
    pub fn capture(&self) -> Result<MachineState, String> {
        if !self.vm.supports_snapshots() {
            return Err("this hypervisor cannot capture a VM".into());
        }
        let mut devices = Vec::with_capacity(self.stateful.len());
        for (name, device) in &self.stateful {
            let state = device.save().map_err(|e| format!("{name}: {e}"))?;
            devices.push((name.clone(), state));
        }
        for (i, block) in self.blocks.iter().enumerate() {
            block.sync().map_err(|e| format!("disk {i}: {e}"))?;
        }
        let cpus = self.control.capture_cpus()?;
        let vm = self
            .vm
            .save_irqchip()
            .map_err(|e| format!("hypervisor: {e}"))?;
        Ok(MachineState { devices, cpus, vm })
    }

    /// Ends a capture: the devices work again.
    pub fn thaw(&self) {
        for (_, device) in &self.stateful {
            device.thaw();
        }
    }

    pub fn control(&self) -> Arc<Control> {
        self.control.clone()
    }

    /// The control channel of a `v1` guest: readiness, exit code, signals.
    pub fn channel(&self) -> Option<Arc<control_channel::Channel>> {
        self.channel.clone()
    }

    pub fn blocks(&self) -> &[Arc<Block>] {
        &self.blocks
    }

    /// The balloon, when the VM has one: what the guest returned and how
    /// it sees its own memory.
    pub fn balloon(&self) -> Option<&Arc<Balloon>> {
        self.balloon.as_ref()
    }

    /// The VM's network, when it has one: device counters and link state.
    pub fn net(&self) -> Option<&net::Network> {
        self.network.as_ref()
    }

    /// Waits for the VM to end, tears it down and returns its exit status.
    pub fn wait(mut self) -> u8 {
        for t in self.threads {
            let _ = t.join();
        }
        // No vCPU is left to use the network: stop its threads before the
        // memory they write to goes away.
        if let Some(network) = self.network.as_mut() {
            network.shutdown();
        }
        let mut code = self.control.exit_code().unwrap_or(EXIT_VMM);
        // A clean exit is only reported when what the guest wrote is durable.
        for (i, block) in self.blocks.iter().enumerate() {
            if let Err(e) = block.shutdown() {
                eprintln!("spark: disk {i}: final flush failed: {e}");
                if code == EXIT_OK {
                    code = EXIT_VMM;
                }
            }
        }
        drop(self.buses);
        drop(self.vm);
        self.console.close();
        let _ = self.drain.join();
        code
    }
}

/// Gives every device its saved state. The snapshot must name exactly the
/// devices this machine has, in its order: anything else is another machine.
fn restore_devices(
    devices: &[(String, Arc<dyn Snapshot>)],
    saved: &[(String, Vec<u8>)],
) -> Result<(), String> {
    if devices.len() != saved.len() || devices.iter().zip(saved).any(|(d, s)| d.0 != s.0) {
        return Err("the snapshot's devices are not this machine's".into());
    }
    for ((name, device), (_, state)) in devices.iter().zip(saved) {
        device.restore(state).map_err(|e| format!("{name}: {e}"))?;
    }
    Ok(())
}

fn vcpu_thread(
    index: u32,
    vm: &dyn spark_hv::Vm,
    buses: &(Bus, Bus),
    control: &Control,
    wait_start: bool,
    debugger: Option<&crate::gdb::Hub>,
    saved: Option<(SavedCpu, std::sync::mpsc::Sender<Result<(), String>>)>,
) -> Result<(), String> {
    let (mmio, ports) = buses;
    let created = vm.create_vcpu(index).map_err(|e| e.to_string());
    let (mut vcpu, wait_start) = match (created, saved) {
        (Ok(vcpu), None) => (vcpu, wait_start),
        (Ok(mut vcpu), Some((saved, report))) => {
            let outcome = vcpu
                .restore_state(&saved.state)
                .map_err(|e| format!("vcpu{index}: {e}"));
            let _ = report.send(outcome.clone());
            outcome?;
            // A vCPU that was on continues where it stopped; one the guest
            // had not turned on still waits for it.
            (vcpu, wait_start && saved.start.is_none())
        }
        (Err(e), saved) => {
            if let Some((_, report)) = saved {
                let _ = report.send(Err(format!("vcpu{index}: {e}")));
            }
            return Err(e);
        }
    };
    control.kickers.lock().unwrap().push(vcpu.kicker());
    let Ok(start) = control.checkpoint(index as usize, wait_start, &mut *vcpu) else {
        return Ok(());
    };
    if let Some((entry, arg)) = start {
        vcpu.set_entry(entry, arg).map_err(|e| e.to_string())?;
    }
    if let Some(hub) = debugger {
        hub.enter(index as usize, &mut *vcpu, None, false)?;
    }
    let exits = &control.exits[index as usize];
    loop {
        let exit = vcpu.run().map_err(|e| e.to_string())?;
        exits.fetch_add(1, Ordering::Relaxed);
        // What the debugger has to know about this exit: a stop of its own,
        // or that an instruction was emulated (which completes a step).
        let (stop, advanced) = match &exit {
            Exit::Debug(stop) => (Some(*stop), false),
            Exit::Kicked | Exit::Shutdown | Exit::Reset | Exit::Unhandled(_) => (None, false),
            _ => (None, true),
        };
        match exit {
            Exit::MmioRead { addr, size } => {
                let mut data = [arch::OPEN_BUS; 8];
                let data = &mut data[..size as usize];
                mmio.read(addr, data);
                vcpu.complete_read(le_value(data))
                    .map_err(|e| e.to_string())?;
            }
            Exit::MmioWrite { addr, size, value } => {
                let mut data = [0u8; 8];
                put_le(&mut data[..size as usize], value);
                mmio.write(addr, &data[..size as usize]);
            }
            Exit::IoIn { port, size } => {
                let mut data = [arch::OPEN_BUS; 4];
                let data = &mut data[..size as usize];
                ports.read(u64::from(port), data);
                vcpu.complete_read(le_value(data))
                    .map_err(|e| e.to_string())?;
            }
            Exit::IoOut { port, size, value } => {
                let mut data = [0u8; 4];
                put_le(&mut data[..size as usize], u64::from(value));
                ports.write(u64::from(port), &data[..size as usize]);
            }
            Exit::Hypercall { function, args } => match arch::hypercall(control, function, args) {
                Some(result) => vcpu.complete_hypercall(result).map_err(|e| e.to_string())?,
                None => {
                    return Err(format!(
                        "unexpected hypercall {function:#x}; {}",
                        vcpu.describe()
                    ));
                }
            },
            Exit::Shutdown => control.finish(EXIT_OK),
            Exit::Reset => control.finish(EXIT_RESET),
            Exit::Kicked => {}
            Exit::Debug(stop) => {
                if debugger.is_none() {
                    return Err(format!("debug stop {stop:?} without a debugger"));
                }
            }
            Exit::Unhandled(what) => {
                return Err(format!("unsupported exit: {what}; {}", vcpu.describe()));
            }
        }
        if let Some(hub) = debugger {
            hub.enter(index as usize, &mut *vcpu, stop, advanced)?;
        }
        if control
            .checkpoint(index as usize, false, &mut *vcpu)
            .is_err()
        {
            return Ok(());
        }
    }
}

#[allow(dead_code)]
fn _assert_vcpu_object_safe(_: &dyn Vcpu) {}
