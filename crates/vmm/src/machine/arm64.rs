// SPDX-License-Identifier: Apache-2.0
//! The ARM64 machine of `contract/machine.md`.

use super::{Control, Prepared, SLOT_PVPANIC, Wiring, bar_base};
use crate::config::{Profile, VmSpec};
use crate::os::OsEntropy;
use crate::{EXIT_OK, EXIT_PANIC, EXIT_RESET};
use spark_core::bus::Bus;
use spark_core::devices::fw_cfg::FwCfg;
use spark_core::devices::gicv2m::GicV2m;
use spark_core::devices::pl011::Pl011;
use spark_core::devices::pl031::Pl031;
use spark_core::devices::pvpanic::PvPanic;
use spark_core::loader::{elf, fdt};
use spark_core::mem::GuestMemory;
use spark_core::pci::{Ecam, MmioWindow, PciHost};
use spark_core::virtio::input::PowerButton;
use spark_core::virtio::mmio::VirtioMmio;
use spark_core::virtio::rng::Entropy;
use spark_hv::GicLayout;
use std::sync::Arc;

/// Unclaimed addresses read as zero, as on the reference machine.
pub const OPEN_BUS: u8 = 0;

const PSCI_VERSION: u64 = 0x8400_0000;
const PSCI_CPU_ON_32: u64 = 0x8400_0003;
const PSCI_CPU_ON_64: u64 = 0xc400_0003;
const PSCI_SYSTEM_OFF: u64 = 0x8400_0008;
const PSCI_SYSTEM_RESET: u64 = 0x8400_0009;
const PSCI_FEATURES: u64 = 0x8400_000a;
const PSCI_NOT_SUPPORTED: u64 = -1i64 as u64;
const PSCI_INVALID_PARAMETERS: u64 = -2i64 as u64;
const PSCI_ALREADY_ON: u64 = -4i64 as u64;

/// The wired interrupt of a PCI slot (`legacy` profile).
pub fn intx(slot: usize) -> Option<(u8, u32)> {
    Some((1, fdt::intx_intid(slot as u32, 1)))
}

/// The power button exists for the kernel that has no control channel.
fn power_button(spec: &VmSpec) -> bool {
    spec.profile == Profile::Legacy && spec.power_button
}

/// Lays out guest memory and loads the kernel into it. With `ram` (the
/// memory of a snapshot) nothing is loaded: the memory already holds the
/// guest as it was, and its vCPUs get their state from the snapshot.
pub fn prepare(spec: &VmSpec, ram: Option<&std::fs::File>) -> Result<Prepared, String> {
    let ram_size = spec.memory_mib << 20;
    let mem = GuestMemory::new(vec![(fdt::RAM_BASE, super::guest_ram(ram, 0, ram_size)?)])?;
    let version = spark_hv::gic_version();
    if spec.cpus > version.max_cpus() {
        return Err(format!(
            "this host's VMs have a GICv2, which addresses at most {} vCPUs; {} asked",
            version.max_cpus(),
            spec.cpus
        ));
    }
    let gic = GicLayout {
        version,
        distributor: fdt::GIC_DIST,
        redistributor: fdt::GIC_REDIST,
        cpu_interface: fdt::GIC_CPU,
        msi_frame: fdt::GIC_V2M,
        msi_base: fdt::MSI_BASE,
        msi_count: fdt::MSI_COUNT,
    };
    if ram.is_some() {
        return Ok(Prepared {
            mem,
            entry: (0, 0),
            gic,
            pci_mmio: fdt::PCI_MMIO,
        });
    }

    let image =
        std::fs::read(&spec.kernel).map_err(|e| format!("{}: {e}", spec.kernel.display()))?;
    let kernel = elf::load(&image, &mem, elf::EM_AARCH64, fdt::KERNEL_MIN, true)
        .map_err(|e| format!("{}: {e}", spec.kernel.display()))?;

    let initrd = load_initrd(spec, &mem, kernel.end)?;

    let mut seed = [0u8; 72];
    if !OsEntropy.fill(&mut seed) {
        return Err("the host has no entropy".into());
    }
    let dtb = fdt::build(&fdt::Machine {
        cpus: spec.cpus,
        memory_bytes: ram_size,
        bootargs: spec.bootargs.as_deref(),
        legacy: spec.profile == Profile::Legacy,
        power_button: power_button(spec),
        seed: Some(&seed),
        contract_version: spark_core::CONTRACT_VERSION,
        initrd,
        gic_v2: version == spark_hv::GicVersion::V2,
    })
    .map_err(|e| format!("device tree: {e:?}"))?;
    mem.write(fdt::RAM_BASE, &dtb)
        .map_err(|e| format!("device tree: {e}"))?;

    Ok(Prepared {
        mem,
        entry: (kernel.entry, fdt::RAM_BASE),
        gic,
        pci_mmio: fdt::PCI_MMIO,
    })
}

pub fn wire(w: Wiring) -> Result<(), String> {
    let uart = Arc::new(Pl011::new(w.console, w.chip.clone(), fdt::UART_INTID));
    w.mmio.insert(fdt::UART, Pl011::SIZE, uart.clone())?;
    w.stateful.push(("uart".into(), uart));
    let rtc = Arc::new(Pl031::new());
    w.mmio.insert(fdt::RTC, Pl031::SIZE, rtc.clone())?;
    w.stateful.push(("rtc".into(), rtc));
    if !w.vm.emulates_msi_frame() {
        // The hypervisor's GIC has no GICv2m frame: the guest still finds
        // the one the device tree describes.
        w.mmio.insert(
            fdt::GIC_V2M,
            GicV2m::SIZE,
            Arc::new(GicV2m::new(
                w.chip.clone(),
                fdt::GIC_V2M,
                fdt::MSI_BASE,
                fdt::MSI_COUNT,
            )),
        )?;
    }
    if w.spec.profile == Profile::Legacy {
        let fw_cfg = Arc::new(FwCfg::new(w.spec.fw_cfg.clone(), true)?);
        w.mmio
            .insert(fdt::FW_CFG, FwCfg::MMIO_SIZE, fw_cfg.clone())?;
        w.stateful.push(("fw_cfg".into(), fw_cfg));
        if power_button(w.spec) {
            let button = Arc::new(PowerButton::new());
            let transport = Arc::new(VirtioMmio::new(
                button.clone(),
                w.mem.clone(),
                w.chip.clone(),
                fdt::POWER_BUTTON_INTID,
            ));
            w.mmio
                .insert(fdt::POWER_BUTTON, VirtioMmio::SIZE, transport.clone())?;
            w.stateful.push(("power-button".into(), transport));
            // A press requested before the guest's driver is up is
            // delivered when it posts its event buffers.
            w.control.set_shutdown(Box::new(move || {
                button.press();
            }));
        }
        let control = w.control.clone();
        let on_panic = Arc::new(move || {
            eprintln!("spark: the guest kernel panicked");
            control.finish(EXIT_PANIC);
        });
        w.pci.insert(
            SLOT_PVPANIC,
            Arc::new(PvPanic::new(bar_base(w.pci_mmio, SLOT_PVPANIC), on_panic)),
        )?;
    }
    Ok(())
}

pub fn attach_pci(pci: Arc<PciHost>, mmio: &mut Bus, _ports: &mut Bus) -> Result<(), String> {
    mmio.insert(fdt::PCI_ECAM, Ecam::SIZE, Arc::new(Ecam(pci.clone())))?;
    mmio.insert(
        fdt::PCI_MMIO,
        fdt::PCI_MMIO_SIZE,
        Arc::new(MmioWindow {
            host: pci,
            base: fdt::PCI_MMIO,
        }),
    )?;
    Ok(())
}

/// PSCI, for hypervisors that leave it to the monitor. `None` is a call the
/// machine does not know.
pub fn hypercall(control: &Control, function: u64, args: [u64; 3]) -> Option<u64> {
    Some(match function {
        PSCI_SYSTEM_OFF => {
            control.finish(EXIT_OK);
            0
        }
        PSCI_SYSTEM_RESET => {
            control.finish(EXIT_RESET);
            0
        }
        // PSCI 1.0.
        PSCI_VERSION => 0x0001_0000,
        PSCI_FEATURES => match args[0] {
            PSCI_VERSION | PSCI_CPU_ON_32 | PSCI_CPU_ON_64 | PSCI_SYSTEM_OFF
            | PSCI_SYSTEM_RESET | PSCI_FEATURES => 0,
            _ => PSCI_NOT_SUPPORTED,
        },
        PSCI_CPU_ON_32 | PSCI_CPU_ON_64 => {
            let [target, entry, context] = args;
            // The MPIDR affinity of vCPU n is n. The entry point is checked
            // by the guest's own first instruction fetch.
            if target >> 24 != 0 || entry & 3 != 0 {
                PSCI_INVALID_PARAMETERS
            } else {
                match control.power_on(target as usize, entry, context) {
                    Some(true) => 0,
                    Some(false) => PSCI_ALREADY_ON,
                    None => PSCI_INVALID_PARAMETERS,
                }
            }
        }
        // Unknown SMCCC functions return NOT_SUPPORTED, as the standard asks.
        _ => PSCI_NOT_SUPPORTED,
    })
}

/// Loads `spec.initrd` on the first 2 MiB boundary after the kernel.
fn load_initrd(
    spec: &VmSpec,
    mem: &GuestMemory,
    kernel_end: u64,
) -> Result<Option<(u64, u64)>, String> {
    let Some(path) = &spec.initrd else {
        return Ok(None);
    };
    let data = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let start = kernel_end.next_multiple_of(2 << 20);
    mem.write(start, &data)
        .map_err(|_| format!("{}: does not fit in guest memory", path.display()))?;
    Ok(Some((start, start + data.len() as u64)))
}
