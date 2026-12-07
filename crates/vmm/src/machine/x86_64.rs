// SPDX-License-Identifier: Apache-2.0
//! The x86_64 machine of `contract/machine.md`.
//!
//! The hypervisor provides the local APICs and starts secondary vCPUs from
//! the INIT/SIPI sequence; only vCPU 0 is given an entry state.

use super::{Control, Prepared, SLOT_PVPANIC, Wiring, bar_base};
use crate::EXIT_PANIC;
use crate::config::{Profile, VmSpec};
use spark_core::bus::Bus;
use spark_core::devices::debug_exit::DebugExit;
use spark_core::devices::fw_cfg::FwCfg;
use spark_core::devices::pvpanic::PvPanic;
use spark_core::devices::serial16550::Serial16550;
use spark_core::loader::{acpi, elf, pvh};
use spark_core::mem::{GuestMemory, HostMapping};
use spark_core::pci::{ConfigPorts, Ecam, MmioWindow, PciHost};
use spark_hv::GicLayout;
use std::sync::Arc;

/// Unclaimed ports and addresses read as all ones, as on a PC.
pub const OPEN_BUS: u8 = 0xff;

/// PCI configuration mechanism 1: address at 0xcf8, data at 0xcfc.
const PCI_CONFIG_PORTS: u64 = 0xcf8;
const FW_CFG_PORTS: u64 = 0x510;

/// x86_64 has no wired PCI interrupts in either profile.
pub fn intx(_slot: usize) -> Option<(u8, u32)> {
    None
}

/// Lays out guest memory and loads the kernel into it. With `ram` (the
/// memory of a snapshot, one region after another) nothing is loaded: the
/// memory already holds the guest as it was.
pub fn prepare(spec: &VmSpec, ram: Option<&std::fs::File>) -> Result<Prepared, String> {
    let legacy = spec.profile == Profile::Legacy;
    let ram_size = spec.memory_mib << 20;
    let mut regions: Vec<(u64, Arc<dyn HostMapping>)> = Vec::new();
    let mut offset = 0;
    for (base, size) in pvh::ram_regions(ram_size) {
        regions.push((base, super::guest_ram(ram, offset, size)?));
        offset += size;
    }
    let mem = GuestMemory::new(regions)?;
    if ram.is_some() {
        return Ok(Prepared {
            mem,
            entry: (0, 0),
            gic: GicLayout::default(),
            pci_mmio: pvh::PCI_MMIO,
        });
    }

    let image =
        std::fs::read(&spec.kernel).map_err(|e| format!("{}: {e}", spec.kernel.display()))?;
    let kernel = elf::load(&image, &mem, elf::EM_X86_64, pvh::KERNEL_MIN, false)
        .map_err(|e| format!("{}: {e}", spec.kernel.display()))?;
    let entry = kernel.pvh_entry.ok_or_else(|| {
        format!(
            "{}: not a PVH kernel (no XEN_ELFNOTE_PHYS32_ENTRY note)",
            spec.kernel.display()
        )
    })?;

    let module = match &spec.initrd {
        Some(path) => {
            let data = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
            let start = kernel.end.next_multiple_of(2 << 20);
            mem.write(start, &data)
                .map_err(|_| format!("{}: does not fit in guest memory", path.display()))?;
            Some((start, data.len() as u64))
        }
        None => None,
    };

    let tables = acpi::build(
        &acpi::Machine {
            cpus: spec.cpus,
            lapic: pvh::LAPIC as u32,
            ioapic: legacy.then_some(pvh::IOAPIC as u32),
            ecam: pvh::PCI_ECAM,
            pci_mmio: (pvh::PCI_MMIO as u32, pvh::PCI_MMIO_SIZE as u32),
        },
        pvh::ACPI_BASE,
    );
    if tables.blob.len() as u64 > pvh::ACPI_SIZE {
        return Err("ACPI tables do not fit in their area".into());
    }
    mem.write(pvh::ACPI_BASE, &tables.blob)
        .map_err(|e| format!("ACPI tables: {e}"))?;
    let start_info = pvh::write(
        &mem,
        ram_size,
        spec.bootargs.as_deref().unwrap_or(""),
        tables.rsdp,
        module,
    )
    .map_err(|e| e.to_string())?;

    Ok(Prepared {
        mem,
        entry: (u64::from(entry), start_info),
        gic: GicLayout::default(),
        pci_mmio: pvh::PCI_MMIO,
    })
}

pub fn wire(w: Wiring) -> Result<(), String> {
    let legacy = w.spec.profile == Profile::Legacy;
    if !w.vm.starts_secondary_cpus() && w.spec.cpus > 1 {
        return Err("this hypervisor cannot start secondary CPUs".into());
    }
    if legacy {
        w.vm.enable_legacy_timer()
            .map_err(|e| format!("hypervisor: {e}"))?;
    }
    let uart_irq = legacy.then(|| (w.chip.clone(), Serial16550::COM1_IRQ));
    let uart = Arc::new(Serial16550::new(w.console, uart_irq));
    w.ports
        .insert(Serial16550::COM1, Serial16550::PORTS, uart.clone())?;
    w.stateful.push(("uart".into(), uart));
    let control = w.control.clone();
    w.ports.insert(
        DebugExit::PORT,
        DebugExit::PORTS,
        Arc::new(DebugExit::new(Arc::new(move |code| control.finish(code)))),
    )?;
    if legacy {
        let fw_cfg = Arc::new(FwCfg::new(w.spec.fw_cfg.clone(), false)?);
        w.ports.insert(FW_CFG_PORTS, FwCfg::PORTS, fw_cfg.clone())?;
        w.stateful.push(("fw_cfg".into(), fw_cfg));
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

pub fn attach_pci(pci: Arc<PciHost>, mmio: &mut Bus, ports: &mut Bus) -> Result<(), String> {
    ports.insert(PCI_CONFIG_PORTS, 8, Arc::new(ConfigPorts(pci.clone())))?;
    mmio.insert(pvh::PCI_ECAM, Ecam::SIZE, Arc::new(Ecam(pci.clone())))?;
    mmio.insert(
        pvh::PCI_MMIO,
        pvh::PCI_MMIO_SIZE,
        Arc::new(MmioWindow {
            host: pci,
            base: pvh::PCI_MMIO,
        }),
    )?;
    Ok(())
}

/// x86_64 guests make no hypercalls the machine serves.
pub fn hypercall(_control: &Control, _function: u64, _args: [u64; 3]) -> Option<u64> {
    None
}
