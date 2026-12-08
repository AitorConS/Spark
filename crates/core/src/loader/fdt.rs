// SPDX-License-Identifier: Apache-2.0
//! The ARM64 device tree of the machine (`contract/machine.md`, section 2).

use vm_fdt::{Error, FdtWriter};

pub const RAM_BASE: u64 = 0x4000_0000;
/// The device tree lives in the first 2 MiB of RAM; kernels load above it.
pub const DTB_MAX: usize = 2 << 20;
pub const KERNEL_MIN: u64 = RAM_BASE + DTB_MAX as u64;

pub const GIC_DIST: u64 = 0x0800_0000;
/// GICv2 only: the memory-mapped CPU interface.
pub const GIC_CPU: u64 = 0x0801_0000;
pub const GIC_V2M: u64 = 0x0802_0000;
pub const GIC_REDIST: u64 = 0x080a_0000;
pub const GIC_REDIST_PER_CPU: u64 = 0x2_0000;
pub const MSI_BASE: u32 = 64;
pub const MSI_COUNT: u32 = 64;
pub const UART: u64 = 0x0900_0000;
pub const UART_INTID: u32 = 33;
pub const RTC: u64 = 0x0901_0000;
pub const FW_CFG: u64 = 0x0902_0000;
pub const POWER_BUTTON: u64 = 0x0903_0000;
pub const POWER_BUTTON_INTID: u32 = 40;
pub const PCI_MMIO: u64 = 0x1000_0000;
pub const PCI_MMIO_SIZE: u64 = 0x2f00_0000;
pub const PCI_ECAM: u64 = 0x3f00_0000;
/// INTx of slot `s`, pin `p` (1-based) is INTID `INTX_BASE + (s + p - 1) % 4`.
pub const INTX_BASE: u32 = 35;

const PHANDLE_GIC: u32 = 1;
const PHANDLE_CLOCK: u32 = 2;
const PHANDLE_V2M: u32 = 3;

#[derive(Debug, Clone, Default)]
pub struct Machine<'a> {
    pub cpus: u32,
    pub memory_bytes: u64,
    pub bootargs: Option<&'a str>,
    /// `legacy` profile: fw_cfg, power button and wired PCI interrupts.
    pub legacy: bool,
    pub power_button: bool,
    /// Fresh entropy for the guest's early random pool and KASLR.
    pub seed: Option<&'a [u8; 72]>,
    pub contract_version: u16,
    /// A file loaded into RAM for the kernel: physical start and end.
    pub initrd: Option<(u64, u64)>,
    /// The interrupt controller is a GICv2 (KVM on a GIC-400 host), not a
    /// GICv3.
    pub gic_v2: bool,
}

fn cells(v: u64) -> [u32; 2] {
    [(v >> 32) as u32, v as u32]
}

/// INTID of a wired PCI interrupt.
pub fn intx_intid(slot: u32, pin: u32) -> u32 {
    INTX_BASE + (slot + pin - 1) % 4
}

pub fn build(m: &Machine) -> Result<Vec<u8>, Error> {
    let mut f = FdtWriter::new()?;
    let root = f.begin_node("")?;
    f.property_u32("#address-cells", 2)?;
    f.property_u32("#size-cells", 2)?;
    f.property_string("compatible", "linux,dummy-virt")?;
    f.property_u32("interrupt-parent", PHANDLE_GIC)?;

    let n = f.begin_node(&format!("memory@{RAM_BASE:x}"))?;
    f.property_string("device_type", "memory")?;
    let (base, size) = (cells(RAM_BASE), cells(m.memory_bytes));
    f.property_array_u32("reg", &[base[0], base[1], size[0], size[1]])?;
    f.end_node(n)?;

    let n = f.begin_node("cpus")?;
    f.property_u32("#address-cells", 1)?;
    f.property_u32("#size-cells", 0)?;
    for i in 0..m.cpus {
        let c = f.begin_node(&format!("cpu@{i}"))?;
        f.property_string("device_type", "cpu")?;
        f.property_string("compatible", "arm,arm-v8")?;
        f.property_u32("reg", i)?;
        f.property_string("enable-method", "psci")?;
        f.end_node(c)?;
    }
    f.end_node(n)?;

    let n = f.begin_node("psci")?;
    f.property_string_list(
        "compatible",
        vec!["arm,psci-1.0".into(), "arm,psci-0.2".into()],
    )?;
    f.property_string("method", "hvc")?;
    f.end_node(n)?;

    let n = f.begin_node(&format!("intc@{GIC_DIST:x}"))?;
    f.property_u32("#interrupt-cells", 3)?;
    f.property_u32("#address-cells", 2)?;
    f.property_u32("#size-cells", 2)?;
    f.property_null("ranges")?;
    f.property_null("interrupt-controller")?;
    let d = cells(GIC_DIST);
    if m.gic_v2 {
        f.property_string("compatible", "arm,cortex-a15-gic")?;
        let c = cells(GIC_CPU);
        f.property_array_u32("reg", &[d[0], d[1], 0, 0x1000, c[0], c[1], 0, 0x2000])?;
    } else {
        f.property_string("compatible", "arm,gic-v3")?;
        let r = cells(GIC_REDIST);
        let rsize = cells(u64::from(m.cpus) * GIC_REDIST_PER_CPU);
        f.property_array_u32(
            "reg",
            &[d[0], d[1], 0, 0x1_0000, r[0], r[1], rsize[0], rsize[1]],
        )?;
    }
    f.property_phandle(PHANDLE_GIC)?;
    let v = f.begin_node(&format!("v2m@{GIC_V2M:x}"))?;
    f.property_string("compatible", "arm,gic-v2m-frame")?;
    f.property_null("msi-controller")?;
    let frame = cells(GIC_V2M);
    f.property_array_u32("reg", &[frame[0], frame[1], 0, 0x1000])?;
    f.property_u32("arm,msi-base-spi", MSI_BASE)?;
    f.property_u32("arm,msi-num-spis", MSI_COUNT)?;
    f.property_phandle(PHANDLE_V2M)?;
    f.end_node(v)?;
    f.end_node(n)?;

    let n = f.begin_node("timer")?;
    f.property_string("compatible", "arm,armv8-timer")?;
    f.property_null("always-on")?;
    // Secure, non-secure, virtual and hypervisor timer PPIs, level low; a
    // GICv2 also names the CPUs each PPI reaches (bits 8-15).
    let flags = if m.gic_v2 {
        4 | (((1u32 << m.cpus.min(8)) - 1) << 8)
    } else {
        4
    };
    f.property_array_u32(
        "interrupts",
        &[1, 13, flags, 1, 14, flags, 1, 11, flags, 1, 10, flags],
    )?;
    f.end_node(n)?;

    let n = f.begin_node("clock")?;
    f.property_string("compatible", "fixed-clock")?;
    f.property_u32("#clock-cells", 0)?;
    f.property_u32("clock-frequency", 24_000_000)?;
    f.property_phandle(PHANDLE_CLOCK)?;
    f.end_node(n)?;

    let n = f.begin_node(&format!("pl011@{UART:x}"))?;
    f.property_string_list(
        "compatible",
        vec!["arm,pl011".into(), "arm,primecell".into()],
    )?;
    f.property_array_u32("reg", &[0, UART as u32, 0, 0x1000])?;
    f.property_array_u32("clocks", &[PHANDLE_CLOCK, PHANDLE_CLOCK])?;
    f.property_string_list("clock-names", vec!["uartclk".into(), "apb_pclk".into()])?;
    f.property_array_u32("interrupts", &[0, UART_INTID - 32, 4])?;
    f.end_node(n)?;

    let n = f.begin_node(&format!("pl031@{RTC:x}"))?;
    f.property_string_list(
        "compatible",
        vec!["arm,pl031".into(), "arm,primecell".into()],
    )?;
    f.property_array_u32("reg", &[0, RTC as u32, 0, 0x1000])?;
    f.property_u32("clocks", PHANDLE_CLOCK)?;
    f.property_string("clock-names", "apb_pclk")?;
    f.end_node(n)?;

    if m.legacy {
        let n = f.begin_node(&format!("fw-cfg@{FW_CFG:x}"))?;
        f.property_string("compatible", "qemu,fw-cfg-mmio")?;
        f.property_array_u32("reg", &[0, FW_CFG as u32, 0, 0x18])?;
        f.end_node(n)?;
        if m.power_button {
            let n = f.begin_node(&format!("virtio_mmio@{POWER_BUTTON:x}"))?;
            f.property_string("compatible", "virtio,mmio")?;
            f.property_array_u32("reg", &[0, POWER_BUTTON as u32, 0, 0x1000])?;
            f.property_array_u32("interrupts", &[0, POWER_BUTTON_INTID - 32, 4])?;
            f.end_node(n)?;
        }
    }

    let n = f.begin_node(&format!("pcie@{PCI_ECAM:x}"))?;
    f.property_string("compatible", "pci-host-ecam-generic")?;
    f.property_string("device_type", "pci")?;
    f.property_u32("#address-cells", 3)?;
    f.property_u32("#size-cells", 2)?;
    f.property_array_u32("reg", &[0, PCI_ECAM as u32, 0, 0x10_0000])?;
    f.property_array_u32("bus-range", &[0, 0])?;
    f.property_array_u32(
        "ranges",
        &[
            0x0200_0000,
            0,
            PCI_MMIO as u32,
            0,
            PCI_MMIO as u32,
            0,
            PCI_MMIO_SIZE as u32,
        ],
    )?;
    f.property_u32("msi-parent", PHANDLE_V2M)?;
    if m.legacy {
        f.property_u32("#interrupt-cells", 1)?;
        f.property_array_u32("interrupt-map-mask", &[0x1800, 0, 0, 7])?;
        let mut map = Vec::new();
        for slot in 0..4u32 {
            for pin in 1..=4u32 {
                map.extend_from_slice(&[slot << 11, 0, 0, pin, PHANDLE_GIC, 0, 0]);
                map.extend_from_slice(&[0, intx_intid(slot, pin) - 32, 4]);
            }
        }
        f.property_array_u32("interrupt-map", &map)?;
    }
    f.end_node(n)?;

    let n = f.begin_node("chosen")?;
    f.property_string("stdout-path", &format!("/pl011@{UART:x}"))?;
    f.property_u32("jerboa,contract-version", u32::from(m.contract_version))?;
    if let Some(seed) = m.seed {
        f.property("rng-seed", &seed[..64])?;
        f.property_u64(
            "kaslr-seed",
            u64::from_le_bytes(seed[64..].try_into().unwrap()),
        )?;
    }
    if let Some((start, end)) = m.initrd {
        f.property_u64("linux,initrd-start", start)?;
        f.property_u64("linux,initrd-end", end)?;
    }
    if let Some(args) = m.bootargs {
        f.property_string("bootargs", args)?;
    }
    f.end_node(n)?;
    f.end_node(root)?;
    f.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn contains(dtb: &[u8], needle: &[u8]) -> bool {
        dtb.windows(needle.len()).any(|w| w == needle)
    }

    #[test]
    fn describes_memory_above_4_gib_with_both_cells() {
        let dtb = build(&Machine {
            cpus: 1,
            memory_bytes: 8 << 30,
            ..Default::default()
        })
        .unwrap();
        assert!(contains(
            &dtb,
            &[0, 0, 0, 0, 0x40, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0]
        ));
        assert!(dtb.len() < DTB_MAX);
    }

    #[test]
    fn legacy_devices_appear_only_in_the_legacy_profile() {
        let v1 = build(&Machine {
            cpus: 2,
            memory_bytes: 128 << 20,
            contract_version: 1,
            ..Default::default()
        })
        .unwrap();
        assert!(!contains(&v1, b"fw-cfg@"));
        assert!(!contains(&v1, b"virtio_mmio@"));
        assert!(!contains(&v1, b"interrupt-map"));
        assert!(contains(&v1, b"v2m@8020000"));
        assert!(contains(&v1, b"cpu@1"));
        assert!(!contains(&v1, b"cpu@2"));
        let legacy = build(&Machine {
            cpus: 1,
            memory_bytes: 128 << 20,
            legacy: true,
            power_button: true,
            bootargs: Some("console=ttyAMA0"),
            ..Default::default()
        })
        .unwrap();
        assert!(contains(&legacy, b"fw-cfg@9020000"));
        assert!(contains(&legacy, b"virtio_mmio@9030000"));
        assert!(contains(&legacy, b"interrupt-map"));
        assert!(contains(&legacy, b"console=ttyAMA0"));
    }

    #[test]
    fn a_gicv2_has_a_cpu_interface_and_no_redistributors() {
        let m = |gic_v2| Machine {
            cpus: 4,
            memory_bytes: 128 << 20,
            gic_v2,
            ..Default::default()
        };
        let v3 = build(&m(false)).unwrap();
        assert!(contains(&v3, b"arm,gic-v3"));
        assert!(!contains(&v3, b"arm,cortex-a15-gic"));
        let v2 = build(&m(true)).unwrap();
        assert!(contains(&v2, b"arm,cortex-a15-gic"));
        assert!(!contains(&v2, b"arm,gic-v3"));
        // Distributor (4 KiB), then the CPU interface (8 KiB).
        assert!(contains(
            &v2,
            &[
                0, 0, 0, 0, 0x08, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10, 0, //
                0, 0, 0, 0, 0x08, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0x20, 0,
            ]
        ));
        // The virtual timer's PPI reaches the four CPUs.
        assert!(contains(&v2, &[0, 0, 0, 1, 0, 0, 0, 11, 0, 0, 0x0f, 4]));
        assert!(contains(&v2, b"v2m@8020000"));
    }

    #[test]
    fn intx_rotates_across_four_lines() {
        assert_eq!(intx_intid(0, 1), 35);
        assert_eq!(intx_intid(3, 1), 38);
        assert_eq!(intx_intid(4, 1), 35);
        assert_eq!(intx_intid(8, 1), 35);
        assert_eq!(intx_intid(9, 2), 37);
    }
}
