// SPDX-License-Identifier: Apache-2.0
//! ACPI tables for the x86_64 machine.
//!
//! The machine is "hardware-reduced": no PM timer, no SCI, no fixed-feature
//! registers. The tables only say what a kernel cannot discover otherwise:
//! which CPUs exist (MADT), where PCI configuration space is (MCFG) and what
//! the host bridge decodes (DSDT). They are laid out back to back in one
//! blob with the RSDP first.

const HEADER: usize = 36;
const OEM_ID: &[u8; 6] = b"JERBOA";
const OEM_TABLE_ID: &[u8; 8] = b"SPARK   ";
const CREATOR_ID: &[u8; 4] = b"SPRK";

const FADT_SIZE: usize = 276;
/// FADT flags: WBINVD works, and the hardware-reduced model.
const FADT_WBINVD: u32 = 1 << 0;
const FADT_HW_REDUCED: u32 = 1 << 20;
/// IA-PC boot flags: no VGA, no ASPM, no CMOS RTC (and, by leaving bit 1
/// clear, no 8042).
const IAPC_NO_VGA: u16 = 1 << 2;
const IAPC_NO_ASPM: u16 = 1 << 4;
const IAPC_NO_CMOS_RTC: u16 = 1 << 5;

/// What the tables describe.
#[derive(Debug, Clone)]
pub struct Machine {
    pub cpus: u32,
    pub lapic: u32,
    /// `legacy` profile: the IOAPIC and dual-8259 a hypervisor with an
    /// in-kernel interrupt controller provides. The `v1` profile has
    /// neither: every interrupt is an MSI or comes from the LAPIC itself.
    pub ioapic: Option<u32>,
    pub ecam: u64,
    /// The 32-bit window the host bridge decodes, as (base, size).
    pub pci_mmio: (u32, u32),
}

/// The tables, to be written at the address given to [`build`].
#[derive(Debug, Clone)]
pub struct Tables {
    pub blob: Vec<u8>,
    /// Guest address of the RSDP (the start of the blob).
    pub rsdp: u64,
}

fn checksum(bytes: &[u8]) -> u8 {
    0u8.wrapping_sub(bytes.iter().fold(0u8, |a, &b| a.wrapping_add(b)))
}

/// A table: the standard header in front of `body`, checksummed.
fn table(signature: &[u8; 4], revision: u8, body: &[u8]) -> Vec<u8> {
    let mut t = Vec::with_capacity(HEADER + body.len());
    t.extend_from_slice(signature);
    t.extend_from_slice(&((HEADER + body.len()) as u32).to_le_bytes());
    t.push(revision);
    t.push(0);
    t.extend_from_slice(OEM_ID);
    t.extend_from_slice(OEM_TABLE_ID);
    t.extend_from_slice(&1u32.to_le_bytes());
    t.extend_from_slice(CREATOR_ID);
    t.extend_from_slice(&1u32.to_le_bytes());
    t.extend_from_slice(body);
    t[9] = checksum(&t);
    t
}

/// AML package length for `content` bytes that follow it.
fn pkg_length(content: usize) -> Vec<u8> {
    // The length counts its own bytes.
    if content + 1 < 0x40 {
        vec![(content + 1) as u8]
    } else {
        let len = content + 2;
        assert!(len < 0x1000, "AML package too large");
        vec![0x40 | (len & 0xf) as u8, (len >> 4) as u8]
    }
}

/// An AML object with a package length: `opcode`, the length, `content`.
fn pkg(opcode: &[u8], content: &[u8]) -> Vec<u8> {
    let mut out = opcode.to_vec();
    out.extend(pkg_length(content.len()));
    out.extend_from_slice(content);
    out
}

/// `Name (name, value)` where `value` is already encoded.
fn name(name: &[u8; 4], value: &[u8]) -> Vec<u8> {
    let mut out = vec![0x08];
    out.extend_from_slice(name);
    out.extend_from_slice(value);
    out
}

/// The DSDT body: the PCI host bridge and what it decodes.
///
/// ```text
/// Scope (\_SB) {
///   Device (PCI0) {
///     Name (_HID, EisaId ("PNP0A08"))   // PCI Express root bridge
///     Name (_CID, EisaId ("PNP0A03"))
///     Name (_SEG, 0)  Name (_BBN, 0)  Name (_UID, 0)
///     Name (_CRS, ResourceTemplate () {
///       WordBusNumber (ResourceProducer, MinFixed, MaxFixed, PosDecode, 0, 0, 0, 0, 1)
///       DWordMemory (ResourceProducer, PosDecode, MinFixed, MaxFixed,
///                    NonCacheable, ReadWrite, 0, base, base + size - 1, 0, size)
///     })
///   }
/// }
/// ```
fn dsdt_aml(m: &Machine) -> Vec<u8> {
    let (base, size) = m.pci_mmio;
    let mut crs = Vec::new();
    // Word address space descriptor: bus numbers 0..=0.
    crs.extend_from_slice(&[0x88, 0x0d, 0x00, 0x02, 0x0c, 0x00]);
    for v in [0u16, 0, 0, 0, 1] {
        crs.extend_from_slice(&v.to_le_bytes());
    }
    // DWord address space descriptor: the memory window.
    crs.extend_from_slice(&[0x87, 0x17, 0x00, 0x00, 0x0c, 0x01]);
    for v in [0u32, base, base + (size - 1), 0, size] {
        crs.extend_from_slice(&v.to_le_bytes());
    }
    // End tag.
    crs.extend_from_slice(&[0x79, 0x00]);
    // Buffer (size) { bytes }: the size is a byte constant.
    let mut buffer = vec![0x0a, crs.len() as u8];
    buffer.extend_from_slice(&crs);
    let buffer = pkg(&[0x11], &buffer);

    let mut device = b"PCI0".to_vec();
    // EisaId is the compressed vendor and product, stored big-endian.
    device.extend(name(b"_HID", &[0x0c, 0x41, 0xd0, 0x0a, 0x08]));
    device.extend(name(b"_CID", &[0x0c, 0x41, 0xd0, 0x0a, 0x03]));
    device.extend(name(b"_SEG", &[0x00]));
    device.extend(name(b"_BBN", &[0x00]));
    device.extend(name(b"_UID", &[0x00]));
    device.extend(name(b"_CRS", &buffer));
    let device = pkg(&[0x5b, 0x82], &device);

    let mut scope = b"\\_SB_".to_vec();
    scope.extend(device);
    pkg(&[0x10], &scope)
}

fn fadt(dsdt: u64) -> Vec<u8> {
    let mut body = vec![0u8; FADT_SIZE - HEADER];
    let mut put = |offset: usize, bytes: &[u8]| {
        body[offset - HEADER..offset - HEADER + bytes.len()].copy_from_slice(bytes);
    };
    // Preferred PM profile: unspecified.
    put(
        109,
        &(IAPC_NO_VGA | IAPC_NO_ASPM | IAPC_NO_CMOS_RTC).to_le_bytes(),
    );
    put(112, &(FADT_WBINVD | FADT_HW_REDUCED).to_le_bytes());
    // FADT minor version: ACPI 6.5.
    put(131, &[5]);
    put(140, &dsdt.to_le_bytes());
    // Hypervisor vendor identity.
    put(268, b"JERBOA\0\0");
    table(b"FACP", 6, &body)
}

fn madt(m: &Machine) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&m.lapic.to_le_bytes());
    // Flags: PCAT_COMPAT (dual 8259 present) only with the legacy platform.
    body.extend_from_slice(&u32::from(m.ioapic.is_some()).to_le_bytes());
    for cpu in 0..m.cpus {
        // Processor Local APIC: processor UID, APIC ID, enabled.
        body.extend_from_slice(&[0, 8, cpu as u8, cpu as u8]);
        body.extend_from_slice(&1u32.to_le_bytes());
    }
    if let Some(ioapic) = m.ioapic {
        // I/O APIC: its ID follows the last CPU's, GSI base 0.
        body.extend_from_slice(&[1, 12, m.cpus as u8, 0]);
        body.extend_from_slice(&ioapic.to_le_bytes());
        body.extend_from_slice(&0u32.to_le_bytes());
        // Interrupt source override: the PIT (ISA IRQ 0) arrives on pin 2.
        body.extend_from_slice(&[2, 10, 0, 0]);
        body.extend_from_slice(&2u32.to_le_bytes());
        body.extend_from_slice(&0u16.to_le_bytes());
    }
    table(b"APIC", 5, &body)
}

fn mcfg(m: &Machine) -> Vec<u8> {
    let mut body = vec![0u8; 8];
    body.extend_from_slice(&m.ecam.to_le_bytes());
    // Segment 0, buses 0..=0.
    body.extend_from_slice(&[0, 0, 0, 0]);
    body.extend_from_slice(&0u32.to_le_bytes());
    table(b"MCFG", 1, &body)
}

/// Builds the tables for placement at guest address `base`.
pub fn build(m: &Machine, base: u64) -> Tables {
    const RSDP_SIZE: usize = 36;
    // Each table starts on an 8-byte boundary.
    let mut blob = vec![0u8; RSDP_SIZE.next_multiple_of(8)];
    let place = |blob: &mut Vec<u8>, t: Vec<u8>| {
        let at = base + blob.len() as u64;
        blob.extend(t);
        blob.resize(blob.len().next_multiple_of(8), 0);
        at
    };

    let dsdt = place(&mut blob, table(b"DSDT", 2, &dsdt_aml(m)));
    let pointers = [
        place(&mut blob, fadt(dsdt)),
        place(&mut blob, madt(m)),
        place(&mut blob, mcfg(m)),
    ];
    let mut xsdt_body = Vec::new();
    for p in pointers {
        xsdt_body.extend_from_slice(&p.to_le_bytes());
    }
    let xsdt = place(&mut blob, table(b"XSDT", 1, &xsdt_body));

    let mut rsdp = [0u8; RSDP_SIZE];
    rsdp[0..8].copy_from_slice(b"RSD PTR ");
    rsdp[9..15].copy_from_slice(OEM_ID);
    // Revision 2: the XSDT is the root table; there is no 32-bit RSDT.
    rsdp[15] = 2;
    rsdp[20..24].copy_from_slice(&(RSDP_SIZE as u32).to_le_bytes());
    rsdp[24..32].copy_from_slice(&xsdt.to_le_bytes());
    rsdp[8] = checksum(&rsdp[..20]);
    rsdp[32] = checksum(&rsdp);
    blob[..RSDP_SIZE].copy_from_slice(&rsdp);

    Tables { blob, rsdp: base }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: u64 = 0xe_0000;

    fn machine(cpus: u32, legacy: bool) -> Machine {
        Machine {
            cpus,
            lapic: 0xfee0_0000,
            ioapic: legacy.then_some(0xfec0_0000),
            ecam: 0xe000_0000,
            pci_mmio: (0xc000_0000, 0x2000_0000),
        }
    }

    fn sum(bytes: &[u8]) -> u8 {
        bytes.iter().fold(0u8, |a, &b| a.wrapping_add(b))
    }

    fn u32_at(b: &[u8], at: usize) -> u32 {
        u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
    }

    fn u64_at(b: &[u8], at: usize) -> u64 {
        u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
    }

    /// Follows RSDP → XSDT and returns every table by signature.
    fn tables(t: &Tables) -> Vec<(String, Vec<u8>)> {
        let at = |addr: u64| (addr - BASE) as usize;
        let read = |addr: u64| {
            let start = at(addr);
            let len = u32_at(&t.blob, start + 4) as usize;
            let table = t.blob[start..start + len].to_vec();
            assert_eq!(sum(&table), 0, "table checksum");
            assert_eq!(addr % 8, 0);
            (String::from_utf8(table[..4].to_vec()).unwrap(), table)
        };
        let (signature, xsdt) = read(u64_at(&t.blob, 24));
        assert_eq!(signature, "XSDT");
        let mut out: Vec<_> = xsdt[HEADER..]
            .chunks(8)
            .map(|p| read(u64::from_le_bytes(p.try_into().unwrap())))
            .collect();
        let fadt = &out.iter().find(|(s, _)| s == "FACP").unwrap().1;
        out.push(read(u64_at(fadt, 140)));
        out
    }

    fn find<'a>(all: &'a [(String, Vec<u8>)], signature: &str) -> &'a [u8] {
        &all.iter().find(|(s, _)| s == signature).unwrap().1
    }

    #[test]
    fn the_rsdp_is_valid_and_leads_to_every_table() {
        let t = build(&machine(2, false), BASE);
        assert_eq!(t.rsdp, BASE);
        assert_eq!(&t.blob[..8], b"RSD PTR ");
        assert_eq!(sum(&t.blob[..20]), 0);
        assert_eq!(sum(&t.blob[..36]), 0);
        assert_eq!(t.blob[15], 2);
        assert_eq!(u32_at(&t.blob, 16), 0);
        let all = tables(&t);
        let mut signatures: Vec<_> = all.iter().map(|(s, _)| s.as_str()).collect();
        signatures.sort_unstable();
        assert_eq!(signatures, ["APIC", "DSDT", "FACP", "MCFG"]);
        assert!(t.blob.len() < 0x2_0000);
    }

    #[test]
    fn the_fadt_declares_reduced_hardware() {
        let all = tables(&build(&machine(1, false), BASE));
        let fadt = find(&all, "FACP");
        assert_eq!(fadt.len(), FADT_SIZE);
        assert_eq!(fadt[8], 6);
        assert_ne!(u32_at(fadt, 112) & FADT_HW_REDUCED, 0);
        // No fixed hardware: SCI, PM1 and timer blocks are all absent.
        assert!(fadt[46..109].iter().all(|&b| b == 0));
        assert_eq!(u32_at(fadt, 40), 0);
    }

    #[test]
    fn the_madt_lists_cpus_and_the_ioapic_only_in_legacy() {
        let all = tables(&build(&machine(4, false), BASE));
        let madt = find(&all, "APIC");
        assert_eq!(u32_at(madt, 36), 0xfee0_0000);
        assert_eq!(u32_at(madt, 40), 0);
        assert_eq!(madt.len(), HEADER + 8 + 4 * 8);
        for cpu in 0..4 {
            let e = &madt[44 + cpu * 8..][..8];
            assert_eq!(e, [0, 8, cpu as u8, cpu as u8, 1, 0, 0, 0]);
        }

        let all = tables(&build(&machine(2, true), BASE));
        let madt = find(&all, "APIC");
        assert_eq!(u32_at(madt, 40), 1);
        let ioapic = &madt[44 + 16..];
        assert_eq!(ioapic[..4], [1, 12, 2, 0]);
        assert_eq!(u32_at(ioapic, 4), 0xfec0_0000);
        assert_eq!(ioapic[12..16], [2, 10, 0, 0]);
        assert_eq!(madt.len(), HEADER + 8 + 16 + 12 + 10);
    }

    #[test]
    fn the_mcfg_points_at_the_ecam() {
        let all = tables(&build(&machine(1, false), BASE));
        let mcfg = find(&all, "MCFG");
        assert_eq!(mcfg.len(), HEADER + 8 + 16);
        assert_eq!(u64_at(mcfg, 44), 0xe000_0000);
        assert_eq!(mcfg[52..56], [0, 0, 0, 0]);
    }

    #[test]
    fn the_dsdt_is_well_formed_aml() {
        let all = tables(&build(&machine(1, false), BASE));
        let aml = &find(&all, "DSDT")[HEADER..];
        // Scope (\_SB) spanning the whole body, with a two-byte length.
        assert_eq!(aml[0], 0x10);
        let scope_len = (aml[1] & 0xf) as usize | (aml[2] as usize) << 4;
        assert_eq!(aml[1] >> 6, 1);
        assert_eq!(1 + scope_len, aml.len());
        assert_eq!(&aml[3..8], b"\\_SB_");
        // Device (PCI0) filling the scope.
        assert_eq!(aml[8..10], [0x5b, 0x82]);
        let device_len = (aml[10] & 0xf) as usize | (aml[11] as usize) << 4;
        assert_eq!(10 + device_len, aml.len());
        assert_eq!(&aml[12..16], b"PCI0");
        // _HID = EisaId ("PNP0A08").
        assert_eq!(&aml[16..26], b"\x08_HID\x0c\x41\xd0\x0a\x08");
        // The resource template is the last thing and ends with an end tag.
        let crs = aml.len() - 44;
        assert_eq!(&aml[crs - 9..crs], b"\x08_CRS\x11\x2f\x0a\x2c");
        assert_eq!(aml[crs], 0x88);
        assert_eq!(aml[crs + 16], 0x87);
        assert_eq!(u32_at(aml, crs + 16 + 10), 0xc000_0000);
        assert_eq!(u32_at(aml, crs + 16 + 14), 0xdfff_ffff);
        assert_eq!(u32_at(aml, crs + 16 + 22), 0x2000_0000);
        assert_eq!(aml[aml.len() - 2..], [0x79, 0x00]);
    }

    #[test]
    fn package_lengths_count_themselves() {
        assert_eq!(pkg_length(0), [1]);
        assert_eq!(pkg_length(62), [63]);
        assert_eq!(pkg_length(63), [0x41, 0x04]);
        assert_eq!(pkg_length(0x100), [0x42, 0x10]);
    }
}
