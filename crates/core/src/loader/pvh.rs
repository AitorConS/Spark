// SPDX-License-Identifier: Apache-2.0
//! The x86_64 memory map of `contract/machine.md` and the PVH boot
//! information that describes it to the kernel.
//!
//! A PVH kernel is entered in 32-bit protected mode with `ebx` pointing at a
//! `hvm_start_info` structure (Xen's `arch-x86/hvm/start_info.h`, version 1).
//! From it the kernel finds its command line, the ACPI RSDP and an
//! E820-style memory map.

use crate::mem::{GuestMemory, MemError};

/// RAM below the PCI hole: at most 3 GiB starting at zero.
pub const RAM_LOW_MAX: u64 = 0xc000_0000;
/// Where RAM continues when there is more than fits below the hole.
pub const RAM_HIGH: u64 = 0x1_0000_0000;
/// End of conventional memory; the kernel may use everything below it that
/// it has not been told about here.
pub const LOW_MEMORY_END: u64 = 0x000a_0000;
/// `hvm_start_info`, followed by the memory map.
pub const START_INFO: u64 = 0x6000;
/// The kernel command line, NUL-terminated.
pub const CMDLINE: u64 = 0x7000;
pub const CMDLINE_MAX: usize = 4096;
/// ACPI tables, with the RSDP first.
pub const ACPI_BASE: u64 = 0x000e_0000;
pub const ACPI_SIZE: u64 = 0x0002_0000;
/// Lowest address a kernel segment may be loaded at.
pub const KERNEL_MIN: u64 = 0x0010_0000;

pub const PCI_MMIO: u64 = 0xc000_0000;
pub const PCI_MMIO_SIZE: u64 = 0x2000_0000;
pub const PCI_ECAM: u64 = 0xe000_0000;
pub const IOAPIC: u64 = 0xfec0_0000;
pub const LAPIC: u64 = 0xfee0_0000;

const START_MAGIC: u32 = 0x336e_c578;
const START_INFO_SIZE: u64 = 56;
const MEMMAP_ENTRY_SIZE: u64 = 24;

pub const E820_RAM: u32 = 1;
pub const E820_RESERVED: u32 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemmapEntry {
    pub addr: u64,
    pub size: u64,
    pub kind: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PvhError {
    /// The command line does not fit or contains a NUL.
    Cmdline,
    Memory(MemError),
}

impl std::fmt::Display for PvhError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Cmdline => write!(
                f,
                "the kernel command line is longer than {} bytes or contains a NUL",
                CMDLINE_MAX - 1
            ),
            Self::Memory(e) => write!(f, "boot information does not fit in guest memory: {e}"),
        }
    }
}
impl std::error::Error for PvhError {}

impl From<MemError> for PvhError {
    fn from(e: MemError) -> Self {
        Self::Memory(e)
    }
}

/// Splits `ram_bytes` into the regions below and above the PCI hole, as
/// (guest address, size).
pub fn ram_regions(ram_bytes: u64) -> Vec<(u64, u64)> {
    let low = ram_bytes.min(RAM_LOW_MAX);
    let mut regions = vec![(0, low)];
    if ram_bytes > low {
        regions.push((RAM_HIGH, ram_bytes - low));
    }
    regions
}

/// The memory map a guest with `ram_bytes` of RAM is given.
pub fn memory_map(ram_bytes: u64) -> Vec<MemmapEntry> {
    let entry = |addr, size, kind| MemmapEntry { addr, size, kind };
    let low = ram_bytes.min(RAM_LOW_MAX);
    let mut map = vec![
        entry(0, LOW_MEMORY_END, E820_RAM),
        entry(ACPI_BASE, ACPI_SIZE, E820_RESERVED),
        entry(KERNEL_MIN, low - KERNEL_MIN, E820_RAM),
    ];
    if ram_bytes > low {
        map.push(entry(RAM_HIGH, ram_bytes - low, E820_RAM));
    }
    map
}

/// Writes the command line, the memory map and `hvm_start_info` into guest
/// memory. Returns the address to pass in `ebx`.
pub fn write(
    mem: &GuestMemory,
    ram_bytes: u64,
    cmdline: &str,
    rsdp: u64,
    module: Option<(u64, u64)>,
) -> Result<u64, PvhError> {
    if cmdline.len() >= CMDLINE_MAX || cmdline.bytes().any(|b| b == 0) {
        return Err(PvhError::Cmdline);
    }
    mem.write(CMDLINE, cmdline.as_bytes())?;
    mem.write_u8(CMDLINE + cmdline.len() as u64, 0)?;

    let map = memory_map(ram_bytes);
    let memmap = START_INFO + START_INFO_SIZE;
    for (i, e) in map.iter().enumerate() {
        let at = memmap + i as u64 * MEMMAP_ENTRY_SIZE;
        mem.write_u64(at, e.addr)?;
        mem.write_u64(at + 8, e.size)?;
        mem.write_u32(at + 16, e.kind)?;
        mem.write_u32(at + 20, 0)?;
    }

    mem.write_u32(START_INFO, START_MAGIC)?;
    // Version 1 is the first with a memory map.
    mem.write_u32(START_INFO + 4, 1)?;
    // flags, nr_modules, modlist_paddr. The one module, when there is one,
    // is described right after the memory map.
    let modlist = memmap + map.len() as u64 * MEMMAP_ENTRY_SIZE;
    mem.write_u32(START_INFO + 8, 0)?;
    mem.write_u32(START_INFO + 12, u32::from(module.is_some()))?;
    mem.write_u64(START_INFO + 16, if module.is_some() { modlist } else { 0 })?;
    if let Some((addr, size)) = module {
        // hvm_modlist_entry: paddr, size, cmdline_paddr, reserved.
        mem.write_u64(modlist, addr)?;
        mem.write_u64(modlist + 8, size)?;
        mem.write_u64(modlist + 16, 0)?;
        mem.write_u64(modlist + 24, 0)?;
    }
    mem.write_u64(START_INFO + 24, CMDLINE)?;
    mem.write_u64(START_INFO + 32, rsdp)?;
    mem.write_u64(START_INFO + 40, memmap)?;
    mem.write_u32(START_INFO + 48, map.len() as u32)?;
    mem.write_u32(START_INFO + 52, 0)?;
    Ok(START_INFO)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ram_splits_around_the_pci_hole() {
        assert_eq!(ram_regions(256 << 20), vec![(0, 256 << 20)]);
        assert_eq!(ram_regions(3 << 30), vec![(0, 3 << 30)]);
        assert_eq!(
            ram_regions(8 << 30),
            vec![(0, 3 << 30), (RAM_HIGH, 5 << 30)]
        );
    }

    #[test]
    fn the_memory_map_is_sorted_disjoint_and_accounts_for_all_ram() {
        for ram in [64u64 << 20, 3 << 30, (3 << 30) + 4096, 8 << 30] {
            let map = memory_map(ram);
            for pair in map.windows(2) {
                assert!(pair[0].addr + pair[0].size <= pair[1].addr);
            }
            // Everything outside the legacy hole below 1 MiB is usable.
            let usable: u64 = map
                .iter()
                .filter(|e| e.kind == E820_RAM)
                .map(|e| e.size)
                .sum();
            assert_eq!(usable, ram - (KERNEL_MIN - LOW_MEMORY_END));
            assert!(
                map.iter()
                    .any(|e| e.kind == E820_RESERVED && e.addr == ACPI_BASE)
            );
        }
    }

    #[test]
    fn start_info_points_at_everything() {
        let mem = GuestMemory::for_test(0, 1 << 20);
        let info = write(&mem, 512 << 20, "console=ttyS0", ACPI_BASE, None).unwrap();
        assert_eq!(mem.read_u32(info).unwrap(), 0x336e_c578);
        assert_eq!(mem.read_u32(info + 4).unwrap(), 1);
        let cmdline = mem.read_u64(info + 24).unwrap();
        let mut text = [0u8; 14];
        mem.read(cmdline, &mut text).unwrap();
        assert_eq!(&text, b"console=ttyS0\0");
        assert_eq!(mem.read_u64(info + 32).unwrap(), ACPI_BASE);
        let memmap = mem.read_u64(info + 40).unwrap();
        assert_eq!(mem.read_u32(info + 48).unwrap(), 3);
        // Third entry: RAM from 1 MiB to the end.
        assert_eq!(mem.read_u64(memmap + 48).unwrap(), KERNEL_MIN);
        assert_eq!(mem.read_u64(memmap + 56).unwrap(), (512 << 20) - KERNEL_MIN);
        assert_eq!(mem.read_u32(memmap + 64).unwrap(), E820_RAM);
    }

    #[test]
    fn rejects_a_command_line_that_does_not_fit() {
        let mem = GuestMemory::for_test(0, 1 << 20);
        let long = "x".repeat(CMDLINE_MAX);
        assert_eq!(
            write(&mem, 64 << 20, &long, 0, None),
            Err(PvhError::Cmdline)
        );
        assert_eq!(
            write(&mem, 64 << 20, "a\0b", 0, None),
            Err(PvhError::Cmdline)
        );
    }
}
