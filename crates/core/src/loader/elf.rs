// SPDX-License-Identifier: Apache-2.0
//! ELF64 kernel loader.
//!
//! The image comes from the image store, which is input the VMM does not
//! trust: every offset and size is checked against the file and against
//! guest memory before a byte is copied.

use crate::mem::GuestMemory;

pub const EM_X86_64: u16 = 62;
pub const EM_AARCH64: u16 = 183;
const PT_LOAD: u32 = 1;
const PT_NOTE: u32 = 4;
const PF_X: u32 = 1;
const XEN_ELFNOTE_PHYS32_ENTRY: u32 = 18;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedElf {
    /// The ELF entry point (a virtual address).
    pub entry: u64,
    /// Lowest and one past the highest physical address loaded.
    pub start: u64,
    pub end: u64,
    /// 32-bit entry from the Xen PVH note, when the image has one.
    pub pvh_entry: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElfError(pub &'static str);

impl std::fmt::Display for ElfError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "invalid kernel image: {}", self.0)
    }
}
impl std::error::Error for ElfError {}

fn field(data: &[u8], offset: u64, size: usize) -> Result<u64, ElfError> {
    let start = usize::try_from(offset).map_err(|_| ElfError("offset overflow"))?;
    let bytes = start
        .checked_add(size)
        .and_then(|end| data.get(start..end))
        .ok_or(ElfError("truncated"))?;
    let mut value = [0u8; 8];
    value[..size].copy_from_slice(bytes);
    Ok(u64::from_le_bytes(value))
}

/// Loads the `PT_LOAD` segments of `image` at their physical addresses.
///
/// Segments must lie inside guest memory at or above `min_addr` (what the
/// machine reserves below it: the device tree on ARM64, low memory on x86)
/// and must not overlap. With `identity_entry`, the entry point must lie in
/// the file bytes of an executable segment whose virtual and physical
/// addresses are equal, which is what a kernel entered with the MMU off needs.
pub fn load(
    image: &[u8],
    mem: &GuestMemory,
    machine: u16,
    min_addr: u64,
    identity_entry: bool,
) -> Result<LoadedElf, ElfError> {
    if image.get(..7) != Some(b"\x7fELF\x02\x01\x01") {
        return Err(ElfError("not a little-endian ELF64 file"));
    }
    if field(image, 16, 2)? != 2 {
        return Err(ElfError("not an executable"));
    }
    if field(image, 18, 2)? != u64::from(machine) {
        return Err(ElfError("built for another architecture"));
    }
    if field(image, 54, 2)? != 56 {
        return Err(ElfError("unexpected program header size"));
    }
    let entry = field(image, 24, 8)?;
    let phoff = field(image, 32, 8)?;
    let count = field(image, 56, 2)?;
    let table_end = count
        .checked_mul(56)
        .and_then(|n| phoff.checked_add(n))
        .ok_or(ElfError("program header overflow"))?;
    if count == 0 || table_end > image.len() as u64 {
        return Err(ElfError("program headers outside the file"));
    }
    let mut ranges: Vec<(u64, u64)> = Vec::new();
    let mut entry_ok = false;
    let mut pvh_entry = None;
    let mut plan = Vec::new();
    for i in 0..count {
        let p = phoff + i * 56;
        let kind = field(image, p, 4)? as u32;
        let flags = field(image, p + 4, 4)? as u32;
        let offset = field(image, p + 8, 8)?;
        let vaddr = field(image, p + 16, 8)?;
        let paddr = field(image, p + 24, 8)?;
        let filesz = field(image, p + 32, 8)?;
        let memsz = field(image, p + 40, 8)?;
        let file_end = offset
            .checked_add(filesz)
            .filter(|&e| e <= image.len() as u64)
            .ok_or(ElfError("segment outside the file"))?;
        if kind == PT_NOTE {
            pvh_entry = pvh_entry.or(pvh_note(&image[offset as usize..file_end as usize]));
            continue;
        }
        if kind != PT_LOAD || memsz == 0 {
            continue;
        }
        let end = paddr
            .checked_add(memsz)
            .ok_or(ElfError("segment overflow"))?;
        if filesz > memsz {
            return Err(ElfError("segment larger in the file than in memory"));
        }
        if paddr < min_addr || mem.check(paddr, memsz).is_err() {
            return Err(ElfError(
                "segment outside guest memory or in a reserved area",
            ));
        }
        if ranges.iter().any(|&(s, e)| paddr < e && s < end) {
            return Err(ElfError("overlapping segments"));
        }
        ranges.push((paddr, end));
        if flags & PF_X != 0 && entry >= vaddr && entry - vaddr < filesz {
            if identity_entry && vaddr != paddr {
                return Err(ElfError("entry segment is not identity mapped"));
            }
            entry_ok = true;
        }
        plan.push((paddr, offset as usize, file_end as usize, memsz - filesz));
    }
    if ranges.is_empty() {
        return Err(ElfError("no loadable segment"));
    }
    if !entry_ok {
        return Err(ElfError("entry point outside executable bytes"));
    }
    // Nothing was written until every segment had been accepted.
    for (paddr, from, to, bss) in plan {
        let filesz = (to - from) as u64;
        mem.write(paddr, &image[from..to])
            .and_then(|()| mem.zero(paddr + filesz, bss))
            .map_err(|_| ElfError("segment outside guest memory"))?;
    }
    Ok(LoadedElf {
        entry,
        start: ranges.iter().map(|r| r.0).min().unwrap(),
        end: ranges.iter().map(|r| r.1).max().unwrap(),
        pvh_entry,
    })
}

/// Finds the Xen `PHYS32_ENTRY` note in a note segment.
fn pvh_note(mut notes: &[u8]) -> Option<u32> {
    while notes.len() >= 12 {
        let namesz = u32::from_le_bytes(notes[0..4].try_into().unwrap()) as usize;
        let descsz = u32::from_le_bytes(notes[4..8].try_into().unwrap()) as usize;
        let kind = u32::from_le_bytes(notes[8..12].try_into().unwrap());
        let name_end = 12usize.checked_add(namesz)?;
        let desc_start = name_end.checked_add(3)? & !3;
        let desc_end = desc_start.checked_add(descsz)?;
        if desc_end > notes.len() {
            return None;
        }
        if kind == XEN_ELFNOTE_PHYS32_ENTRY && &notes[12..name_end] == b"Xen\0" && descsz >= 4 {
            return Some(u32::from_le_bytes(
                notes[desc_start..desc_start + 4].try_into().unwrap(),
            ));
        }
        notes = notes.get((desc_end.checked_add(3)? & !3)..)?;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: u64 = 0x4000_0000;
    const MIN: u64 = BASE + 0x20_0000;

    /// One executable PT_LOAD of `code` at `paddr`, with `memsz` in memory.
    fn elf(machine: u16, vaddr: u64, paddr: u64, code: &[u8], memsz: u64) -> Vec<u8> {
        let mut b = vec![0u8; 120];
        b[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        let mut put = |off: usize, size: usize, val: u64| {
            b[off..off + size].copy_from_slice(&val.to_le_bytes()[..size]);
        };
        put(16, 2, 2);
        put(18, 2, u64::from(machine));
        put(24, 8, vaddr);
        put(32, 8, 64);
        put(54, 2, 56);
        put(56, 2, 1);
        put(64, 4, 1);
        put(68, 4, 5);
        put(72, 8, 120);
        put(80, 8, vaddr);
        put(88, 8, paddr);
        put(96, 8, code.len() as u64);
        put(104, 8, memsz);
        b.extend_from_slice(code);
        b
    }

    fn mem() -> GuestMemory {
        GuestMemory::for_test(BASE, 8 << 20)
    }

    #[test]
    fn loads_a_segment_and_zeros_its_bss() {
        let m = mem();
        m.write(MIN + 4, &[0xff; 12]).unwrap();
        let image = elf(EM_AARCH64, MIN, MIN, &[1, 2, 3, 4], 16);
        let loaded = load(&image, &m, EM_AARCH64, MIN, true).unwrap();
        assert_eq!(loaded.entry, MIN);
        assert_eq!((loaded.start, loaded.end), (MIN, MIN + 16));
        let mut b = [0u8; 16];
        m.read(MIN, &mut b).unwrap();
        assert_eq!(b, [1, 2, 3, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(loaded.pvh_entry, None);
    }

    #[test]
    fn every_truncation_is_rejected() {
        let image = elf(EM_AARCH64, MIN, MIN, &[0; 8], 8);
        for n in 0..image.len() {
            assert!(
                load(&image[..n], &mem(), EM_AARCH64, MIN, true).is_err(),
                "{n}"
            );
        }
    }

    #[test]
    fn rejects_segments_outside_memory_or_reserved() {
        for paddr in [
            BASE,
            MIN - 4,
            BASE + (8 << 20) - 4,
            0x8000_0000,
            u64::MAX - 1,
        ] {
            let image = elf(EM_AARCH64, paddr, paddr, &[0; 8], 8);
            assert!(
                load(&image, &mem(), EM_AARCH64, MIN, true).is_err(),
                "{paddr:#x}"
            );
        }
    }

    #[test]
    fn rejects_inconsistent_headers() {
        let m = mem();
        let small = elf(EM_AARCH64, MIN, MIN, &[0; 8], 4);
        assert!(
            load(&small, &m, EM_AARCH64, MIN, true).is_err(),
            "filesz > memsz"
        );
        let other = elf(EM_X86_64, MIN, MIN, &[0; 8], 8);
        assert!(
            load(&other, &m, EM_AARCH64, MIN, true).is_err(),
            "architecture"
        );
        let mut moved = elf(EM_AARCH64, MIN, MIN, &[0; 8], 8);
        moved[24..32].copy_from_slice(&(MIN + 8).to_le_bytes());
        assert!(
            load(&moved, &m, EM_AARCH64, MIN, true).is_err(),
            "entry past the code"
        );
        let high = elf(EM_AARCH64, 0xffff_0000_0000_0000, MIN, &[0; 8], 8);
        assert!(
            load(&high, &m, EM_AARCH64, MIN, true).is_err(),
            "not identity"
        );
        assert!(load(&high, &m, EM_AARCH64, MIN, false).is_ok());
    }

    #[test]
    fn a_rejected_image_writes_nothing() {
        let m = mem();
        // Two segments: the first valid, the second outside memory.
        let mut image = elf(EM_AARCH64, MIN, MIN, &[7; 8], 8);
        image[56] = 2;
        let mut second = vec![0u8; 56];
        second[0] = 1;
        second[24..32].copy_from_slice(&0x9000_0000u64.to_le_bytes());
        second[40..48].copy_from_slice(&8u64.to_le_bytes());
        // Make room for a second program header by shifting the code.
        let code: Vec<u8> = image.split_off(120);
        image.extend_from_slice(&second);
        image.extend_from_slice(&code);
        image[72..80].copy_from_slice(&176u64.to_le_bytes());
        assert!(load(&image, &m, EM_AARCH64, MIN, true).is_err());
        assert_eq!(m.read_u64(MIN).unwrap(), 0);
    }

    #[test]
    fn finds_the_pvh_entry_note() {
        let mut note = Vec::new();
        note.extend_from_slice(&4u32.to_le_bytes());
        note.extend_from_slice(&4u32.to_le_bytes());
        note.extend_from_slice(&18u32.to_le_bytes());
        note.extend_from_slice(b"Xen\0");
        note.extend_from_slice(&0x0010_0040u32.to_le_bytes());
        assert_eq!(pvh_note(&note), Some(0x0010_0040));
        let mut other = note.clone();
        other[8] = 1;
        other.extend_from_slice(&note);
        assert_eq!(pvh_note(&other), Some(0x0010_0040), "second note");
        assert_eq!(pvh_note(&note[..15]), None);
        note[4] = 0xff;
        assert_eq!(pvh_note(&note), None, "descriptor past the segment");
    }
}
