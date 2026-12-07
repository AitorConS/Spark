// SPDX-License-Identifier: Apache-2.0
//! QEMU's fw_cfg interface, for the `legacy` profile only.
//!
//! The current C kernel reads its environment, network address and mount
//! points from the files `opt/uni/env`, `opt/uni/network` and
//! `opt/uni/mounts`. Only the byte-at-a-time data register is implemented;
//! the DMA interface is not offered.

use crate::bus::{BusDevice, le_value};
use crate::state::{self, Reader, Snapshot, Writer};
use std::sync::Mutex;

const SEL_SIGNATURE: u16 = 0x00;
const SEL_FILE_DIR: u16 = 0x19;
const SEL_FILE_FIRST: u16 = 0x20;
pub const MAX_FILES: usize = 64;
pub const MAX_FILE_SIZE: usize = 64 * 1024;
const MAX_NAME: usize = 55;

struct State {
    selector: u16,
    offset: usize,
}

pub struct FwCfg {
    files: Vec<Vec<u8>>,
    directory: Vec<u8>,
    state: Mutex<State>,
    /// MMIO (big-endian selector at offset 8, data at 0) or x86 ports
    /// (little-endian selector at port 0, data at port 1).
    mmio: bool,
}

impl FwCfg {
    pub const MMIO_SIZE: u64 = 0x18;
    pub const PORTS: u64 = 2;

    pub fn new(files: Vec<(String, Vec<u8>)>, mmio: bool) -> Result<Self, String> {
        if files.len() > MAX_FILES {
            return Err(format!("more than {MAX_FILES} fw_cfg files"));
        }
        let mut directory = (files.len() as u32).to_be_bytes().to_vec();
        let mut contents = Vec::new();
        for (i, (name, data)) in files.into_iter().enumerate() {
            if name.is_empty() || name.len() > MAX_NAME || name.bytes().any(|b| b == 0) {
                return Err(format!("invalid fw_cfg file name {name:?}"));
            }
            if data.len() > MAX_FILE_SIZE {
                return Err(format!("fw_cfg file {name} exceeds {MAX_FILE_SIZE} bytes"));
            }
            let mut entry = [0u8; 64];
            entry[0..4].copy_from_slice(&(data.len() as u32).to_be_bytes());
            entry[4..6].copy_from_slice(&(SEL_FILE_FIRST + i as u16).to_be_bytes());
            entry[8..8 + name.len()].copy_from_slice(name.as_bytes());
            directory.extend_from_slice(&entry);
            contents.push(data);
        }
        Ok(Self {
            files: contents,
            directory,
            state: Mutex::new(State {
                selector: 0,
                offset: 0,
            }),
            mmio,
        })
    }

    fn next_byte(&self) -> u8 {
        let mut s = self.state.lock().unwrap();
        let source: &[u8] = match s.selector {
            SEL_SIGNATURE => b"QEMU",
            SEL_FILE_DIR => &self.directory,
            sel if sel >= SEL_FILE_FIRST => self
                .files
                .get(usize::from(sel - SEL_FILE_FIRST))
                .map_or(&[][..], |f| f),
            _ => &[],
        };
        let byte = source.get(s.offset).copied().unwrap_or(0);
        s.offset = s.offset.saturating_add(1);
        byte
    }

    fn select(&self, selector: u16) {
        *self.state.lock().unwrap() = State {
            selector,
            offset: 0,
        };
    }
}

impl BusDevice for FwCfg {
    fn read(&self, offset: u64, data: &mut [u8]) {
        let data_register = if self.mmio { 0 } else { 1 };
        if offset == data_register {
            for b in data.iter_mut() {
                *b = self.next_byte();
            }
        } else {
            data.fill(0);
        }
    }

    fn write(&self, offset: u64, data: &[u8]) {
        if self.mmio && offset == 8 && data.len() == 2 {
            self.select(u16::from_be_bytes([data[0], data[1]]));
        } else if !self.mmio && offset == 0 && data.len() == 2 {
            self.select(le_value(data) as u16);
        }
    }
}

impl Snapshot for FwCfg {
    fn save(&self) -> state::Result<Vec<u8>> {
        let s = self.state.lock().unwrap();
        let mut w = Writer::new();
        w.u16(s.selector);
        w.u64(s.offset as u64);
        Ok(w.finish())
    }

    fn restore(&self, saved: &[u8]) -> state::Result<()> {
        let mut r = Reader::new(saved);
        let selector = r.u16()?;
        // Any offset is harmless: past the end of an item reads zero.
        let offset = usize::try_from(r.u64()?).unwrap_or(usize::MAX);
        r.end()?;
        *self.state.lock().unwrap() = State { selector, offset };
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read_all(fw: &FwCfg, selector: u16, n: usize) -> Vec<u8> {
        fw.write(8, &selector.to_be_bytes());
        (0..n)
            .map(|_| {
                let mut b = [0u8];
                fw.read(0, &mut b);
                b[0]
            })
            .collect()
    }

    #[test]
    fn a_saved_read_position_continues() {
        let make = || FwCfg::new(vec![("opt/uni/env".into(), b"A=1\nB=2".to_vec())], true).unwrap();
        let fw = make();
        assert_eq!(read_all(&fw, 0x20, 3), b"A=1");
        let saved = fw.save().unwrap();
        let fresh = make();
        crate::state::testing::refuses_damage(&saved, |s| fresh.restore(s));
        fresh.restore(&saved).unwrap();
        assert_eq!(fresh.save().unwrap(), saved);
        let rest: Vec<u8> = (0..4)
            .map(|_| {
                let mut b = [0u8];
                fresh.read(0, &mut b);
                b[0]
            })
            .collect();
        assert_eq!(rest, b"\nB=2", "the read goes on where the guest left it");
        crate::state::testing::survives_corruption(&saved, 1, |s| make().restore(s));
    }

    #[test]
    fn serves_the_signature_directory_and_files() {
        let fw = FwCfg::new(
            vec![
                ("opt/uni/env".into(), b"A=1\nB=2".to_vec()),
                ("opt/uni/network".into(), b"10.0.0.2/24,10.0.0.1".to_vec()),
            ],
            true,
        )
        .unwrap();
        assert_eq!(read_all(&fw, 0, 5), b"QEMU\0");
        let dir = read_all(&fw, 0x19, 4 + 128);
        assert_eq!(&dir[..4], &[0, 0, 0, 2]);
        assert_eq!(&dir[4..8], &[0, 0, 0, 7], "size, big endian");
        assert_eq!(&dir[8..10], &[0, 0x20], "selector, big endian");
        assert_eq!(&dir[12..23], b"opt/uni/env");
        assert_eq!(&dir[68 + 4..68 + 6], &[0, 0x21]);
        assert_eq!(read_all(&fw, 0x20, 9), b"A=1\nB=2\0\0");
        assert_eq!(read_all(&fw, 0x21, 3), b"10.");
        assert_eq!(read_all(&fw, 0x22, 2), [0, 0], "no such file");
    }

    #[test]
    fn refuses_oversized_input() {
        assert!(FwCfg::new(vec![("x".repeat(56), vec![])], true).is_err());
        assert!(FwCfg::new(vec![("a".into(), vec![0; MAX_FILE_SIZE + 1])], true).is_err());
        let many = (0..65).map(|i| (format!("f{i}"), vec![])).collect();
        assert!(FwCfg::new(many, true).is_err());
    }

    #[test]
    fn ports_use_a_little_endian_selector() {
        let fw = FwCfg::new(vec![("f".into(), b"xy".to_vec())], false).unwrap();
        fw.write(0, &0x20u16.to_le_bytes());
        let mut b = [0u8; 2];
        fw.read(1, &mut b);
        assert_eq!(&b, b"xy");
    }
}
