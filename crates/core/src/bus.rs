// SPDX-License-Identifier: Apache-2.0
//! Address decoding for guest MMIO and port I/O.

use std::sync::Arc;

/// A device reached through memory-mapped or port I/O.
///
/// `offset` is relative to the start of the device's range. `data` is 1, 2, 4
/// or 8 bytes, little-endian. Both calls may come from any vCPU thread at any
/// time, including several at once.
pub trait BusDevice: Send + Sync {
    fn read(&self, offset: u64, data: &mut [u8]);
    fn write(&self, offset: u64, data: &[u8]);
}

struct Range {
    base: u64,
    len: u64,
    device: Arc<dyn BusDevice>,
}

/// A fixed set of address ranges, built before the guest runs.
#[derive(Default)]
pub struct Bus {
    ranges: Vec<Range>,
}

impl Bus {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a device. Fails when the range is empty, wraps or overlaps one
    /// already present.
    pub fn insert(
        &mut self,
        base: u64,
        len: u64,
        device: Arc<dyn BusDevice>,
    ) -> Result<(), &'static str> {
        let end = base.checked_add(len).ok_or("bus range wraps")?;
        if len == 0 {
            return Err("empty bus range");
        }
        if self
            .ranges
            .iter()
            .any(|r| base < r.base + r.len && r.base < end)
        {
            return Err("overlapping bus range");
        }
        self.ranges.push(Range { base, len, device });
        self.ranges.sort_by_key(|r| r.base);
        Ok(())
    }

    fn find(&self, addr: u64, len: u64) -> Option<(&Range, u64)> {
        let i = self.ranges.partition_point(|r| r.base <= addr);
        let r = self.ranges.get(i.checked_sub(1)?)?;
        let offset = addr - r.base;
        (len <= r.len && offset <= r.len - len).then_some((r, offset))
    }

    /// Reads from the device at `addr`. Returns false when no device covers
    /// the whole access; `data` is then left untouched.
    pub fn read(&self, addr: u64, data: &mut [u8]) -> bool {
        match self.find(addr, data.len() as u64) {
            Some((r, offset)) => {
                r.device.read(offset, data);
                true
            }
            None => false,
        }
    }

    /// Writes to the device at `addr`. Returns false when no device covers
    /// the whole access.
    pub fn write(&self, addr: u64, data: &[u8]) -> bool {
        match self.find(addr, data.len() as u64) {
            Some((r, offset)) => {
                r.device.write(offset, data);
                true
            }
            None => false,
        }
    }
}

/// Little-endian value of an access of up to eight bytes.
pub fn le_value(data: &[u8]) -> u64 {
    let mut b = [0u8; 8];
    let n = data.len().min(8);
    b[..n].copy_from_slice(&data[..n]);
    u64::from_le_bytes(b)
}

/// Stores the low bytes of `value` into an access of up to eight bytes.
pub fn put_le(data: &mut [u8], value: u64) {
    let n = data.len().min(8);
    data[..n].copy_from_slice(&value.to_le_bytes()[..n]);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct Reg(AtomicU64);
    impl BusDevice for Reg {
        fn read(&self, offset: u64, data: &mut [u8]) {
            put_le(data, self.0.load(Ordering::Relaxed) + offset);
        }
        fn write(&self, _offset: u64, data: &[u8]) {
            self.0.store(le_value(data), Ordering::Relaxed);
        }
    }

    #[test]
    fn decodes_and_bounds_accesses() {
        let mut bus = Bus::new();
        bus.insert(0x100, 0x10, Arc::new(Reg(AtomicU64::new(7))))
            .unwrap();
        bus.insert(0x200, 0x10, Arc::new(Reg(AtomicU64::new(9))))
            .unwrap();
        let mut b = [0u8; 4];
        assert!(bus.read(0x104, &mut b));
        assert_eq!(u32::from_le_bytes(b), 11);
        assert!(bus.write(0x200, &[1, 0, 0, 0]));
        assert!(bus.read(0x200, &mut b));
        assert_eq!(u32::from_le_bytes(b), 1);
        assert!(!bus.read(0x10e, &mut b), "access crossing the end");
        assert!(!bus.read(0xff, &mut b));
        assert!(!bus.read(0x110, &mut b));
    }

    #[test]
    fn refuses_overlap() {
        let mut bus = Bus::new();
        bus.insert(0x100, 0x10, Arc::new(Reg(AtomicU64::new(0))))
            .unwrap();
        assert!(
            bus.insert(0x10f, 1, Arc::new(Reg(AtomicU64::new(0))))
                .is_err()
        );
        assert!(
            bus.insert(0xff, 2, Arc::new(Reg(AtomicU64::new(0))))
                .is_err()
        );
        assert!(bus.insert(0, 0, Arc::new(Reg(AtomicU64::new(0)))).is_err());
        assert!(
            bus.insert(u64::MAX, 2, Arc::new(Reg(AtomicU64::new(0))))
                .is_err()
        );
    }
}
