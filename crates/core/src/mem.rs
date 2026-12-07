// SPDX-License-Identifier: Apache-2.0
//! Guest physical memory.
//!
//! The guest runs while devices read and write its memory, so no reference
//! to guest bytes is ever created: every access is a bounded copy through a
//! raw pointer. An address range a guest supplies is only usable after
//! [`GuestMemory::check`] or one of the accessors accepted it.

use std::sync::Arc;

/// A host mapping that backs one region of guest memory.
///
/// # Safety
///
/// `as_ptr()` must point to `len()` bytes that stay mapped, readable and
/// writable for as long as the value lives.
pub unsafe trait HostMapping: Send + Sync {
    fn as_ptr(&self) -> *mut u8;
    fn len(&self) -> usize;
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemError {
    /// The range is not entirely inside one region of guest memory.
    OutOfRange { addr: u64, len: u64 },
}

impl std::fmt::Display for MemError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MemError::OutOfRange { addr, len } => {
                write!(f, "guest range {addr:#x}+{len:#x} is outside guest memory")
            }
        }
    }
}
impl std::error::Error for MemError {}

struct Region {
    base: u64,
    len: u64,
    mapping: Arc<dyn HostMapping>,
}

/// The guest's RAM: a few non-overlapping regions, each backed by one host
/// mapping. Cheap to clone and shared by every device.
#[derive(Clone)]
pub struct GuestMemory {
    regions: Arc<[Region]>,
}

/// A range of guest memory as a host pointer, for vectored host I/O.
///
/// It stays valid while the [`GuestMemory`] it came from is alive. The guest
/// may change the bytes at any time.
#[derive(Debug, Clone, Copy)]
pub struct HostSlice {
    pub ptr: *mut u8,
    pub len: usize,
}
// SAFETY: the pointer refers to guest memory, which is shared between threads
// by design; users only copy bytes through it.
unsafe impl Send for HostSlice {}
// SAFETY: as above.
unsafe impl Sync for HostSlice {}

impl GuestMemory {
    /// Builds guest memory from `(guest base address, mapping)` pairs.
    /// Regions must not overlap and must not wrap the address space.
    pub fn new(regions: Vec<(u64, Arc<dyn HostMapping>)>) -> Result<Self, &'static str> {
        let mut list: Vec<Region> = Vec::with_capacity(regions.len());
        for (base, mapping) in regions {
            let len = mapping.len() as u64;
            if len == 0 || base.checked_add(len).is_none() {
                return Err("empty or wrapping guest memory region");
            }
            list.push(Region { base, len, mapping });
        }
        list.sort_by_key(|r| r.base);
        if list.windows(2).any(|w| w[0].base + w[0].len > w[1].base) {
            return Err("overlapping guest memory regions");
        }
        Ok(Self {
            regions: list.into(),
        })
    }

    /// Guest memory on the heap, for tests and fuzzers.
    pub fn for_test(base: u64, len: usize) -> Self {
        Self::new(vec![(base, Arc::new(HeapMapping::new(len)))]).expect("valid test memory")
    }

    /// `(base, length)` of every region, in address order.
    pub fn regions(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        self.regions.iter().map(|r| (r.base, r.len))
    }

    /// Host pointer of every region, for mapping into a hypervisor.
    pub fn host_regions(&self) -> impl Iterator<Item = (u64, *mut u8, usize)> + '_ {
        self.regions
            .iter()
            .map(|r| (r.base, r.mapping.as_ptr(), r.mapping.len()))
    }

    /// Total bytes of guest memory.
    pub fn size(&self) -> u64 {
        self.regions.iter().map(|r| r.len).sum()
    }

    fn ptr(&self, addr: u64, len: u64) -> Result<*mut u8, MemError> {
        for r in self.regions.iter() {
            if addr >= r.base && len <= r.len && addr - r.base <= r.len - len {
                // SAFETY: the offset is inside the mapping, checked above.
                return Ok(unsafe { r.mapping.as_ptr().add((addr - r.base) as usize) });
            }
        }
        Err(MemError::OutOfRange { addr, len })
    }

    /// Accepts a range only when all of it lies inside one region.
    pub fn check(&self, addr: u64, len: u64) -> Result<(), MemError> {
        self.ptr(addr, len).map(|_| ())
    }

    /// The range as a host pointer, for `preadv`-style host I/O.
    pub fn host_slice(&self, addr: u64, len: usize) -> Result<HostSlice, MemError> {
        Ok(HostSlice {
            ptr: self.ptr(addr, len as u64)?,
            len,
        })
    }

    pub fn read(&self, addr: u64, buf: &mut [u8]) -> Result<(), MemError> {
        let src = self.ptr(addr, buf.len() as u64)?;
        // SAFETY: `src` covers `buf.len()` bytes of the mapping and `buf` is
        // a distinct host allocation.
        unsafe { std::ptr::copy_nonoverlapping(src, buf.as_mut_ptr(), buf.len()) };
        Ok(())
    }

    pub fn write(&self, addr: u64, buf: &[u8]) -> Result<(), MemError> {
        let dst = self.ptr(addr, buf.len() as u64)?;
        // SAFETY: `dst` covers `buf.len()` bytes of the mapping and `buf` is
        // a distinct host allocation.
        unsafe { std::ptr::copy_nonoverlapping(buf.as_ptr(), dst, buf.len()) };
        Ok(())
    }

    /// Fills a range with zeros.
    pub fn zero(&self, addr: u64, len: u64) -> Result<(), MemError> {
        let dst = self.ptr(addr, len)?;
        // SAFETY: `dst` covers `len` bytes of the mapping.
        unsafe { std::ptr::write_bytes(dst, 0, len as usize) };
        Ok(())
    }

    pub fn read_u8(&self, addr: u64) -> Result<u8, MemError> {
        let mut b = [0; 1];
        self.read(addr, &mut b)?;
        Ok(b[0])
    }
    pub fn read_u16(&self, addr: u64) -> Result<u16, MemError> {
        let mut b = [0; 2];
        self.read(addr, &mut b)?;
        Ok(u16::from_le_bytes(b))
    }
    pub fn read_u32(&self, addr: u64) -> Result<u32, MemError> {
        let mut b = [0; 4];
        self.read(addr, &mut b)?;
        Ok(u32::from_le_bytes(b))
    }
    pub fn read_u64(&self, addr: u64) -> Result<u64, MemError> {
        let mut b = [0; 8];
        self.read(addr, &mut b)?;
        Ok(u64::from_le_bytes(b))
    }
    pub fn write_u8(&self, addr: u64, v: u8) -> Result<(), MemError> {
        self.write(addr, &[v])
    }
    pub fn write_u16(&self, addr: u64, v: u16) -> Result<(), MemError> {
        self.write(addr, &v.to_le_bytes())
    }
    pub fn write_u32(&self, addr: u64, v: u32) -> Result<(), MemError> {
        self.write(addr, &v.to_le_bytes())
    }
    pub fn write_u64(&self, addr: u64, v: u64) -> Result<(), MemError> {
        self.write(addr, &v.to_le_bytes())
    }
}

/// Zeroed heap memory used as guest RAM by tests.
pub struct HeapMapping {
    ptr: *mut u8,
    len: usize,
}

impl HeapMapping {
    pub fn new(len: usize) -> Self {
        assert!(len > 0);
        let boxed = vec![0u8; len].into_boxed_slice();
        Self {
            ptr: Box::into_raw(boxed) as *mut u8,
            len,
        }
    }
}

impl Drop for HeapMapping {
    fn drop(&mut self) {
        // SAFETY: `ptr` and `len` came from `Box::into_raw` of a boxed slice
        // of exactly this length.
        drop(unsafe { Box::from_raw(std::ptr::slice_from_raw_parts_mut(self.ptr, self.len)) });
    }
}

// SAFETY: the allocation is owned by this value and only reached through
// bounded raw copies.
unsafe impl Send for HeapMapping {}
// SAFETY: as above.
unsafe impl Sync for HeapMapping {}
// SAFETY: the boxed slice lives until `drop` and is `len` bytes long.
unsafe impl HostMapping for HeapMapping {
    fn as_ptr(&self) -> *mut u8 {
        self.ptr
    }
    fn len(&self) -> usize {
        self.len
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_ranges_outside_memory() {
        let m = GuestMemory::for_test(0x1000, 0x1000);
        assert!(m.check(0x1000, 0x1000).is_ok());
        assert!(m.check(0x0fff, 1).is_err());
        assert!(m.check(0x1fff, 2).is_err());
        assert!(m.check(0x2000, 0).is_ok());
        assert!(m.check(0x2001, 0).is_err());
        assert!(m.check(u64::MAX, 2).is_err());
        assert!(m.check(0x1000, u64::MAX).is_err());
    }

    #[test]
    fn a_range_may_not_span_two_regions() {
        let m = GuestMemory::new(vec![
            (0, Arc::new(HeapMapping::new(0x1000))),
            (0x1000, Arc::new(HeapMapping::new(0x1000))),
        ])
        .unwrap();
        assert!(m.check(0xfff, 1).is_ok());
        assert!(m.check(0xfff, 2).is_err());
        assert_eq!(m.size(), 0x2000);
    }

    #[test]
    fn overlapping_regions_are_refused() {
        assert!(
            GuestMemory::new(vec![
                (0, Arc::new(HeapMapping::new(0x2000))),
                (0x1000, Arc::new(HeapMapping::new(0x1000))),
            ])
            .is_err()
        );
    }

    #[test]
    fn round_trips_values() {
        let m = GuestMemory::for_test(0, 64);
        m.write_u64(8, 0x1122_3344_5566_7788).unwrap();
        assert_eq!(m.read_u16(8).unwrap(), 0x7788);
        assert_eq!(m.read_u32(12).unwrap(), 0x1122_3344);
        m.zero(8, 8).unwrap();
        assert_eq!(m.read_u64(8).unwrap(), 0);
    }
}
