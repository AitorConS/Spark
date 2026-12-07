// SPDX-License-Identifier: Apache-2.0
//! Split virtqueues (virtio 1.x), device side.
//!
//! [`Queue::pop`] validates a whole descriptor chain and copies it out of
//! guest memory before the device does anything with it. A guest that edits
//! its descriptors afterwards changes nothing: the device works from the
//! copy. A malformed chain is an error with no effect, which the device
//! turns into `DEVICE_NEEDS_RESET`.

use crate::mem::{GuestMemory, MemError};
use crate::virtio::fault::{Fault, FaultPlan};
use std::sync::Arc;
use std::sync::atomic::{Ordering, fence};

pub const DESC_F_NEXT: u16 = 1;
pub const DESC_F_WRITE: u16 = 2;
pub const DESC_F_INDIRECT: u16 = 4;

const AVAIL_F_NO_INTERRUPT: u16 = 1;
const USED_F_NO_NOTIFY: u16 = 1;

/// Largest queue any Spark device offers.
pub const MAX_QUEUE_SIZE: u16 = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueueError {
    /// A ring or a buffer lies outside guest memory.
    Memory(MemError),
    /// The driver made more buffers available than the queue holds.
    AvailOverrun,
    /// A descriptor index is not below the queue (or indirect table) size.
    BadIndex,
    /// Unknown flags, or `INDIRECT` combined with `NEXT`.
    BadFlags,
    /// More descriptors than the queue size: a cycle, or a chain too long.
    TooLong,
    /// A device-readable descriptor after a device-writable one.
    ReadAfterWrite,
    /// An indirect table that is empty, not a multiple of 16 bytes or nested.
    BadIndirect,
    /// The chain carries more bytes than the device accepts.
    TooLarge,
}

impl From<MemError> for QueueError {
    fn from(e: MemError) -> Self {
        QueueError::Memory(e)
    }
}

impl std::fmt::Display for QueueError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            QueueError::Memory(e) => write!(f, "{e}"),
            QueueError::AvailOverrun => f.write_str("available ring overrun"),
            QueueError::BadIndex => f.write_str("descriptor index out of range"),
            QueueError::BadFlags => f.write_str("invalid descriptor flags"),
            QueueError::TooLong => f.write_str("descriptor chain longer than the queue"),
            QueueError::ReadAfterWrite => f.write_str("readable descriptor after a writable one"),
            QueueError::BadIndirect => f.write_str("invalid indirect descriptor table"),
            QueueError::TooLarge => f.write_str("descriptor chain exceeds the device limit"),
        }
    }
}
impl std::error::Error for QueueError {}

/// One validated buffer of a chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Segment {
    pub addr: u64,
    pub len: u32,
}

/// A descriptor chain, validated and copied out of guest memory.
#[derive(Debug, Clone, Default)]
pub struct DescChain {
    /// Index of the head descriptor: what goes into the used ring.
    pub head: u16,
    /// Buffers the device reads, in order.
    pub readable: Vec<Segment>,
    /// Buffers the device writes, in order. They follow the readable ones.
    pub writable: Vec<Segment>,
}

impl DescChain {
    pub fn readable_len(&self) -> u64 {
        self.readable.iter().map(|s| u64::from(s.len)).sum()
    }
    pub fn writable_len(&self) -> u64 {
        self.writable.iter().map(|s| u64::from(s.len)).sum()
    }
}

/// A queue the driver has configured and enabled.
#[derive(Debug, Clone)]
pub struct Queue {
    size: u16,
    desc: u64,
    avail: u64,
    used: u64,
    event_idx: bool,
    /// Largest number of bytes one chain may carry.
    max_chain_bytes: u64,
    next_avail: u16,
    next_used: u16,
    /// `used.idx` when the driver was last interrupted, for `EVENT_IDX`.
    signalled_used: Option<u16>,
    /// Faults to inject, and this queue's index in its device.
    fault: Option<(Arc<FaultPlan>, usize)>,
    /// With faults: which heads the driver has given and not had back,
    /// and the last one popped (for `undo_pop`).
    outstanding: Vec<bool>,
    last_head: u16,
}

/// The state of a queue that a snapshot has to keep.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueueState {
    pub size: u16,
    pub desc: u64,
    pub avail: u64,
    pub used: u64,
    pub event_idx: bool,
    pub next_avail: u16,
    pub next_used: u16,
}

impl Queue {
    /// A queue of `size` descriptors (a power of two up to
    /// [`MAX_QUEUE_SIZE`]) whose three rings must lie inside guest memory.
    pub fn new(
        mem: &GuestMemory,
        size: u16,
        desc: u64,
        avail: u64,
        used: u64,
        event_idx: bool,
    ) -> Result<Self, QueueError> {
        if size == 0 || size > MAX_QUEUE_SIZE || !size.is_power_of_two() {
            return Err(QueueError::BadIndex);
        }
        let n = u64::from(size);
        mem.check(desc, 16 * n)?;
        mem.check(avail, 6 + 2 * n)?;
        mem.check(used, 6 + 8 * n)?;
        Ok(Self {
            size,
            desc,
            avail,
            used,
            event_idx,
            max_chain_bytes: u64::MAX,
            next_avail: 0,
            next_used: 0,
            signalled_used: None,
            fault: None,
            outstanding: Vec::new(),
            last_head: 0,
        })
    }

    /// Rebuilds a queue from a snapshot, with the same checks as [`Queue::new`].
    pub fn restore(mem: &GuestMemory, s: QueueState) -> Result<Self, QueueError> {
        let mut q = Self::new(mem, s.size, s.desc, s.avail, s.used, s.event_idx)?;
        q.next_avail = s.next_avail;
        q.next_used = s.next_used;
        Ok(q)
    }

    pub fn state(&self) -> QueueState {
        QueueState {
            size: self.size,
            desc: self.desc,
            avail: self.avail,
            used: self.used,
            event_idx: self.event_idx,
            next_avail: self.next_avail,
            next_used: self.next_used,
        }
    }

    /// Makes the queue misbehave as `plan` says; `index` is the queue's
    /// number in its device. See [`crate::virtio::fault`].
    pub fn set_fault(&mut self, plan: Arc<FaultPlan>, index: usize) {
        self.fault = Some((plan, index));
        self.outstanding = vec![false; usize::from(self.size)];
    }

    /// Bounds the bytes one chain may carry; a longer chain is an error.
    pub fn set_max_chain_bytes(&mut self, max: u64) {
        self.max_chain_bytes = max;
    }

    pub fn size(&self) -> u16 {
        self.size
    }

    /// Buffers the driver has made available and the device has not taken.
    pub fn available(&self, mem: &GuestMemory) -> Result<u16, QueueError> {
        let idx = mem.read_u16(self.avail + 2)?;
        fence(Ordering::Acquire);
        let n = idx.wrapping_sub(self.next_avail);
        if n > self.size {
            return Err(QueueError::AvailOverrun);
        }
        Ok(n)
    }

    fn read_desc(
        &self,
        mem: &GuestMemory,
        table: u64,
        index: u16,
    ) -> Result<(u64, u32, u16, u16), QueueError> {
        let mut raw = [0u8; 16];
        mem.read(table + 16 * u64::from(index), &mut raw)?;
        Ok((
            u64::from_le_bytes(raw[0..8].try_into().unwrap()),
            u32::from_le_bytes(raw[8..12].try_into().unwrap()),
            u16::from_le_bytes(raw[12..14].try_into().unwrap()),
            u16::from_le_bytes(raw[14..16].try_into().unwrap()),
        ))
    }

    /// Takes the next available chain, fully validated. `Ok(None)` when the
    /// driver has made nothing new available.
    pub fn pop(&mut self, mem: &GuestMemory) -> Result<Option<DescChain>, QueueError> {
        if self.available(mem)? == 0 {
            return Ok(None);
        }
        let slot = u64::from(self.next_avail % self.size);
        let head = mem.read_u16(self.avail + 4 + 2 * slot)?;
        let mut chain = DescChain {
            head,
            ..Default::default()
        };
        let mut table = self.desc;
        let mut table_len = self.size;
        let mut index = head;
        let mut indirect = false;
        let mut bytes = 0u64;
        // The whole chain, indirect table included, may not hold more
        // descriptors than the queue: that also bounds a cycle.
        let mut budget = u32::from(self.size);
        loop {
            if index >= table_len {
                return Err(QueueError::BadIndex);
            }
            if budget == 0 {
                return Err(QueueError::TooLong);
            }
            budget -= 1;
            let (addr, len, flags, next) = self.read_desc(mem, table, index)?;
            if flags & !(DESC_F_NEXT | DESC_F_WRITE | DESC_F_INDIRECT) != 0 {
                return Err(QueueError::BadFlags);
            }
            if flags & DESC_F_INDIRECT != 0 {
                if indirect || flags & (DESC_F_NEXT | DESC_F_WRITE) != 0 {
                    return Err(QueueError::BadFlags);
                }
                let entries = len / 16;
                if len == 0 || len % 16 != 0 || entries > u32::from(self.size) {
                    return Err(QueueError::BadIndirect);
                }
                mem.check(addr, u64::from(len))?;
                indirect = true;
                table = addr;
                table_len = entries as u16;
                index = 0;
                // The descriptor that points at the table is not a buffer.
                budget += 1;
                continue;
            }
            mem.check(addr, u64::from(len))?;
            bytes += u64::from(len);
            if bytes > self.max_chain_bytes {
                return Err(QueueError::TooLarge);
            }
            let segment = Segment { addr, len };
            if flags & DESC_F_WRITE != 0 {
                chain.writable.push(segment);
            } else {
                if !chain.writable.is_empty() {
                    return Err(QueueError::ReadAfterWrite);
                }
                chain.readable.push(segment);
            }
            if flags & DESC_F_NEXT == 0 {
                break;
            }
            index = next;
        }
        self.next_avail = self.next_avail.wrapping_add(1);
        if let Some(given) = self.outstanding.get_mut(usize::from(head)) {
            *given = true;
            self.last_head = head;
        }
        Ok(Some(chain))
    }

    /// Gives back the chain most recently popped, so the next `pop` returns
    /// it again. For a device that cannot take the request now (rate budget,
    /// full backend) and must retry it later, unchanged.
    pub fn undo_pop(&mut self) {
        self.next_avail = self.next_avail.wrapping_sub(1);
        if let Some(given) = self.outstanding.get_mut(usize::from(self.last_head)) {
            *given = false;
        }
    }

    /// Publishes a completed chain: `len` bytes were written into its
    /// writable buffers.
    pub fn add_used(&mut self, mem: &GuestMemory, head: u16, len: u32) -> Result<(), QueueError> {
        if let Some(given) = self.outstanding.get_mut(usize::from(head)) {
            *given = false;
        }
        let fault = match &self.fault {
            Some((plan, index)) => plan.next_completion(*index),
            None => None,
        };
        match fault {
            None => self.publish(mem, &[(u32::from(head), len)]),
            Some(Fault::UnknownHead) => {
                let other = (0..self.size)
                    .find(|&h| h != head && !self.outstanding[usize::from(h)])
                    .map_or(u32::from(self.size), u32::from);
                self.publish(mem, &[(other, len)])
            }
            Some(Fault::HeadOutOfRange) => self.publish(mem, &[(u32::MAX, len)]),
            Some(Fault::Twice) => {
                let entry = (u32::from(head), len);
                self.publish(mem, &[entry, entry])
            }
            Some(Fault::Extra) => {
                // One entry written, two announced: the second slot holds
                // whatever it held.
                self.publish(mem, &[(u32::from(head), len)])?;
                self.next_used = self.next_used.wrapping_add(1);
                mem.write_u16(self.used + 2, self.next_used)?;
                fence(Ordering::SeqCst);
                Ok(())
            }
            Some(Fault::BadLength) => self.publish(mem, &[(u32::from(head), u32::MAX)]),
            Some(Fault::Scribble) => {
                self.scribble(mem, head)?;
                self.publish(mem, &[(u32::from(head), len)])
            }
            Some(Fault::Drop) => Ok(()),
            // Disk faults are the device's, not the queue's.
            Some(_) => self.publish(mem, &[(u32::from(head), len)]),
        }
    }

    /// Overwrites the descriptors of the chain at `head` with 0xff.
    fn scribble(&self, mem: &GuestMemory, head: u16) -> Result<(), QueueError> {
        let mut index = head;
        let mut chain = Vec::new();
        for _ in 0..self.size {
            if index >= self.size || chain.contains(&index) {
                break;
            }
            chain.push(index);
            let (_, _, flags, next) = self.read_desc(mem, self.desc, index)?;
            if flags & DESC_F_NEXT == 0 {
                break;
            }
            index = next;
        }
        for index in chain {
            mem.write(self.desc + 16 * u64::from(index), &[0xff; 16])?;
        }
        Ok(())
    }

    /// Writes used entries `(id, len)` and announces them.
    fn publish(&mut self, mem: &GuestMemory, entries: &[(u32, u32)]) -> Result<(), QueueError> {
        for &(id, len) in entries {
            let slot = u64::from(self.next_used % self.size);
            let entry = self.used + 4 + 8 * slot;
            mem.write_u32(entry, id)?;
            mem.write_u32(entry + 4, len)?;
            self.next_used = self.next_used.wrapping_add(1);
        }
        // The entries must be visible before the index that announces them.
        fence(Ordering::Release);
        mem.write_u16(self.used + 2, self.next_used)?;
        fence(Ordering::SeqCst);
        Ok(())
    }

    /// Whether the driver wants an interrupt for what was published since
    /// the last call that returned true.
    pub fn needs_interrupt(&mut self, mem: &GuestMemory) -> Result<bool, QueueError> {
        fence(Ordering::SeqCst);
        if !self.event_idx {
            return Ok(mem.read_u16(self.avail)? & AVAIL_F_NO_INTERRUPT == 0);
        }
        let used_event = mem.read_u16(self.avail + 4 + 2 * u64::from(self.size))?;
        let new = self.next_used;
        let Some(old) = self.signalled_used.replace(new) else {
            return Ok(true);
        };
        // vring_need_event(): did used.idx pass used_event since `old`?
        Ok(new.wrapping_sub(used_event).wrapping_sub(1) < new.wrapping_sub(old))
    }

    /// Asks the driver to notify the device about the next buffer it makes
    /// available. Returns true when buffers are already waiting, in which
    /// case the device must look again instead of sleeping.
    pub fn enable_notification(&mut self, mem: &GuestMemory) -> Result<bool, QueueError> {
        if self.event_idx {
            mem.write_u16(self.used + 4 + 8 * u64::from(self.size), self.next_avail)?;
        } else {
            mem.write_u16(self.used, 0)?;
        }
        fence(Ordering::SeqCst);
        Ok(self.available(mem)? != 0)
    }

    /// Tells the driver that notifications are not needed for now. With
    /// `EVENT_IDX` there is nothing to write: the stale `avail_event` already
    /// suppresses them.
    pub fn disable_notification(&mut self, mem: &GuestMemory) -> Result<(), QueueError> {
        if !self.event_idx {
            mem.write_u16(self.used, USED_F_NO_NOTIFY)?;
        }
        Ok(())
    }
}

/// Builds rings in guest memory the way a driver would. Shared by the unit
/// tests of every device and by the fuzzers.
pub mod testing {
    use super::*;

    /// A driver-side view of one queue laid out at fixed addresses.
    pub struct Driver {
        pub mem: GuestMemory,
        pub size: u16,
        pub desc: u64,
        pub avail: u64,
        pub used: u64,
        next_desc: u16,
        avail_idx: u16,
        pub last_used: u16,
    }

    impl Driver {
        /// Lays the three rings out from `base`, which must leave room for
        /// them inside `mem`.
        pub fn new(mem: &GuestMemory, base: u64, size: u16) -> Self {
            let n = u64::from(size);
            let desc = base;
            let avail = desc + 16 * n;
            let used = (avail + 6 + 2 * n + 4095) & !4095;
            Self {
                mem: mem.clone(),
                size,
                desc,
                avail,
                used,
                next_desc: 0,
                avail_idx: 0,
                last_used: 0,
            }
        }

        pub fn queue(&self, event_idx: bool) -> Queue {
            Queue::new(
                &self.mem, self.size, self.desc, self.avail, self.used, event_idx,
            )
            .unwrap()
        }

        pub fn write_desc(&self, index: u16, addr: u64, len: u32, flags: u16, next: u16) {
            let at = self.desc + 16 * u64::from(index);
            self.mem.write_u64(at, addr).unwrap();
            self.mem.write_u32(at + 8, len).unwrap();
            self.mem.write_u16(at + 12, flags).unwrap();
            self.mem.write_u16(at + 14, next).unwrap();
        }

        /// Makes the chain starting at descriptor `head` available.
        pub fn publish(&mut self, head: u16) {
            let slot = u64::from(self.avail_idx % self.size);
            self.mem.write_u16(self.avail + 4 + 2 * slot, head).unwrap();
            self.avail_idx = self.avail_idx.wrapping_add(1);
            self.mem.write_u16(self.avail + 2, self.avail_idx).unwrap();
        }

        /// Adds a chain of `(address, length, writable)` buffers and makes it
        /// available. Returns the head index.
        pub fn add_chain(&mut self, buffers: &[(u64, u32, bool)]) -> u16 {
            let head = self.next_desc;
            for (i, &(addr, len, write)) in buffers.iter().enumerate() {
                let index = self.next_desc;
                self.next_desc = (self.next_desc + 1) % self.size;
                let last = i + 1 == buffers.len();
                let mut flags = if write { DESC_F_WRITE } else { 0 };
                if !last {
                    flags |= DESC_F_NEXT;
                }
                self.write_desc(index, addr, len, flags, self.next_desc);
            }
            self.publish(head);
            head
        }

        pub fn used_idx(&self) -> u16 {
            self.mem.read_u16(self.used + 2).unwrap()
        }

        /// The next used element the driver has not consumed: `(head, len)`.
        pub fn take_used(&mut self) -> Option<(u16, u32)> {
            if self.used_idx() == self.last_used {
                return None;
            }
            let entry = self.used + 4 + 8 * u64::from(self.last_used % self.size);
            self.last_used = self.last_used.wrapping_add(1);
            Some((
                self.mem.read_u32(entry).unwrap() as u16,
                self.mem.read_u32(entry + 4).unwrap(),
            ))
        }

        /// Sets `used_event`: interrupt me when `used.idx` passes this.
        pub fn set_used_event(&self, value: u16) {
            self.mem
                .write_u16(self.avail + 4 + 2 * u64::from(self.size), value)
                .unwrap();
        }

        /// `avail_event` as written by the device.
        pub fn avail_event(&self) -> u16 {
            self.mem
                .read_u16(self.used + 4 + 8 * u64::from(self.size))
                .unwrap()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::Driver;
    use super::*;

    const RING: u64 = 0x1000;
    const DATA: u64 = 0x8000;

    fn setup(size: u16) -> (GuestMemory, Driver) {
        let mem = GuestMemory::for_test(0, 0x20000);
        let driver = Driver::new(&mem, RING, size);
        (mem, driver)
    }

    #[test]
    fn pops_a_chain_in_order_and_publishes_it() {
        let (mem, mut d) = setup(8);
        let mut q = d.queue(false);
        assert!(q.pop(&mem).unwrap().is_none());
        let head = d.add_chain(&[
            (DATA, 16, false),
            (DATA + 16, 512, true),
            (DATA + 600, 1, true),
        ]);
        let chain = q.pop(&mem).unwrap().unwrap();
        assert_eq!(chain.head, head);
        assert_eq!(
            chain.readable,
            [Segment {
                addr: DATA,
                len: 16
            }]
        );
        assert_eq!(chain.writable.len(), 2);
        assert_eq!(chain.writable_len(), 513);
        assert!(q.pop(&mem).unwrap().is_none());
        q.add_used(&mem, chain.head, 513).unwrap();
        assert_eq!(d.take_used(), Some((head, 513)));
        assert_eq!(d.take_used(), None);
    }

    #[test]
    fn undo_pop_returns_the_same_chain() {
        let (mem, mut d) = setup(4);
        let mut q = d.queue(false);
        d.add_chain(&[(DATA, 8, false)]);
        let first = q.pop(&mem).unwrap().unwrap();
        q.undo_pop();
        let again = q.pop(&mem).unwrap().unwrap();
        assert_eq!(first.head, again.head);
        assert_eq!(first.readable, again.readable);
    }

    #[test]
    fn rejects_malformed_chains_without_consuming_them() {
        type Case = (&'static str, Box<dyn Fn(&mut Driver)>, QueueError);
        let cases: Vec<Case> = vec![
            (
                "cycle",
                Box::new(|d| {
                    d.write_desc(0, DATA, 8, DESC_F_NEXT, 1);
                    d.write_desc(1, DATA, 8, DESC_F_NEXT, 0);
                    d.publish(0);
                }),
                QueueError::TooLong,
            ),
            (
                "index past the queue",
                Box::new(|d| {
                    d.write_desc(0, DATA, 8, DESC_F_NEXT, 4);
                    d.publish(0);
                }),
                QueueError::BadIndex,
            ),
            (
                "head past the queue",
                Box::new(|d| d.publish(9)),
                QueueError::BadIndex,
            ),
            (
                "unknown flag",
                Box::new(|d| {
                    d.write_desc(0, DATA, 8, 8, 0);
                    d.publish(0);
                }),
                QueueError::BadFlags,
            ),
            (
                "readable after writable",
                Box::new(|d| {
                    d.write_desc(0, DATA, 8, DESC_F_NEXT | DESC_F_WRITE, 1);
                    d.write_desc(1, DATA, 8, 0, 0);
                    d.publish(0);
                }),
                QueueError::ReadAfterWrite,
            ),
            (
                "buffer outside memory",
                Box::new(|d| {
                    d.write_desc(0, 0x1ffff, 2, 0, 0);
                    d.publish(0);
                }),
                QueueError::Memory(MemError::OutOfRange {
                    addr: 0x1ffff,
                    len: 2,
                }),
            ),
            (
                "buffer that wraps",
                Box::new(|d| {
                    d.write_desc(0, u64::MAX - 1, 16, 0, 0);
                    d.publish(0);
                }),
                QueueError::Memory(MemError::OutOfRange {
                    addr: u64::MAX - 1,
                    len: 16,
                }),
            ),
        ];
        for (name, build, expected) in cases {
            let (mem, mut d) = setup(4);
            let mut q = d.queue(false);
            build(&mut d);
            assert_eq!(q.pop(&mem).unwrap_err(), expected, "{name}");
            // The error is stable: the bad chain was not skipped.
            assert_eq!(q.pop(&mem).unwrap_err(), expected, "{name} again");
            assert_eq!(d.used_idx(), 0, "{name}: nothing was published");
        }
    }

    #[test]
    fn rejects_an_available_ring_overrun() {
        let (mem, d) = setup(4);
        let mut q = d.queue(false);
        mem.write_u16(d.avail + 2, 5).unwrap();
        assert_eq!(q.pop(&mem).unwrap_err(), QueueError::AvailOverrun);
    }

    #[test]
    fn bounds_the_bytes_of_a_chain() {
        let (mem, mut d) = setup(4);
        let mut q = d.queue(false);
        q.set_max_chain_bytes(16);
        d.add_chain(&[(DATA, 16, false)]);
        assert!(q.pop(&mem).unwrap().is_some());
        d.add_chain(&[(DATA, 16, false), (DATA + 16, 1, true)]);
        assert_eq!(q.pop(&mem).unwrap_err(), QueueError::TooLarge);
    }

    #[test]
    fn follows_an_indirect_table() {
        let (mem, mut d) = setup(4);
        let mut q = d.queue(false);
        let table = 0x4000u64;
        for (i, (addr, len, flags, next)) in [
            (DATA, 16u32, DESC_F_NEXT, 1u16),
            (DATA + 16, 32, DESC_F_NEXT | DESC_F_WRITE, 2),
            (DATA + 48, 1, DESC_F_WRITE, 0),
        ]
        .into_iter()
        .enumerate()
        {
            let at = table + 16 * i as u64;
            mem.write_u64(at, addr).unwrap();
            mem.write_u32(at + 8, len).unwrap();
            mem.write_u16(at + 12, flags).unwrap();
            mem.write_u16(at + 14, next).unwrap();
        }
        d.write_desc(2, table, 48, DESC_F_INDIRECT, 0);
        d.publish(2);
        let chain = q.pop(&mem).unwrap().unwrap();
        assert_eq!(chain.head, 2);
        assert_eq!(chain.readable_len(), 16);
        assert_eq!(chain.writable_len(), 33);
    }

    #[test]
    fn rejects_bad_indirect_tables() {
        for (len, flags, expected) in [
            (0u32, DESC_F_INDIRECT, QueueError::BadIndirect),
            (24, DESC_F_INDIRECT, QueueError::BadIndirect),
            (16 * 5, DESC_F_INDIRECT, QueueError::BadIndirect),
            (16, DESC_F_INDIRECT | DESC_F_NEXT, QueueError::BadFlags),
        ] {
            let (mem, mut d) = setup(4);
            let mut q = d.queue(false);
            d.write_desc(0, 0x4000, len, flags, 0);
            d.publish(0);
            assert_eq!(q.pop(&mem).unwrap_err(), expected);
        }
        // A table entry that is itself indirect.
        let (mem, mut d) = setup(4);
        let mut q = d.queue(false);
        mem.write_u64(0x4000, 0x5000).unwrap();
        mem.write_u32(0x4008, 16).unwrap();
        mem.write_u16(0x400c, DESC_F_INDIRECT).unwrap();
        d.write_desc(0, 0x4000, 16, DESC_F_INDIRECT, 0);
        d.publish(0);
        assert_eq!(q.pop(&mem).unwrap_err(), QueueError::BadFlags);
    }

    #[test]
    fn rings_must_be_inside_memory() {
        let mem = GuestMemory::for_test(0, 0x2000);
        assert!(Queue::new(&mem, 4, 0x1000, 0x1100, 0x1200, false).is_ok());
        assert!(Queue::new(&mem, 4, 0x1fff, 0x1100, 0x1200, false).is_err());
        assert!(Queue::new(&mem, 4, 0x1000, 0x1ffe, 0x1200, false).is_err());
        assert!(Queue::new(&mem, 4, 0x1000, 0x1100, u64::MAX - 4, false).is_err());
        assert!(Queue::new(&mem, 3, 0x1000, 0x1100, 0x1200, false).is_err());
        assert!(Queue::new(&mem, 0, 0x1000, 0x1100, 0x1200, false).is_err());
        assert!(Queue::new(&mem, 512, 0, 0, 0, false).is_err());
    }

    #[test]
    fn interrupt_flag_without_event_idx() {
        let (mem, mut d) = setup(4);
        let mut q = d.queue(false);
        d.add_chain(&[(DATA, 8, false)]);
        let c = q.pop(&mem).unwrap().unwrap();
        q.add_used(&mem, c.head, 0).unwrap();
        assert!(q.needs_interrupt(&mem).unwrap());
        mem.write_u16(d.avail, 1).unwrap();
        assert!(!q.needs_interrupt(&mem).unwrap());
    }

    #[test]
    fn event_idx_interrupts_only_when_used_event_is_passed() {
        let (mem, mut d) = setup(8);
        let mut q = d.queue(true);
        let complete = |q: &mut Queue, d: &mut Driver| {
            d.add_chain(&[(DATA, 8, false)]);
            let c = q.pop(&mem).unwrap().unwrap();
            q.add_used(&mem, c.head, 0).unwrap();
        };
        // First completion always interrupts: the device knows nothing yet.
        complete(&mut q, &mut d);
        assert!(q.needs_interrupt(&mem).unwrap());
        // The driver asks to be told when used.idx passes 3 (i.e. reaches 4).
        d.set_used_event(3);
        complete(&mut q, &mut d); // used.idx = 2
        assert!(!q.needs_interrupt(&mem).unwrap());
        complete(&mut q, &mut d); // 3
        assert!(!q.needs_interrupt(&mem).unwrap());
        complete(&mut q, &mut d); // 4
        assert!(q.needs_interrupt(&mem).unwrap());
        complete(&mut q, &mut d); // 5
        assert!(!q.needs_interrupt(&mem).unwrap());
        // Several completions batched across the event still interrupt once.
        d.set_used_event(6);
        complete(&mut q, &mut d); // 6
        complete(&mut q, &mut d); // 7
        complete(&mut q, &mut d); // 8
        assert!(q.needs_interrupt(&mem).unwrap());
    }

    #[test]
    fn enable_notification_reports_buffers_that_raced_in() {
        let (mem, mut d) = setup(4);
        let mut q = d.queue(true);
        assert!(!q.enable_notification(&mem).unwrap());
        assert_eq!(d.avail_event(), 0);
        d.add_chain(&[(DATA, 8, false)]);
        assert!(q.enable_notification(&mem).unwrap());
        q.pop(&mem).unwrap().unwrap();
        assert!(!q.enable_notification(&mem).unwrap());
        assert_eq!(d.avail_event(), 1);

        let mut plain = d.queue(false);
        plain.disable_notification(&mem).unwrap();
        assert_eq!(mem.read_u16(d.used).unwrap(), 1);
        plain.enable_notification(&mem).unwrap();
        assert_eq!(mem.read_u16(d.used).unwrap(), 0);
    }

    #[test]
    fn restore_resumes_where_the_snapshot_left() {
        let (mem, mut d) = setup(4);
        let mut q = d.queue(true);
        d.add_chain(&[(DATA, 8, false)]);
        d.add_chain(&[(DATA, 8, false)]);
        let c = q.pop(&mem).unwrap().unwrap();
        q.add_used(&mem, c.head, 0).unwrap();
        let mut r = Queue::restore(&mem, q.state()).unwrap();
        assert_eq!(r.available(&mem).unwrap(), 1);
        let c = r.pop(&mem).unwrap().unwrap();
        r.add_used(&mem, c.head, 0).unwrap();
        assert_eq!(d.used_idx(), 2);
    }

    /// A queue with `rule` (e.g. "twice@1") and two requests popped.
    fn faulty(rule: &str) -> (GuestMemory, Driver, Queue, u16, u16) {
        let (mem, mut d) = setup(8);
        let mut q = d.queue(false);
        let (_, plan) = FaultPlan::parse(&format!("x:{rule}")).unwrap();
        q.set_fault(Arc::new(plan), 0);
        let a = d.add_chain(&[(DATA, 8, false), (DATA + 8, 8, true)]);
        let b = d.add_chain(&[(DATA + 16, 8, false)]);
        assert_eq!(q.pop(&mem).unwrap().unwrap().head, a);
        assert_eq!(q.pop(&mem).unwrap().unwrap().head, b);
        (mem, d, q, a, b)
    }

    #[test]
    fn injected_faults_break_the_rules_as_named() {
        // A head never given: neither a nor b.
        let (mem, mut d, mut q, a, b) = faulty("head@1");
        q.add_used(&mem, a, 4).unwrap();
        let (h, _) = d.take_used().unwrap();
        assert!(h != a && h != b && h < 8);

        let (mem, _d, mut q, a, _) = faulty("head-range@1");
        q.add_used(&mem, a, 4).unwrap();
        assert_eq!(mem.read_u32(_d.used + 4).unwrap(), u32::MAX);

        let (mem, mut d, mut q, a, _) = faulty("twice@1");
        q.add_used(&mem, a, 4).unwrap();
        assert_eq!(d.take_used(), Some((a, 4)));
        assert_eq!(d.take_used(), Some((a, 4)));
        assert_eq!(d.take_used(), None);

        let (mem, d, mut q, a, _) = faulty("extra@1");
        q.add_used(&mem, a, 4).unwrap();
        assert_eq!(d.used_idx(), 2);

        let (mem, mut d, mut q, a, _) = faulty("len@1");
        q.add_used(&mem, a, 4).unwrap();
        assert_eq!(d.take_used(), Some((a, u32::MAX)));

        let (mem, mut d, mut q, a, b) = faulty("drop@1");
        q.add_used(&mem, a, 4).unwrap();
        assert_eq!(d.used_idx(), 0);
        // Only the first completion: the next is published.
        q.add_used(&mem, b, 0).unwrap();
        assert_eq!(d.take_used(), Some((b, 0)));

        // The two descriptors of a, and only those.
        let (mem, d, mut q, a, b) = faulty("scribble@1");
        q.add_used(&mem, a, 4).unwrap();
        for i in 0..2u64 {
            assert_eq!(
                mem.read_u32(d.desc + 16 * (u64::from(a) + i)).unwrap(),
                u32::MAX
            );
        }
        assert_ne!(mem.read_u32(d.desc + 16 * u64::from(b)).unwrap(), u32::MAX);
    }

    #[test]
    fn a_queue_without_faults_counts_nothing() {
        let (mem, mut d) = setup(4);
        let mut q = d.queue(false);
        let a = d.add_chain(&[(DATA, 8, false)]);
        q.pop(&mem).unwrap();
        q.add_used(&mem, a, 0).unwrap();
        assert_eq!(d.take_used(), Some((a, 0)));
        assert!(q.outstanding.is_empty());
    }
}
