// SPDX-License-Identifier: Apache-2.0
//! The guest console's output buffer.
//!
//! A vCPU appends to this ring and never writes to the host itself: a
//! standard output nobody reads would block the vCPU, and with it the guest.
//! The VMM's I/O thread drains the ring without blocking. When the ring is
//! full, newer bytes are dropped and counted.

use std::collections::VecDeque;
use std::sync::{Condvar, Mutex};

pub const CONSOLE_RING: usize = 256 * 1024;

#[derive(Default)]
struct Inner {
    bytes: VecDeque<u8>,
    dropped: u64,
    closed: bool,
}

#[derive(Default)]
pub struct ConsoleRing {
    inner: Mutex<Inner>,
    ready: Condvar,
}

impl ConsoleRing {
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends guest output. Never blocks.
    pub fn put(&self, data: &[u8]) {
        let mut inner = self.inner.lock().unwrap();
        if inner.closed {
            return;
        }
        let room = CONSOLE_RING - inner.bytes.len();
        let take = room.min(data.len());
        inner.bytes.extend(&data[..take]);
        inner.dropped += (data.len() - take) as u64;
        if take != 0 {
            self.ready.notify_one();
        }
    }

    /// Moves up to `max` buffered bytes into `out`. Returns how many.
    pub fn take(&self, out: &mut Vec<u8>, max: usize) -> usize {
        let mut inner = self.inner.lock().unwrap();
        let n = max.min(inner.bytes.len());
        out.extend(inner.bytes.drain(..n));
        n
    }

    /// Waits until output is buffered, the ring is closed, or `timeout`
    /// passes. Returns true when there is output to take.
    pub fn wait(&self, timeout: std::time::Duration) -> bool {
        let inner = self.inner.lock().unwrap();
        let (inner, _) = self
            .ready
            .wait_timeout_while(inner, timeout, |i| i.bytes.is_empty() && !i.closed)
            .unwrap();
        !inner.bytes.is_empty()
    }

    /// Bytes dropped since the last call.
    pub fn take_dropped(&self) -> u64 {
        std::mem::take(&mut self.inner.lock().unwrap().dropped)
    }

    pub fn pending(&self) -> usize {
        self.inner.lock().unwrap().bytes.len()
    }

    /// The reader is gone: discard what is buffered and everything after.
    pub fn close(&self) {
        let mut inner = self.inner.lock().unwrap();
        inner.closed = true;
        inner.bytes.clear();
        self.ready.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drops_and_counts_what_does_not_fit() {
        let ring = ConsoleRing::new();
        ring.put(&vec![b'a'; CONSOLE_RING - 2]);
        ring.put(b"xyz!");
        assert_eq!(ring.pending(), CONSOLE_RING);
        assert_eq!(ring.take_dropped(), 2);
        assert_eq!(ring.take_dropped(), 0);
        let mut out = Vec::new();
        assert_eq!(ring.take(&mut out, CONSOLE_RING + 5), CONSOLE_RING);
        assert_eq!(&out[CONSOLE_RING - 2..], b"xy");
    }

    #[test]
    fn a_closed_ring_discards() {
        let ring = ConsoleRing::new();
        ring.put(b"abc");
        ring.close();
        ring.put(b"def");
        assert_eq!(ring.pending(), 0);
        assert!(!ring.wait(std::time::Duration::from_millis(1)));
    }
}
