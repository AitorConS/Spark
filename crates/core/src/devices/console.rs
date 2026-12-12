// SPDX-License-Identifier: Apache-2.0
//! The guest console's output buffer.
//!
//! A vCPU appends to this ring and never writes to the host itself: a
//! standard output nobody reads would block the vCPU, and with it the guest.
//! The VMM's I/O thread drains the ring without blocking. When the ring is
//! full, newer bytes are dropped and counted.
//!
//! When the machine ends the ring is closed: it takes nothing more, and what
//! the guest wrote before the end still reaches the reader. The guest's last
//! words (on x86_64, `jk: exit N` right before the `EXIT` that ends the VM)
//! are what a host most needs to see.

use std::collections::VecDeque;
use std::io::Write;
use std::sync::{Condvar, Mutex};
use std::time::Duration;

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

    /// The machine has ended: the ring takes no more output. What is
    /// already buffered stays for the reader, which ends once it has taken
    /// it ([`ConsoleRing::drain`]).
    pub fn close(&self) {
        self.inner.lock().unwrap().closed = true;
        self.ready.notify_all();
    }

    /// Whether the ring is closed and everything in it was taken.
    pub fn finished(&self) -> bool {
        let inner = self.inner.lock().unwrap();
        inner.closed && inner.bytes.is_empty()
    }

    /// The reader: writes the output to `out` as it arrives, until the ring
    /// is closed and empty. A guest that stays quiet, however long, does not
    /// end it; a failing `out` only loses the output.
    pub fn drain(&self, out: &mut dyn Write) {
        let mut buf = Vec::new();
        loop {
            buf.clear();
            if self.take(&mut buf, 64 * 1024) == 0 {
                if self.finished() {
                    break;
                }
                self.wait(Duration::from_secs(3600));
                continue;
            }
            let _ = out.write_all(&buf).and_then(|()| out.flush());
        }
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
    fn a_closed_ring_keeps_what_it_had_and_takes_no_more() {
        let ring = ConsoleRing::new();
        ring.put(b"abc");
        ring.close();
        ring.put(b"def");
        assert!(!ring.finished());
        assert!(ring.wait(Duration::from_millis(1)));
        let mut out = Vec::new();
        assert_eq!(ring.take(&mut out, 64), 3);
        assert_eq!(out, b"abc");
        assert!(ring.finished());
        assert!(!ring.wait(Duration::from_millis(1)));
    }

    /// The guest's last line and the end of the machine come together: on
    /// x86_64 the guest prints `jk: exit 0` and then sends `EXIT`, which
    /// ends the VM before the reader has taken the line. It still arrives
    /// whole.
    #[test]
    fn the_last_line_before_the_end_reaches_the_reader() {
        let ring = ConsoleRing::new();
        ring.put(b"net: ok\njk: exi");
        let mut out = Vec::new();
        ring.take(&mut out, 64);
        ring.put(b"t 0\n");
        ring.close();
        ring.drain(&mut out);
        assert_eq!(out, b"net: ok\njk: exit 0\n");
    }

    #[test]
    fn the_reader_ends_when_the_ring_closes() {
        let ring = std::sync::Arc::new(ConsoleRing::new());
        let reader = {
            let ring = ring.clone();
            std::thread::spawn(move || {
                let mut out = Vec::new();
                ring.drain(&mut out);
                out
            })
        };
        ring.put(b"one\n");
        ring.put(b"two\n");
        ring.close();
        assert_eq!(reader.join().unwrap(), b"one\ntwo\n");
    }
}
