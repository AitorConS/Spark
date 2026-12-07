// SPDX-License-Identifier: Apache-2.0
//! virtio-balloon: how a guest gives memory back to the host.
//!
//! Two mechanisms, both the guest's initiative or consent:
//!
//! - Free page reporting: the guest posts buffers that *are* its free
//!   memory; the host drops their backing and returns them. Nothing is
//!   taken from the guest: it reuses a reported page whenever it likes.
//! - The classic balloon: the host sets a target; the guest pins that many
//!   pages and names them in the inflate queue. Spark only inflates on an
//!   explicit request (`set_target`), and offers `DEFLATE_ON_OOM` so that a
//!   guest short of memory takes pages back by itself.
//!
//! The statistics queue lets the host see the guest's own view of its
//! memory. The device holds one buffer of the guest and returns it to ask
//! for fresh numbers.
//!
//! What "dropping the backing" means is the host's business, behind
//! [`ReclaimBackend`]. Guest addresses are checked against guest memory
//! before the backend sees them.

use super::queue::{Queue, QueueError};
use super::{Activation, SavedDevice, VIRTIO_ID_BALLOON, VirtioDevice, VirtioInterrupt};
use crate::bus::put_le;
use crate::mem::GuestMemory;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

pub const F_MUST_TELL_HOST: u64 = 1 << 0;
pub const F_STATS_VQ: u64 = 1 << 1;
pub const F_DEFLATE_ON_OOM: u64 = 1 << 2;
pub const F_PAGE_REPORTING: u64 = 1 << 5;

const INFLATE: usize = 0;
const DEFLATE: usize = 1;
const STATS: usize = 2;
/// The reporting queue follows the queues of the features the device
/// offers. Spark does not offer free page hinting, so it is the fourth.
const REPORTING: usize = 3;
const QUEUE_SIZES: [u16; 4] = [128, 128, 16, 64];

/// The unit of the balloon protocol, whatever the guest's page size.
pub const PAGE: u64 = 4096;
/// Bytes one inflate or deflate chain may carry: 4 MiB of page numbers.
const MAX_PFN_BYTES: u64 = 16 * 1024;
/// Bytes of statistics read from one buffer.
const MAX_STATS_BYTES: u64 = 4096;
/// Memory one reporting chain may describe.
const MAX_REPORT_BYTES: u64 = 1 << 30;

/// Gives the host back the memory behind a range of guest addresses.
pub trait ReclaimBackend: Send + Sync {
    /// The range lies inside guest memory. Its contents become undefined;
    /// the guest may touch it again at any time and must then find usable
    /// memory there.
    fn discard(&self, mem: &GuestMemory, addr: u64, len: u64) -> io::Result<()>;
}

/// Counters of the device.
#[derive(Debug, Default)]
pub struct BalloonStats {
    /// Bytes the guest handed over through the inflate queue.
    pub inflated_bytes: AtomicU64,
    /// Bytes the guest took back through the deflate queue.
    pub deflated_bytes: AtomicU64,
    /// Bytes of free memory the guest reported.
    pub reported_bytes: AtomicU64,
    /// Bytes the host could not release.
    pub failed_bytes: AtomicU64,
    /// Page numbers outside guest memory, ignored.
    pub invalid_pages: AtomicU64,
}

struct Run {
    mem: GuestMemory,
    queues: Vec<Option<Queue>>,
    interrupt: Arc<dyn VirtioInterrupt>,
    /// Head of the statistics buffer the device is holding.
    stats_held: Option<u16>,
}

struct State {
    run: Option<Run>,
    /// Pages the host wants in the balloon.
    target: u32,
    /// Pages the guest says are in it.
    actual: u32,
    /// The guest's last statistics: tag and value.
    guest: Vec<(u16, u64)>,
}

pub struct Balloon {
    backend: Arc<dyn ReclaimBackend>,
    stats: BalloonStats,
    state: Mutex<State>,
}

impl Balloon {
    pub fn new(backend: Arc<dyn ReclaimBackend>) -> Self {
        Self {
            backend,
            stats: BalloonStats::default(),
            state: Mutex::new(State {
                run: None,
                target: 0,
                actual: 0,
                guest: Vec::new(),
            }),
        }
    }

    pub fn stats(&self) -> &BalloonStats {
        &self.stats
    }

    /// Target and actual size of the balloon, in bytes.
    pub fn size(&self) -> (u64, u64) {
        let state = self.state.lock().unwrap();
        (
            u64::from(state.target) * PAGE,
            u64::from(state.actual) * PAGE,
        )
    }

    /// The statistics the guest last sent, as (tag, value) pairs of the
    /// virtio specification.
    pub fn guest_stats(&self) -> Vec<(u16, u64)> {
        self.state.lock().unwrap().guest.clone()
    }

    /// Asks the guest to keep `bytes` of its memory in the balloon.
    pub fn set_target(&self, bytes: u64) {
        let mut state = self.state.lock().unwrap();
        state.target = u32::try_from(bytes / PAGE).unwrap_or(u32::MAX);
        if let Some(run) = &state.run {
            run.interrupt.signal_config();
        }
    }

    /// Asks the guest for fresh statistics. Returns false when the guest
    /// has no buffer posted (no driver, or a request already under way).
    pub fn request_stats(&self) -> bool {
        let mut state = self.state.lock().unwrap();
        let Some(run) = state.run.as_mut() else {
            return false;
        };
        // A restored device has not looked at the queue yet.
        match Self::take_stats(run) {
            Ok(Some(stats)) if !stats.is_empty() => {
                state.guest = stats;
            }
            Ok(_) => {}
            Err(e) => {
                Self::fail(&mut state, &e);
                return false;
            }
        }
        let Some(run) = state.run.as_mut() else {
            return false;
        };
        let Some(head) = run.stats_held.take() else {
            return false;
        };
        let Some(queue) = run.queues[STATS].as_mut() else {
            return false;
        };
        let result = queue
            .add_used(&run.mem, head, 0)
            .and_then(|()| queue.needs_interrupt(&run.mem));
        match result {
            Ok(true) => run.interrupt.signal_queue(STATS),
            Ok(false) => {}
            Err(e) => Self::fail(&mut state, &e),
        }
        true
    }

    fn fail(state: &mut State, error: &QueueError) {
        if let Some(run) = state.run.take() {
            run.interrupt.needs_reset(&error.to_string());
        }
    }

    fn discard(&self, mem: &GuestMemory, addr: u64, len: u64) -> bool {
        if mem.check(addr, len).is_err() {
            self.stats
                .invalid_pages
                .fetch_add(len / PAGE, Ordering::Relaxed);
            return false;
        }
        if self.backend.discard(mem, addr, len).is_err() {
            self.stats.failed_bytes.fetch_add(len, Ordering::Relaxed);
            return false;
        }
        true
    }

    /// Serves the inflate or the deflate queue: arrays of 32-bit page
    /// numbers.
    fn pages(&self, run: &mut Run, index: usize) -> Result<(), QueueError> {
        let Some(queue) = run.queues[index].as_mut() else {
            return Ok(());
        };
        let mut served = false;
        loop {
            while let Some(chain) = queue.pop(&run.mem)? {
                let mut numbers = Vec::new();
                for segment in &chain.readable {
                    let mut bytes = vec![0u8; segment.len as usize];
                    run.mem.read(segment.addr, &mut bytes)?;
                    numbers.extend(
                        bytes
                            .as_chunks::<4>()
                            .0
                            .iter()
                            .map(|c| u32::from_le_bytes(*c)),
                    );
                }
                if index == INFLATE {
                    // Runs of consecutive pages are released in one call.
                    let mut i = 0;
                    while i < numbers.len() {
                        let mut end = i + 1;
                        while end < numbers.len()
                            && u64::from(numbers[end]) == u64::from(numbers[end - 1]) + 1
                        {
                            end += 1;
                        }
                        let len = (end - i) as u64 * PAGE;
                        if self.discard(&run.mem, u64::from(numbers[i]) * PAGE, len) {
                            self.stats.inflated_bytes.fetch_add(len, Ordering::Relaxed);
                        }
                        i = end;
                    }
                } else {
                    // A deflated page needs nothing from the host: the guest
                    // touching it brings its memory back.
                    self.stats
                        .deflated_bytes
                        .fetch_add(numbers.len() as u64 * PAGE, Ordering::Relaxed);
                }
                queue.add_used(&run.mem, chain.head, 0)?;
                served = true;
            }
            // Drained: ask for the next notification (with `EVENT_IDX`
            // a stale `avail_event` would suppress it), and look again
            // for a buffer that raced in.
            if !queue.enable_notification(&run.mem)? {
                break;
            }
        }
        if served && queue.needs_interrupt(&run.mem)? {
            run.interrupt.signal_queue(index);
        }
        Ok(())
    }

    /// Serves the reporting queue: each device-writable buffer is free
    /// memory.
    fn reports(&self, run: &mut Run) -> Result<(), QueueError> {
        let Some(queue) = run.queues[REPORTING].as_mut() else {
            return Ok(());
        };
        let mut served = false;
        loop {
            while let Some(chain) = queue.pop(&run.mem)? {
                for segment in &chain.writable {
                    let len = u64::from(segment.len);
                    if self.discard(&run.mem, segment.addr, len) {
                        self.stats.reported_bytes.fetch_add(len, Ordering::Relaxed);
                    }
                }
                // Nothing was written into the buffers.
                queue.add_used(&run.mem, chain.head, 0)?;
                served = true;
            }
            // Drained: ask for the next notification (with `EVENT_IDX`
            // a stale `avail_event` would suppress it), and look again
            // for a buffer that raced in.
            if !queue.enable_notification(&run.mem)? {
                break;
            }
        }
        if served && queue.needs_interrupt(&run.mem)? {
            run.interrupt.signal_queue(REPORTING);
        }
        Ok(())
    }

    /// Takes the guest's statistics buffer and keeps it until the next
    /// request. Returns the statistics read from it.
    fn take_stats(run: &mut Run) -> Result<Option<Vec<(u16, u64)>>, QueueError> {
        if run.stats_held.is_some() {
            return Ok(None);
        }
        let Some(queue) = run.queues[STATS].as_mut() else {
            return Ok(None);
        };
        let Some(chain) = queue.pop(&run.mem)? else {
            return Ok(None);
        };
        let mut bytes = Vec::new();
        for segment in &chain.readable {
            let mut part = vec![0u8; segment.len as usize];
            run.mem.read(segment.addr, &mut part)?;
            bytes.extend_from_slice(&part);
        }
        run.stats_held = Some(chain.head);
        // Entries are a 16-bit tag and a 64-bit value, packed. The first
        // buffer a driver posts may be a placeholder shorter than one.
        Ok(Some(
            bytes
                .as_chunks::<10>()
                .0
                .iter()
                .map(|e| {
                    (
                        u16::from_le_bytes([e[0], e[1]]),
                        u64::from_le_bytes(e[2..10].try_into().unwrap()),
                    )
                })
                .collect(),
        ))
    }
}

impl VirtioDevice for Balloon {
    fn device_type(&self) -> u32 {
        VIRTIO_ID_BALLOON
    }

    fn queue_sizes(&self) -> &[u16] {
        &QUEUE_SIZES
    }

    fn features(&self) -> u64 {
        F_MUST_TELL_HOST | F_STATS_VQ | F_DEFLATE_ON_OOM | F_PAGE_REPORTING
    }

    fn read_config(&self, offset: u64, data: &mut [u8]) {
        let state = self.state.lock().unwrap();
        let mut config = [0u8; 8];
        config[..4].copy_from_slice(&state.target.to_le_bytes());
        config[4..].copy_from_slice(&state.actual.to_le_bytes());
        for (i, byte) in data.iter_mut().enumerate() {
            *byte = config.get(offset as usize + i).copied().unwrap_or(0);
        }
    }

    fn write_config(&self, offset: u64, data: &[u8]) {
        // Only `actual` is the driver's to write.
        let mut state = self.state.lock().unwrap();
        let mut actual = state.actual.to_le_bytes();
        for (i, &byte) in data.iter().enumerate() {
            if let Some(slot) = (offset as usize + i)
                .checked_sub(4)
                .and_then(|at| actual.get_mut(at))
            {
                *slot = byte;
            }
        }
        state.actual = u32::from_le_bytes(actual);
    }

    fn activate(&self, mut activation: Activation) -> Result<(), String> {
        if activation.queues.len() != QUEUE_SIZES.len() {
            return Err("the balloon has four queues".into());
        }
        if activation.queues[INFLATE].is_none() || activation.queues[DEFLATE].is_none() {
            return Err("the inflate and deflate queues are not enabled".into());
        }
        let limits = [
            MAX_PFN_BYTES,
            MAX_PFN_BYTES,
            MAX_STATS_BYTES,
            MAX_REPORT_BYTES,
        ];
        for (queue, limit) in activation.queues.iter_mut().zip(limits) {
            if let Some(queue) = queue {
                queue.set_max_chain_bytes(limit);
            }
        }
        // Queues of features the driver did not accept stay unused.
        if activation.features & F_STATS_VQ == 0 {
            activation.queues[STATS] = None;
        }
        if activation.features & F_PAGE_REPORTING == 0 {
            activation.queues[REPORTING] = None;
        }
        let mut state = self.state.lock().unwrap();
        state.actual = 0;
        state.run = Some(Run {
            mem: activation.mem,
            queues: activation.queues,
            interrupt: activation.interrupt,
            stats_held: None,
        });
        Ok(())
    }

    fn notify(&self, queue: usize) {
        let mut state = self.state.lock().unwrap();
        let Some(run) = state.run.as_mut() else {
            return;
        };
        let mut fresh = None;
        let result = match queue {
            INFLATE | DEFLATE => self.pages(run, queue),
            STATS => Self::take_stats(run).map(|stats| fresh = stats),
            REPORTING => self.reports(run),
            _ => Ok(()),
        };
        if let Some(stats) = fresh {
            // The placeholder a driver starts with carries no statistics.
            if !stats.is_empty() {
                state.guest = stats;
            }
        }
        if let Err(e) = result {
            Self::fail(&mut state, &e);
        }
    }

    fn reset(&self) {
        let mut state = self.state.lock().unwrap();
        state.run = None;
        state.actual = 0;
        state.guest.clear();
    }

    fn save(&self) -> Result<SavedDevice, String> {
        let mut state = self.state.lock().unwrap();
        let (target, actual) = (state.target, state.actual);
        let queues = match state.run.as_mut() {
            Some(run) => {
                // The held statistics buffer is the last thing popped from
                // its queue: putting it back leaves nothing to remember,
                // and `thaw` takes it again.
                if run.stats_held.take().is_some()
                    && let Some(queue) = run.queues[STATS].as_mut()
                {
                    queue.undo_pop();
                }
                run.queues
                    .iter()
                    .map(|q| q.as_ref().map(Queue::state))
                    .collect()
            }
            None => vec![None; QUEUE_SIZES.len()],
        };
        let mut extra = vec![0u8; 8];
        put_le(&mut extra[..4], u64::from(target));
        put_le(&mut extra[4..], u64::from(actual));
        Ok(SavedDevice { queues, extra })
    }

    fn thaw(&self) {
        for queue in [STATS, INFLATE, DEFLATE, REPORTING] {
            self.notify(queue);
        }
    }

    fn restore(&self, activation: Option<Activation>, extra: &[u8]) -> Result<(), String> {
        let saved: [u8; 8] = extra
            .try_into()
            .map_err(|_| "saved balloon state has the wrong size")?;
        if let Some(activation) = activation {
            self.activate(activation)?;
        }
        let mut state = self.state.lock().unwrap();
        state.target = u32::from_le_bytes(saved[..4].try_into().unwrap());
        state.actual = u32::from_le_bytes(saved[4..].try_into().unwrap());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::virtio::pci::testing::Harness;

    const BASE: u64 = 0x4000_0000;
    const RINGS: u64 = BASE + 0x1_0000;
    const DATA: u64 = BASE + 0x8_0000;

    #[derive(Default)]
    struct Recorder {
        ranges: Mutex<Vec<(u64, u64)>>,
        fail: Mutex<bool>,
    }

    impl ReclaimBackend for Recorder {
        fn discard(&self, _mem: &GuestMemory, addr: u64, len: u64) -> io::Result<()> {
            if *self.fail.lock().unwrap() {
                return Err(io::ErrorKind::Other.into());
            }
            self.ranges.lock().unwrap().push((addr, len));
            Ok(())
        }
    }

    fn setup() -> (GuestMemory, Arc<Recorder>, Arc<Balloon>, Harness) {
        let mem = GuestMemory::for_test(BASE, 16 << 20);
        let recorder = Arc::new(Recorder::default());
        let balloon = Arc::new(Balloon::new(recorder.clone()));
        let harness = Harness::new(balloon.clone(), mem.clone(), false);
        (mem, recorder, balloon, harness)
    }

    const ALL: u64 = crate::virtio::VIRTIO_F_VERSION_1
        | F_MUST_TELL_HOST
        | F_STATS_VQ
        | F_DEFLATE_ON_OOM
        | F_PAGE_REPORTING;

    #[test]
    fn inflate_releases_runs_of_pages_and_ignores_pages_outside_memory() {
        let (mem, recorder, balloon, harness) = setup();
        let mut queues = harness.start(ALL, RINGS, true);
        let first = (BASE >> 12) as u32 + 0x100;
        // Three consecutive pages, one apart, and one that is not memory.
        let pages = [first, first + 1, first + 2, first + 10, 5];
        for (i, page) in pages.iter().enumerate() {
            mem.write_u32(DATA + i as u64 * 4, *page).unwrap();
        }
        queues[INFLATE].add_chain(&[(DATA, pages.len() as u32 * 4, false)]);
        harness.notify(INFLATE);
        assert!(queues[INFLATE].take_used().is_some());
        assert_eq!(
            *recorder.ranges.lock().unwrap(),
            vec![
                (u64::from(first) * PAGE, 3 * PAGE),
                (u64::from(first + 10) * PAGE, PAGE)
            ]
        );
        let stats = balloon.stats();
        assert_eq!(stats.inflated_bytes.load(Ordering::Relaxed), 4 * PAGE);
        assert_eq!(stats.invalid_pages.load(Ordering::Relaxed), 1);
        assert_eq!(harness.status() & crate::virtio::STATUS_NEEDS_RESET, 0);

        // Deflating asks nothing of the host.
        queues[DEFLATE].add_chain(&[(DATA, 8, false)]);
        harness.notify(DEFLATE);
        assert!(queues[DEFLATE].take_used().is_some());
        assert_eq!(stats.deflated_bytes.load(Ordering::Relaxed), 2 * PAGE);
        assert_eq!(recorder.ranges.lock().unwrap().len(), 2);
    }

    #[test]
    fn reported_buffers_are_released_whole() {
        let (_mem, recorder, balloon, harness) = setup();
        let mut queues = harness.start(ALL, RINGS, true);
        let (a, b) = (BASE + (4 << 20), BASE + (8 << 20));
        queues[REPORTING].add_chain(&[(a, 2 << 20, true), (b, 2 << 20, true)]);
        harness.notify(REPORTING);
        assert_eq!(queues[REPORTING].take_used().map(|u| u.1), Some(0));
        assert_eq!(
            *recorder.ranges.lock().unwrap(),
            vec![(a, 2 << 20), (b, 2 << 20)]
        );
        assert_eq!(
            balloon.stats().reported_bytes.load(Ordering::Relaxed),
            4 << 20
        );

        // A host that cannot release is counted; the guest still gets its
        // buffers back.
        *recorder.fail.lock().unwrap() = true;
        queues[REPORTING].add_chain(&[(a, 2 << 20, true)]);
        harness.notify(REPORTING);
        assert!(queues[REPORTING].take_used().is_some());
        assert_eq!(
            balloon.stats().failed_bytes.load(Ordering::Relaxed),
            2 << 20
        );
    }

    #[test]
    fn statistics_are_read_and_the_buffer_is_held_until_asked_for() {
        let (mem, _recorder, balloon, harness) = setup();
        let mut queues = harness.start(ALL, RINGS, true);
        // The driver starts with a placeholder.
        queues[STATS].add_chain(&[(DATA, 8, false)]);
        harness.notify(STATS);
        assert!(queues[STATS].take_used().is_none());
        assert!(balloon.guest_stats().is_empty());

        // Asking returns the buffer; the driver answers with numbers.
        assert!(balloon.request_stats());
        assert!(queues[STATS].take_used().is_some());
        assert!(!balloon.request_stats());
        let mut entry = Vec::new();
        for (tag, value) in [(4u16, 123u64 << 20), (5, 256 << 20)] {
            entry.extend_from_slice(&tag.to_le_bytes());
            entry.extend_from_slice(&value.to_le_bytes());
        }
        mem.write(DATA, &entry).unwrap();
        queues[STATS].add_chain(&[(DATA, entry.len() as u32, false)]);
        harness.notify(STATS);
        assert_eq!(balloon.guest_stats(), vec![(4, 123 << 20), (5, 256 << 20)]);
    }

    #[test]
    fn the_target_reaches_the_driver_and_actual_comes_back() {
        let (_mem, _recorder, balloon, harness) = setup();
        let _queues = harness.start(ALL, RINGS, true);
        harness.take_msis();
        balloon.set_target(64 << 20);
        // A configuration change interrupt.
        assert!(!harness.take_msis().is_empty());
        let config = 0x2000;
        assert_eq!(harness.read(config, 4), (64 << 20) / PAGE);
        harness.write(config + 4, 4, 1000);
        assert_eq!(balloon.size(), (64 << 20, 1000 * PAGE));
        // The target is not the driver's to change.
        harness.write(config, 4, 7);
        assert_eq!(harness.read(config, 4), (64 << 20) / PAGE);
    }

    #[test]
    fn a_malformed_chain_breaks_the_device_not_the_host() {
        let (_mem, recorder, _balloon, harness) = setup();
        let mut queues = harness.start(ALL, RINGS, true);
        // More page numbers than one chain may carry.
        queues[INFLATE].add_chain(&[(DATA, MAX_PFN_BYTES as u32 + 4, false)]);
        harness.notify(INFLATE);
        assert_ne!(harness.status() & crate::virtio::STATUS_NEEDS_RESET, 0);
        assert!(recorder.ranges.lock().unwrap().is_empty());
    }

    #[test]
    fn a_capture_puts_the_held_statistics_buffer_back() {
        let (_mem, _recorder, balloon, harness) = setup();
        let mut queues = harness.start(ALL, RINGS, true);
        queues[STATS].add_chain(&[(DATA, 8, false)]);
        harness.notify(STATS);
        balloon.set_target(8 << 20);
        let saved = balloon.save().unwrap();
        assert_eq!(saved.queues.len(), 4);
        assert_eq!(
            &saved.extra[..4],
            &(((8u32 << 20) / PAGE as u32).to_le_bytes())
        );
        // After the capture the device takes the buffer again.
        balloon.thaw();
        assert!(balloon.request_stats());
        assert!(queues[STATS].take_used().is_some());
    }
}
