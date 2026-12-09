// SPDX-License-Identifier: Apache-2.0
//! virtio-blk over an opaque disk backend.
//!
//! Requests run on a small pool of worker threads, so a vCPU exit never
//! waits for host storage: `notify` only wakes a worker. A worker takes one
//! request under the device lock (the chain is validated and copied out
//! there), performs the host I/O without the lock, and publishes the
//! completion under the lock again. Completions may be published out of
//! order, which virtio allows.
//!
//! The ordering and durability rules are Spark's, measured on macOS and kept
//! as policy on every host:
//!
//! - `FLUSH` is a full barrier. It starts only when every request taken
//!   before it has completed, nothing new starts until it completes, and it
//!   runs alone, so it covers every write completed before it.
//! - A request overlapping the sectors of one taken before it waits for it.
//! - Only small writes (64 KiB or less) run alongside other requests; reads
//!   and larger writes wait for every request taken before them.
//! - The first host write or flush error is latched: every later `FLUSH`
//!   fails until the VM restarts. A failed write may have dropped host pages
//!   and a guest filesystem may have cleared its dirty state already, so a
//!   later successful flush would acknowledge data that never reached
//!   storage.
//! - After every [`PACE_BYTES`] written, host writeback is started without
//!   waiting for it. Otherwise the host keeps the dirty data until the
//!   guest's next `FLUSH`, which then writes all of it while every request
//!   waits. This is not a durability point and acknowledges nothing.

use super::queue::{DescChain, Queue, QueueError, Segment};
use super::{Activation, SavedDevice, VIRTIO_ID_BLOCK, VirtioDevice, VirtioInterrupt};
use crate::budget::Budget;
use crate::mem::{GuestMemory, HostSlice};
use crate::state::{Reader, Writer};
use std::io;
use std::sync::atomic::{AtomicI32, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::Duration;

pub const SECTOR: u64 = 512;
/// Largest data payload of one request. Larger requests fail with `IOERR`.
/// Data moves between guest memory and the disk without a copy, so this
/// bounds one host call, not a buffer. A driver that honours `size_max`
/// stays below `seg_max` × `SIZE_MAX` (63.5 MiB); one that ignores it
/// (the C kernel sends 28 MiB in 254 segments) still fits.
pub const MAX_REQUEST_BYTES: u64 = 128 << 20;
/// A chain past this is not a request the device will even parse.
const MAX_CHAIN_BYTES: u64 = MAX_REQUEST_BYTES + (64 << 10);
/// `size_max`: the largest segment a driver should send.
const SIZE_MAX: u32 = 256 << 10;
const SMALL_WRITE: u64 = 64 << 10;
pub const PACE_BYTES: u64 = 64 << 20;
pub const WORKERS: usize = 4;
pub const QUEUE_SIZE: u16 = 256;

const F_SIZE_MAX: u64 = 1 << 1;
const F_SEG_MAX: u64 = 1 << 2;
const F_RO: u64 = 1 << 5;
const F_BLK_SIZE: u64 = 1 << 6;
const F_FLUSH: u64 = 1 << 9;
const F_DISCARD: u64 = 1 << 13;
const F_WRITE_ZEROES: u64 = 1 << 14;

const T_IN: u32 = 0;
const T_OUT: u32 = 1;
const T_FLUSH: u32 = 4;
const T_GET_ID: u32 = 8;
const T_DISCARD: u32 = 11;
const T_WRITE_ZEROES: u32 = 13;

pub const S_OK: u8 = 0;
pub const S_IOERR: u8 = 1;
pub const S_UNSUPP: u8 = 2;

/// Where a disk's bytes live. Implemented per operating system.
///
/// `read_at` and `write_at` may transfer fewer bytes than asked; the device
/// continues from there. Zero bytes transferred is an error.
pub trait DiskBackend: Send + Sync {
    /// Size in bytes: a multiple of 512, fixed for the life of the device.
    fn len(&self) -> u64;
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
    fn read_at(&self, bufs: &[HostSlice], offset: u64) -> io::Result<usize>;
    fn write_at(&self, bufs: &[HostSlice], offset: u64) -> io::Result<usize>;
    /// Makes every completed write durable (`F_FULLFSYNC`, `fdatasync`,
    /// `FlushFileBuffers`). Must not report success for anything weaker.
    fn flush(&self) -> io::Result<()>;
    /// Starts host writeback without waiting for durability.
    fn start_writeback(&self) -> io::Result<()> {
        Ok(())
    }
    fn supports_discard(&self) -> bool {
        false
    }
    /// Deallocates a range. Reads of it afterwards return zeros.
    /// Writes a copy of the whole disk to the new file `target`, as cheaply
    /// as the host can (a clone where the file system makes them). It is
    /// the backend that copies, from what it already has open: a confined
    /// monitor cannot open its disks by name again. Nothing writes to the
    /// disk meanwhile.
    fn copy_to(&self, _target: &std::path::Path) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }
    fn discard(&self, _offset: u64, _len: u64) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }
    /// Zeros a range, deallocating it when `unmap` allows.
    fn write_zeroes(&self, _offset: u64, _len: u64, _unmap: bool) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// Counters of one drive.
#[derive(Debug, Default)]
pub struct BlockStats {
    pub requests: AtomicU64,
    pub read_bytes: AtomicU64,
    pub write_bytes: AtomicU64,
    pub flushes: AtomicU64,
    pub errors: AtomicU64,
}

struct Run {
    mem: GuestMemory,
    queue: Queue,
    interrupt: Arc<dyn VirtioInterrupt>,
}

#[derive(Clone, Copy)]
struct InFlight {
    seq: u64,
    kind: u32,
    offset: u64,
    len: u64,
}

struct State {
    run: Option<Run>,
    inflight: [Option<InFlight>; WORKERS],
    inflight_count: usize,
    flushing: bool,
    /// The VM is being captured: no new request is taken.
    frozen: bool,
    stop: bool,
    taken: u64,
    /// Bumped by reset: a completion from an older generation is abandoned.
    generation: u64,
}

struct Request {
    head: u16,
    kind: u32,
    offset: u64,
    /// Bytes of data the request carries (or covers, for discard).
    len: u64,
    status: u8,
    /// Where the status byte goes.
    status_addr: u64,
    data: Vec<HostSlice>,
    /// Bytes written into the chain's writable buffers, status included.
    written: u32,
    unmap: bool,
    /// Injected fault: the status byte is one no status is.
    bad_status: bool,
    mem: GuestMemory,
}

struct Shared {
    disk: Arc<dyn DiskBackend>,
    read_only: bool,
    discard: bool,
    id: [u8; 20],
    state: Mutex<State>,
    wake: Condvar,
    idle: Condvar,
    budget: Arc<Mutex<Budget>>,
    /// First host write or flush error (an errno-like code), or 0.
    storage_error: AtomicI32,
    paced: AtomicU64,
    stats: BlockStats,
    /// Faults to inject (a development tool; see `virtio::fault`).
    faults: std::sync::OnceLock<Arc<super::fault::FaultPlan>>,
}

pub struct Block {
    shared: Arc<Shared>,
    workers: Mutex<Vec<JoinHandle<()>>>,
}

enum Take {
    Request(Box<Request>),
    Empty,
    Throttled,
    /// An injected power cut: nothing more is taken, ever.
    Cut,
}

fn total(segments: &[Segment]) -> u64 {
    segments.iter().map(|s| u64::from(s.len)).sum()
}

/// Removes the first `n` bytes from `segments`.
fn trim_front(segments: &mut Vec<Segment>, mut n: u64) {
    while n > 0 {
        let first = &mut segments[0];
        if u64::from(first.len) <= n {
            n -= u64::from(first.len);
            segments.remove(0);
        } else {
            first.addr += n;
            first.len -= n as u32;
            n = 0;
        }
    }
}

/// Copies the first `out.len()` bytes of `segments` out of guest memory.
fn gather(mem: &GuestMemory, segments: &[Segment], out: &mut [u8]) -> Result<(), QueueError> {
    let mut done = 0;
    for s in segments {
        if done == out.len() {
            break;
        }
        let n = (out.len() - done).min(s.len as usize);
        mem.read(s.addr, &mut out[done..done + n])?;
        done += n;
    }
    Ok(())
}

impl Shared {
    fn latch(&self, error: &io::Error) {
        let code = error.raw_os_error().filter(|&c| c != 0).unwrap_or(5);
        if self
            .storage_error
            .compare_exchange(0, code, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            eprintln!("block: host storage error ({error}); FLUSH fails until restart");
        }
    }

    /// Device lock held. Validates and copies out the next request.
    fn take(&self, run: &mut Run) -> Result<Take, QueueError> {
        if self.faults.get().is_some_and(|p| p.is_cut()) {
            return Ok(Take::Cut);
        }
        let Some(chain) = run.queue.pop(&run.mem)? else {
            return Ok(Take::Empty);
        };
        let mut request = self.parse(&run.mem, chain)?;
        if let Some(plan) = self.faults.get().filter(|p| p.has_disk_faults()) {
            use super::fault::Fault;
            match plan.next_request() {
                Some(Fault::IoError) => request.status = S_IOERR,
                Some(Fault::BadStatus) => request.bad_status = true,
                Some(Fault::Cut) => {
                    // Power is gone: the request stays where it was and
                    // nothing more is taken.
                    run.queue.undo_pop();
                    return Ok(Take::Cut);
                }
                _ => {}
            }
        }
        if request.status == S_OK {
            let charged = match request.kind {
                T_IN | T_OUT => request.len,
                _ => 0,
            };
            if !self.budget.lock().unwrap().take(charged, 1) {
                run.queue.undo_pop();
                return Ok(Take::Throttled);
            }
        }
        request.mem = run.mem.clone();
        Ok(Take::Request(Box::new(request)))
    }

    fn parse(&self, mem: &GuestMemory, chain: DescChain) -> Result<Request, QueueError> {
        let DescChain {
            head,
            mut readable,
            mut writable,
        } = chain;
        // The driver may lay a request out in any number of descriptors: the
        // header is the first 16 readable bytes and the status the last
        // writable byte, wherever the descriptor boundaries fall.
        // An empty descriptor carries nothing, and must not be taken for
        // the one that holds the status byte.
        writable.retain(|segment| segment.len != 0);
        if total(&readable) < 16 || writable.is_empty() {
            return Err(QueueError::BadFlags);
        }
        let mut header = [0u8; 16];
        gather(mem, &readable, &mut header)?;
        trim_front(&mut readable, 16);
        let kind = u32::from_le_bytes(header[0..4].try_into().unwrap());
        let sector = u64::from_le_bytes(header[8..16].try_into().unwrap());
        let last = writable.last_mut().unwrap();
        let status_addr = last.addr + u64::from(last.len) - 1;
        last.len -= 1;
        if last.len == 0 {
            writable.pop();
        }
        let disk_len = self.disk.len();
        let mut request = Request {
            head,
            kind,
            offset: 0,
            len: 0,
            status: S_OK,
            status_addr,
            data: Vec::new(),
            written: 1,
            unmap: false,
            bad_status: false,
            mem: mem.clone(),
        };
        let in_range = |offset: Option<u64>, len: u64| {
            offset.filter(|&o| len <= disk_len && o <= disk_len - len)
        };
        match kind {
            T_IN | T_OUT => {
                let (segments, stray) = if kind == T_IN {
                    (&writable, &readable)
                } else {
                    (&readable, &writable)
                };
                let len = total(segments);
                let offset = in_range(sector.checked_mul(SECTOR), len);
                if !stray.is_empty()
                    || !len.is_multiple_of(SECTOR)
                    || len > MAX_REQUEST_BYTES
                    || (kind == T_OUT && self.read_only)
                {
                    request.status = S_IOERR;
                } else if let Some(offset) = offset {
                    request.offset = offset;
                    request.len = len;
                    for s in segments.iter().filter(|s| s.len != 0) {
                        request.data.push(mem.host_slice(s.addr, s.len as usize)?);
                    }
                } else {
                    request.status = S_IOERR;
                }
            }
            T_FLUSH => {
                if !readable.is_empty() || !writable.is_empty() {
                    request.status = S_UNSUPP;
                }
            }
            T_GET_ID => {
                if total(&writable) < 20 || !readable.is_empty() {
                    request.status = S_IOERR;
                } else {
                    // Written at publication, like every other guest write.
                    request.offset = writable[0].addr;
                    request.len = u64::from(writable[0].len.min(20));
                }
            }
            T_DISCARD | T_WRITE_ZEROES if self.discard && !self.read_only => {
                // One segment: sector, number of sectors, flags.
                let mut range = [0u8; 16];
                if total(&readable) != 16 || !writable.is_empty() {
                    request.status = S_IOERR;
                } else {
                    gather(mem, &readable, &mut range)?;
                    let start = u64::from_le_bytes(range[0..8].try_into().unwrap());
                    let sectors = u32::from_le_bytes(range[8..12].try_into().unwrap());
                    let flags = u32::from_le_bytes(range[12..16].try_into().unwrap());
                    let len = u64::from(sectors) * SECTOR;
                    let offset = in_range(start.checked_mul(SECTOR), len);
                    // Discard takes no flags; write zeroes only "unmap".
                    let bad_flags = flags & !u32::from(kind == T_WRITE_ZEROES) != 0;
                    match offset {
                        Some(offset) if !bad_flags => {
                            request.offset = offset;
                            request.len = len;
                            request.unmap = flags & 1 != 0;
                        }
                        Some(_) => request.status = S_UNSUPP,
                        None => request.status = S_IOERR,
                    }
                }
            }
            _ => request.status = S_UNSUPP,
        }
        Ok(request)
    }

    /// Host I/O for one request, without the device lock.
    fn perform(&self, request: &mut Request) {
        if request.status != S_OK {
            return;
        }
        let result = match request.kind {
            T_IN | T_OUT => self.transfer(request),
            T_FLUSH => {
                if self.read_only {
                    Ok(())
                } else if self.storage_error.load(Ordering::SeqCst) != 0 {
                    Err(io::Error::other("an earlier write or flush failed"))
                } else {
                    self.stats.flushes.fetch_add(1, Ordering::Relaxed);
                    self.disk.flush().inspect_err(|e| self.latch(e))
                }
            }
            T_DISCARD => self.disk.discard(request.offset, request.len),
            T_WRITE_ZEROES => self
                .disk
                .write_zeroes(request.offset, request.len, request.unmap)
                .inspect_err(|e| self.latch(e)),
            _ => Ok(()),
        };
        if result.is_err() {
            request.status = S_IOERR;
        }
    }

    fn transfer(&self, request: &mut Request) -> io::Result<()> {
        let write = request.kind == T_OUT;
        let mut bufs = &mut request.data[..];
        let mut done = 0u64;
        while !bufs.is_empty() {
            let at = request.offset + done;
            let result = if write {
                self.disk.write_at(bufs, at)
            } else {
                self.disk.read_at(bufs, at)
            };
            let n = match result {
                Ok(0) => Err(io::Error::from(io::ErrorKind::UnexpectedEof)),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                other => other,
            };
            let n = match n {
                Ok(n) => n,
                Err(e) => {
                    if write {
                        self.latch(&e);
                    }
                    request.len = done;
                    return Err(e);
                }
            };
            done += n as u64;
            // Step past what was transferred, splitting a partial buffer.
            let mut left = n;
            while left != 0 {
                if bufs[0].len <= left {
                    left -= bufs[0].len;
                    bufs = &mut bufs[1..];
                } else {
                    // SAFETY: the new pointer stays inside the same buffer:
                    // `left` is less than its length.
                    bufs[0].ptr = unsafe { bufs[0].ptr.add(left) };
                    bufs[0].len -= left;
                    left = 0;
                }
            }
        }
        if !write {
            request.written += done as u32;
        }
        Ok(())
    }

    fn pace(&self, request: &Request) {
        if request.kind != T_OUT || request.status != S_OK {
            return;
        }
        if self.paced.fetch_add(request.len, Ordering::SeqCst) + request.len < PACE_BYTES {
            return;
        }
        self.paced.store(0, Ordering::SeqCst);
        if let Err(e) = self.disk.start_writeback() {
            self.latch(&e);
        }
    }

    /// Device lock held.
    fn publish(&self, run: &mut Run, request: &Request) -> Result<(), QueueError> {
        if request.kind == T_GET_ID && request.status == S_OK {
            run.mem
                .write(request.offset, &self.id[..request.len as usize])?;
        }
        let status = if request.bad_status {
            0x7f
        } else {
            request.status
        };
        run.mem.write_u8(request.status_addr, status)?;
        let written = match request.kind {
            T_GET_ID if request.status == S_OK => request.len as u32 + 1,
            _ => request.written,
        };
        run.queue.add_used(&run.mem, request.head, written)?;
        if run.queue.needs_interrupt(&run.mem)? {
            run.interrupt.signal_queue(0);
        }
        Ok(())
    }

    fn account(&self, request: &Request) {
        self.stats.requests.fetch_add(1, Ordering::Relaxed);
        if request.status != S_OK {
            self.stats.errors.fetch_add(1, Ordering::Relaxed);
        }
        match request.kind {
            T_IN => self
                .stats
                .read_bytes
                .fetch_add(request.len, Ordering::Relaxed),
            T_OUT => self
                .stats
                .write_bytes
                .fetch_add(request.len, Ordering::Relaxed),
            _ => 0,
        };
    }

    /// A broken queue: tell the driver and stop serving until it resets.
    fn fail<'a>(&self, mut st: MutexGuard<'a, State>, error: QueueError) -> MutexGuard<'a, State> {
        if let Some(run) = st.run.take() {
            run.interrupt.needs_reset(&error.to_string());
        }
        st.generation += 1;
        self.idle.notify_all();
        st
    }

    fn overlaps(st: &State, me: usize, mine: &InFlight) -> bool {
        let data = |k: u32| matches!(k, T_IN | T_OUT | T_DISCARD | T_WRITE_ZEROES);
        if !data(mine.kind) {
            return false;
        }
        st.inflight.iter().enumerate().any(|(i, other)| {
            let Some(o) = other else { return false };
            i != me
                && o.seq < mine.seq
                && data(o.kind)
                && mine.offset < o.offset + o.len
                && o.offset < mine.offset + mine.len
                && (mine.kind != T_IN || o.kind != T_IN)
        })
    }

    fn earlier_inflight(st: &State, me: usize, seq: u64) -> bool {
        st.inflight
            .iter()
            .enumerate()
            .any(|(i, o)| i != me && o.is_some_and(|o| o.seq < seq))
    }

    fn worker(self: Arc<Self>, me: usize) {
        let mut st = self.state.lock().unwrap();
        loop {
            if st.stop {
                break;
            }
            // A FLUSH in progress, or waiting for earlier requests, holds
            // back new work.
            if st.flushing || st.frozen || st.run.is_none() {
                st = self.wake.wait(st).unwrap();
                continue;
            }
            let generation = st.generation;
            let run = st.run.as_mut().unwrap();
            let mut request = match self.take(run) {
                Ok(Take::Request(r)) => r,
                Ok(Take::Empty) => {
                    // Ask for a notification, then look once more: a buffer
                    // may have arrived in between.
                    match run.queue.enable_notification(&run.mem) {
                        Ok(true) => {}
                        Ok(false) => st = self.wake.wait(st).unwrap(),
                        Err(e) => st = self.fail(st, e),
                    }
                    continue;
                }
                // Only the end of the device wakes it.
                Ok(Take::Cut) => {
                    st = self.wake.wait(st).unwrap();
                    continue;
                }
                Ok(Take::Throttled) => {
                    st = self
                        .wake
                        .wait_timeout(st, Duration::from_millis(1))
                        .unwrap()
                        .0;
                    continue;
                }
                Err(e) => {
                    st = self.fail(st, e);
                    continue;
                }
            };
            st.taken += 1;
            let mine = InFlight {
                seq: st.taken,
                kind: request.kind,
                offset: request.offset,
                len: request.len,
            };
            st.inflight[me] = Some(mine);
            st.inflight_count += 1;
            if mine.kind == T_FLUSH {
                st.flushing = true;
                while st.inflight_count > 1 {
                    st = self.idle.wait(st).unwrap();
                }
            }
            while Self::overlaps(&st, me, &mine) {
                st = self.idle.wait(st).unwrap();
            }
            // Measured on macOS: overlapping small writes raises random-write
            // throughput, while running reads or large writes side by side
            // lowers both. Waiting only for requests taken earlier means two
            // requests can never wait for each other.
            if !(mine.kind == T_OUT && mine.len <= SMALL_WRITE) {
                while Self::earlier_inflight(&st, me, mine.seq) {
                    st = self.idle.wait(st).unwrap();
                }
            }
            // More requests may be waiting: let another worker take the next.
            if !st.flushing {
                self.wake.notify_one();
            }
            drop(st);
            self.perform(&mut request);
            self.pace(&request);
            self.account(&request);
            st = self.state.lock().unwrap();
            st.inflight[me] = None;
            st.inflight_count -= 1;
            if mine.kind == T_FLUSH {
                st.flushing = false;
                self.wake.notify_all();
            }
            if generation == st.generation
                && let Some(run) = st.run.as_mut()
                && let Err(e) = self.publish(run, &request)
            {
                st = self.fail(st, e);
            }
            self.idle.notify_all();
        }
    }
}

impl Block {
    /// A drive over `disk`. `budget` is shared by every drive of the VM.
    pub fn new(
        disk: Arc<dyn DiskBackend>,
        read_only: bool,
        id: &str,
        budget: Arc<Mutex<Budget>>,
    ) -> io::Result<Self> {
        if disk.len() < SECTOR || !disk.len().is_multiple_of(SECTOR) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "disk size is not a positive multiple of 512 bytes",
            ));
        }
        let mut serial = [0u8; 20];
        let n = id.len().min(20);
        serial[..n].copy_from_slice(&id.as_bytes()[..n]);
        let shared = Arc::new(Shared {
            discard: disk.supports_discard(),
            disk,
            read_only,
            id: serial,
            state: Mutex::new(State {
                run: None,
                inflight: [None; WORKERS],
                inflight_count: 0,
                flushing: false,
                frozen: false,
                stop: false,
                taken: 0,
                generation: 0,
            }),
            wake: Condvar::new(),
            idle: Condvar::new(),
            budget,
            storage_error: AtomicI32::new(0),
            paced: AtomicU64::new(0),
            stats: BlockStats::default(),
            faults: std::sync::OnceLock::new(),
        });
        let mut workers = Vec::with_capacity(WORKERS);
        for me in 0..WORKERS {
            let shared = shared.clone();
            workers.push(
                std::thread::Builder::new()
                    .name(format!("blk-{me}"))
                    .spawn(move || shared.worker(me))?,
            );
        }
        Ok(Self {
            shared,
            workers: Mutex::new(workers),
        })
    }

    /// Makes the disk misbehave as `plan` says (a development tool; see
    /// `virtio::fault`). Only the first plan given counts.
    pub fn set_faults(&self, plan: Arc<super::fault::FaultPlan>) {
        let _ = self.shared.faults.set(plan);
    }

    pub fn stats(&self) -> &BlockStats {
        &self.shared.stats
    }

    /// The latched host storage error, if any.
    pub fn storage_error(&self) -> Option<i32> {
        Some(self.shared.storage_error.load(Ordering::SeqCst)).filter(|&e| e != 0)
    }

    /// Requests taken from the ring and not yet completed.
    pub fn in_flight(&self) -> usize {
        self.shared.state.lock().unwrap().inflight_count
    }

    /// Makes what the guest has written durable, for a capture of the
    /// disk. Call after `save`, which waits for the requests in flight. A
    /// drive with a latched storage error has contents nobody can vouch
    /// for, so it is not captured.
    pub fn sync(&self) -> io::Result<()> {
        if let Some(code) = self.storage_error() {
            return Err(io::Error::other(format!(
                "the drive has a latched storage error ({code})"
            )));
        }
        if self.shared.read_only {
            return Ok(());
        }
        self.shared.disk.flush()
    }

    /// Copies the drive's contents to the new file `target`, for a
    /// capture. Call after `save` and [`Block::sync`].
    pub fn copy_to(&self, target: &std::path::Path) -> io::Result<()> {
        self.shared.disk.copy_to(target)
    }

    /// Stops the workers and makes the guest's last writes durable: a guest
    /// may exit without a final FLUSH. Returns the flush error, if any; the
    /// guest is gone, so there is nobody else to tell.
    pub fn shutdown(&self) -> io::Result<()> {
        {
            let mut st = self.shared.state.lock().unwrap();
            if st.stop {
                // Already shut down: the flush was done, or reported, then.
                return Ok(());
            }
            st.stop = true;
            self.shared.wake.notify_all();
            self.shared.idle.notify_all();
        }
        for w in self.workers.lock().unwrap().drain(..) {
            let _ = w.join();
        }
        // After an injected power cut nothing more reaches the disk, the
        // final flush included (a write log would record one that never
        // happened).
        if self.shared.read_only || self.shared.faults.get().is_some_and(|p| p.is_cut()) {
            return Ok(());
        }
        if let Some(code) = self.storage_error() {
            return Err(io::Error::other(format!(
                "final flush skipped after storage error {code}"
            )));
        }
        self.shared.disk.flush()
    }
}

impl Drop for Block {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

impl VirtioDevice for Block {
    fn device_type(&self) -> u32 {
        VIRTIO_ID_BLOCK
    }

    fn queue_sizes(&self) -> &[u16] {
        &[QUEUE_SIZE]
    }

    fn features(&self) -> u64 {
        let mut f = F_SIZE_MAX | F_SEG_MAX | F_BLK_SIZE | F_FLUSH;
        if self.shared.read_only {
            f |= F_RO;
        } else if self.shared.discard {
            f |= F_DISCARD | F_WRITE_ZEROES;
        }
        f
    }

    fn read_config(&self, offset: u64, data: &mut [u8]) {
        let mut config = [0u8; 60];
        let sectors = self.shared.disk.len() / SECTOR;
        config[0..8].copy_from_slice(&sectors.to_le_bytes());
        config[8..12].copy_from_slice(&SIZE_MAX.to_le_bytes());
        // One descriptor each is left for the header and the status byte.
        config[12..16].copy_from_slice(&u32::from(QUEUE_SIZE - 2).to_le_bytes());
        config[20..24].copy_from_slice(&(SECTOR as u32).to_le_bytes());
        if self.shared.discard && !self.shared.read_only {
            let max_sectors = (u64::from(u32::MAX)).min(sectors) as u32;
            config[36..40].copy_from_slice(&max_sectors.to_le_bytes());
            config[40..44].copy_from_slice(&1u32.to_le_bytes());
            config[44..48].copy_from_slice(&8u32.to_le_bytes());
            config[48..52].copy_from_slice(&max_sectors.to_le_bytes());
            config[52..56].copy_from_slice(&1u32.to_le_bytes());
            config[56] = 1;
        }
        for (i, b) in data.iter_mut().enumerate() {
            *b = config.get(offset as usize + i).copied().unwrap_or(0);
        }
    }

    fn activate(&self, mut activation: Activation) -> Result<(), String> {
        let mut queue = activation
            .queues
            .get_mut(0)
            .and_then(Option::take)
            .ok_or("the request queue is not enabled")?;
        queue.set_max_chain_bytes(MAX_CHAIN_BYTES);
        let mut st = self.shared.state.lock().unwrap();
        st.run = Some(Run {
            mem: activation.mem,
            queue,
            interrupt: activation.interrupt,
        });
        self.shared.wake.notify_all();
        Ok(())
    }

    fn notify(&self, _queue: usize) {
        // Taking the lock orders this wake-up after a worker's decision to
        // sleep; the worker itself does the work.
        let _st = self.shared.state.lock().unwrap();
        self.shared.wake.notify_one();
    }

    fn save(&self) -> Result<SavedDevice, String> {
        let mut st = self.shared.state.lock().unwrap();
        st.frozen = true;
        // Requests already taken finish and are published; with the
        // vCPUs stopped and no new request taken, the ring then rests.
        while st.inflight_count != 0 {
            st = self.shared.idle.wait(st).unwrap();
        }
        let mut w = Writer::new();
        w.u32(self.shared.storage_error.load(Ordering::SeqCst) as u32);
        w.u64(self.shared.paced.load(Ordering::SeqCst));
        w.u64(self.shared.disk.len());
        Ok(SavedDevice {
            queues: vec![st.run.as_ref().map(|r| r.queue.state())],
            extra: w.finish(),
        })
    }

    fn thaw(&self) {
        let mut st = self.shared.state.lock().unwrap();
        st.frozen = false;
        self.shared.wake.notify_all();
    }

    fn restore(&self, activation: Option<Activation>, extra: &[u8]) -> Result<(), String> {
        let mut r = Reader::new(extra);
        let storage_error = r.u32()? as i32;
        let paced = r.u64()?;
        let len = r.u64()?;
        r.end()?;
        if len != self.shared.disk.len() {
            return Err("the disk has another size than when it was captured".into());
        }
        // At rest until the machine thaws it.
        self.shared.state.lock().unwrap().frozen = true;
        if let Some(activation) = activation {
            self.activate(activation)?;
        }
        self.shared
            .storage_error
            .store(storage_error, Ordering::SeqCst);
        self.shared.paced.store(paced, Ordering::SeqCst);
        Ok(())
    }

    fn reset(&self) {
        let mut st = self.shared.state.lock().unwrap();
        st.generation += 1;
        st.run = None;
        // Host I/O already started is allowed to finish; its completion is
        // not published, since the driver's rings are gone.
        while st.inflight_count != 0 {
            st = self.shared.idle.wait(st).unwrap();
        }
    }
}

/// An in-memory disk with fault injection, for tests and fuzzers.
pub mod testing {
    use super::*;
    use std::sync::atomic::AtomicBool;

    #[derive(Default)]
    pub struct MemDisk {
        pub data: Mutex<Vec<u8>>,
        pub fail_writes: AtomicBool,
        pub fail_flush: AtomicBool,
        pub flushes: AtomicU64,
        pub writebacks: AtomicU64,
        pub discard: bool,
        /// Largest number of bytes one call transfers (0: no limit).
        pub chunk: usize,
        /// When set, writes and flushes block until it is cleared.
        pub hold: Mutex<bool>,
        pub released: Condvar,
        /// Order in which writes and flushes reached the disk.
        pub log: Mutex<Vec<(&'static str, u64, u64)>>,
    }

    impl MemDisk {
        pub fn new(len: usize) -> Self {
            Self {
                data: Mutex::new(vec![0; len]),
                ..Default::default()
            }
        }
        fn wait_released(&self) {
            let mut held = self.hold.lock().unwrap();
            while *held {
                held = self.released.wait(held).unwrap();
            }
        }
        pub fn set_hold(&self, hold: bool) {
            *self.hold.lock().unwrap() = hold;
            self.released.notify_all();
        }
    }

    impl DiskBackend for MemDisk {
        fn len(&self) -> u64 {
            self.data.lock().unwrap().len() as u64
        }
        fn read_at(&self, bufs: &[HostSlice], offset: u64) -> io::Result<usize> {
            let data = self.data.lock().unwrap();
            let mut at = offset as usize;
            let mut done = 0;
            for b in bufs {
                let mut n = b.len;
                if self.chunk != 0 {
                    n = n.min(self.chunk - done);
                }
                // SAFETY: the device validated the buffer against guest memory.
                unsafe { std::ptr::copy_nonoverlapping(data[at..at + n].as_ptr(), b.ptr, n) };
                at += n;
                done += n;
                if n < b.len {
                    break;
                }
            }
            Ok(done)
        }
        fn write_at(&self, bufs: &[HostSlice], offset: u64) -> io::Result<usize> {
            self.wait_released();
            if self.fail_writes.load(Ordering::SeqCst) {
                return Err(io::Error::from_raw_os_error(28));
            }
            let mut data = self.data.lock().unwrap();
            let mut at = offset as usize;
            let mut done = 0;
            for b in bufs {
                let mut n = b.len;
                if self.chunk != 0 {
                    n = n.min(self.chunk - done);
                }
                // SAFETY: the device validated the buffer against guest memory.
                unsafe { std::ptr::copy_nonoverlapping(b.ptr, data[at..at + n].as_mut_ptr(), n) };
                at += n;
                done += n;
                if n < b.len {
                    break;
                }
            }
            self.log
                .lock()
                .unwrap()
                .push(("write", offset, done as u64));
            Ok(done)
        }
        fn flush(&self) -> io::Result<()> {
            self.wait_released();
            self.flushes.fetch_add(1, Ordering::SeqCst);
            self.log.lock().unwrap().push(("flush", 0, 0));
            if self.fail_flush.load(Ordering::SeqCst) {
                return Err(io::Error::from_raw_os_error(5));
            }
            Ok(())
        }
        fn start_writeback(&self) -> io::Result<()> {
            self.writebacks.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
        fn supports_discard(&self) -> bool {
            self.discard
        }
        fn discard(&self, offset: u64, len: u64) -> io::Result<()> {
            self.write_zeroes(offset, len, true)
        }
        fn write_zeroes(&self, offset: u64, len: u64, _unmap: bool) -> io::Result<()> {
            self.data.lock().unwrap()[offset as usize..(offset + len) as usize].fill(0);
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::MemDisk;
    use super::*;
    use crate::virtio::pci::testing::{Harness, MSI_BASE};
    use crate::virtio::queue::testing::Driver;
    use crate::virtio::{STATUS_NEEDS_RESET, VIRTIO_F_RING_EVENT_IDX, VIRTIO_F_VERSION_1};
    use std::time::Instant;

    const RING: u64 = 0x10000;
    const HDR: u64 = 0x40000;
    const DATA: u64 = 0x50000;
    const STATUS: u64 = 0x4f000;

    struct Rig {
        disk: Arc<MemDisk>,
        block: Arc<Block>,
        h: Harness,
        d: Driver,
    }

    fn rig_with(disk: MemDisk, read_only: bool, budget: Budget, features: u64) -> Rig {
        let disk = Arc::new(disk);
        let block = Arc::new(
            Block::new(
                disk.clone(),
                read_only,
                "test-disk",
                Arc::new(Mutex::new(budget)),
            )
            .unwrap(),
        );
        let h = Harness::new(block.clone(), GuestMemory::for_test(0, 0x100000), false);
        let d = h.start(VIRTIO_F_VERSION_1 | features, RING, true).remove(0);
        Rig { disk, block, h, d }
    }

    fn rig() -> Rig {
        rig_with(MemDisk::new(1 << 20), false, Budget::unlimited(), 0)
    }

    impl Rig {
        /// Queues a request without waiting for it. `slot` keeps the
        /// headers and status bytes of concurrent requests apart.
        fn submit(&mut self, slot: u64, kind: u32, sector: u64, data: Option<(u64, u32)>) -> u16 {
            let hdr = HDR + 32 * slot;
            self.h.mem.write_u32(hdr, kind).unwrap();
            self.h.mem.write_u32(hdr + 4, 0).unwrap();
            self.h.mem.write_u64(hdr + 8, sector).unwrap();
            self.h.mem.write_u8(STATUS + slot, 0xff).unwrap();
            let mut chain = vec![(hdr, 16, false)];
            if let Some((addr, len)) = data {
                chain.push((addr, len, kind == T_IN || kind == T_GET_ID));
            }
            chain.push((STATUS + slot, 1, true));
            let head = self.d.add_chain(&chain);
            self.h.notify(0);
            head
        }

        fn wait_used(&mut self) -> (u16, u32) {
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                if let Some(used) = self.d.take_used() {
                    return used;
                }
                assert!(Instant::now() < deadline, "request never completed");
                std::thread::sleep(Duration::from_millis(1));
            }
        }

        fn request(&mut self, kind: u32, sector: u64, data: Option<(u64, u32)>) -> (u8, u32) {
            let head = self.submit(0, kind, sector, data);
            let (used_head, written) = self.wait_used();
            assert_eq!(used_head, head);
            (self.h.mem.read_u8(STATUS).unwrap(), written)
        }
    }

    #[test]
    fn an_empty_descriptor_after_the_status_byte_is_ignored() {
        // Found by the stress tests: the status byte was looked for in the
        // last writable descriptor even when that one was empty.
        let mut r = rig();
        r.h.mem.write_u32(HDR, T_IN).unwrap();
        r.h.mem.write_u32(HDR + 4, 0).unwrap();
        r.h.mem.write_u64(HDR + 8, 0).unwrap();
        r.h.mem.write_u8(STATUS, 0xff).unwrap();
        r.d.add_chain(&[
            (HDR, 16, false),
            (DATA, 512, true),
            (STATUS, 1, true),
            (DATA + 4096, 0, true),
        ]);
        r.h.notify(0);
        r.wait_used();
        assert_eq!(r.h.mem.read_u8(STATUS).unwrap(), S_OK);
        assert_eq!(r.h.status() & STATUS_NEEDS_RESET, 0);
    }

    #[test]
    fn a_saved_drive_continues_in_a_new_one() {
        let mut r = rig();
        let pattern: Vec<u8> = (0..512u32).map(|i| (i * 3) as u8).collect();
        r.h.mem.write(DATA, &pattern).unwrap();
        assert_eq!(r.request(T_OUT, 5, Some((DATA, 512))), (S_OK, 1));
        // The used ring moves before the interrupt is sent, so the MSI may
        // still be on its way when the request is seen done. A save waits
        // for every request to be published, interrupt included: after it,
        // that MSI is there, and it is the only one.
        let saved = r.h.save();
        assert_eq!(r.h.take_msis(), vec![MSI_BASE + 1]);
        r.block.sync().unwrap();

        // At rest the drive takes nothing from the ring.
        let head = r.submit(1, T_IN, 5, Some((DATA + 0x1000, 512)));
        std::thread::sleep(Duration::from_millis(30));
        assert_eq!(r.d.used_idx(), 1);
        assert_eq!(r.block.in_flight(), 0);

        // The same disk behind a new device, over the same guest memory.
        // The request the guest queued meanwhile is in the rings, which are
        // guest memory: the restored drive finds it.
        let block = Arc::new(
            Block::new(
                r.disk.clone(),
                false,
                "test-disk",
                Arc::new(Mutex::new(Budget::unlimited())),
            )
            .unwrap(),
        );
        let h2 = Harness::new(block, r.h.mem.clone(), false);
        h2.restore_checked(&saved);
        assert_eq!(h2.config_space(), r.h.config_space());
        assert_eq!(r.wait_used(), (head, 513));
        assert_eq!(r.h.mem.read_u8(STATUS + 1).unwrap(), S_OK);
        let mut back = vec![0u8; 512];
        r.h.mem.read(DATA + 0x1000, &mut back).unwrap();
        assert_eq!(back, pattern);
        // The restored drive's interrupt follows its used ring.
        assert_eq!(h2.wait_msis(1), vec![MSI_BASE + 1]);
        assert!(
            r.h.take_msis().is_empty(),
            "the saved device stayed at rest"
        );
    }

    #[test]
    fn a_thawed_drive_serves_what_waited() {
        let mut r = rig();
        let _ = r.h.save();
        let head = r.submit(0, T_GET_ID, 0, Some((DATA, 20)));
        std::thread::sleep(Duration::from_millis(30));
        assert_eq!(r.d.used_idx(), 0);
        crate::pci::PciDevice::thaw(&r.h.pci);
        assert_eq!(r.wait_used().0, head);
    }

    #[test]
    fn a_state_of_another_disk_is_refused() {
        let r = rig();
        let saved = r.h.save();
        let other = Arc::new(
            Block::new(
                Arc::new(MemDisk::new(2 << 20)),
                false,
                "test-disk",
                Arc::new(Mutex::new(Budget::unlimited())),
            )
            .unwrap(),
        );
        let h2 = Harness::new(other, r.h.mem.clone(), false);
        assert!(crate::pci::PciDevice::restore(&h2.pci, &saved).is_err());
        assert_eq!(h2.status(), 0);
    }

    #[test]
    fn config_describes_the_disk() {
        let r = rig();
        assert_eq!(r.h.read(0x2000, 8), 2048, "capacity in sectors");
        assert_eq!(r.h.read(0x2000 + 8, 4), 256 << 10, "size_max");
        assert_eq!(r.h.read(0x2000 + 12, 4), 254, "seg_max");
        assert_eq!(r.h.read(0x2000 + 20, 4), 512, "blk_size");
        assert_eq!(
            r.h.offered_features() & 0xffff_ffff,
            F_SIZE_MAX | F_SEG_MAX | F_BLK_SIZE | F_FLUSH | 3 << 28
        );
    }

    /// A driver that ignores `size_max` may send what `seg_max` allows:
    /// the C kernel writes 28 MiB in 254 segments (contract R8). Such a
    /// request is served, not failed.
    #[test]
    fn a_request_of_many_large_segments_is_served() {
        let mut r = rig_with(MemDisk::new(16 << 20), false, Budget::unlimited(), 0);
        let segment = 256u32 << 10;
        let pattern: Vec<u8> = (0..segment).map(|i| (i % 251) as u8).collect();
        r.h.mem.write(DATA, &pattern).unwrap();
        r.h.mem.write_u32(HDR, T_OUT).unwrap();
        r.h.mem.write_u32(HDR + 4, 0).unwrap();
        r.h.mem.write_u64(HDR + 8, 0).unwrap();
        r.h.mem.write_u8(STATUS, 0xff).unwrap();
        // 40 segments, all over the same guest buffer: 10 MiB.
        let mut chain = vec![(HDR, 16, false)];
        chain.extend(std::iter::repeat_n((DATA, segment, false), 40));
        chain.push((STATUS, 1, true));
        r.d.add_chain(&chain);
        r.h.notify(0);
        r.wait_used();
        assert_eq!(r.h.mem.read_u8(STATUS).unwrap(), S_OK);
        let data = r.disk.data.lock().unwrap();
        assert_eq!(
            &data[9 * segment as usize..10 * segment as usize],
            &pattern[..]
        );
        assert_eq!(
            &data[39 * segment as usize..40 * segment as usize],
            &pattern[..]
        );
    }

    #[test]
    fn injected_disk_faults() {
        let mut r = rig();
        let (_, plan) =
            super::super::fault::FaultPlan::parse("disk0:ioerr@1,status@2,cut@4").unwrap();
        let plan = Arc::new(plan);
        let cuts = Arc::new(AtomicU64::new(0));
        let seen = cuts.clone();
        plan.set_on_cut(Box::new(move || {
            seen.fetch_add(1, Ordering::SeqCst);
        }));
        r.block.set_faults(plan.clone());
        r.h.mem.write(DATA, &[9u8; 512]).unwrap();
        // 1: fails, and nothing reaches the disk.
        assert_eq!(r.request(T_OUT, 0, Some((DATA, 512))), (S_IOERR, 1));
        assert_eq!(&r.disk.data.lock().unwrap()[..512], &[0u8; 512][..]);
        // 2: done, with a status no status is.
        assert_eq!(r.request(T_OUT, 0, Some((DATA, 512))), (0x7f, 1));
        assert_eq!(&r.disk.data.lock().unwrap()[..512], &[9u8; 512][..]);
        // 3: right.
        assert_eq!(r.request(T_IN, 0, Some((DATA + 0x2000, 512))), (S_OK, 513));
        // 4: the power is cut; the request is never answered, no flush
        // happens at the end.
        r.submit(0, T_FLUSH, 0, None);
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(r.d.take_used(), None);
        assert_eq!(cuts.load(Ordering::SeqCst), 1);
        assert!(plan.is_cut());
        let flushes = r.block.stats().flushes.load(Ordering::Relaxed);
        r.block.shutdown().unwrap();
        assert_eq!(r.block.stats().flushes.load(Ordering::Relaxed), flushes);
    }

    #[test]
    fn writes_then_reads_back() {
        let mut r = rig();
        let pattern: Vec<u8> = (0..1024u32).map(|i| (i * 7) as u8).collect();
        r.h.mem.write(DATA, &pattern).unwrap();
        assert_eq!(r.request(T_OUT, 3, Some((DATA, 1024))), (S_OK, 1));
        assert_eq!(&r.disk.data.lock().unwrap()[1536..2560], &pattern[..]);
        assert_eq!(
            r.request(T_IN, 3, Some((DATA + 0x2000, 1024))),
            (S_OK, 1025)
        );
        let mut back = vec![0u8; 1024];
        r.h.mem.read(DATA + 0x2000, &mut back).unwrap();
        assert_eq!(back, pattern);
        assert_eq!(r.h.wait_msis(2), [MSI_BASE + 1, MSI_BASE + 1]);
        let stats = r.block.stats();
        assert_eq!(stats.write_bytes.load(Ordering::Relaxed), 1024);
        assert_eq!(stats.read_bytes.load(Ordering::Relaxed), 1024);
        assert_eq!(stats.errors.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn continues_after_short_host_transfers() {
        let mut disk = MemDisk::new(1 << 20);
        disk.chunk = 700;
        let mut r = rig_with(disk, false, Budget::unlimited(), 0);
        let pattern: Vec<u8> = (0..4096u32).map(|i| (i % 251) as u8).collect();
        r.h.mem.write(DATA, &pattern).unwrap();
        assert_eq!(r.request(T_OUT, 0, Some((DATA, 4096))), (S_OK, 1));
        assert_eq!(&r.disk.data.lock().unwrap()[..4096], &pattern[..]);
        assert_eq!(
            r.request(T_IN, 0, Some((DATA + 0x4000, 4096))),
            (S_OK, 4097)
        );
        let mut back = vec![0u8; 4096];
        r.h.mem.read(DATA + 0x4000, &mut back).unwrap();
        assert_eq!(back, pattern);
    }

    #[test]
    fn the_header_may_share_a_descriptor_with_the_data() {
        // virtio 1.x: the device must not depend on descriptor framing.
        let mut r = rig();
        r.h.mem.write_u32(HDR, T_OUT).unwrap();
        r.h.mem.write_u64(HDR + 8, 1).unwrap();
        r.h.mem.write(HDR + 16, &[0xab; 512]).unwrap();
        r.d.add_chain(&[
            (HDR, 8, false),
            (HDR + 8, 8 + 512, false),
            (STATUS, 1, true),
        ]);
        r.h.notify(0);
        r.wait_used();
        assert_eq!(r.h.mem.read_u8(STATUS).unwrap(), S_OK);
        assert_eq!(r.disk.data.lock().unwrap()[512..1024], [0xab; 512]);
    }

    #[test]
    fn rejects_requests_outside_the_disk_or_misaligned() {
        let mut r = rig();
        assert_eq!(r.request(T_IN, 2048, Some((DATA, 512))).0, S_IOERR);
        assert_eq!(r.request(T_IN, 2047, Some((DATA, 1024))).0, S_IOERR);
        assert_eq!(r.request(T_OUT, u64::MAX / 4, Some((DATA, 512))).0, S_IOERR);
        assert_eq!(r.request(T_IN, 0, Some((DATA, 100))).0, S_IOERR);
        assert_eq!(r.request(T_IN, 2047, Some((DATA, 512))).0, S_OK);
        assert_eq!(r.request(99, 0, None).0, S_UNSUPP);
        assert_eq!(r.block.stats().errors.load(Ordering::Relaxed), 5);
        assert!(
            r.disk.log.lock().unwrap().is_empty(),
            "nothing reached the disk"
        );
    }

    #[test]
    fn a_read_only_drive_refuses_writes_and_skips_flush() {
        let mut r = rig_with(MemDisk::new(1 << 20), true, Budget::unlimited(), 0);
        assert_ne!(r.h.offered_features() & F_RO, 0);
        assert_eq!(r.request(T_OUT, 0, Some((DATA, 512))).0, S_IOERR);
        assert_eq!(r.request(T_FLUSH, 0, None).0, S_OK);
        assert_eq!(r.disk.flushes.load(Ordering::SeqCst), 0);
        assert_eq!(r.request(T_IN, 0, Some((DATA, 512))).0, S_OK);
    }

    #[test]
    fn get_id_returns_the_serial() {
        let mut r = rig();
        assert_eq!(r.request(T_GET_ID, 0, Some((DATA, 20))), (S_OK, 21));
        let mut id = [0u8; 20];
        r.h.mem.read(DATA, &mut id).unwrap();
        assert_eq!(&id[..10], b"test-disk\0");
    }

    #[test]
    fn a_write_error_latches_and_fails_every_later_flush() {
        let mut r = rig();
        assert_eq!(r.request(T_FLUSH, 0, None).0, S_OK);
        r.disk.fail_writes.store(true, Ordering::SeqCst);
        assert_eq!(r.request(T_OUT, 0, Some((DATA, 512))).0, S_IOERR);
        assert_eq!(r.block.storage_error(), Some(28));
        // The host recovers, but the lost write must never be acknowledged.
        r.disk.fail_writes.store(false, Ordering::SeqCst);
        assert_eq!(r.request(T_OUT, 0, Some((DATA, 512))).0, S_OK);
        let flushes = r.disk.flushes.load(Ordering::SeqCst);
        assert_eq!(r.request(T_FLUSH, 0, None).0, S_IOERR);
        assert_eq!(r.request(T_FLUSH, 0, None).0, S_IOERR);
        assert_eq!(
            r.disk.flushes.load(Ordering::SeqCst),
            flushes,
            "not even attempted"
        );
        assert!(
            r.block.shutdown().is_err(),
            "the final flush is skipped too"
        );
    }

    #[test]
    fn a_flush_error_latches() {
        let mut r = rig();
        r.disk.fail_flush.store(true, Ordering::SeqCst);
        assert_eq!(r.request(T_FLUSH, 0, None).0, S_IOERR);
        r.disk.fail_flush.store(false, Ordering::SeqCst);
        assert_eq!(r.request(T_FLUSH, 0, None).0, S_IOERR);
        assert_eq!(r.block.storage_error(), Some(5));
    }

    #[test]
    fn flush_is_a_barrier_between_the_writes_around_it() {
        let mut r = rig();
        r.h.mem.write(DATA, &[1; 512]).unwrap();
        // Hold the disk so that all three requests are queued together.
        r.disk.set_hold(true);
        r.submit(0, T_OUT, 0, Some((DATA, 512)));
        r.submit(1, T_FLUSH, 0, None);
        r.submit(2, T_OUT, 8, Some((DATA, 512)));
        std::thread::sleep(Duration::from_millis(50));
        assert!(r.disk.log.lock().unwrap().is_empty());
        r.disk.set_hold(false);
        for _ in 0..3 {
            r.wait_used();
        }
        let log: Vec<_> = r
            .disk
            .log
            .lock()
            .unwrap()
            .iter()
            .map(|e| (e.0, e.1))
            .collect();
        assert_eq!(log, [("write", 0), ("flush", 0), ("write", 4096)]);
        for slot in 0..3 {
            assert_eq!(r.h.mem.read_u8(STATUS + slot).unwrap(), S_OK);
        }
    }

    #[test]
    fn overlapping_writes_reach_the_disk_in_ring_order() {
        let mut r = rig();
        r.disk.set_hold(true);
        for i in 0..4u64 {
            r.h.mem
                .write(DATA + 0x1000 * i, &[i as u8 + 1; 512])
                .unwrap();
            r.submit(i, T_OUT, 5, Some((DATA + 0x1000 * i, 512)));
        }
        std::thread::sleep(Duration::from_millis(50));
        r.disk.set_hold(false);
        for _ in 0..4 {
            r.wait_used();
        }
        assert_eq!(
            r.disk.data.lock().unwrap()[5 * 512],
            4,
            "the last write wins"
        );
        assert_eq!(r.disk.log.lock().unwrap().len(), 4);
    }

    #[test]
    fn small_disjoint_writes_overlap_in_time() {
        let mut r = rig();
        r.disk.set_hold(true);
        for i in 0..3u64 {
            r.submit(i, T_OUT, 16 * i, Some((DATA + 0x1000 * i, 512)));
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        while r.block.in_flight() < 3 {
            assert!(Instant::now() < deadline, "writes did not run side by side");
            std::thread::sleep(Duration::from_millis(1));
        }
        r.disk.set_hold(false);
        for _ in 0..3 {
            r.wait_used();
        }
    }

    #[test]
    fn a_malformed_chain_needs_reset_and_touches_nothing() {
        let mut r = rig();
        // A header of eight bytes only.
        r.d.add_chain(&[(HDR, 8, false), (STATUS, 1, true)]);
        r.h.notify(0);
        let deadline = Instant::now() + Duration::from_secs(5);
        while r.h.status() & STATUS_NEEDS_RESET == 0 {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(r.d.used_idx(), 0);
        assert!(r.disk.log.lock().unwrap().is_empty());
        // The device comes back after a reset.
        r.d =
            r.h.start(VIRTIO_F_VERSION_1, RING + 0x20000, true)
                .remove(0);
        assert_eq!(r.request(T_IN, 0, Some((DATA, 512))).0, S_OK);
    }

    #[test]
    fn a_data_buffer_outside_memory_needs_reset() {
        let mut r = rig();
        r.h.mem.write_u32(HDR, T_OUT).unwrap();
        r.h.mem.write_u64(HDR + 8, 0).unwrap();
        r.d.write_desc(0, HDR, 16, 1, 1);
        r.d.write_desc(1, 0xfffff, 512, 1, 2);
        r.d.write_desc(2, STATUS, 1, 2, 0);
        r.d.publish(0);
        r.h.notify(0);
        let deadline = Instant::now() + Duration::from_secs(5);
        while r.h.status() & STATUS_NEEDS_RESET == 0 {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(r.disk.log.lock().unwrap().is_empty());
    }

    #[test]
    fn reset_waits_for_host_io_and_abandons_its_completion() {
        let mut r = rig();
        r.disk.set_hold(true);
        r.submit(0, T_OUT, 0, Some((DATA, 512)));
        while r.block.in_flight() == 0 {
            std::thread::sleep(Duration::from_millis(1));
        }
        let disk = r.disk.clone();
        let release = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            disk.set_hold(false);
        });
        r.h.write(0x14, 1, 0);
        assert_eq!(r.block.in_flight(), 0, "reset returned with I/O in flight");
        release.join().unwrap();
        assert_eq!(
            r.disk.log.lock().unwrap().len(),
            1,
            "the write itself finished"
        );
        assert_eq!(r.d.used_idx(), 0, "its completion was not published");
        assert_eq!(r.h.mem.read_u8(STATUS).unwrap(), 0xff);
    }

    #[test]
    fn the_rate_budget_delays_but_does_not_drop() {
        // 2 operations of burst, then 100 per second.
        let mut r = rig_with(MemDisk::new(1 << 20), false, Budget::new(0, 100, 0, 2), 0);
        let start = Instant::now();
        for _ in 0..6 {
            assert_eq!(r.request(T_IN, 0, Some((DATA, 512))).0, S_OK);
        }
        let elapsed = start.elapsed();
        assert!(elapsed >= Duration::from_millis(30), "took {elapsed:?}");
        assert_eq!(r.block.stats().requests.load(Ordering::Relaxed), 6);
    }

    #[test]
    fn paces_host_writeback() {
        let mut r = rig_with(MemDisk::new(8 << 20), false, Budget::unlimited(), 0);
        let chunk = 256 << 10;
        for i in 0..(PACE_BYTES / chunk) {
            assert_eq!(
                r.request(T_OUT, (i % 4) * 512, Some((DATA, chunk as u32)))
                    .0,
                S_OK
            );
        }
        assert_eq!(r.disk.writebacks.load(Ordering::SeqCst), 1);
        assert_eq!(
            r.disk.flushes.load(Ordering::SeqCst),
            0,
            "pacing is not a flush"
        );
    }

    #[test]
    fn oversized_requests_fail_without_io() {
        let mut r = rig_with(MemDisk::new(16 << 20), false, Budget::unlimited(), 0);
        // MAX_REQUEST_BYTES + 512 bytes, over the same guest buffer.
        r.h.mem.write_u32(HDR, T_OUT).unwrap();
        r.h.mem.write_u64(HDR + 8, 0).unwrap();
        r.h.mem.write_u8(STATUS, 0xff).unwrap();
        let mut chain = vec![(HDR, 16, false)];
        chain.extend(std::iter::repeat_n((DATA, 0xa0000, false), 204));
        chain.push((DATA, 0x80000, false));
        chain.push((DATA, 512, false));
        chain.push((STATUS, 1, true));
        let data: u64 = chain[1..chain.len() - 1]
            .iter()
            .map(|c| u64::from(c.1))
            .sum();
        assert_eq!(data, MAX_REQUEST_BYTES + 512);
        r.d.add_chain(&chain);
        r.h.notify(0);
        r.wait_used();
        assert_eq!(r.h.mem.read_u8(STATUS).unwrap(), S_IOERR);
        assert!(r.disk.log.lock().unwrap().is_empty());
    }

    #[test]
    fn discard_and_write_zeroes_when_the_backend_allows() {
        let mut disk = MemDisk::new(1 << 20);
        disk.discard = true;
        disk.data.get_mut().unwrap().fill(0xee);
        let mut r = rig_with(disk, false, Budget::unlimited(), 0);
        assert_ne!(r.h.offered_features() & (F_DISCARD | F_WRITE_ZEROES), 0);
        for (kind, sector, flags, expected) in [
            (T_DISCARD, 2u64, 0u32, S_OK),
            (T_WRITE_ZEROES, 8, 1, S_OK),
            (T_DISCARD, 0, 1, S_UNSUPP),
            (T_DISCARD, 4000, 0, S_IOERR),
        ] {
            r.h.mem.write_u64(DATA, sector).unwrap();
            r.h.mem.write_u32(DATA + 8, 2).unwrap();
            r.h.mem.write_u32(DATA + 12, flags).unwrap();
            assert_eq!(r.request(kind, 0, Some((DATA, 16))).0, expected);
        }
        let data = r.disk.data.lock().unwrap();
        assert_eq!(data[1023], 0xee);
        assert_eq!(data[1024..2048], [0; 1024]);
        assert_eq!(data[4096..5120], [0; 1024]);
        assert_eq!(data[0], 0xee);
        drop(data);
        // Without backend support the request types are not offered at all.
        let mut plain = rig();
        assert_eq!(plain.h.offered_features() & (F_DISCARD | F_WRITE_ZEROES), 0);
        assert_eq!(plain.request(T_DISCARD, 0, Some((DATA, 16))).0, S_UNSUPP);
    }

    #[test]
    fn event_idx_suppresses_notifications_and_interrupts() {
        let mut r = rig_with(
            MemDisk::new(1 << 20),
            false,
            Budget::unlimited(),
            VIRTIO_F_RING_EVENT_IDX,
        );
        // Interrupt only when used.idx passes 2 (reaches 3).
        r.d.set_used_event(2);
        for _ in 0..3 {
            r.submit(0, T_IN, 0, Some((DATA, 512)));
            r.wait_used();
        }
        // The first completion always interrupts; then only the third.
        assert_eq!(r.h.wait_msis(2), [MSI_BASE + 1, MSI_BASE + 1]);
        // An idle device asks to be notified about the next buffer.
        let deadline = Instant::now() + Duration::from_secs(5);
        while r.d.avail_event() != 3 {
            assert!(Instant::now() < deadline, "avail_event never armed");
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    #[test]
    fn shutdown_flushes_the_last_writes() {
        let mut r = rig();
        assert_eq!(r.request(T_OUT, 0, Some((DATA, 512))).0, S_OK);
        assert_eq!(r.disk.flushes.load(Ordering::SeqCst), 0);
        r.block.shutdown().unwrap();
        assert_eq!(r.disk.flushes.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn refuses_a_disk_that_is_not_whole_sectors() {
        let budget = Arc::new(Mutex::new(Budget::unlimited()));
        assert!(Block::new(Arc::new(MemDisk::new(1000)), false, "", budget.clone()).is_err());
        assert!(Block::new(Arc::new(MemDisk::new(0)), false, "", budget).is_err());
    }
}
