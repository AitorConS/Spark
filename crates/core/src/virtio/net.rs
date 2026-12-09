// SPDX-License-Identifier: Apache-2.0
//! virtio-net.
//!
//! The device exchanges plain Ethernet frames with a [`NetBackend`] and
//! keeps Spark's rules for a network that other parties share:
//!
//! - A chain is validated in full before it has any effect. A chain the
//!   driver built wrongly marks the device as needing a reset; a frame whose
//!   *contents* are wrong (from this guest or from the network) is dropped
//!   and counted. Neither ends the VM.
//! - No vCPU waits for the network. A notification only wakes the device's
//!   worker, which does the copying, the segmentation and the sending.
//! - What the host holds for the guest is bounded: frames that arrive while
//!   the guest has no receive buffers wait in a queue of fixed size and are
//!   dropped, and counted, beyond it.
//! - Each direction has its own rate budget, so frames other machines send
//!   to this VM can exhaust only its receive allowance.
//!
//! Offloads: the guest may send TCPv4 TSO frames with partial checksums and
//! receive them. The network behind the backend sees MSS-sized frames with
//! complete checksums, segmented here, unless it announced
//! ([`LinkCaps::large`]) that its gateway takes whole frames.

use super::net_gso::{self as gso, HDR_LEN, VnetHdr};
use super::queue::{DescChain, Queue, QueueError};
use super::{Activation, SavedDevice, VIRTIO_ID_NET, VirtioDevice, VirtioInterrupt};
use crate::budget::Budget;
use crate::mem::GuestMemory;
use crate::state::{Reader, Writer};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const RX: usize = 0;
const TX: usize = 1;
pub const QUEUE_SIZE: u16 = 256;

/// Largest Ethernet frame the device moves in either direction.
pub const MAX_FRAME: usize = 65536;
/// Smallest: an Ethernet header.
pub const MIN_FRAME: usize = 14;

pub const NET_F_CSUM: u64 = 1 << 0;
pub const NET_F_GUEST_CSUM: u64 = 1 << 1;
pub const NET_F_MTU: u64 = 1 << 3;
pub const NET_F_MAC: u64 = 1 << 5;
pub const NET_F_GUEST_TSO4: u64 = 1 << 7;
pub const NET_F_HOST_TSO4: u64 = 1 << 11;
pub const NET_F_MRG_RXBUF: u64 = 1 << 15;
pub const NET_F_STATUS: u64 = 1 << 16;

/// What the device offers. Mergeable receive buffers let a guest that
/// accepts TSO frames post small buffers instead of 64 KiB ones.
pub const FEATURES: u64 = NET_F_MAC
    | NET_F_STATUS
    | NET_F_MTU
    | NET_F_CSUM
    | NET_F_GUEST_CSUM
    | NET_F_HOST_TSO4
    | NET_F_GUEST_TSO4
    | NET_F_MRG_RXBUF;

/// Frames, and their bytes, held for a guest that has no receive buffers.
pub const RX_PENDING_FRAMES: usize = 512;
pub const RX_PENDING_BYTES: usize = 4 << 20;
/// How long the frame at the head of that queue may wait for buffers the
/// ring has too few of before it is dropped, so that one large frame cannot
/// stop delivery of everything behind it.
pub const RX_HEAD_WAIT: Duration = Duration::from_millis(100);
/// Burst allowance of each rate budget.
pub const BURST_BYTES: u64 = 256 << 10;
pub const BURST_PACKETS: u64 = 256;
/// Chains the worker takes from the transmit queue before it looks at the
/// receive side again.
const TX_BATCH: usize = 256;
/// How often the worker retries what a full backend or an empty budget
/// refused.
const RETRY: Duration = Duration::from_millis(1);

/// EtherType of the capability frames a Jerboa switch and the monitor
/// exchange. Only the monitor speaks that protocol: a guest's frame of this
/// type is never forwarded, or it could pose as the switch on another VM's
/// link.
pub const SWITCH_CAPS_ETHERTYPE: u16 = 0x88b5;

/// Where the device sends the guest's frames.
pub trait NetBackend: Send + Sync {
    /// Takes one complete Ethernet frame without blocking. Returns false
    /// when it has no room now: the device keeps the frame and offers it
    /// again. A backend whose link is down takes the frame and discards it,
    /// as an unplugged cable would.
    fn send(&self, frame: &[u8]) -> bool;
}

/// What the network behind the backend announced about itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkCaps {
    /// MTU of the network. Frames longer than this plus an Ethernet header
    /// arriving from it are whole TSO frames.
    pub mtu: u16,
    /// The gateway takes whole TSO frames with partial checksums.
    pub large: bool,
    pub gateway: [u8; 6],
}

/// Counters of the device, readable without its lock.
#[derive(Debug, Default)]
pub struct NetStats {
    pub tx_packets: AtomicU64,
    pub rx_packets: AtomicU64,
    pub tx_bytes: AtomicU64,
    pub rx_bytes: AtomicU64,
    pub rx_dropped_packets: AtomicU64,
    pub rx_dropped_bytes: AtomicU64,
    pub tx_dropped_packets: AtomicU64,
    /// Transmit chains the guest has queued and the device has not taken.
    pub pending_tx: AtomicU64,
    /// Receive chains the guest has posted and the device has not used.
    pub available_rx: AtomicU64,
}

/// Why the device stops serving its queues until the driver resets it.
#[derive(Debug)]
enum Fault {
    Queue(QueueError),
    /// The driver broke the protocol in a way the rings do not show.
    Driver(&'static str),
}

impl From<QueueError> for Fault {
    fn from(e: QueueError) -> Self {
        Fault::Queue(e)
    }
}
impl From<crate::mem::MemError> for Fault {
    fn from(e: crate::mem::MemError) -> Self {
        Fault::Queue(e.into())
    }
}
impl std::fmt::Display for Fault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Fault::Queue(e) => write!(f, "{e}"),
            Fault::Driver(why) => f.write_str(why),
        }
    }
}

/// One frame for the guest, with the offloads it arrives with.
struct RxFrame {
    hdr: VnetHdr,
    data: Vec<u8>,
}

struct Run {
    mem: GuestMemory,
    rx: Queue,
    tx: Queue,
    interrupt: Arc<dyn VirtioInterrupt>,
    features: u64,
}

/// Why a frame could not be given to the guest now.
enum Refused {
    /// The guest has posted too few buffers.
    NoBuffers,
    /// The receive budget is exhausted.
    NoBudget,
}

struct State {
    run: Option<Run>,
    caps: Option<LinkCaps>,
    pending: VecDeque<RxFrame>,
    pending_bytes: usize,
    /// Since when the head of `pending` has waited for buffers.
    head_wait: Option<Instant>,
    /// Segments of the transmit chain `tx_resume_head` already handed to the
    /// backend when it filled up mid-frame; the retry continues from there.
    tx_resume: usize,
    tx_resume_head: u16,
    rx_budget: Budget,
    tx_budget: Budget,
    /// Work for the worker.
    kick: bool,
    /// The worker has something to retry on a timer.
    retry: bool,
    /// Guest memory must not be touched (the VM is being captured).
    quiesced: bool,
    stop: bool,
    /// Scratch for assembling and segmenting frames.
    frame: Vec<u8>,
    staging: Vec<u8>,
}

struct Shared {
    mac: [u8; 6],
    mtu: u16,
    backend: OnceLock<Arc<dyn NetBackend>>,
    state: Mutex<State>,
    wake: Condvar,
    stats: NetStats,
}

/// The virtio-net device.
pub struct Net {
    shared: Arc<Shared>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl Net {
    /// A device with address `mac` on a network of `mtu` bytes. The rates
    /// apply to each direction separately; zero is unlimited.
    pub fn new(mac: [u8; 6], mtu: u16, bytes_per_s: u64, packets_per_s: u64) -> Self {
        let budget = || Budget::new(bytes_per_s, packets_per_s, BURST_BYTES, BURST_PACKETS);
        let shared = Arc::new(Shared {
            mac,
            mtu,
            backend: OnceLock::new(),
            state: Mutex::new(State {
                run: None,
                caps: None,
                pending: VecDeque::new(),
                pending_bytes: 0,
                head_wait: None,
                tx_resume: 0,
                tx_resume_head: 0,
                rx_budget: budget(),
                tx_budget: budget(),
                kick: false,
                retry: false,
                quiesced: false,
                stop: false,
                frame: Vec::new(),
                staging: vec![0; MAX_FRAME],
            }),
            wake: Condvar::new(),
            stats: NetStats::default(),
        });
        let worker = {
            let shared = shared.clone();
            std::thread::Builder::new()
                .name("virtio-net".into())
                .spawn(move || shared.work())
                .expect("spawning the virtio-net worker")
        };
        Self {
            shared,
            worker: Mutex::new(Some(worker)),
        }
    }

    /// Connects the device to its network. Until then, and for a device
    /// that never gets one, the guest's frames are discarded.
    pub fn attach(&self, backend: Arc<dyn NetBackend>) {
        let _ = self.shared.backend.set(backend);
    }

    pub fn mac(&self) -> [u8; 6] {
        self.shared.mac
    }

    pub fn stats(&self) -> &NetStats {
        &self.shared.stats
    }

    /// Records what the network announced, or `None` when the link was
    /// replaced by one that announced nothing.
    pub fn set_link(&self, caps: Option<LinkCaps>) {
        self.shared.state.lock().unwrap().caps = caps;
    }

    /// A frame arrived for the guest. Never blocks beyond the device lock:
    /// the frame is delivered, queued for the guest's next buffers, or
    /// dropped and counted.
    pub fn receive(&self, frame: &[u8]) {
        self.shared.receive(frame, None);
    }

    /// Like [`Net::receive`], for a frame that carries offloads (it comes
    /// straight from another guest). A header that does not describe the
    /// frame drops it.
    pub fn receive_offloaded(&self, frame: &[u8], hdr: VnetHdr) {
        self.shared.receive(frame, Some(hdr));
    }

    /// Stops the device from touching guest memory, for a capture of the
    /// VM. Frames that arrive meanwhile wait in the bounded queue.
    pub fn quiesce(&self) {
        self.shared.state.lock().unwrap().quiesced = true;
    }

    pub fn unquiesce(&self) {
        let mut st = self.shared.state.lock().unwrap();
        st.quiesced = false;
        st.kick = true;
        self.shared.wake.notify_all();
    }

    /// Stops the worker. The device stays inert afterwards.
    pub fn shutdown(&self) {
        {
            let mut st = self.shared.state.lock().unwrap();
            st.stop = true;
            st.run = None;
            self.shared.wake.notify_all();
        }
        if let Some(worker) = self.worker.lock().unwrap().take() {
            let _ = worker.join();
        }
    }
}

impl Drop for Net {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn ethertype(frame: &[u8]) -> u16 {
    u16::from_be_bytes([frame[12], frame[13]])
}

/// What happened to the chain at the head of the transmit queue.
enum Tx {
    /// Completed (sent or dropped): take the next one.
    Done,
    /// Left in the queue for a retry.
    Later,
}

impl Shared {
    fn drop_rx(&self, len: usize) {
        self.stats
            .rx_dropped_packets
            .fetch_add(1, Ordering::Relaxed);
        self.stats
            .rx_dropped_bytes
            .fetch_add(len as u64, Ordering::Relaxed);
    }

    fn fail(st: &mut State, error: Fault) {
        if let Some(run) = st.run.take() {
            run.interrupt.needs_reset(&error.to_string());
        }
        st.pending.clear();
        st.pending_bytes = 0;
        st.tx_resume = 0;
    }

    fn receive(&self, frame: &[u8], hdr: Option<VnetHdr>) {
        let len = frame.len();
        if !(MIN_FRAME..=MAX_FRAME).contains(&len) {
            return self.drop_rx(len);
        }
        let mut st = self.state.lock().unwrap();
        if st.run.is_none() {
            // No driver: nobody to keep the frame for.
            return self.drop_rx(len);
        }
        let hdr = match hdr {
            Some(h) => {
                // The sender is another guest: check everything it claims.
                let bad = h.flags & !(gso::F_NEEDS_CSUM | gso::F_DATA_VALID) != 0
                    || (h.is_gso() && gso::gso_count(frame, &h).is_err())
                    || (h.needs_csum()
                        && usize::from(h.csum_start) + usize::from(h.csum_offset) + 2 > len);
                if bad {
                    return self.drop_rx(len);
                }
                h
            }
            None => match st.caps {
                // Longer than the network's MTU: a whole TSO frame from the
                // gateway that announced them, or nothing we can deliver.
                Some(caps) if len > usize::from(caps.mtu) + MIN_FRAME => {
                    match gso::gso_describe(frame, usize::from(caps.mtu)) {
                        Ok(h) => h,
                        Err(_) => return self.drop_rx(len),
                    }
                }
                _ => VnetHdr::default(),
            },
        };
        if st.pending.is_empty() && !st.quiesced {
            // The common case: straight into the guest's buffers.
            match self.deliver(&mut st, &hdr, frame) {
                Ok(Ok(())) => return,
                Ok(Err(_)) => {}
                Err(e) => return Self::fail(&mut st, e),
            }
        }
        if st.pending.len() >= RX_PENDING_FRAMES || st.pending_bytes + len > RX_PENDING_BYTES {
            return self.drop_rx(len);
        }
        st.pending_bytes += len;
        st.pending.push_back(RxFrame {
            hdr,
            data: frame.to_vec(),
        });
        st.kick = true;
        self.wake.notify_all();
    }

    /// Gives one frame to the guest: `Ok(Ok(()))` when it was delivered or
    /// dropped for good, `Ok(Err(_))` when it must wait.
    fn deliver(
        &self,
        st: &mut State,
        hdr: &VnetHdr,
        frame: &[u8],
    ) -> Result<Result<(), Refused>, Fault> {
        let State {
            run,
            rx_budget,
            staging,
            head_wait,
            ..
        } = st;
        let Some(r) = run.as_mut() else {
            self.drop_rx(frame.len());
            return Ok(Ok(()));
        };
        let len = frame.len() as u64;
        let guest_csum = r.features & NET_F_GUEST_CSUM != 0;
        let guest_tso = guest_csum && r.features & NET_F_GUEST_TSO4 != 0;

        if hdr.is_gso() && !guest_tso {
            // A guest without TSO receives the segments it would have seen
            // on a wire, each in its own packet.
            let Ok(count) = gso::gso_count(frame, hdr) else {
                self.drop_rx(frame.len());
                return Ok(Ok(()));
            };
            if usize::from(r.rx.available(&r.mem)?) < count {
                return Ok(self.wait_or_drop(
                    head_wait,
                    frame.len(),
                    count > usize::from(r.rx.size()),
                ));
            }
            if !rx_budget.take(len, count as u64) {
                return Ok(Err(Refused::NoBudget));
            }
            for index in 0..count {
                let Ok(n) = gso::gso_segment(frame, hdr, index, staging) else {
                    self.drop_rx(frame.len());
                    return Ok(Ok(()));
                };
                // A segment the guest's buffers cannot hold is lost alone.
                if !Self::write_packet(r, &VnetHdr::default(), &staging[..n])? {
                    self.drop_rx(n);
                    continue;
                }
                self.count_rx(n);
            }
            *head_wait = None;
            Self::interrupt_rx(r)?;
            return Ok(Ok(()));
        }

        let plain = VnetHdr::default();
        let (hdr, data): (&VnetHdr, &[u8]) = if hdr.needs_csum() && !guest_csum {
            staging[..frame.len()].copy_from_slice(frame);
            if gso::complete_csum(&mut staging[..frame.len()], hdr).is_err() {
                self.drop_rx(frame.len());
                return Ok(Ok(()));
            }
            (&plain, &staging[..frame.len()])
        } else {
            (hdr, frame)
        };
        let available = r.rx.available(&r.mem)?;
        if available == 0 {
            return Ok(Err(Refused::NoBuffers));
        }
        if !rx_budget.take(len, 1) {
            return Ok(Err(Refused::NoBudget));
        }
        if !Self::write_packet(r, hdr, data)? {
            rx_budget.refund(len, 1);
            // The buffers posted now cannot hold it. Without mergeable
            // buffers they never will; with them, more may come.
            let hopeless = r.features & NET_F_MRG_RXBUF == 0;
            return Ok(self.wait_or_drop(head_wait, frame.len(), hopeless));
        }
        *head_wait = None;
        self.count_rx(data.len());
        Self::interrupt_rx(r)?;
        Ok(Ok(()))
    }

    /// A frame the ring has too few buffers for waits a bounded time.
    fn wait_or_drop(
        &self,
        head_wait: &mut Option<Instant>,
        len: usize,
        hopeless: bool,
    ) -> Result<(), Refused> {
        let since = *head_wait.get_or_insert_with(Instant::now);
        if hopeless || since.elapsed() >= RX_HEAD_WAIT {
            *head_wait = None;
            self.drop_rx(len);
            return Ok(());
        }
        Err(Refused::NoBuffers)
    }

    fn count_rx(&self, len: usize) {
        self.stats.rx_packets.fetch_add(1, Ordering::Relaxed);
        self.stats.rx_bytes.fetch_add(len as u64, Ordering::Relaxed);
    }

    fn interrupt_rx(r: &mut Run) -> Result<(), Fault> {
        if r.rx.needs_interrupt(&r.mem)? {
            r.interrupt.signal_queue(RX);
        }
        Ok(())
    }

    /// Writes header and frame as one virtio packet. Returns false, leaving
    /// the queue as it was, when the buffers available cannot hold it.
    fn write_packet(r: &mut Run, hdr: &VnetHdr, data: &[u8]) -> Result<bool, Fault> {
        let total = HDR_LEN + data.len();
        let mergeable = r.features & NET_F_MRG_RXBUF != 0;
        let mut chains: Vec<DescChain> = Vec::new();
        let mut room = 0usize;
        while room < total {
            let chain = if mergeable || chains.is_empty() {
                r.rx.pop(&r.mem)?
            } else {
                None
            };
            let Some(chain) = chain else {
                for _ in &chains {
                    r.rx.undo_pop();
                }
                return Ok(false);
            };
            let space = chain.writable_len() as usize;
            if space < HDR_LEN && chains.is_empty() {
                // The header may not be split across buffers.
                r.rx.undo_pop();
                return Err(Fault::Driver("receive buffer smaller than the header"));
            }
            room += space;
            chains.push(chain);
        }
        let header = hdr.encode(chains.len() as u16);
        let mut done = 0usize;
        for chain in &chains {
            let mut written = 0usize;
            for s in &chain.writable {
                if done == total {
                    break;
                }
                let mut at = 0usize;
                let n = (s.len as usize).min(total - done);
                while at < n {
                    let pos = done + at;
                    let piece: &[u8] = if pos < HDR_LEN {
                        &header[pos..HDR_LEN.min(pos + (n - at))]
                    } else {
                        &data[pos - HDR_LEN..pos - HDR_LEN + (n - at)]
                    };
                    r.mem.write(s.addr + at as u64, piece)?;
                    at += piece.len();
                }
                done += n;
                written += n;
            }
            r.rx.add_used(&r.mem, chain.head, written as u32)?;
        }
        Ok(true)
    }

    /// Moves queued frames into the guest's buffers. Returns true when some
    /// are left waiting for the budget (a timer retry) rather than for the
    /// guest.
    fn flush_rx(&self, st: &mut State) -> Result<bool, Fault> {
        loop {
            let Some(next) = st.pending.pop_front() else {
                if let Some(r) = st.run.as_mut() {
                    r.rx.disable_notification(&r.mem)?;
                }
                return Ok(false);
            };
            match self.deliver(st, &next.hdr, &next.data)? {
                Ok(()) => st.pending_bytes -= next.data.len(),
                Err(why) => {
                    st.pending.push_front(next);
                    let timed = matches!(why, Refused::NoBudget) || st.head_wait.is_some();
                    let Some(r) = st.run.as_mut() else {
                        return Ok(false);
                    };
                    // Ask to hear about new buffers; if some arrived while
                    // asking, look again.
                    if matches!(why, Refused::NoBuffers)
                        && st.head_wait.is_none()
                        && r.rx.enable_notification(&r.mem)?
                    {
                        continue;
                    }
                    return Ok(timed);
                }
            }
        }
    }

    /// What a transmit frame costs against the rate limits: the frames and
    /// bytes it stands for on a wire. A TSO frame is charged one packet and
    /// one copy of its headers per segment, however it then leaves, so
    /// `gso_size` cannot multiply the cap.
    fn tx_cost(frame: &[u8], hdr: &VnetHdr) -> (u64, u64) {
        if hdr.is_gso()
            && let (Ok(count), Ok(headers)) =
                (gso::gso_count(frame, hdr), gso::gso_headers(frame, hdr))
            && count > 1
        {
            return ((frame.len() + (count - 1) * headers) as u64, count as u64);
        }
        (frame.len() as u64, 1)
    }

    /// Hands a frame to the network. Returns false when the backend filled
    /// up; `tx_resume` then remembers how many segments already went.
    fn to_network(
        &self,
        backend: &dyn NetBackend,
        caps: Option<LinkCaps>,
        frame: &mut [u8],
        hdr: &VnetHdr,
        staging: &mut [u8],
        tx_resume: &mut usize,
    ) -> bool {
        if hdr.is_gso() {
            let Ok(count) = gso::gso_count(frame, hdr) else {
                self.stats
                    .tx_dropped_packets
                    .fetch_add(1, Ordering::Relaxed);
                return true;
            };
            if *tx_resume == 0
                && let Some(caps) = caps
                && caps.large
                && frame[..6] == caps.gateway
            {
                let mut whole = frame.to_vec();
                if gso::gso_whole(&mut whole, hdr).is_ok() {
                    return backend.send(&whole);
                }
            }
            for index in *tx_resume..count {
                let Ok(n) = gso::gso_segment(frame, hdr, index, staging) else {
                    self.stats
                        .tx_dropped_packets
                        .fetch_add(1, Ordering::Relaxed);
                    break;
                };
                if !backend.send(&staging[..n]) {
                    *tx_resume = index;
                    return false;
                }
            }
            *tx_resume = 0;
            return true;
        }
        if ethertype(frame) == SWITCH_CAPS_ETHERTYPE {
            return true;
        }
        if hdr.needs_csum() && gso::complete_csum(frame, hdr).is_err() {
            self.stats
                .tx_dropped_packets
                .fetch_add(1, Ordering::Relaxed);
            return true;
        }
        backend.send(frame)
    }

    /// Handles the chain at the head of the transmit queue.
    fn transmit_one(&self, st: &mut State, chain: &DescChain) -> Result<Tx, Fault> {
        let State {
            run,
            caps,
            tx_resume,
            tx_resume_head,
            tx_budget,
            frame,
            staging,
            ..
        } = st;
        let r = run.as_mut().expect("transmit without a driver");
        let len = chain.readable_len() as usize;
        if len < HDR_LEN + MIN_FRAME {
            return Err(Fault::Driver("transmit chain shorter than a frame"));
        }
        frame.resize(len, 0);
        let mut at = 0;
        for s in &chain.readable {
            r.mem.read(s.addr, &mut frame[at..at + s.len as usize])?;
            at += s.len as usize;
        }
        let hdr = VnetHdr::decode(frame[..HDR_LEN].try_into().unwrap());
        // A driver may only use the offloads it negotiated.
        if hdr.flags & !gso::F_NEEDS_CSUM != 0
            || (hdr.needs_csum() && r.features & NET_F_CSUM == 0)
            || (hdr.is_gso()
                && (hdr.gso_type != gso::GSO_TCPV4 || r.features & NET_F_HOST_TSO4 == 0))
        {
            return Err(Fault::Driver("transmit offload not negotiated"));
        }
        let body = &mut frame[HDR_LEN..];
        if *tx_resume != 0 && (*tx_resume_head != chain.head || !hdr.is_gso()) {
            // Not the frame that was cut short: start over.
            *tx_resume = 0;
        }
        let (bytes, packets) = Self::tx_cost(body, &hdr);
        // A frame cut short already paid for all of its segments.
        if *tx_resume == 0 && !tx_budget.take(bytes, packets) {
            return Ok(Tx::Later);
        }
        let sent = match self.backend.get() {
            Some(backend) => self.to_network(&**backend, *caps, body, &hdr, staging, tx_resume),
            None => true,
        };
        if !sent {
            if *tx_resume != 0 {
                *tx_resume_head = chain.head;
            } else {
                tx_budget.refund(bytes, packets);
            }
            return Ok(Tx::Later);
        }
        r.tx.add_used(&r.mem, chain.head, 0)?;
        self.stats.tx_packets.fetch_add(1, Ordering::Relaxed);
        self.stats
            .tx_bytes
            .fetch_add(body.len() as u64, Ordering::Relaxed);
        Ok(Tx::Done)
    }

    /// Sends what the guest queued. Returns true when a chain was left for
    /// a timer retry.
    fn transmit(&self, st: &mut State) -> Result<bool, Fault> {
        let mut completed = false;
        let mut later = false;
        let mut taken = 0;
        while let Some(r) = st.run.as_mut() {
            if taken == TX_BATCH {
                // More may be waiting: come back after the receive side.
                st.kick = true;
                break;
            }
            let Some(chain) = r.tx.pop(&r.mem)? else {
                // Ask to hear about the next frame; if one arrived while
                // asking, take it now.
                if r.tx.enable_notification(&r.mem)? {
                    continue;
                }
                break;
            };
            r.tx.disable_notification(&r.mem)?;
            taken += 1;
            match self.transmit_one(st, &chain)? {
                Tx::Done => completed = true,
                Tx::Later => {
                    st.run.as_mut().expect("driver").tx.undo_pop();
                    later = true;
                    break;
                }
            }
        }
        if completed
            && let Some(r) = st.run.as_mut()
            && r.tx.needs_interrupt(&r.mem)?
        {
            r.interrupt.signal_queue(TX);
        }
        Ok(later)
    }

    fn depths(&self, st: &State) {
        let (tx, rx) = match &st.run {
            Some(r) => (
                r.tx.available(&r.mem).unwrap_or(0),
                r.rx.available(&r.mem).unwrap_or(0),
            ),
            None => (0, 0),
        };
        self.stats
            .pending_tx
            .store(u64::from(tx), Ordering::Relaxed);
        self.stats
            .available_rx
            .store(u64::from(rx), Ordering::Relaxed);
    }

    fn work(&self) {
        let mut st = self.state.lock().unwrap();
        loop {
            while !st.stop && !st.kick {
                if st.retry && !st.quiesced {
                    let (guard, timeout) = self.wake.wait_timeout(st, RETRY).unwrap();
                    st = guard;
                    if timeout.timed_out() {
                        break;
                    }
                } else {
                    st = self.wake.wait(st).unwrap();
                }
            }
            if st.stop {
                return;
            }
            st.kick = false;
            st.retry = false;
            if st.quiesced || st.run.is_none() {
                continue;
            }
            let result = (|| {
                let rx_later = self.flush_rx(&mut st)?;
                let tx_later = self.transmit(&mut st)?;
                Ok(rx_later || tx_later)
            })();
            match result {
                Ok(later) => st.retry = later,
                Err(e) => Self::fail(&mut st, e),
            }
            self.depths(&st);
        }
    }
}

impl VirtioDevice for Net {
    fn device_type(&self) -> u32 {
        VIRTIO_ID_NET
    }
    fn queue_sizes(&self) -> &[u16] {
        &[QUEUE_SIZE, QUEUE_SIZE]
    }
    fn features(&self) -> u64 {
        FEATURES
    }

    fn read_config(&self, offset: u64, data: &mut [u8]) {
        // mac, status (link up), max_virtqueue_pairs, mtu.
        let mut config = [0u8; 12];
        config[..6].copy_from_slice(&self.shared.mac);
        config[6..8].copy_from_slice(&1u16.to_le_bytes());
        config[8..10].copy_from_slice(&1u16.to_le_bytes());
        config[10..12].copy_from_slice(&self.shared.mtu.to_le_bytes());
        for (i, b) in data.iter_mut().enumerate() {
            *b = usize::try_from(offset)
                .ok()
                .and_then(|o| config.get(o.checked_add(i)?))
                .copied()
                .unwrap_or(0);
        }
    }

    fn activate(&self, mut activation: Activation) -> Result<(), String> {
        let mut take = |i: usize| activation.queues.get_mut(i).and_then(Option::take);
        let rx = take(RX).ok_or("the receive queue is not enabled")?;
        let mut tx = take(TX).ok_or("the transmit queue is not enabled")?;
        tx.set_max_chain_bytes((HDR_LEN + MAX_FRAME) as u64);
        let mut st = self.shared.state.lock().unwrap();
        if st.stop {
            return Err("the device was shut down".into());
        }
        st.tx_resume = 0;
        st.head_wait = None;
        st.run = Some(Run {
            mem: activation.mem,
            rx,
            tx,
            interrupt: activation.interrupt,
            features: activation.features,
        });
        st.kick = true;
        self.shared.wake.notify_all();
        Ok(())
    }

    fn notify(&self, _queue: usize) {
        // New receive buffers or new frames to send: both are the worker's.
        let mut st = self.shared.state.lock().unwrap();
        st.kick = true;
        self.shared.wake.notify_all();
    }

    fn save(&self) -> Result<SavedDevice, String> {
        let mut st = self.shared.state.lock().unwrap();
        // The worker only touches guest memory under this lock: once the
        // flag is set the rings rest.
        st.quiesced = true;
        let mut w = Writer::new();
        w.u64(st.tx_resume as u64);
        w.u16(st.tx_resume_head);
        let queues = match st.run.as_ref() {
            Some(run) => vec![Some(run.rx.state()), Some(run.tx.state())],
            None => vec![None, None],
        };
        Ok(SavedDevice {
            queues,
            extra: w.finish(),
        })
    }

    fn thaw(&self) {
        self.unquiesce();
    }

    fn restore(&self, activation: Option<Activation>, extra: &[u8]) -> Result<(), String> {
        let mut r = Reader::new(extra);
        let tx_resume = usize::try_from(r.u64()?).map_err(|_| "saved transmit position")?;
        let tx_resume_head = r.u16()?;
        r.end()?;
        // At rest until the machine thaws it. Frames the network delivers
        // meanwhile wait in the bounded queue.
        self.shared.state.lock().unwrap().quiesced = true;
        if let Some(activation) = activation {
            self.activate(activation)?;
            let mut st = self.shared.state.lock().unwrap();
            st.tx_resume = tx_resume;
            st.tx_resume_head = tx_resume_head;
        }
        Ok(())
    }

    fn reset(&self) {
        // The worker only touches guest memory under this lock, so when it
        // is released nothing of the old session remains in use.
        let mut st = self.shared.state.lock().unwrap();
        st.run = None;
        st.pending.clear();
        st.pending_bytes = 0;
        st.tx_resume = 0;
        st.head_wait = None;
        st.retry = false;
    }
}

#[cfg(test)]
mod tests {
    use super::gso::testing::{checksums_ok, offload, tcp_frame};
    use super::*;
    use crate::virtio::pci::testing::Harness;
    use crate::virtio::queue::testing::Driver;
    use crate::virtio::{STATUS_NEEDS_RESET, VIRTIO_F_RING_EVENT_IDX, VIRTIO_F_VERSION_1};
    use std::sync::atomic::AtomicUsize;

    const V1: u64 = VIRTIO_F_VERSION_1;
    const MAC: [u8; 6] = [2, 0, 0, 0, 0, 1];
    const GATEWAY: [u8; 6] = [2, 0, 0, 0, 0, 2];

    /// Collects what the device sends; refuses once `room` frames are held.
    struct Wire {
        frames: Mutex<Vec<Vec<u8>>>,
        room: AtomicUsize,
    }
    impl NetBackend for Wire {
        fn send(&self, frame: &[u8]) -> bool {
            let mut frames = self.frames.lock().unwrap();
            if frames.len() >= self.room.load(Ordering::SeqCst) {
                return false;
            }
            frames.push(frame.to_vec());
            true
        }
    }
    impl Wire {
        fn count(&self) -> usize {
            self.frames.lock().unwrap().len()
        }
    }

    struct Rig {
        wire: Arc<Wire>,
        net: Arc<Net>,
        h: Harness,
        /// Next free guest address for a buffer.
        next: u64,
    }

    fn rig_with(bytes_per_s: u64, packets_per_s: u64) -> Rig {
        let wire = Arc::new(Wire {
            frames: Mutex::new(Vec::new()),
            room: AtomicUsize::new(usize::MAX),
        });
        let net = Arc::new(Net::new(MAC, 1500, bytes_per_s, packets_per_s));
        net.attach(wire.clone());
        let h = Harness::new(net.clone(), GuestMemory::for_test(0, 0x80_0000), false);
        Rig {
            wire,
            net,
            h,
            next: 0x10_0000,
        }
    }
    fn rig() -> Rig {
        rig_with(0, 0)
    }

    /// The worker runs on its own thread: wait for what it should do.
    fn eventually(what: &str, mut done: impl FnMut() -> bool) {
        let until = Instant::now() + Duration::from_secs(5);
        while !done() {
            assert!(Instant::now() < until, "timed out waiting for {what}");
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    impl Rig {
        fn start(&self, features: u64) -> Vec<Driver> {
            self.h.start(features | V1, 0x10000, true)
        }
        fn alloc(&mut self, len: usize) -> u64 {
            let at = self.next;
            self.next += (len as u64 + 15) & !15;
            at
        }
        /// Queues `frame` for transmission behind `hdr` and notifies.
        fn send(&mut self, tx: &mut Driver, hdr: &VnetHdr, frame: &[u8]) -> u16 {
            let at = self.alloc(HDR_LEN + frame.len());
            self.h.mem.write(at, &hdr.encode(0)).unwrap();
            self.h.mem.write(at + HDR_LEN as u64, frame).unwrap();
            // Header and frame in separate descriptors, as drivers do.
            let head = tx.add_chain(&[
                (at, HDR_LEN as u32, false),
                (at + HDR_LEN as u64, frame.len() as u32, false),
            ]);
            self.h.notify(TX);
            head
        }
        /// Posts one receive buffer of `len` bytes; returns its address.
        fn post(&mut self, rx: &mut Driver, len: usize) -> u64 {
            let at = self.alloc(len);
            rx.add_chain(&[(at, len as u32, true)]);
            at
        }
        fn read(&self, at: u64, len: usize) -> Vec<u8> {
            let mut b = vec![0; len];
            self.h.mem.read(at, &mut b).unwrap();
            b
        }
        fn rx_dropped(&self) -> u64 {
            self.net.stats().rx_dropped_packets.load(Ordering::SeqCst)
        }
    }

    fn arp() -> Vec<u8> {
        let mut f = vec![0u8; 60];
        f[..6].fill(0xff);
        f[6..12].copy_from_slice(&MAC);
        f[12..14].copy_from_slice(&[0x08, 0x06]);
        f
    }

    #[test]
    fn offers_its_features_and_configuration() {
        let r = rig();
        let offered = r.h.offered_features();
        assert_eq!(offered & 0x00ff_ffff, FEATURES);
        assert_ne!(offered & VIRTIO_F_RING_EVENT_IDX, 0);
        let mut config = [0u8; 16];
        r.net.read_config(0, &mut config);
        assert_eq!(&config[..6], &MAC);
        assert_eq!(&config[6..12], &[1, 0, 1, 0, 0xdc, 0x05]);
        assert_eq!(&config[12..], &[0; 4]);
    }

    #[test]
    fn a_guest_frame_reaches_the_network() {
        let mut r = rig();
        let mut d = r.start(0);
        let frame = arp();
        let head = r.send(&mut d[TX], &VnetHdr::default(), &frame);
        eventually("the frame", || r.wire.count() == 1);
        assert_eq!(r.wire.frames.lock().unwrap()[0], frame);
        eventually("the completion", || d[TX].used_idx() == 1);
        assert_eq!(d[TX].take_used(), Some((head, 0)));
        assert_eq!(r.net.stats().tx_packets.load(Ordering::SeqCst), 1);
        assert_eq!(r.net.stats().tx_bytes.load(Ordering::SeqCst), 60);
        assert_eq!(
            r.h.wait_msis(1),
            vec![crate::virtio::pci::testing::MSI_BASE + 2]
        );
    }

    #[test]
    fn partial_checksums_are_completed_for_the_network() {
        let mut r = rig();
        let mut d = r.start(NET_F_CSUM);
        let good = tcp_frame(b"hello, network", 0x18);
        let mut partial = good.clone();
        let hdr = offload(&mut partial, None);
        r.send(&mut d[TX], &hdr, &partial);
        eventually("the frame", || r.wire.count() == 1);
        assert_eq!(r.wire.frames.lock().unwrap()[0], good);
    }

    #[test]
    fn tso_frames_are_segmented_for_the_network() {
        let mut r = rig();
        let mut d = r.start(NET_F_CSUM | NET_F_HOST_TSO4);
        let payload: Vec<u8> = (0..5000u32).map(|i| (i % 251) as u8).collect();
        let mut frame = tcp_frame(&payload, 0x18);
        let hdr = offload(&mut frame, Some(1460));
        r.send(&mut d[TX], &hdr, &frame);
        eventually("four segments", || r.wire.count() == 4);
        eventually("the completion", || d[TX].used_idx() == 1);
        let frames = r.wire.frames.lock().unwrap();
        let mut joined = Vec::new();
        for f in frames.iter() {
            assert!(f.len() <= 1514);
            assert!(checksums_ok(f));
            joined.extend_from_slice(&f[54..]);
        }
        assert_eq!(joined, payload);
        // One guest packet, however many frames it became.
        assert_eq!(r.net.stats().tx_packets.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_gateway_that_takes_large_frames_gets_them_whole() {
        let mut r = rig();
        r.net.set_link(Some(LinkCaps {
            mtu: 1500,
            large: true,
            gateway: GATEWAY,
        }));
        let mut d = r.start(NET_F_CSUM | NET_F_HOST_TSO4);
        let mut frame = tcp_frame(&[7; 5000], 0x18);
        let hdr = offload(&mut frame, Some(1460));
        r.send(&mut d[TX], &hdr, &frame);
        eventually("the frame", || r.wire.count() == 1);
        {
            let frames = r.wire.frames.lock().unwrap();
            assert_eq!(frames[0].len(), frame.len());
            // Described back, it segments into valid packets.
            let again = gso::gso_describe(&frames[0], 1500).unwrap();
            assert_eq!(gso::gso_count(&frames[0], &again), Ok(4));
        }
        // To any other destination it is segmented.
        frame[..6].copy_from_slice(&[2, 0, 0, 0, 0, 9]);
        r.send(&mut d[TX], &hdr, &frame);
        eventually("the segments", || r.wire.count() == 5);
    }

    #[test]
    fn a_full_network_delays_frames_without_losing_or_repeating_them() {
        let mut r = rig();
        let mut d = r.start(NET_F_CSUM | NET_F_HOST_TSO4);
        // Room for two of the four segments.
        r.wire.room.store(2, Ordering::SeqCst);
        let payload: Vec<u8> = (0..4000u32).map(|i| (i % 199) as u8).collect();
        let mut frame = tcp_frame(&payload, 0x18);
        let hdr = offload(&mut frame, Some(1000));
        r.send(&mut d[TX], &hdr, &frame);
        r.send(&mut d[TX], &VnetHdr::default(), &arp());
        eventually("two segments", || r.wire.count() == 2);
        std::thread::sleep(Duration::from_millis(20));
        assert_eq!(
            d[TX].used_idx(),
            0,
            "nothing completes while it is cut short"
        );
        r.wire.room.store(usize::MAX, Ordering::SeqCst);
        eventually("everything", || r.wire.count() == 5);
        eventually("both completions", || d[TX].used_idx() == 2);
        let frames = r.wire.frames.lock().unwrap();
        let joined: Vec<u8> = frames[..4].iter().flat_map(|f| f[54..].to_vec()).collect();
        assert_eq!(joined, payload);
        assert_eq!(frames[4], arp());
    }

    #[test]
    fn a_frame_shorter_than_its_header_needs_reset() {
        let mut r = rig();
        let mut d = r.start(0);
        let at = r.alloc(64);
        d[TX].add_chain(&[(at, 20, false)]);
        r.h.notify(TX);
        eventually("the reset request", || {
            r.h.status() & STATUS_NEEDS_RESET != 0
        });
        assert_eq!(r.wire.count(), 0);
        // The driver resets and the device works again.
        let mut d = r.start(0);
        r.send(&mut d[TX], &VnetHdr::default(), &arp());
        eventually("the frame", || r.wire.count() == 1);
    }

    #[test]
    fn an_offload_that_was_not_negotiated_needs_reset() {
        let mut r = rig();
        let mut d = r.start(0);
        let mut frame = tcp_frame(&[1; 3000], 0x18);
        let hdr = offload(&mut frame, Some(1000));
        r.send(&mut d[TX], &hdr, &frame);
        eventually("the reset request", || {
            r.h.status() & STATUS_NEEDS_RESET != 0
        });
        assert_eq!(r.wire.count(), 0);
    }

    #[test]
    fn bad_frame_contents_are_dropped_not_fatal() {
        let mut r = rig();
        let mut d = r.start(NET_F_CSUM | NET_F_HOST_TSO4);
        // A "TSO" frame that is not TCP, and a checksum offset past the end.
        let mut frame = tcp_frame(&[1; 3000], 0x18);
        let hdr = offload(&mut frame, Some(1000));
        frame[23] = 17;
        r.send(&mut d[TX], &hdr, &frame);
        let wild = VnetHdr {
            flags: gso::F_NEEDS_CSUM,
            csum_start: 5000,
            ..VnetHdr::default()
        };
        r.send(&mut d[TX], &wild, &arp());
        // And a guest frame posing as the switch's capability frame.
        let mut caps = arp();
        caps[12..14].copy_from_slice(&SWITCH_CAPS_ETHERTYPE.to_be_bytes());
        r.send(&mut d[TX], &VnetHdr::default(), &caps);
        r.send(&mut d[TX], &VnetHdr::default(), &arp());
        eventually("the completions", || d[TX].used_idx() == 4);
        assert_eq!(*r.wire.frames.lock().unwrap(), vec![arp()]);
        assert_eq!(r.h.status() & STATUS_NEEDS_RESET, 0);
        assert_eq!(r.net.stats().tx_dropped_packets.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn a_saved_interface_continues_in_a_new_one() {
        let mut r = rig();
        let mut d = r.start(0);
        let frame = arp();
        r.send(&mut d[TX], &VnetHdr::default(), &frame);
        eventually("the completion", || d[TX].used_idx() == 1);
        d[TX].take_used();
        let at = r.post(&mut d[RX], 2048);
        r.h.notify(RX);
        r.h.take_msis();
        let saved = r.h.save();
        // At rest, a frame from the network does not reach guest memory.
        r.net.receive(&tcp_frame(b"while saved", 0x18));
        assert!(d[RX].take_used().is_none());

        let wire = Arc::new(Wire {
            frames: Mutex::new(Vec::new()),
            room: AtomicUsize::new(usize::MAX),
        });
        let net = Arc::new(Net::new(MAC, 1500, 0, 0));
        net.attach(wire.clone());
        let h2 = Harness::new(net.clone(), r.h.mem.clone(), false);
        h2.restore_checked(&saved);
        assert_eq!(h2.config_space(), r.h.config_space());

        // Receive into the buffer the guest posted before the capture.
        let incoming = tcp_frame(b"after the restore", 0x18);
        net.receive(&incoming);
        eventually("the frame", || d[RX].used_idx() == 1);
        assert_eq!(
            d[RX].take_used(),
            Some((0, (HDR_LEN + incoming.len()) as u32))
        );
        assert_eq!(r.read(at + HDR_LEN as u64, incoming.len()), incoming);
        // Transmit continues at the next index of the same ring.
        let at = r.alloc(HDR_LEN + frame.len());
        r.h.mem.write(at, &VnetHdr::default().encode(0)).unwrap();
        r.h.mem.write(at + HDR_LEN as u64, &frame).unwrap();
        let head = d[TX].add_chain(&[(at, (HDR_LEN + frame.len()) as u32, false)]);
        h2.notify(TX);
        eventually("the frame on the new wire", || wire.count() == 1);
        eventually("the completion", || d[TX].used_idx() == 2);
        assert_eq!(d[TX].take_used(), Some((head, 0)));
        assert_eq!(wire.frames.lock().unwrap()[0], frame);
        assert_eq!(r.wire.count(), 1, "the saved interface sent nothing more");
    }

    #[test]
    fn a_network_frame_reaches_the_guest() {
        let mut r = rig();
        let mut d = r.start(0);
        let at = r.post(&mut d[RX], 2048);
        r.h.notify(RX);
        let frame = tcp_frame(b"to the guest", 0x18);
        r.net.receive(&frame);
        assert_eq!(d[RX].take_used(), Some((0, (HDR_LEN + frame.len()) as u32)));
        // A plain header that says one buffer, then the frame.
        assert_eq!(r.read(at, HDR_LEN), [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0]);
        assert_eq!(r.read(at + HDR_LEN as u64, frame.len()), frame);
        assert_eq!(r.net.stats().rx_packets.load(Ordering::SeqCst), 1);
        assert_eq!(
            r.h.take_msis(),
            vec![crate::virtio::pci::testing::MSI_BASE + 1]
        );
    }

    #[test]
    fn mergeable_buffers_share_one_frame() {
        let mut r = rig();
        let mut d = r.start(NET_F_MRG_RXBUF);
        let a = r.post(&mut d[RX], 1000);
        let b = r.post(&mut d[RX], 1000);
        let c = r.post(&mut d[RX], 1000);
        let frame = tcp_frame(&[0xab; 1400], 0x18);
        r.net.receive(&frame);
        let total = HDR_LEN + frame.len();
        assert_eq!(d[RX].take_used(), Some((0, 1000)));
        assert_eq!(d[RX].take_used(), Some((1, (total - 1000) as u32)));
        assert_eq!(d[RX].take_used(), None);
        assert_eq!(r.read(a + 10, 2), [2, 0], "num_buffers");
        let mut got = r.read(a + HDR_LEN as u64, 1000 - HDR_LEN);
        got.extend(r.read(b, total - 1000));
        assert_eq!(got, frame);
        // The third buffer takes the next frame.
        r.net.receive(&arp());
        assert_eq!(d[RX].take_used(), Some((2, (HDR_LEN + 60) as u32)));
        assert_eq!(r.read(c + 10, 2), [1, 0]);
    }

    #[test]
    fn frames_wait_for_buffers_within_a_bound() {
        let mut r = rig();
        let mut d = r.start(VIRTIO_F_RING_EVENT_IDX);
        let frame = arp();
        for _ in 0..RX_PENDING_FRAMES + 10 {
            r.net.receive(&frame);
        }
        assert_eq!(r.rx_dropped(), 10);
        // The device asked to hear about the first buffer.
        eventually("the notification request", || d[RX].avail_event() == 0);
        let at = r.post(&mut d[RX], 256);
        r.post(&mut d[RX], 256);
        r.h.notify(RX);
        eventually("two deliveries", || d[RX].used_idx() == 2);
        assert_eq!(r.read(at + HDR_LEN as u64, 60), frame);
        assert_eq!(r.net.stats().rx_packets.load(Ordering::SeqCst), 2);
        // Out-of-range frames never enter the queue.
        r.net.receive(&[0; 13]);
        r.net.receive(&vec![0; MAX_FRAME + 1]);
        assert_eq!(r.rx_dropped(), 12);
    }

    #[test]
    fn a_frame_too_large_for_plain_buffers_is_dropped_alone() {
        let mut r = rig();
        let mut d = r.start(0);
        let at = r.post(&mut d[RX], 256);
        r.net.receive(&tcp_frame(&[1; 1000], 0x18));
        assert_eq!(r.rx_dropped(), 1);
        assert_eq!(d[RX].used_idx(), 0, "the buffer stays for the next frame");
        r.net.receive(&arp());
        assert_eq!(d[RX].take_used(), Some((0, (HDR_LEN + 60) as u32)));
        assert_eq!(r.read(at + HDR_LEN as u64, 60), arp());
    }

    fn large_from_gateway(payload: &[u8]) -> Vec<u8> {
        let mut frame = tcp_frame(payload, 0x18);
        let hdr = offload(&mut frame, Some(1460));
        gso::gso_whole(&mut frame, &hdr).unwrap();
        frame
    }

    #[test]
    fn a_large_frame_from_the_gateway_arrives_as_tso() {
        let mut r = rig();
        r.net.set_link(Some(LinkCaps {
            mtu: 1500,
            large: true,
            gateway: GATEWAY,
        }));
        let mut d = r.start(NET_F_GUEST_CSUM | NET_F_GUEST_TSO4 | NET_F_MRG_RXBUF);
        let mut buffers = Vec::new();
        for _ in 0..4 {
            buffers.push(r.post(&mut d[RX], 2048));
        }
        let frame = large_from_gateway(&[0x42; 5000]);
        r.net.receive(&frame);
        assert_eq!(d[RX].used_idx(), 3);
        let raw: [u8; HDR_LEN] = r.read(buffers[0], HDR_LEN).try_into().unwrap();
        let hdr = VnetHdr::decode(&raw);
        assert_eq!(hdr.gso_type, gso::GSO_TCPV4);
        assert_eq!(hdr.gso_size, 1460);
        assert_eq!((hdr.csum_start, hdr.csum_offset), (34, 16));
        assert_eq!(&raw[10..], &[3, 0]);
        assert_eq!(r.net.stats().rx_packets.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_guest_without_tso_gets_the_segments() {
        let mut r = rig();
        r.net.set_link(Some(LinkCaps {
            mtu: 1500,
            large: true,
            gateway: GATEWAY,
        }));
        let mut d = r.start(0);
        let payload: Vec<u8> = (0..5000u32).map(|i| (i % 241) as u8).collect();
        let frame = large_from_gateway(&payload);
        // Too few buffers: the frame waits, and is not delivered in part.
        let mut buffers = vec![r.post(&mut d[RX], 2048), r.post(&mut d[RX], 2048)];
        r.net.receive(&frame);
        assert_eq!(d[RX].used_idx(), 0);
        buffers.push(r.post(&mut d[RX], 2048));
        buffers.push(r.post(&mut d[RX], 2048));
        r.h.notify(RX);
        eventually("four segments", || d[RX].used_idx() == 4);
        let mut joined = Vec::new();
        for at in buffers {
            let (_, len) = d[RX].take_used().unwrap();
            let seg = r.read(at + HDR_LEN as u64, len as usize - HDR_LEN);
            assert_eq!(r.read(at, HDR_LEN)[..10], [0; 10]);
            assert!(checksums_ok(&seg));
            joined.extend_from_slice(&seg[54..]);
        }
        assert_eq!(joined, payload);
        assert_eq!(r.rx_dropped(), 0);
    }

    #[test]
    fn a_large_frame_that_never_gets_its_buffers_is_dropped() {
        let mut r = rig();
        r.net.set_link(Some(LinkCaps {
            mtu: 1500,
            large: true,
            gateway: GATEWAY,
        }));
        let mut d = r.start(0);
        r.post(&mut d[RX], 2048);
        r.net.receive(&large_from_gateway(&[9; 5000]));
        r.net.receive(&arp());
        // After the bounded wait the frame behind it is delivered.
        eventually("the small frame", || d[RX].used_idx() == 1);
        assert_eq!(r.rx_dropped(), 1);
        // Without announced capabilities an oversized frame is not TSO.
        r.net.set_link(None);
        r.post(&mut d[RX], 2048);
        r.net.receive(&large_from_gateway(&[9; 5000]));
        assert_eq!(r.rx_dropped(), 2);
    }

    #[test]
    fn offloads_from_a_peer_are_checked_and_finished() {
        let mut r = rig();
        let mut d = r.start(0);
        let at = r.post(&mut d[RX], 2048);
        let good = tcp_frame(b"peer to peer", 0x18);
        let mut partial = good.clone();
        let hdr = offload(&mut partial, None);
        let wild = VnetHdr {
            csum_start: 9000,
            ..hdr
        };
        r.net.receive_offloaded(&partial, wild);
        assert_eq!(r.rx_dropped(), 1);
        // This guest did not negotiate GUEST_CSUM: it gets a finished frame.
        r.net.receive_offloaded(&partial, hdr);
        assert_eq!(d[RX].used_idx(), 1);
        assert_eq!(r.read(at, HDR_LEN)[..10], [0; 10]);
        assert_eq!(r.read(at + HDR_LEN as u64, good.len()), good);
    }

    #[test]
    fn the_transmit_budget_paces_the_guest() {
        // 200 full-size frames are more than the burst of BURST_BYTES; the
        // rest follows at the configured megabyte per second.
        let mut r = rig_with(1 << 20, 0);
        let mut d = r.start(0);
        let frame = tcp_frame(&[3; 1460], 0x10);
        let total = 200;
        assert!((total * frame.len()) as u64 > BURST_BYTES);
        for _ in 0..total {
            let at = r.alloc(HDR_LEN + frame.len());
            r.h.mem.write(at + HDR_LEN as u64, &frame).unwrap();
            d[TX].add_chain(&[(at, (HDR_LEN + frame.len()) as u32, false)]);
        }
        r.h.notify(TX);
        let burst = (BURST_BYTES / frame.len() as u64) as usize;
        eventually("the burst", || r.wire.count() >= burst);
        assert!(r.wire.count() < total, "the rest waits for the refill");
        eventually("the refill", || r.wire.count() == total);
        eventually("the completions", || d[TX].used_idx() == total as u16);
    }

    #[test]
    fn quiesce_keeps_the_device_out_of_guest_memory() {
        let mut r = rig();
        let mut d = r.start(0);
        r.post(&mut d[RX], 256);
        r.net.quiesce();
        r.net.receive(&arp());
        r.send(&mut d[TX], &VnetHdr::default(), &arp());
        std::thread::sleep(Duration::from_millis(20));
        assert_eq!((d[RX].used_idx(), d[TX].used_idx()), (0, 0));
        assert_eq!(r.wire.count(), 0);
        r.net.unquiesce();
        eventually("both directions", || {
            d[RX].used_idx() == 1 && d[TX].used_idx() == 1
        });
    }

    #[test]
    fn reset_forgets_the_session_and_shutdown_is_final() {
        let mut r = rig();
        let d = r.start(0);
        r.net.receive(&arp());
        drop(d);
        r.h.write(0x14, 1, 0);
        // No driver: the frame has nobody to wait for.
        r.net.receive(&arp());
        assert_eq!(r.rx_dropped(), 1);
        let mut d = r.start(0);
        r.post(&mut d[RX], 256);
        r.h.notify(RX);
        std::thread::sleep(Duration::from_millis(20));
        assert_eq!(d[RX].used_idx(), 0, "the old backlog is gone");
        r.net.shutdown();
        r.net.shutdown();
        r.net.receive(&arp());
        assert_eq!(d[RX].used_idx(), 0);
    }
}
