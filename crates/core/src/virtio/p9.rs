// SPDX-License-Identifier: Apache-2.0
//! virtio-9p: a host directory shared with the guest.
//!
//! The device only moves messages: it takes a request out of a descriptor
//! chain, hands it to a [`P9Backend`] (the file server of [`crate::p9`]) and
//! writes the reply back. The backend talks to the host file system, which
//! may be slow (a network mount, a sleeping disk), so it never runs on a
//! vCPU thread: a notification only wakes the device's worker. Requests of
//! one share are served in order by that one worker; the virtqueue itself
//! is the bounded queue between guest and worker.

use super::queue::{DescChain, Queue, QueueError};
use super::{Activation, VIRTIO_ID_9P, VirtioDevice, VirtioInterrupt};
use crate::mem::GuestMemory;
use crate::p9::server::{MAX_MSIZE, Server};
use crate::p9::wire;
use std::io;
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;

/// The mount tag is in the device configuration.
pub const VIRTIO_9P_MOUNT_TAG: u64 = 1 << 0;
pub const QUEUE_SIZE: u16 = 128;
pub const MAX_TAG: usize = 64;
/// A request and the room for its reply, each up to the largest message.
const MAX_CHAIN_BYTES: u64 = 2 * MAX_MSIZE as u64;
/// Room every chain must leave for a reply: an error message.
const MIN_REPLY: u64 = 11;

/// Serves 9P messages. Called from the device's worker thread only.
pub trait P9Backend: Send + Sync {
    /// Answers one complete request with a reply of at most `reply_max`
    /// bytes.
    fn handle(&self, request: &[u8], reply_max: usize) -> Vec<u8>;
    /// The driver reset the device: the session is over.
    fn reset(&self);
}

impl P9Backend for Server {
    fn handle(&self, request: &[u8], reply_max: usize) -> Vec<u8> {
        Server::handle(self, request, reply_max)
    }
    fn reset(&self) {
        Server::reset(self);
    }
}

struct Run {
    mem: GuestMemory,
    queue: Queue,
    interrupt: Arc<dyn VirtioInterrupt>,
}

#[derive(Default)]
struct Slot {
    run: Option<Run>,
    /// Changes whenever `run` is replaced or removed, so that the reply to
    /// a request taken from an earlier incarnation is dropped.
    generation: u64,
    /// The worker is inside the backend.
    busy: bool,
}

#[derive(Default)]
struct Signal {
    pending: bool,
    stop: bool,
}

struct Shared {
    backend: Arc<dyn P9Backend>,
    /// What a notification touches: nothing a slow request can hold.
    signal: Mutex<Signal>,
    wake: Condvar,
    slot: Mutex<Slot>,
    idle: Condvar,
}

pub struct P9 {
    shared: Arc<Shared>,
    config: Vec<u8>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

enum Fault {
    Queue(QueueError),
    Framing(&'static str),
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

impl Shared {
    fn worker(&self) {
        loop {
            {
                let mut signal = self.signal.lock().unwrap();
                while !signal.pending && !signal.stop {
                    signal = self.wake.wait(signal).unwrap();
                }
                if signal.stop {
                    return;
                }
                signal.pending = false;
            }
            let mut slot = self.slot.lock().unwrap();
            loop {
                match self.step(slot) {
                    (s, Ok(true)) => slot = s,
                    (_, Ok(false)) => break,
                    (mut s, Err(fault)) => {
                        // The device stops serving until the driver resets it.
                        if let Some(run) = s.run.take() {
                            s.generation += 1;
                            let why = match fault {
                                Fault::Queue(e) => e.to_string(),
                                Fault::Framing(why) => why.to_string(),
                            };
                            run.interrupt.needs_reset(&why);
                        }
                        break;
                    }
                }
            }
        }
    }

    /// Serves one request. Returns false when the queue is empty and the
    /// driver has been asked to notify.
    fn step<'a>(
        &'a self,
        mut slot: std::sync::MutexGuard<'a, Slot>,
    ) -> (std::sync::MutexGuard<'a, Slot>, Result<bool, Fault>) {
        let taken = (|| {
            let Some(run) = slot.run.as_mut() else {
                return Ok(None);
            };
            let Some(chain) = run.queue.pop(&run.mem)? else {
                return if run.queue.enable_notification(&run.mem)? {
                    run.queue.disable_notification(&run.mem)?;
                    Ok(Some(None))
                } else {
                    Ok(None)
                };
            };
            let request = read_request(&run.mem, &chain)?;
            Ok::<_, Fault>(Some(Some((chain, request))))
        })();
        let (chain, request) = match taken {
            Ok(Some(Some(work))) => work,
            Ok(Some(None)) => return (slot, Ok(true)),
            Ok(None) => return (slot, Ok(false)),
            Err(e) => return (slot, Err(e)),
        };
        let generation = slot.generation;
        slot.busy = true;
        drop(slot);
        let reply_max = chain.writable_len().min(u64::from(MAX_MSIZE)) as usize;
        let reply = self.backend.handle(&request, reply_max);
        let mut slot = self.slot.lock().unwrap();
        slot.busy = false;
        self.idle.notify_all();
        if slot.generation != generation {
            // Reset while the host was working: the rings are gone.
            return (slot, Ok(true));
        }
        let result = (|| {
            let run = slot.run.as_mut().expect("same generation");
            let mut rest = &reply[..reply.len().min(reply_max)];
            for s in &chain.writable {
                let n = rest.len().min(s.len as usize);
                run.mem.write(s.addr, &rest[..n])?;
                rest = &rest[n..];
                if rest.is_empty() {
                    break;
                }
            }
            run.queue
                .add_used(&run.mem, chain.head, reply.len().min(reply_max) as u32)?;
            if run.queue.needs_interrupt(&run.mem)? {
                run.interrupt.signal_queue(0);
            }
            Ok::<_, Fault>(true)
        })();
        (slot, result)
    }
}

/// Copies the request out of guest memory: the guest cannot change what the
/// server has started to interpret.
fn read_request(mem: &GuestMemory, chain: &DescChain) -> Result<Vec<u8>, Fault> {
    if chain.readable_len() < wire::HEADER as u64 {
        return Err(Fault::Framing("9p request shorter than a header"));
    }
    if chain.writable_len() < MIN_REPLY {
        return Err(Fault::Framing("9p request without room for a reply"));
    }
    let mut request = Vec::new();
    let mut size = None;
    for s in &chain.readable {
        let at = request.len();
        let want = size.map_or(s.len as usize, |total: usize| {
            (total - at).min(s.len as usize)
        });
        request.resize(at + want, 0);
        mem.read(s.addr, &mut request[at..])?;
        if size.is_none() && request.len() >= 4 {
            let total = u32::from_le_bytes(request[..4].try_into().unwrap()) as usize;
            if total < wire::HEADER || total as u64 > chain.readable_len() {
                return Err(Fault::Framing("9p size field disagrees with the buffers"));
            }
            request.truncate(total);
            size = Some(total);
        }
        if size == Some(request.len()) {
            break;
        }
    }
    match size {
        Some(total) if total == request.len() => Ok(request),
        _ => Err(Fault::Framing("9p request shorter than a header")),
    }
}

impl P9 {
    /// A share the guest finds under `tag`.
    pub fn new(tag: &str, backend: Arc<dyn P9Backend>) -> io::Result<Self> {
        if tag.is_empty() || tag.len() > MAX_TAG || tag.contains('\0') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a mount tag is 1 to 64 bytes",
            ));
        }
        let mut config = (tag.len() as u16).to_le_bytes().to_vec();
        config.extend_from_slice(tag.as_bytes());
        let shared = Arc::new(Shared {
            backend,
            signal: Mutex::default(),
            wake: Condvar::new(),
            slot: Mutex::default(),
            idle: Condvar::new(),
        });
        let worker = {
            let shared = shared.clone();
            std::thread::Builder::new()
                .name(format!("9p-{tag}"))
                .spawn(move || shared.worker())?
        };
        Ok(Self {
            shared,
            config,
            worker: Mutex::new(Some(worker)),
        })
    }

    fn wake(&self) {
        self.shared.signal.lock().unwrap().pending = true;
        self.shared.wake.notify_one();
    }
}

impl Drop for P9 {
    fn drop(&mut self) {
        self.shared.signal.lock().unwrap().stop = true;
        self.shared.wake.notify_one();
        if let Some(worker) = self.worker.lock().unwrap().take() {
            let _ = worker.join();
        }
    }
}

impl VirtioDevice for P9 {
    fn device_type(&self) -> u32 {
        VIRTIO_ID_9P
    }
    fn queue_sizes(&self) -> &[u16] {
        &[QUEUE_SIZE]
    }
    fn features(&self) -> u64 {
        VIRTIO_9P_MOUNT_TAG
    }
    fn read_config(&self, offset: u64, data: &mut [u8]) {
        for (i, b) in data.iter_mut().enumerate() {
            let at = usize::try_from(offset).ok().and_then(|o| o.checked_add(i));
            *b = at.and_then(|at| self.config.get(at)).copied().unwrap_or(0);
        }
    }

    fn activate(&self, mut activation: Activation) -> Result<(), String> {
        let mut queue = activation
            .queues
            .get_mut(0)
            .and_then(Option::take)
            .ok_or("the request queue is not enabled")?;
        queue.set_max_chain_bytes(MAX_CHAIN_BYTES);
        {
            let mut slot = self.shared.slot.lock().unwrap();
            slot.generation += 1;
            slot.run = Some(Run {
                mem: activation.mem,
                queue,
                interrupt: activation.interrupt,
            });
        }
        // Requests may already be waiting.
        self.wake();
        Ok(())
    }

    fn notify(&self, _queue: usize) {
        self.wake();
    }

    fn reset(&self) {
        let mut slot = self.shared.slot.lock().unwrap();
        slot.generation += 1;
        slot.run = None;
        // A request already with the host is allowed to finish; its reply
        // is dropped, since the driver's rings are gone.
        while slot.busy {
            slot = self.shared.idle.wait(slot).unwrap();
        }
        drop(slot);
        self.shared.backend.reset();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::p9::memfs::MemFs;
    use crate::p9::server::Limits;
    use crate::p9::wire::Request;
    use crate::virtio::pci::testing::Harness;
    use crate::virtio::queue::testing::Driver;
    use crate::virtio::{STATUS_NEEDS_RESET, VIRTIO_F_RING_EVENT_IDX, VIRTIO_F_VERSION_1};
    use std::time::{Duration, Instant};

    const REQ: u64 = 0x40000;
    const REPLY: u64 = 0x60000;

    struct Rig {
        h: Harness,
        d: Driver,
        fs: Arc<MemFs>,
    }

    fn rig(features: u64) -> Rig {
        let fs = Arc::new(MemFs::new());
        fs.add_dir(&["etc"]);
        fs.add_file(&["etc", "motd"], b"welcome to the share", 0o644);
        let server = Arc::new(Server::new(fs.clone(), false, Limits::default()));
        let dev = Arc::new(P9::new("0", server).unwrap());
        let h = Harness::new(dev, GuestMemory::for_test(0, 0x100000), false);
        let d = h
            .start(
                VIRTIO_F_VERSION_1 | VIRTIO_9P_MOUNT_TAG | features,
                0x10000,
                true,
            )
            .remove(0);
        Rig { h, d, fs }
    }

    impl Rig {
        fn wait_used(&mut self) -> (u16, u32) {
            let until = Instant::now() + Duration::from_secs(10);
            loop {
                if let Some(used) = self.d.take_used() {
                    return used;
                }
                assert!(Instant::now() < until, "no reply");
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        /// Sends a request split over two readable buffers and receives the
        /// reply over two writable ones, as the C kernel's read does.
        fn call(&mut self, r: Request, payload: &[u8]) -> Vec<u8> {
            let msg = r.encode(5, payload);
            self.h.mem.write(REQ, &msg).unwrap();
            let split = msg.len().min(wire::HEADER + 4) as u32;
            let mut bufs = vec![(REQ, split, false)];
            if msg.len() as u32 > split {
                bufs.push((REQ + u64::from(split), msg.len() as u32 - split, false));
            }
            bufs.push((REPLY, 11, true));
            bufs.push((REPLY + 11, 8192, true));
            self.d.add_chain(&bufs);
            self.h.notify(0);
            let (_, len) = self.wait_used();
            let mut reply = vec![0u8; len as usize];
            self.h.mem.read(REPLY, &mut reply).unwrap();
            let (kind, tag) = wire::header(&reply).unwrap();
            assert_eq!(tag, 5);
            assert_eq!(kind, msg[4] + 1, "error {:?}", &reply[7..]);
            reply[wire::HEADER..].to_vec()
        }
        fn mount(&mut self) {
            let v = self.call(
                Request::Version {
                    msize: 64 << 20,
                    version: wire::VERSION.into(),
                },
                b"",
            );
            assert_eq!(&v[..4], &MAX_MSIZE.to_le_bytes());
            assert_eq!(&v[6..], wire::VERSION.as_bytes());
            let attach = Request::Attach {
                fid: 0,
                afid: wire::NOFID,
                uname: "root".into(),
                aname: ".".into(),
                n_uname: wire::NOFID,
            };
            assert_eq!(self.call(attach, b"")[0], wire::QID_DIR);
        }
    }

    #[test]
    fn offers_its_mount_tag() {
        let r = rig(0);
        assert_eq!(r.h.offered_features() & 1, VIRTIO_9P_MOUNT_TAG);
        let mut cfg = [0u8; 8];
        for (i, b) in cfg.iter_mut().enumerate() {
            *b = r.h.read(0x2000 + i as u64, 1) as u8;
        }
        assert_eq!(cfg, [1, 0, b'0', 0, 0, 0, 0, 0]);
        assert!(
            P9::new(
                "",
                Arc::new(Server::new(r.fs.clone(), false, Limits::default()))
            )
            .is_err()
        );
    }

    #[test]
    fn mounts_walks_and_reads_a_file() {
        for features in [0, VIRTIO_F_RING_EVENT_IDX] {
            let mut r = rig(features);
            r.mount();
            let walk = Request::Walk {
                fid: 0,
                newfid: 1,
                names: vec!["etc".into(), "motd".into()],
            };
            assert_eq!(&r.call(walk, b"")[..2], &[2, 0]);
            r.call(
                Request::Lopen {
                    fid: 1,
                    flags: wire::O_RDWR,
                },
                b"",
            );
            let data = r.call(
                Request::Read {
                    fid: 1,
                    offset: 11,
                    count: 4096,
                },
                b"",
            );
            assert_eq!(&data[..4], &9u32.to_le_bytes());
            assert_eq!(&data[4..], b"the share");
            assert_eq!(
                r.call(
                    Request::Write {
                        fid: 1,
                        offset: 0,
                        data: 0..0
                    },
                    b"WELCOME"
                ),
                7u32.to_le_bytes()
            );
            assert_eq!(r.fs.read(&["etc", "motd"]), b"WELCOME to the share");
            assert!(!r.h.wait_msis(1).is_empty());
        }
    }

    #[test]
    fn serves_requests_queued_before_one_notification() {
        let mut r = rig(VIRTIO_F_RING_EVENT_IDX);
        r.mount();
        for i in 0..8u64 {
            let msg = Request::Getattr { fid: 0, mask: 0 }.encode(i as u16, b"");
            r.h.mem.write(REQ + i * 0x100, &msg).unwrap();
            r.d.add_chain(&[
                (REQ + i * 0x100, msg.len() as u32, false),
                (REPLY + i * 0x400, 0x400, true),
            ]);
        }
        r.h.notify(0);
        for _ in 0..8 {
            assert_eq!(r.wait_used().1, 160);
        }
    }

    #[test]
    fn malformed_chains_need_a_reset() {
        type Case = (&'static [u8], &'static [(u32, bool)]);
        let cases: [Case; 4] = [
            // No room for a reply.
            (
                &[11, 0, 0, 0, 120, 1, 0, 0, 0, 0, 0],
                &[(11, false), (4, true)],
            ),
            // Shorter than a header.
            (&[5, 0, 0, 0, 120], &[(5, false), (64, true)]),
            // A size field larger than the buffers.
            (
                &[200, 0, 0, 0, 120, 1, 0, 0, 0, 0, 0],
                &[(11, false), (64, true)],
            ),
            // A size field smaller than a header.
            (
                &[3, 0, 0, 0, 120, 1, 0, 0, 0, 0, 0],
                &[(11, false), (64, true)],
            ),
        ];
        for (bytes, bufs) in cases {
            let mut r = rig(0);
            r.h.mem.write(REQ, bytes).unwrap();
            let bufs: Vec<_> = bufs
                .iter()
                .map(|&(len, w)| (if w { REPLY } else { REQ }, len, w))
                .collect();
            r.d.add_chain(&bufs);
            r.h.notify(0);
            let until = Instant::now() + Duration::from_secs(10);
            while r.h.status() & STATUS_NEEDS_RESET == 0 {
                assert!(Instant::now() < until, "{bytes:?}");
                std::thread::sleep(Duration::from_millis(1));
            }
            assert_eq!(r.d.used_idx(), 0);
            // The device works again after the reset the driver owes it.
            r.h.write(0x14, 1, 0);
            r.d = r.h.start(VIRTIO_F_VERSION_1, 0x10000, true).remove(0);
            r.mount();
        }
    }

    #[test]
    fn reset_ends_the_session() {
        let mut r = rig(0);
        r.mount();
        r.call(
            Request::Walk {
                fid: 0,
                newfid: 1,
                names: vec![],
            },
            b"",
        );
        r.h.write(0x14, 1, 0);
        // A driver starts again from empty rings.
        r.h.mem.zero(0x10000, 0x10000).unwrap();
        r.d = r.h.start(VIRTIO_F_VERSION_1, 0x10000, true).remove(0);
        // Fid 0 no longer exists: attaching it again succeeds.
        r.mount();
    }
}
