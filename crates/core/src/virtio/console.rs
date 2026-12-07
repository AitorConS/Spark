// SPDX-License-Identifier: Apache-2.0
//! virtio-console without `MULTIPORT`: one reliable byte stream in each
//! direction. Spark uses it as the control channel (`contract/control.md`),
//! not as a terminal.

use super::queue::{Queue, QueueError};
use super::{Activation, SavedDevice, VIRTIO_ID_CONSOLE, VirtioDevice, VirtioInterrupt};
use crate::mem::GuestMemory;
use crate::state::{Reader, Writer};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

const RX: usize = 0;
const TX: usize = 1;
/// Bytes queued for the guest while it has no receive buffers posted.
pub const MAX_PENDING: usize = 4 << 20;
/// Bytes accepted from one transmit chain.
const MAX_CHAIN: u64 = 1 << 20;

/// Receives what the guest writes to the port.
pub trait PortSink: Send + Sync {
    fn guest_wrote(&self, data: &[u8]);
    /// The driver reset the device: a stream that was in progress ended.
    /// Must not call back into the device.
    fn driver_reset(&self) {}
}

struct Run {
    mem: GuestMemory,
    rx: Queue,
    tx: Queue,
    interrupt: Arc<dyn VirtioInterrupt>,
}

struct State {
    run: Option<Run>,
    /// Host-to-guest bytes waiting for receive buffers.
    pending: VecDeque<u8>,
    /// The VM is being captured: guest memory is not touched.
    frozen: bool,
}

pub struct Console {
    sink: Arc<dyn PortSink>,
    state: Mutex<State>,
    /// Keeps what the guest wrote in order on its way to the sink, which
    /// is called without the device lock.
    sink_order: Mutex<()>,
}

impl Console {
    pub fn new(sink: Arc<dyn PortSink>) -> Self {
        Self {
            sink,
            state: Mutex::new(State {
                run: None,
                pending: VecDeque::new(),
                frozen: false,
            }),
            sink_order: Mutex::new(()),
        }
    }

    /// Declares the device broken: what the guest wrote made no sense to
    /// whoever reads the port. The driver sees `DEVICE_NEEDS_RESET`, and
    /// nothing is exchanged until it resets the device.
    pub fn fail_device(&self, why: &str) {
        let mut st = self.state.lock().unwrap();
        st.pending.clear();
        if let Some(run) = st.run.take() {
            run.interrupt.needs_reset(why);
        }
    }

    /// Queues bytes for the guest. They are delivered in order as the guest
    /// posts receive buffers. Returns false, queueing nothing, when the
    /// guest has let more than [`MAX_PENDING`] bytes pile up.
    pub fn send(&self, data: &[u8]) -> bool {
        let mut st = self.state.lock().unwrap();
        if st.pending.len() + data.len() > MAX_PENDING {
            return false;
        }
        st.pending.extend(data);
        self.pump(&mut st);
        true
    }

    fn fail(st: &mut State, error: QueueError) {
        if let Some(run) = st.run.take() {
            run.interrupt.needs_reset(&error.to_string());
        }
    }

    /// Moves pending bytes into the guest's receive buffers.
    fn pump(&self, st: &mut State) {
        if st.frozen {
            return;
        }
        let State { run, pending, .. } = st;
        let Some(r) = run.as_mut() else { return };
        let result = (|| {
            let mut delivered = false;
            while !pending.is_empty() {
                let Some(chain) = r.rx.pop(&r.mem)? else {
                    // Out of buffers with bytes waiting: ask to be told of
                    // the next one (with `EVENT_IDX`, by moving
                    // `avail_event`), then look once more for one that
                    // raced in.
                    if r.rx.enable_notification(&r.mem)? {
                        continue;
                    }
                    break;
                };
                let mut written = 0u32;
                for s in &chain.writable {
                    let n = (s.len as usize).min(pending.len());
                    if n == 0 {
                        break;
                    }
                    let bytes: Vec<u8> = pending.drain(..n).collect();
                    r.mem.write(s.addr, &bytes)?;
                    written += n as u32;
                }
                r.rx.add_used(&r.mem, chain.head, written)?;
                delivered = true;
            }
            if delivered && r.rx.needs_interrupt(&r.mem)? {
                r.interrupt.signal_queue(RX);
            }
            Ok(())
        })();
        if let Err(e) = result {
            Self::fail(st, e);
        }
    }

    /// Takes what the guest transmitted. The caller hands it to the sink
    /// after releasing the device lock, so a sink may answer with `send`.
    fn drain_tx(&self, st: &mut State) -> Vec<u8> {
        let mut received = Vec::new();
        if st.frozen {
            return received;
        }
        let Some(r) = st.run.as_mut() else {
            return received;
        };
        let result = (|| {
            let mut any = false;
            loop {
                while let Some(chain) = r.tx.pop(&r.mem)? {
                    for s in &chain.readable {
                        let at = received.len();
                        received.resize(at + s.len as usize, 0);
                        r.mem.read(s.addr, &mut received[at..])?;
                    }
                    r.tx.add_used(&r.mem, chain.head, 0)?;
                    any = true;
                }
                // The queue is empty: ask for the next notification (with
                // `EVENT_IDX` a stale `avail_event` would suppress it for
                // good), and drain again if a buffer raced in meanwhile.
                if !r.tx.enable_notification(&r.mem)? {
                    break;
                }
            }
            if any && r.tx.needs_interrupt(&r.mem)? {
                r.interrupt.signal_queue(TX);
            }
            Ok(())
        })();
        if let Err(e) = result {
            Self::fail(st, e);
        }
        received
    }
}

impl VirtioDevice for Console {
    fn device_type(&self) -> u32 {
        VIRTIO_ID_CONSOLE
    }
    fn queue_sizes(&self) -> &[u16] {
        &[64, 64]
    }
    fn features(&self) -> u64 {
        0
    }
    fn read_config(&self, _offset: u64, data: &mut [u8]) {
        // No size, no multiport, no emergency write.
        data.fill(0);
    }

    fn activate(&self, mut activation: Activation) -> Result<(), String> {
        let mut take = |i: usize| activation.queues.get_mut(i).and_then(Option::take);
        let rx = take(RX).ok_or("the receive queue is not enabled")?;
        let mut tx = take(TX).ok_or("the transmit queue is not enabled")?;
        tx.set_max_chain_bytes(MAX_CHAIN);
        let mut st = self.state.lock().unwrap();
        st.run = Some(Run {
            mem: activation.mem,
            rx,
            tx,
            interrupt: activation.interrupt,
        });
        self.pump(&mut st);
        Ok(())
    }

    fn save(&self) -> Result<SavedDevice, String> {
        let mut st = self.state.lock().unwrap();
        st.frozen = true;
        let queues = match st.run.as_ref() {
            Some(run) => vec![Some(run.rx.state()), Some(run.tx.state())],
            None => vec![None, None],
        };
        let mut w = Writer::new();
        w.bytes(&st.pending.iter().copied().collect::<Vec<u8>>());
        Ok(SavedDevice {
            queues,
            extra: w.finish(),
        })
    }

    fn thaw(&self) {
        self.state.lock().unwrap().frozen = false;
        // What either side queued while the device rested moves now.
        self.notify(RX);
        self.notify(TX);
    }

    fn restore(&self, activation: Option<Activation>, extra: &[u8]) -> Result<(), String> {
        let mut r = Reader::new(extra);
        let pending = r.bytes()?;
        r.end()?;
        if pending.len() > MAX_PENDING {
            return Err("saved console holds more bytes than the device queues".into());
        }
        {
            let mut st = self.state.lock().unwrap();
            // At rest until the machine thaws it.
            st.frozen = true;
            st.pending = pending.iter().copied().collect();
        }
        match activation {
            Some(activation) => self.activate(activation),
            None => Ok(()),
        }
    }

    fn notify(&self, queue: usize) {
        let mut st = self.state.lock().unwrap();
        match queue {
            RX => self.pump(&mut st),
            TX => {
                // Reacquired below, after the lock that orders the sink.
                drop(st);
                let _order = self.sink_order.lock().unwrap();
                let mut st = self.state.lock().unwrap();
                let received = self.drain_tx(&mut st);
                drop(st);
                if !received.is_empty() {
                    self.sink.guest_wrote(&received);
                }
            }
            _ => {}
        }
    }

    fn reset(&self) {
        // Bytes the guest never took belong to the session that ended.
        let mut st = self.state.lock().unwrap();
        st.run = None;
        st.pending.clear();
        self.sink.driver_reset();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::virtio::pci::testing::Harness;
    use crate::virtio::{STATUS_NEEDS_RESET, VIRTIO_F_VERSION_1};

    #[derive(Default)]
    struct Collect(Mutex<Vec<u8>>);
    impl PortSink for Collect {
        fn guest_wrote(&self, data: &[u8]) {
            self.0.lock().unwrap().extend_from_slice(data);
        }
    }

    fn setup() -> (Arc<Collect>, Arc<Console>, Harness) {
        let sink = Arc::new(Collect::default());
        let console = Arc::new(Console::new(sink.clone()));
        let h = Harness::new(console.clone(), GuestMemory::for_test(0, 0x100000), false);
        (sink, console, h)
    }

    #[test]
    fn guest_output_reaches_the_sink_in_order() {
        let (sink, _, h) = setup();
        let mut d = h.start(VIRTIO_F_VERSION_1, 0x10000, true);
        h.mem.write(0x40000, b"hello ").unwrap();
        h.mem.write(0x41000, b"world").unwrap();
        d[TX].add_chain(&[(0x40000, 6, false), (0x41000, 5, false)]);
        h.notify(TX);
        assert_eq!(*sink.0.lock().unwrap(), b"hello world");
        assert_eq!(d[TX].take_used().unwrap().1, 0);
    }

    #[test]
    fn a_saved_port_keeps_its_backlog_and_continues() {
        let (_, console, h) = setup();
        let mut d = h.start(VIRTIO_F_VERSION_1, 0x10000, true);
        d[RX].add_chain(&[(0x40000, 4, true)]);
        h.notify(RX);
        assert!(console.send(b"abcdefgh"));
        assert_eq!(d[RX].take_used().unwrap().1, 4);
        let saved = h.save();
        // At rest: the guest's output and new buffers wait in the rings.
        h.mem.write(0x48000, b"late").unwrap();
        d[TX].add_chain(&[(0x48000, 4, false)]);
        d[RX].add_chain(&[(0x41000, 16, true)]);

        let sink = Arc::new(Collect::default());
        let console2 = Arc::new(Console::new(sink.clone()));
        let h2 = Harness::new(console2.clone(), h.mem.clone(), false);
        h2.restore_checked(&saved);
        // The thaw moved what waited on both sides.
        assert_eq!(d[RX].take_used().unwrap().1, 4);
        let mut b = [0u8; 4];
        h.mem.read(0x41000, &mut b).unwrap();
        assert_eq!(
            &b, b"efgh",
            "bytes the host had queued survive the snapshot"
        );
        assert_eq!(*sink.0.lock().unwrap(), b"late");
        assert!(d[TX].take_used().is_some());
        d[RX].add_chain(&[(0x42000, 16, true)]);
        assert!(console2.send(b"xy"));
        assert_eq!(d[RX].take_used().unwrap().1, 2);
    }

    /// With `EVENT_IDX` a driver notifies only when `avail.idx` passes
    /// `avail_event`: the device must move it after each drain, or the
    /// second message is never announced (contract R9).
    #[test]
    fn event_idx_asks_for_the_next_notification_on_both_queues() {
        use crate::virtio::VIRTIO_F_RING_EVENT_IDX;
        let (sink, console, h) = setup();
        let mut d = h.start(VIRTIO_F_VERSION_1 | VIRTIO_F_RING_EVENT_IDX, 0x10000, true);
        for (i, word) in [b"one ", b"two "].iter().enumerate() {
            let at = 0x40000 + 0x1000 * i as u64;
            h.mem.write(at, *word).unwrap();
            d[TX].add_chain(&[(at, 4, false)]);
            h.notify(TX);
            assert_eq!(
                d[TX].avail_event(),
                i as u16 + 1,
                "transmit avail_event after message {i}"
            );
        }
        assert_eq!(*sink.0.lock().unwrap(), b"one two ");
        // Bytes waiting for a receive buffer ask for the next one.
        assert!(console.send(b"ab"));
        assert_eq!(d[RX].avail_event(), 0);
        d[RX].add_chain(&[(0x50000, 16, true)]);
        h.notify(RX);
        assert_eq!(d[RX].take_used().unwrap().1, 2);
    }

    #[test]
    fn host_bytes_wait_for_receive_buffers() {
        let (_, console, h) = setup();
        // Sent before the driver is up: delivered once it posts buffers.
        assert!(console.send(b"abcdefgh"));
        let mut d = h.start(VIRTIO_F_VERSION_1, 0x10000, true);
        assert!(d[RX].take_used().is_none());
        d[RX].add_chain(&[(0x40000, 3, true)]);
        d[RX].add_chain(&[(0x41000, 16, true)]);
        h.notify(RX);
        assert_eq!(d[RX].take_used().unwrap().1, 3);
        assert_eq!(d[RX].take_used().unwrap().1, 5);
        let mut b = [0u8; 5];
        h.mem.read(0x41000, &mut b).unwrap();
        assert_eq!(&b, b"defgh");
        // With buffers already posted, a send is delivered at once.
        d[RX].add_chain(&[(0x42000, 16, true)]);
        assert!(console.send(b"xy"));
        assert_eq!(d[RX].take_used().unwrap().1, 2);
    }

    #[test]
    fn pending_bytes_are_bounded_and_dropped_on_reset() {
        let (_, console, h) = setup();
        assert!(console.send(&vec![0; MAX_PENDING]));
        assert!(!console.send(b"x"));
        h.start(VIRTIO_F_VERSION_1, 0x10000, true);
        h.write(0x14, 1, 0);
        assert!(console.send(b"x"), "reset emptied the backlog");
    }

    #[test]
    fn a_bad_transmit_chain_needs_reset() {
        let (sink, _, h) = setup();
        let d = h.start(VIRTIO_F_VERSION_1, 0x10000, true);
        d[TX].write_desc(0, 0xfffff0, 64, 0, 0);
        let mut tx = d.into_iter().nth(TX).unwrap();
        tx.publish(0);
        h.notify(TX);
        assert_ne!(h.status() & STATUS_NEEDS_RESET, 0);
        assert!(sink.0.lock().unwrap().is_empty());
    }
}
