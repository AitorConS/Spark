// SPDX-License-Identifier: Apache-2.0
//! virtio-rng: host entropy for the guest.

use super::queue::Queue;
use super::{Activation, VIRTIO_ID_RNG, VirtioDevice, VirtioInterrupt};
use crate::mem::GuestMemory;
use std::sync::{Arc, Mutex};

/// The host's cryptographic random source.
pub trait Entropy: Send + Sync {
    /// Fills `buf` entirely, or returns false and leaves the request unserved.
    fn fill(&self, buf: &mut [u8]) -> bool;
}

/// Most bytes handed out for one request, whatever the buffer size: a guest
/// cannot make the host generate unbounded entropy per exit.
const MAX_PER_REQUEST: usize = 64 * 1024;

struct Run {
    mem: GuestMemory,
    queue: Queue,
    interrupt: Arc<dyn VirtioInterrupt>,
}

pub struct Rng {
    source: Arc<dyn Entropy>,
    run: Mutex<Option<Run>>,
}

impl Rng {
    pub fn new(source: Arc<dyn Entropy>) -> Self {
        Self {
            source,
            run: Mutex::new(None),
        }
    }
}

impl VirtioDevice for Rng {
    fn device_type(&self) -> u32 {
        VIRTIO_ID_RNG
    }
    fn queue_sizes(&self) -> &[u16] {
        &[64]
    }
    fn features(&self) -> u64 {
        0
    }
    fn read_config(&self, _offset: u64, data: &mut [u8]) {
        data.fill(0);
    }

    fn activate(&self, mut activation: Activation) -> Result<(), String> {
        let queue = activation
            .queues
            .get_mut(0)
            .and_then(Option::take)
            .ok_or("the request queue is not enabled")?;
        *self.run.lock().unwrap() = Some(Run {
            mem: activation.mem,
            queue,
            interrupt: activation.interrupt,
        });
        Ok(())
    }

    fn save(&self) -> Result<super::SavedDevice, String> {
        // The device only works inside `notify`, on a vCPU thread: with
        // the vCPUs stopped it is already at rest.
        let run = self.run.lock().unwrap();
        Ok(super::SavedDevice::queues(vec![
            run.as_ref().map(|r| r.queue.state()),
        ]))
    }

    fn thaw(&self) {
        // Requests the driver posted before the capture are served now.
        self.notify(0);
    }

    fn notify(&self, _queue: usize) {
        let mut guard = self.run.lock().unwrap();
        let Some(run) = guard.as_mut() else { return };
        let mut buf = [0u8; 4096];
        let result = (|| {
            let mut served = false;
            loop {
                while let Some(chain) = run.queue.pop(&run.mem)? {
                    let mut written = 0usize;
                    for s in &chain.writable {
                        let mut at = 0usize;
                        while at < s.len as usize && written < MAX_PER_REQUEST {
                            let n = (s.len as usize - at)
                                .min(buf.len())
                                .min(MAX_PER_REQUEST - written);
                            if !self.source.fill(&mut buf[..n]) {
                                break;
                            }
                            run.mem.write(s.addr + at as u64, &buf[..n])?;
                            at += n;
                            written += n;
                        }
                    }
                    run.queue.add_used(&run.mem, chain.head, written as u32)?;
                    served = true;
                }
                // Drained: ask for the next notification (with `EVENT_IDX`
                // a stale `avail_event` would suppress it), and look again
                // for a buffer that raced in.
                if !run.queue.enable_notification(&run.mem)? {
                    break;
                }
            }
            if served && run.queue.needs_interrupt(&run.mem)? {
                run.interrupt.signal_queue(0);
            }
            Ok::<(), super::queue::QueueError>(())
        })();
        if let Err(e) = result
            && let Some(run) = guard.take()
        {
            run.interrupt.needs_reset(&e.to_string());
        }
    }

    fn reset(&self) {
        *self.run.lock().unwrap() = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::virtio::VIRTIO_F_VERSION_1;
    use crate::virtio::pci::testing::Harness;

    struct Counting;
    impl Entropy for Counting {
        fn fill(&self, buf: &mut [u8]) -> bool {
            buf.fill(0x5a);
            true
        }
    }

    #[test]
    fn fills_the_writable_buffers() {
        let rng = Arc::new(Rng::new(Arc::new(Counting)));
        let h = Harness::new(rng, GuestMemory::for_test(0, 0x100000), false);
        let mut d = h.start(VIRTIO_F_VERSION_1, 0x10000, true).remove(0);
        d.add_chain(&[(0x40000, 100, true), (0x41000, 5000, true)]);
        h.notify(0);
        assert_eq!(d.take_used().unwrap().1, 5100);
        assert_eq!(h.mem.read_u8(0x40000 + 99).unwrap(), 0x5a);
        assert_eq!(h.mem.read_u8(0x41000 + 4999).unwrap(), 0x5a);
        assert_eq!(h.mem.read_u8(0x41000 + 5000).unwrap(), 0);
        assert_eq!(h.take_msis().len(), 1);
    }

    /// Each drain moves `avail_event`, so an `EVENT_IDX` driver announces
    /// its next request (the same omission as the console's, contract R9).
    #[test]
    fn event_idx_drivers_are_asked_for_every_next_request() {
        use crate::virtio::VIRTIO_F_RING_EVENT_IDX;
        let rng = Arc::new(Rng::new(Arc::new(Counting)));
        let h = Harness::new(rng, GuestMemory::for_test(0, 0x100000), false);
        let mut d = h
            .start(VIRTIO_F_VERSION_1 | VIRTIO_F_RING_EVENT_IDX, 0x10000, true)
            .remove(0);
        for i in 0..3u16 {
            d.add_chain(&[(0x40000 + 0x100 * u64::from(i), 16, true)]);
            h.notify(0);
            assert_eq!(d.take_used().unwrap().1, 16);
            assert_eq!(d.avail_event(), i + 1);
        }
    }

    #[test]
    fn a_saved_device_continues_in_a_new_one() {
        let mem = GuestMemory::for_test(0, 0x100000);
        let h = Harness::new(Arc::new(Rng::new(Arc::new(Counting))), mem.clone(), false);
        let mut d = h.start(VIRTIO_F_VERSION_1, 0x10000, true).remove(0);
        d.add_chain(&[(0x40000, 16, true)]);
        h.notify(0);
        assert_eq!(d.take_used().unwrap().1, 16);
        h.take_msis();
        let saved = h.save();

        // A new device over the same guest memory, as after a restore.
        let h2 = Harness::new(Arc::new(Rng::new(Arc::new(Counting))), mem, false);
        h2.restore_checked(&saved);
        assert_eq!(h2.status(), h.status());
        assert_eq!(h2.config_space(), h.config_space());
        // Saving the restored device gives the same state again.
        assert_eq!(h2.save(), saved);
        crate::pci::PciDevice::thaw(&h2.pci);
        // The driver goes on where it was: same rings, next index.
        d.add_chain(&[(0x42000, 8, true)]);
        h2.notify(0);
        assert_eq!(d.take_used(), Some((1, 8)));
        assert_eq!(h2.mem.read_u8(0x42007).unwrap(), 0x5a);
        assert_eq!(h2.take_msis().len(), 1, "the saved MSI-X routing delivers");
    }

    #[test]
    fn corrupt_states_never_panic() {
        let mem = GuestMemory::for_test(0, 0x100000);
        let h = Harness::new(Arc::new(Rng::new(Arc::new(Counting))), mem.clone(), false);
        let _d = h.start(VIRTIO_F_VERSION_1, 0x10000, true);
        let saved = h.save();
        crate::state::testing::survives_corruption(&saved, 1, |s| {
            let fresh = Harness::new(Arc::new(Rng::new(Arc::new(Counting))), mem.clone(), false);
            crate::pci::PciDevice::restore(&fresh.pci, s)
        });
    }

    #[test]
    fn a_state_whose_rings_are_outside_memory_is_refused() {
        let mem = GuestMemory::for_test(0, 0x100000);
        let h = Harness::new(Arc::new(Rng::new(Arc::new(Counting))), mem, false);
        let _d = h.start(VIRTIO_F_VERSION_1, 0x10000, true);
        let saved = h.save();
        // The same machine with less memory than the rings need.
        let small = GuestMemory::for_test(0, 0x8000);
        let h2 = Harness::new(Arc::new(Rng::new(Arc::new(Counting))), small, false);
        assert!(crate::pci::PciDevice::restore(&h2.pci, &saved).is_err());
        assert_eq!(h2.status(), 0);
    }

    #[test]
    fn bounds_one_request() {
        let rng = Arc::new(Rng::new(Arc::new(Counting)));
        let h = Harness::new(rng, GuestMemory::for_test(0, 0x100000), false);
        let mut d = h.start(VIRTIO_F_VERSION_1, 0x10000, true).remove(0);
        d.add_chain(&[(0x40000, 0x20000, true)]);
        h.notify(0);
        assert_eq!(d.take_used().unwrap().1 as usize, MAX_PER_REQUEST);
    }
}
