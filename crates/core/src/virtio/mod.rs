// SPDX-License-Identifier: Apache-2.0
//! Virtio devices and the transport they sit behind.

pub mod balloon;
pub mod blklog;
pub mod block;
pub mod console;
pub mod fault;
pub mod input;
pub mod mmio;
pub mod net;
pub mod net_gso;
pub mod p9;
pub mod pci;
pub mod queue;
pub mod rng;

use crate::mem::GuestMemory;
use crate::state::{self, Reader, StateError, Writer};
use queue::{Queue, QueueState};
use std::sync::Arc;

pub const VIRTIO_ID_NET: u32 = 1;
pub const VIRTIO_ID_BLOCK: u32 = 2;
pub const VIRTIO_ID_CONSOLE: u32 = 3;
pub const VIRTIO_ID_RNG: u32 = 4;
pub const VIRTIO_ID_BALLOON: u32 = 5;
pub const VIRTIO_ID_9P: u32 = 9;

pub const VIRTIO_F_RING_INDIRECT_DESC: u64 = 1 << 28;
pub const VIRTIO_F_RING_EVENT_IDX: u64 = 1 << 29;
pub const VIRTIO_F_VERSION_1: u64 = 1 << 32;

/// Features every Spark device offers on top of its own.
pub const TRANSPORT_FEATURES: u64 =
    VIRTIO_F_VERSION_1 | VIRTIO_F_RING_EVENT_IDX | VIRTIO_F_RING_INDIRECT_DESC;

pub const STATUS_ACKNOWLEDGE: u8 = 1;
pub const STATUS_DRIVER: u8 = 2;
pub const STATUS_DRIVER_OK: u8 = 4;
pub const STATUS_FEATURES_OK: u8 = 8;
pub const STATUS_NEEDS_RESET: u8 = 0x40;
pub const STATUS_FAILED: u8 = 0x80;

/// How a device reaches the driver. Implemented by the transport.
pub trait VirtioInterrupt: Send + Sync {
    /// Interrupts the driver about used buffers on `queue`.
    fn signal_queue(&self, queue: usize);
    /// Interrupts the driver about a configuration change.
    fn signal_config(&self);
    /// Marks the device as broken: sets `DEVICE_NEEDS_RESET` and tells the
    /// driver. The device must stop serving its queues after calling this.
    fn needs_reset(&self, why: &str);
}

/// What a device receives when the driver sets `DRIVER_OK`.
pub struct Activation {
    pub mem: GuestMemory,
    /// One entry per queue the device declared; `None` for a queue the driver
    /// did not enable.
    pub queues: Vec<Option<Queue>>,
    /// The features the driver accepted, a subset of what was offered.
    pub features: u64,
    pub interrupt: Arc<dyn VirtioInterrupt>,
}

/// A virtio device, independent of its transport.
///
/// Every method may be called from any vCPU thread.
pub trait VirtioDevice: Send + Sync {
    fn device_type(&self) -> u32;
    /// Maximum size of each queue. The length is the number of queues.
    fn queue_sizes(&self) -> &[u16];
    /// Device-specific features. The transport adds [`TRANSPORT_FEATURES`].
    fn features(&self) -> u64;
    /// Reads the device-specific configuration. Bytes past its end read zero.
    fn read_config(&self, offset: u64, data: &mut [u8]);
    fn write_config(&self, _offset: u64, _data: &[u8]) {}
    /// The driver is ready. An error leaves the device inactive and sets
    /// `DEVICE_NEEDS_RESET`.
    fn activate(&self, activation: Activation) -> Result<(), String>;
    /// The driver wrote to the notification register of `queue`.
    fn notify(&self, queue: usize);
    /// The driver reset the device. When this returns, the device no longer
    /// touches guest memory or raises interrupts, and requests in flight
    /// have finished or been abandoned.
    fn reset(&self);

    /// Brings the device to rest for a snapshot and returns its state: from
    /// here until [`VirtioDevice::thaw`] it does not touch guest memory or
    /// raise interrupts. Called with every vCPU stopped, on a device that
    /// may or may not be active. A device that cannot be captured says why.
    fn save(&self) -> Result<SavedDevice, String> {
        Err(format!(
            "a virtio device of type {} cannot be captured",
            self.device_type()
        ))
    }
    /// Resumes after [`VirtioDevice::save`]: the VM continues.
    fn thaw(&self) {}
    /// Puts a freshly built device in a saved state. `activation` carries
    /// the queues as they were when the driver had the device running, or
    /// is `None` when it had not. `extra` is what `save` returned.
    fn restore(&self, activation: Option<Activation>, extra: &[u8]) -> Result<(), String> {
        if !extra.is_empty() {
            return Err("unexpected saved device state".into());
        }
        match activation {
            Some(activation) => self.activate(activation),
            None => Ok(()),
        }
    }
}

/// What a device hands to its transport for a snapshot.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SavedDevice {
    /// One entry per queue of the device: where the device is in it, or
    /// `None` when the device is not running or the queue is not enabled.
    pub queues: Vec<Option<QueueState>>,
    /// Device-specific state.
    pub extra: Vec<u8>,
}

impl SavedDevice {
    /// A device with nothing but `queues` to keep.
    pub fn queues(queues: Vec<Option<QueueState>>) -> Self {
        Self {
            queues,
            extra: Vec::new(),
        }
    }

    pub fn encode(&self, w: &mut Writer) {
        w.u32(self.queues.len() as u32);
        for q in &self.queues {
            w.bool(q.is_some());
            if let Some(q) = q {
                w.u16(q.size);
                w.u64(q.desc);
                w.u64(q.avail);
                w.u64(q.used);
                w.bool(q.event_idx);
                w.u16(q.next_avail);
                w.u16(q.next_used);
            }
        }
        w.bytes(&self.extra);
    }

    pub fn decode(r: &mut Reader) -> state::Result<Self> {
        let count = r.u32()? as usize;
        if count > 64 {
            return Err(StateError::new("saved device has too many queues"));
        }
        let mut queues = Vec::with_capacity(count);
        for _ in 0..count {
            queues.push(if r.bool()? {
                Some(QueueState {
                    size: r.u16()?,
                    desc: r.u64()?,
                    avail: r.u64()?,
                    used: r.u64()?,
                    event_idx: r.bool()?,
                    next_avail: r.u16()?,
                    next_used: r.u16()?,
                })
            } else {
                None
            });
        }
        Ok(Self {
            queues,
            extra: r.bytes()?.to_vec(),
        })
    }
}

/// One queue as its transport has it configured, for [`restore_queues`].
#[derive(Debug, Clone, Copy)]
pub struct QueueLayout {
    pub enabled: bool,
    pub size: u16,
    pub desc: u64,
    pub avail: u64,
    pub used: u64,
}

/// Rebuilds the queues of a running device from a snapshot. Every enabled
/// queue must come with a saved position that agrees with the transport's
/// configuration, and the rings must lie in guest memory.
pub fn restore_queues(
    mem: &GuestMemory,
    layout: &[QueueLayout],
    event_idx: bool,
    saved: &SavedDevice,
) -> state::Result<Vec<Option<Queue>>> {
    if saved.queues.len() != layout.len() {
        return Err(StateError::new("saved device has another number of queues"));
    }
    let mut queues = Vec::with_capacity(layout.len());
    for (i, (l, s)) in layout.iter().zip(&saved.queues).enumerate() {
        queues.push(match (l.enabled, s) {
            (false, None) => None,
            (true, Some(s))
                if (s.size, s.desc, s.avail, s.used, s.event_idx)
                    == (l.size, l.desc, l.avail, l.used, event_idx) =>
            {
                Some(
                    Queue::restore(mem, *s)
                        .map_err(|e| StateError::new(format!("saved queue {i}: {e}")))?,
                )
            }
            _ => {
                return Err(StateError::new(format!(
                    "saved queue {i} disagrees with its configuration"
                )));
            }
        });
    }
    Ok(queues)
}
