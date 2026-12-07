// SPDX-License-Identifier: Apache-2.0
//! The virtio-mmio transport, version 2 (virtio 1.x), for one device.
//!
//! The `legacy` profile uses it for the power button the C kernel shuts down
//! from; every other device sits behind PCI. The interrupt is one wired,
//! level-triggered line that stays up while `InterruptStatus` is non-zero.

use super::queue::{MAX_QUEUE_SIZE, Queue};
use super::{
    Activation, STATUS_DRIVER_OK, STATUS_FEATURES_OK, STATUS_NEEDS_RESET, TRANSPORT_FEATURES,
    VIRTIO_F_RING_EVENT_IDX, VIRTIO_F_VERSION_1, VirtioDevice, VirtioInterrupt,
};
use crate::bus::{BusDevice, le_value, put_le};
use crate::irq::IrqChip;
use crate::mem::GuestMemory;
use crate::state::{self, Reader, Snapshot, StateError, Writer};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

const MAGIC: u32 = 0x7472_6976;
const VERSION: u32 = 2;
const VENDOR: u32 = 0x1af4;

const R_MAGIC: u64 = 0x000;
const R_VERSION: u64 = 0x004;
const R_DEVICE_ID: u64 = 0x008;
const R_VENDOR_ID: u64 = 0x00c;
const R_DEVICE_FEATURES: u64 = 0x010;
const R_DEVICE_FEATURES_SEL: u64 = 0x014;
const R_DRIVER_FEATURES: u64 = 0x020;
const R_DRIVER_FEATURES_SEL: u64 = 0x024;
const R_QUEUE_SEL: u64 = 0x030;
const R_QUEUE_NUM_MAX: u64 = 0x034;
const R_QUEUE_NUM: u64 = 0x038;
const R_QUEUE_READY: u64 = 0x044;
const R_QUEUE_NOTIFY: u64 = 0x050;
const R_INTERRUPT_STATUS: u64 = 0x060;
const R_INTERRUPT_ACK: u64 = 0x064;
const R_STATUS: u64 = 0x070;
const R_QUEUE_DESC: u64 = 0x080;
const R_QUEUE_DRIVER: u64 = 0x090;
const R_QUEUE_DEVICE: u64 = 0x0a0;
const R_CONFIG_GENERATION: u64 = 0x0fc;
const R_CONFIG: u64 = 0x100;

const INT_VRING: u32 = 1;
const INT_CONFIG: u32 = 2;

/// The interrupt side of the transport, held by the device.
struct Interrupts {
    chip: Arc<dyn IrqChip>,
    line: u32,
    pending: AtomicU32,
    status: AtomicU8,
    /// Set while the driver has the device running.
    live: AtomicBool,
    /// Orders changes of `pending` with the level they imply, so a raise
    /// and an acknowledge racing on two threads cannot leave the line low
    /// with a cause pending.
    level: Mutex<()>,
}

impl Interrupts {
    fn raise(&self, cause: u32) {
        if !self.live.load(Ordering::Acquire) {
            return;
        }
        let _order = self.level.lock().unwrap();
        self.pending.fetch_or(cause, Ordering::AcqRel);
        self.chip.set_line(self.line, true);
    }

    fn acknowledge(&self, causes: u32) {
        let _order = self.level.lock().unwrap();
        let left = self.pending.fetch_and(!causes, Ordering::AcqRel) & !causes;
        self.chip.set_line(self.line, left != 0);
    }

    fn clear(&self) {
        let _order = self.level.lock().unwrap();
        self.pending.store(0, Ordering::Release);
        self.chip.set_line(self.line, false);
    }
}

impl VirtioInterrupt for Interrupts {
    fn signal_queue(&self, _queue: usize) {
        self.raise(INT_VRING);
    }
    fn signal_config(&self) {
        self.raise(INT_CONFIG);
    }
    fn needs_reset(&self, why: &str) {
        let before = self.status.fetch_or(STATUS_NEEDS_RESET, Ordering::AcqRel);
        if before & STATUS_NEEDS_RESET == 0 {
            eprintln!("virtio: device needs reset: {why}");
            self.signal_config();
        }
    }
}

#[derive(Clone, Copy, Default)]
struct QueueConfig {
    size: u16,
    ready: bool,
    desc: u64,
    avail: u64,
    used: u64,
}

struct Registers {
    device_features_sel: u32,
    driver_features_sel: u32,
    driver_features: u64,
    queue_sel: u32,
    queues: Vec<QueueConfig>,
    activated: bool,
}

/// A virtio device behind the MMIO transport. It occupies [`Self::SIZE`]
/// bytes of address space.
pub struct VirtioMmio {
    device: Arc<dyn VirtioDevice>,
    mem: GuestMemory,
    interrupts: Arc<Interrupts>,
    registers: Mutex<Registers>,
    max_sizes: Vec<u16>,
}

impl VirtioMmio {
    pub const SIZE: u64 = 0x1000;

    /// Wraps `device`; `line` is its wired interrupt.
    pub fn new(
        device: Arc<dyn VirtioDevice>,
        mem: GuestMemory,
        chip: Arc<dyn IrqChip>,
        line: u32,
    ) -> Self {
        let max_sizes: Vec<u16> = device
            .queue_sizes()
            .iter()
            .map(|&s| s.min(MAX_QUEUE_SIZE))
            .collect();
        Self {
            registers: Mutex::new(Registers {
                device_features_sel: 0,
                driver_features_sel: 0,
                driver_features: 0,
                queue_sel: 0,
                queues: vec![QueueConfig::default(); max_sizes.len()],
                activated: false,
            }),
            interrupts: Arc::new(Interrupts {
                chip,
                line,
                pending: AtomicU32::new(0),
                status: AtomicU8::new(0),
                live: AtomicBool::new(false),
                level: Mutex::new(()),
            }),
            device,
            mem,
            max_sizes,
        }
    }

    fn offered(&self) -> u64 {
        self.device.features() | TRANSPORT_FEATURES
    }

    fn reset(&self, r: &mut Registers) {
        // Stop interrupts first, then the device: after `reset()` returns
        // nothing touches guest memory any more.
        self.interrupts.live.store(false, Ordering::Release);
        if r.activated {
            self.device.reset();
        }
        r.activated = false;
        r.device_features_sel = 0;
        r.driver_features_sel = 0;
        r.driver_features = 0;
        r.queue_sel = 0;
        r.queues.fill(QueueConfig::default());
        self.interrupts.clear();
        self.interrupts.status.store(0, Ordering::Release);
    }

    fn activate(&self, r: &mut Registers) -> Result<(), String> {
        let event_idx = r.driver_features & VIRTIO_F_RING_EVENT_IDX != 0;
        let mut queues = Vec::with_capacity(r.queues.len());
        for (i, q) in r.queues.iter().enumerate() {
            if !q.ready {
                queues.push(None);
                continue;
            }
            let queue = Queue::new(&self.mem, q.size, q.desc, q.avail, q.used, event_idx)
                .map_err(|e| format!("queue {i}: {e}"))?;
            queues.push(Some(queue));
        }
        self.interrupts.live.store(true, Ordering::Release);
        self.device
            .activate(Activation {
                mem: self.mem.clone(),
                queues,
                features: r.driver_features,
                interrupt: self.interrupts.clone(),
            })
            .inspect_err(|_| self.interrupts.live.store(false, Ordering::Release))
    }

    fn write_status(&self, r: &mut Registers, value: u8) {
        if value == 0 {
            return self.reset(r);
        }
        let old = self.interrupts.status.load(Ordering::Acquire);
        // The driver only ever adds bits; it cannot clear NEEDS_RESET.
        let mut new = (old | value) & !STATUS_NEEDS_RESET | (old & STATUS_NEEDS_RESET);
        if new & STATUS_FEATURES_OK != 0 && old & STATUS_FEATURES_OK == 0 {
            let acceptable = r.driver_features & !self.offered() == 0
                && r.driver_features & VIRTIO_F_VERSION_1 != 0;
            if !acceptable {
                new &= !STATUS_FEATURES_OK;
            }
        }
        if new & STATUS_DRIVER_OK != 0 && old & STATUS_DRIVER_OK == 0 {
            if new & STATUS_FEATURES_OK == 0 {
                new &= !STATUS_DRIVER_OK;
            } else {
                self.interrupts.status.store(new, Ordering::Release);
                match self.activate(r) {
                    Ok(()) => r.activated = true,
                    Err(why) => {
                        eprintln!("virtio: activation failed: {why}");
                        self.interrupts
                            .status
                            .fetch_or(STATUS_NEEDS_RESET, Ordering::AcqRel);
                    }
                }
                return;
            }
        }
        self.interrupts.status.store(new, Ordering::Release);
    }

    fn read_register(&self, offset: u64) -> u32 {
        let r = self.registers.lock().unwrap();
        let queue = r.queues.get(r.queue_sel as usize);
        match offset {
            R_MAGIC => MAGIC,
            R_VERSION => VERSION,
            R_DEVICE_ID => self.device.device_type(),
            R_VENDOR_ID => VENDOR,
            R_DEVICE_FEATURES => match r.device_features_sel {
                0 => self.offered() as u32,
                1 => (self.offered() >> 32) as u32,
                _ => 0,
            },
            R_QUEUE_NUM_MAX => self
                .max_sizes
                .get(r.queue_sel as usize)
                .map_or(0, |&s| u32::from(s)),
            R_QUEUE_READY => queue.is_some_and(|q| q.ready).into(),
            R_INTERRUPT_STATUS => self.interrupts.pending.load(Ordering::Acquire),
            R_STATUS => self.interrupts.status.load(Ordering::Acquire).into(),
            // The configuration of the devices behind this transport only
            // changes by the driver's own writes.
            R_CONFIG_GENERATION => 0,
            _ => 0,
        }
    }

    fn write_register(&self, offset: u64, value: u32) {
        if offset == R_QUEUE_NOTIFY {
            // The hot path takes no transport lock.
            if (value as usize) < self.max_sizes.len()
                && self.interrupts.live.load(Ordering::Acquire)
            {
                self.device.notify(value as usize);
            }
            return;
        }
        if offset == R_INTERRUPT_ACK {
            return self.interrupts.acknowledge(value);
        }
        let mut r = self.registers.lock().unwrap();
        let status = self.interrupts.status.load(Ordering::Acquire);
        let configurable = !r.activated && status & STATUS_NEEDS_RESET == 0;
        let selected = r.queue_sel as usize;
        match offset {
            R_DEVICE_FEATURES_SEL => r.device_features_sel = value,
            R_DRIVER_FEATURES_SEL => r.driver_features_sel = value,
            R_DRIVER_FEATURES if configurable && status & STATUS_FEATURES_OK == 0 => {
                match r.driver_features_sel {
                    0 => r.driver_features = r.driver_features & !0xffff_ffff | u64::from(value),
                    1 => {
                        r.driver_features =
                            r.driver_features & 0xffff_ffff | u64::from(value) << 32;
                    }
                    _ => {}
                }
            }
            R_QUEUE_SEL => r.queue_sel = value,
            R_STATUS => self.write_status(&mut r, value as u8),
            R_QUEUE_NUM | R_QUEUE_READY | 0x080..=0x0a4 if configurable => {
                let max = self.max_sizes.get(selected).copied().unwrap_or(0);
                let Some(q) = r.queues.get_mut(selected) else {
                    return;
                };
                // A queue that is ready stays as it is until reset.
                if q.ready {
                    return;
                }
                let half = |old: u64, high: bool| {
                    if high {
                        old & 0xffff_ffff | u64::from(value) << 32
                    } else {
                        old & !0xffff_ffff | u64::from(value)
                    }
                };
                match offset {
                    R_QUEUE_NUM => {
                        if value != 0 && value <= u32::from(max) && value.is_power_of_two() {
                            q.size = value as u16;
                        }
                    }
                    R_QUEUE_READY => q.ready = value & 1 != 0 && q.size != 0,
                    o if o & !4 == R_QUEUE_DESC => q.desc = half(q.desc, o & 4 != 0),
                    o if o & !4 == R_QUEUE_DRIVER => q.avail = half(q.avail, o & 4 != 0),
                    o if o & !4 == R_QUEUE_DEVICE => q.used = half(q.used, o & 4 != 0),
                    _ => {}
                }
            }
            _ => {}
        }
    }
}

impl Snapshot for VirtioMmio {
    fn thaw(&self) {
        self.device.thaw();
    }

    fn save(&self) -> state::Result<Vec<u8>> {
        let r = self.registers.lock().unwrap();
        // The device first: from here on it raises no interrupt.
        let device = self.device.save().map_err(StateError::new)?;
        let mut w = Writer::new();
        w.u32(r.device_features_sel);
        w.u32(r.driver_features_sel);
        w.u64(r.driver_features);
        w.u32(r.queue_sel);
        w.u32(r.queues.len() as u32);
        for q in &r.queues {
            w.u16(q.size);
            w.bool(q.ready);
            w.u64(q.desc);
            w.u64(q.avail);
            w.u64(q.used);
        }
        w.bool(r.activated);
        w.u8(self.interrupts.status.load(Ordering::Acquire));
        w.u32(self.interrupts.pending.load(Ordering::Acquire));
        device.encode(&mut w);
        Ok(w.finish())
    }

    fn restore(&self, saved: &[u8]) -> state::Result<()> {
        let mut r = Reader::new(saved);
        let device_features_sel = r.u32()?;
        let driver_features_sel = r.u32()?;
        let driver_features = r.u64()?;
        let queue_sel = r.u32()?;
        if r.u32()? as usize != self.max_sizes.len() {
            return Err(StateError::new(
                "saved transport has another number of queues",
            ));
        }
        let mut queues = Vec::with_capacity(self.max_sizes.len());
        for &max in &self.max_sizes {
            let q = QueueConfig {
                size: r.u16()?,
                ready: r.bool()?,
                desc: r.u64()?,
                avail: r.u64()?,
                used: r.u64()?,
            };
            if q.size > max {
                return Err(StateError::new(
                    "saved queue is larger than the device allows",
                ));
            }
            queues.push(q);
        }
        let activated = r.bool()?;
        let status = r.u8()?;
        let pending = r.u32()?;
        let device = super::SavedDevice::decode(&mut r)?;
        r.end()?;
        if driver_features & !(self.device.features() | TRANSPORT_FEATURES) != 0 {
            return Err(StateError::new(
                "the snapshot's driver accepted features this device does not offer",
            ));
        }
        if pending & !(INT_VRING | INT_CONFIG) != 0 {
            return Err(StateError::new("saved interrupt causes are not known"));
        }
        let running = activated && status & STATUS_NEEDS_RESET == 0;
        let activation = if running {
            let layout: Vec<super::QueueLayout> = queues
                .iter()
                .map(|q| super::QueueLayout {
                    enabled: q.ready,
                    size: q.size,
                    desc: q.desc,
                    avail: q.avail,
                    used: q.used,
                })
                .collect();
            let event_idx = driver_features & VIRTIO_F_RING_EVENT_IDX != 0;
            Some(Activation {
                mem: self.mem.clone(),
                queues: super::restore_queues(&self.mem, &layout, event_idx, &device)?,
                features: driver_features,
                interrupt: self.interrupts.clone(),
            })
        } else {
            if device.queues.iter().any(Option::is_some) {
                return Err(StateError::new(
                    "saved queues of a device that is not running",
                ));
            }
            None
        };

        let mut regs = self.registers.lock().unwrap();
        self.device
            .restore(activation, &device.extra)
            .map_err(StateError::new)?;
        regs.device_features_sel = device_features_sel;
        regs.driver_features_sel = driver_features_sel;
        regs.driver_features = driver_features;
        regs.queue_sel = queue_sel;
        regs.queues = queues;
        regs.activated = activated;
        self.interrupts.status.store(status, Ordering::Release);
        // The line's level is part of the interrupt controller's own state.
        self.interrupts.pending.store(pending, Ordering::Release);
        self.interrupts.live.store(activated, Ordering::Release);
        Ok(())
    }
}

impl BusDevice for VirtioMmio {
    fn read(&self, offset: u64, data: &mut [u8]) {
        if offset >= R_CONFIG {
            return self.device.read_config(offset - R_CONFIG, data);
        }
        // Registers are 32 bits wide; anything else reads as zero.
        let value = if data.len() == 4 && offset & 3 == 0 {
            self.read_register(offset)
        } else {
            0
        };
        put_le(data, u64::from(value));
    }

    fn write(&self, offset: u64, data: &[u8]) {
        if offset >= R_CONFIG {
            return self.device.write_config(offset - R_CONFIG, data);
        }
        if offset & 3 != 0 {
            return;
        }
        let value = le_value(data);
        match data.len() {
            4 => self.write_register(offset, value as u32),
            // A driver may write the two halves of a queue address at once.
            8 if matches!(offset, R_QUEUE_DESC | R_QUEUE_DRIVER | R_QUEUE_DEVICE) => {
                self.write_register(offset, value as u32);
                self.write_register(offset + 4, (value >> 32) as u32);
            }
            _ => {}
        }
    }
}

/// Drives a [`VirtioMmio`] the way a guest driver does.
pub mod testing {
    use super::*;
    use crate::irq::RecordingIrqChip;
    use crate::virtio::queue::testing::Driver;
    use crate::virtio::{STATUS_ACKNOWLEDGE, STATUS_DRIVER};

    pub const LINE: u32 = 40;

    pub struct Harness {
        pub mem: GuestMemory,
        pub chip: Arc<RecordingIrqChip>,
        pub mmio: VirtioMmio,
    }

    impl Harness {
        pub fn new(device: Arc<dyn VirtioDevice>, mem: GuestMemory) -> Self {
            let chip = Arc::new(RecordingIrqChip::default());
            let mmio = VirtioMmio::new(device, mem.clone(), chip.clone(), LINE);
            Self { mem, chip, mmio }
        }
        pub fn read(&self, offset: u64) -> u32 {
            let mut b = [0u8; 4];
            self.mmio.read(offset, &mut b);
            u32::from_le_bytes(b)
        }
        pub fn write(&self, offset: u64, value: u32) {
            self.mmio.write(offset, &value.to_le_bytes());
        }
        pub fn status(&self) -> u8 {
            self.read(R_STATUS) as u8
        }

        /// Negotiates `features`, lays out every queue from `ring_base` (64
        /// KiB apart) and sets `DRIVER_OK`.
        pub fn start(&self, features: u64, ring_base: u64) -> Vec<Driver> {
            self.write(R_STATUS, 0);
            self.write(R_STATUS, u32::from(STATUS_ACKNOWLEDGE | STATUS_DRIVER));
            self.write(R_DRIVER_FEATURES_SEL, 0);
            self.write(R_DRIVER_FEATURES, features as u32);
            self.write(R_DRIVER_FEATURES_SEL, 1);
            self.write(R_DRIVER_FEATURES, (features >> 32) as u32);
            self.write(R_STATUS, u32::from(STATUS_FEATURES_OK));
            assert_ne!(self.status() & STATUS_FEATURES_OK, 0, "features refused");
            let mut drivers = Vec::new();
            for q in 0..self.mmio.max_sizes.len() {
                self.write(R_QUEUE_SEL, q as u32);
                let size = self.read(R_QUEUE_NUM_MAX) as u16;
                let d = Driver::new(&self.mem, ring_base + 0x10000 * q as u64, size);
                self.write(R_QUEUE_NUM, u32::from(size));
                self.write(R_QUEUE_DESC, d.desc as u32);
                self.write(R_QUEUE_DESC + 4, (d.desc >> 32) as u32);
                // The other two as one 64-bit write, which some drivers use.
                self.mmio.write(R_QUEUE_DRIVER, &d.avail.to_le_bytes());
                self.mmio.write(R_QUEUE_DEVICE, &d.used.to_le_bytes());
                self.write(R_QUEUE_READY, 1);
                drivers.push(d);
            }
            self.write(R_STATUS, u32::from(STATUS_DRIVER_OK));
            drivers
        }

        pub fn notify(&self, queue: usize) {
            self.write(R_QUEUE_NOTIFY, queue as u32);
        }

        /// The level the interrupt line was last driven to.
        pub fn line(&self) -> bool {
            self.chip
                .lines
                .lock()
                .unwrap()
                .last()
                .is_some_and(|&(line, level)| {
                    assert_eq!(line, LINE);
                    level
                })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::*;
    use super::*;
    use crate::virtio::rng::{Entropy, Rng};

    struct Fixed;
    impl Entropy for Fixed {
        fn fill(&self, buf: &mut [u8]) -> bool {
            buf.fill(0xa5);
            true
        }
    }

    fn harness() -> Harness {
        let rng = Arc::new(Rng::new(Arc::new(Fixed)));
        Harness::new(rng, GuestMemory::for_test(0, 0x100000))
    }

    #[test]
    fn identifies_itself() {
        let h = harness();
        assert_eq!(h.read(R_MAGIC), 0x7472_6976);
        assert_eq!(h.read(R_VERSION), 2);
        assert_eq!(h.read(R_DEVICE_ID), 4);
        h.write(R_DEVICE_FEATURES_SEL, 1);
        assert_ne!(h.read(R_DEVICE_FEATURES) & 1, 0, "VERSION_1");
        h.write(R_QUEUE_SEL, 0);
        assert_eq!(h.read(R_QUEUE_NUM_MAX), 64);
        h.write(R_QUEUE_SEL, 1);
        assert_eq!(h.read(R_QUEUE_NUM_MAX), 0);
        // Sub-word register accesses read zero and write nothing.
        let mut b = [0xffu8; 2];
        h.mmio.read(R_MAGIC, &mut b);
        assert_eq!(b, [0, 0]);
    }

    #[test]
    fn serves_a_queue_and_holds_the_line_until_acknowledged() {
        let h = harness();
        let mut d = h.start(VIRTIO_F_VERSION_1, 0x10000).remove(0);
        assert_eq!(h.status() & STATUS_DRIVER_OK, STATUS_DRIVER_OK);
        assert_eq!(h.read(R_QUEUE_READY), 1);
        d.add_chain(&[(0x40000, 16, true)]);
        h.notify(0);
        assert_eq!(d.take_used().unwrap().1, 16);
        assert_eq!(h.mem.read_u8(0x4000f).unwrap(), 0xa5);
        assert_eq!(h.read(R_INTERRUPT_STATUS), INT_VRING);
        assert!(h.line());
        h.write(R_INTERRUPT_ACK, INT_VRING);
        assert_eq!(h.read(R_INTERRUPT_STATUS), 0);
        assert!(!h.line());
    }

    #[test]
    fn refuses_features_without_version_1() {
        let h = harness();
        h.write(R_STATUS, 3);
        h.write(R_DRIVER_FEATURES_SEL, 0);
        h.write(R_DRIVER_FEATURES, 0);
        h.write(R_STATUS, u32::from(STATUS_FEATURES_OK));
        assert_eq!(h.status() & STATUS_FEATURES_OK, 0);
        h.write(R_STATUS, u32::from(STATUS_DRIVER_OK));
        assert_eq!(h.status() & STATUS_DRIVER_OK, 0);
    }

    #[test]
    fn a_ready_queue_cannot_be_moved_and_reset_clears_everything() {
        let h = harness();
        let d = h.start(VIRTIO_F_VERSION_1, 0x10000).remove(0);
        h.write(R_QUEUE_SEL, 0);
        h.write(R_QUEUE_DESC, 0xdead_0000);
        h.write(R_QUEUE_READY, 0);
        assert_eq!(h.read(R_QUEUE_READY), 1);
        assert_eq!(h.mmio.registers.lock().unwrap().queues[0].desc, d.desc);
        h.write(R_STATUS, 0);
        assert_eq!(h.status(), 0);
        assert_eq!(h.read(R_QUEUE_READY), 0);
        assert!(!h.line());
        // Notifications after reset reach no device.
        h.notify(0);
    }

    #[test]
    fn bad_rings_set_needs_reset_instead_of_activating() {
        let h = harness();
        h.write(R_STATUS, 3);
        h.write(R_DRIVER_FEATURES_SEL, 1);
        h.write(R_DRIVER_FEATURES, 1);
        h.write(R_STATUS, u32::from(STATUS_FEATURES_OK));
        h.write(R_QUEUE_SEL, 0);
        h.write(R_QUEUE_NUM, 3); // not a power of two: ignored
        h.write(R_QUEUE_NUM, 64);
        h.mmio
            .write(R_QUEUE_DESC, &0xffff_0000_0000u64.to_le_bytes());
        h.write(R_QUEUE_READY, 1);
        h.write(R_STATUS, u32::from(STATUS_DRIVER_OK));
        assert_ne!(h.status() & STATUS_NEEDS_RESET, 0);
    }
}
