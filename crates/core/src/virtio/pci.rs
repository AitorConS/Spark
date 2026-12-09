// SPDX-License-Identifier: Apache-2.0
//! The modern (virtio 1.x, non-transitional) virtio-pci transport with MSI-X.
//!
//! BAR0, 16 KiB: common configuration at 0x0000, ISR at 0x1000, device
//! configuration at 0x2000, notifications at 0x3000 (four bytes per queue).
//! BAR1, 4 KiB: MSI-X table at 0x000, pending bits at 0x800.

use super::queue::{MAX_QUEUE_SIZE, Queue};
use super::{
    Activation, QueueLayout, STATUS_DRIVER_OK, STATUS_FEATURES_OK, STATUS_NEEDS_RESET, SavedDevice,
    TRANSPORT_FEATURES, VIRTIO_F_RING_EVENT_IDX, VIRTIO_F_VERSION_1, VirtioDevice, VirtioInterrupt,
};
use crate::bus::{le_value, put_le};
use crate::irq::IrqChip;
use crate::mem::GuestMemory;
use crate::pci::{CAP_ID_MSIX, CAP_ID_VENDOR, PciConfig, PciDevice, PciIdentity};
use crate::state::{self, Reader, StateError, Writer};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU16, Ordering};
use std::sync::{Arc, Mutex};

const BAR0_SIZE: u32 = 0x4000;
const BAR1_SIZE: u32 = 0x1000;
const COMMON_OFFSET: u64 = 0x0000;
const ISR_OFFSET: u64 = 0x1000;
const DEVICE_OFFSET: u64 = 0x2000;
const NOTIFY_OFFSET: u64 = 0x3000;
const NOTIFY_MULTIPLIER: u32 = 4;
const PBA_OFFSET: u64 = 0x800;

const CAP_COMMON: u8 = 1;
const CAP_NOTIFY: u8 = 2;
const CAP_ISR: u8 = 3;
const CAP_DEVICE: u8 = 4;

const NO_VECTOR: u16 = 0xffff;
const MSIX_ENABLE: u16 = 1 << 15;
const MSIX_FUNCTION_MASK: u16 = 1 << 14;

#[derive(Clone, Copy, Default)]
struct MsixEntry {
    addr: u64,
    data: u32,
    masked: bool,
    pending: bool,
}

struct Msix {
    enabled: bool,
    function_masked: bool,
    entries: Vec<MsixEntry>,
}

/// The interrupt side of the transport. Device workers hold it; it never
/// needs the transport's configuration lock.
struct Interrupts {
    chip: Arc<dyn IrqChip>,
    msix: Mutex<Msix>,
    /// MSI-X vector of the configuration change and of each queue.
    config_vector: AtomicU16,
    queue_vectors: Vec<AtomicU16>,
    isr: AtomicU8,
    /// Wired interrupt line, when the machine provides INTx.
    intx: Option<u32>,
    status: AtomicU8,
    /// Set while the driver has the device running.
    live: AtomicBool,
}

impl Interrupts {
    fn deliver(&self, vector: u16, isr_bit: u8) {
        if !self.live.load(Ordering::Acquire) {
            return;
        }
        let mut msix = self.msix.lock().unwrap();
        if msix.enabled {
            let masked_all = msix.function_masked;
            let Some(entry) = msix.entries.get_mut(usize::from(vector)) else {
                // NO_VECTOR or out of range: the driver asked for no interrupt.
                return;
            };
            if entry.masked || masked_all {
                entry.pending = true;
            } else {
                let (addr, data) = (entry.addr, entry.data);
                drop(msix);
                self.chip.send_msi(addr, data);
            }
            return;
        }
        drop(msix);
        self.isr.fetch_or(isr_bit, Ordering::AcqRel);
        if let Some(line) = self.intx {
            self.chip.set_line(line, true);
        }
    }

    /// Delivers what became deliverable after an unmask.
    fn flush_pending(&self) {
        let mut ready = Vec::new();
        {
            let mut msix = self.msix.lock().unwrap();
            if !msix.enabled || msix.function_masked {
                return;
            }
            for e in msix.entries.iter_mut() {
                if e.pending && !e.masked {
                    e.pending = false;
                    ready.push((e.addr, e.data));
                }
            }
        }
        for (addr, data) in ready {
            self.chip.send_msi(addr, data);
        }
    }

    fn lower_intx(&self) {
        if let Some(line) = self.intx {
            self.chip.set_line(line, false);
        }
    }
}

impl VirtioInterrupt for Interrupts {
    fn signal_queue(&self, queue: usize) {
        if let Some(v) = self.queue_vectors.get(queue) {
            self.deliver(v.load(Ordering::Acquire), 1);
        }
    }
    fn signal_config(&self) {
        self.deliver(self.config_vector.load(Ordering::Acquire), 2);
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
    enabled: bool,
    desc: u64,
    avail: u64,
    used: u64,
}

struct Common {
    device_feature_select: u32,
    driver_feature_select: u32,
    driver_features: u64,
    queue_select: u16,
    queues: Vec<QueueConfig>,
    activated: bool,
}

/// A virtio device behind the PCI transport.
pub struct VirtioPci {
    config: PciConfig,
    device: Arc<dyn VirtioDevice>,
    mem: GuestMemory,
    interrupts: Arc<Interrupts>,
    common: Mutex<Common>,
    max_sizes: Vec<u16>,
    msix_cap: usize,
    /// Faults to inject into every queue the driver enables.
    faults: Option<Arc<super::fault::FaultPlan>>,
}

fn virtio_cap(kind: u8, bar: u8, offset: u32, length: u32, extra: Option<u32>) -> Vec<u8> {
    let cap_len: u8 = if extra.is_some() { 20 } else { 16 };
    let mut body = vec![cap_len, kind, bar, 0, 0, 0];
    body.extend_from_slice(&offset.to_le_bytes());
    body.extend_from_slice(&length.to_le_bytes());
    if let Some(e) = extra {
        body.extend_from_slice(&e.to_le_bytes());
    }
    body
}

impl VirtioPci {
    /// Wraps `device`. `bar_base` is where its two BARs (20 KiB in a 64 KiB
    /// aligned slot) start; `intx` is the wired line, if the machine has one.
    pub fn new(
        device: Arc<dyn VirtioDevice>,
        mem: GuestMemory,
        chip: Arc<dyn IrqChip>,
        bar_base: u32,
        intx: Option<(u8, u32)>,
    ) -> Self {
        let max_sizes: Vec<u16> = device
            .queue_sizes()
            .iter()
            .map(|&s| s.min(MAX_QUEUE_SIZE))
            .collect();
        let queues = max_sizes.len();
        let device_type = device.device_type();
        let class = match device_type {
            super::VIRTIO_ID_NET => [0x02, 0x00, 0x00],
            super::VIRTIO_ID_BLOCK => [0x01, 0x80, 0x00],
            super::VIRTIO_ID_CONSOLE => [0x07, 0x80, 0x00],
            _ => [0xff, 0x00, 0x00],
        };
        let mut config = PciConfig::new(PciIdentity {
            vendor: 0x1af4,
            device: 0x1040 + device_type as u16,
            revision: 1,
            class,
            subsystem_vendor: 0x1af4,
            subsystem: 0x1100,
        });
        config.add_bar(0, bar_base, BAR0_SIZE);
        config.add_bar(1, bar_base + BAR0_SIZE, BAR1_SIZE);
        if let Some((pin, line)) = intx {
            config.set_interrupt_pin(pin, line as u8);
        }
        let vectors = queues as u16 + 1;
        config.add_capability(
            CAP_ID_VENDOR,
            &virtio_cap(CAP_DEVICE, 0, DEVICE_OFFSET as u32, 0x1000, None),
            &[],
        );
        config.add_capability(
            CAP_ID_VENDOR,
            &virtio_cap(
                CAP_NOTIFY,
                0,
                NOTIFY_OFFSET as u32,
                NOTIFY_MULTIPLIER * queues as u32,
                Some(NOTIFY_MULTIPLIER),
            ),
            &[],
        );
        config.add_capability(
            CAP_ID_VENDOR,
            &virtio_cap(CAP_ISR, 0, ISR_OFFSET as u32, 1, None),
            &[],
        );
        config.add_capability(
            CAP_ID_VENDOR,
            &virtio_cap(CAP_COMMON, 0, COMMON_OFFSET as u32, 0x38, None),
            &[],
        );
        // Message control (enable and function mask writable), then the
        // table and the pending bits, both in BAR 1.
        let mut msix = Vec::new();
        msix.extend_from_slice(&(vectors - 1).to_le_bytes());
        msix.extend_from_slice(&1u32.to_le_bytes());
        msix.extend_from_slice(&(PBA_OFFSET as u32 | 1).to_le_bytes());
        let msix_cap = config.add_capability(CAP_ID_MSIX, &msix, &[0x00, 0xc0]);
        let interrupts = Arc::new(Interrupts {
            chip,
            msix: Mutex::new(Msix {
                enabled: false,
                function_masked: false,
                entries: vec![
                    MsixEntry {
                        masked: true,
                        ..Default::default()
                    };
                    usize::from(vectors)
                ],
            }),
            config_vector: AtomicU16::new(NO_VECTOR),
            queue_vectors: (0..queues).map(|_| AtomicU16::new(NO_VECTOR)).collect(),
            isr: AtomicU8::new(0),
            intx: intx.map(|(_, line)| line),
            status: AtomicU8::new(0),
            live: AtomicBool::new(false),
        });
        Self {
            config,
            device,
            mem,
            interrupts,
            common: Mutex::new(Common {
                device_feature_select: 0,
                driver_feature_select: 0,
                driver_features: 0,
                queue_select: 0,
                queues: max_sizes
                    .iter()
                    .map(|&size| QueueConfig {
                        size,
                        ..Default::default()
                    })
                    .collect(),
                activated: false,
            }),
            max_sizes,
            msix_cap,
            faults: None,
        }
    }

    /// Makes every queue of the device misbehave as `plan` says (a
    /// development tool; see [`super::fault`]).
    pub fn with_faults(mut self, plan: Option<Arc<super::fault::FaultPlan>>) -> Self {
        self.faults = plan;
        self
    }

    fn offered(&self) -> u64 {
        self.device.features() | TRANSPORT_FEATURES
    }

    fn reset(&self, c: &mut Common) {
        // Stop interrupts first, then the device: after `reset()` returns no
        // worker touches guest memory any more.
        self.interrupts.live.store(false, Ordering::Release);
        if c.activated {
            self.device.reset();
        }
        c.activated = false;
        c.device_feature_select = 0;
        c.driver_feature_select = 0;
        c.driver_features = 0;
        c.queue_select = 0;
        for (q, &size) in c.queues.iter_mut().zip(&self.max_sizes) {
            *q = QueueConfig {
                size,
                ..Default::default()
            };
        }
        self.interrupts
            .config_vector
            .store(NO_VECTOR, Ordering::Release);
        for v in &self.interrupts.queue_vectors {
            v.store(NO_VECTOR, Ordering::Release);
        }
        self.interrupts.isr.store(0, Ordering::Release);
        self.interrupts.lower_intx();
        self.interrupts.status.store(0, Ordering::Release);
    }

    fn activate(&self, c: &mut Common) -> Result<(), String> {
        let event_idx = c.driver_features & VIRTIO_F_RING_EVENT_IDX != 0;
        let mut queues = Vec::with_capacity(c.queues.len());
        for (i, q) in c.queues.iter().enumerate() {
            if !q.enabled {
                queues.push(None);
                continue;
            }
            let mut queue = Queue::new(&self.mem, q.size, q.desc, q.avail, q.used, event_idx)
                .map_err(|e| format!("queue {i}: {e}"))?;
            if let Some(plan) = &self.faults {
                queue.set_fault(plan.clone(), i);
            }
            queues.push(Some(queue));
        }
        self.interrupts.live.store(true, Ordering::Release);
        self.device
            .activate(Activation {
                mem: self.mem.clone(),
                queues,
                features: c.driver_features,
                interrupt: self.interrupts.clone(),
            })
            .inspect_err(|_| self.interrupts.live.store(false, Ordering::Release))
    }

    fn write_status(&self, c: &mut Common, value: u8) {
        if value == 0 {
            return self.reset(c);
        }
        let old = self.interrupts.status.load(Ordering::Acquire);
        // The driver only ever adds bits; it cannot clear NEEDS_RESET.
        let mut new = (old | value) & !STATUS_NEEDS_RESET | (old & STATUS_NEEDS_RESET);
        if new & STATUS_FEATURES_OK != 0 && old & STATUS_FEATURES_OK == 0 {
            let acceptable = c.driver_features & !self.offered() == 0
                && c.driver_features & VIRTIO_F_VERSION_1 != 0;
            if !acceptable {
                new &= !STATUS_FEATURES_OK;
            }
        }
        if new & STATUS_DRIVER_OK != 0 && old & STATUS_DRIVER_OK == 0 {
            if new & STATUS_FEATURES_OK == 0 {
                new &= !STATUS_DRIVER_OK;
            } else {
                self.interrupts.status.store(new, Ordering::Release);
                match self.activate(c) {
                    Ok(()) => c.activated = true,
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

    fn common_read(&self, offset: u64, data: &mut [u8]) {
        let c = self.common.lock().unwrap();
        let q = c.queues.get(usize::from(c.queue_select)).copied();
        let value: u64 = match offset {
            0x00 => u64::from(c.device_feature_select),
            0x04 => match c.device_feature_select {
                0 => self.offered() & 0xffff_ffff,
                1 => self.offered() >> 32,
                _ => 0,
            },
            0x08 => u64::from(c.driver_feature_select),
            0x0c => match c.driver_feature_select {
                0 => c.driver_features & 0xffff_ffff,
                1 => c.driver_features >> 32,
                _ => 0,
            },
            0x10 => u64::from(self.interrupts.config_vector.load(Ordering::Acquire)),
            0x12 => c.queues.len() as u64,
            0x14 => u64::from(self.interrupts.status.load(Ordering::Acquire)),
            0x15 => 0,
            0x16 => u64::from(c.queue_select),
            0x18 => q.map_or(0, |q| u64::from(q.size)),
            0x1a => self
                .interrupts
                .queue_vectors
                .get(usize::from(c.queue_select))
                .map_or(u64::from(NO_VECTOR), |v| {
                    u64::from(v.load(Ordering::Acquire))
                }),
            0x1c => q.map_or(0, |q| u64::from(q.enabled)),
            0x1e => u64::from(c.queue_select),
            0x20 => q.map_or(0, |q| q.desc & 0xffff_ffff),
            0x24 => q.map_or(0, |q| q.desc >> 32),
            0x28 => q.map_or(0, |q| q.avail & 0xffff_ffff),
            0x2c => q.map_or(0, |q| q.avail >> 32),
            0x30 => q.map_or(0, |q| q.used & 0xffff_ffff),
            0x34 => q.map_or(0, |q| q.used >> 32),
            _ => 0,
        };
        put_le(data, value);
    }

    fn common_write(&self, offset: u64, data: &[u8]) {
        let value = le_value(data);
        let mut c = self.common.lock().unwrap();
        let status = self.interrupts.status.load(Ordering::Acquire);
        let select = usize::from(c.queue_select);
        // Queue and feature registers freeze once the driver is running.
        let configurable = !c.activated && status & STATUS_NEEDS_RESET == 0;
        let half = |old: u64, high: bool| {
            if high {
                (old & 0xffff_ffff) | (value & 0xffff_ffff) << 32
            } else {
                (old & !0xffff_ffff) | (value & 0xffff_ffff)
            }
        };
        match offset {
            0x00 => c.device_feature_select = value as u32,
            0x08 => c.driver_feature_select = value as u32,
            0x0c if configurable && status & STATUS_FEATURES_OK == 0 => {
                match c.driver_feature_select {
                    0 => c.driver_features = half(c.driver_features, false),
                    1 => c.driver_features = half(c.driver_features, true),
                    _ => {}
                }
            }
            0x10 => {
                let vectors = self.interrupts.queue_vectors.len() as u64 + 1;
                let v = if value < vectors {
                    value as u16
                } else {
                    NO_VECTOR
                };
                self.interrupts.config_vector.store(v, Ordering::Release);
            }
            0x14 => self.write_status(&mut c, value as u8),
            0x16 => c.queue_select = value as u16,
            0x18 if configurable => {
                let max = self.max_sizes.get(select).copied().unwrap_or(0);
                let size = value as u16;
                if let Some(q) = c.queues.get_mut(select)
                    && size != 0
                    && size <= max
                    && size.is_power_of_two()
                    && !q.enabled
                {
                    q.size = size;
                }
            }
            0x1a => {
                if let Some(slot) = self.interrupts.queue_vectors.get(select) {
                    let vectors = self.interrupts.queue_vectors.len() as u64 + 1;
                    let v = if value < vectors {
                        value as u16
                    } else {
                        NO_VECTOR
                    };
                    slot.store(v, Ordering::Release);
                }
            }
            0x1c if configurable => {
                if let Some(q) = c.queues.get_mut(select) {
                    // A queue is enabled once and stays so until reset.
                    q.enabled |= value == 1;
                }
            }
            0x20 | 0x24 | 0x28 | 0x2c | 0x30 | 0x34 if configurable => {
                if let Some(q) = c.queues.get_mut(select)
                    && !q.enabled
                {
                    let high = offset & 4 != 0;
                    match offset & !4 {
                        0x20 => q.desc = half(q.desc, high),
                        0x28 => q.avail = half(q.avail, high),
                        _ => q.used = half(q.used, high),
                    }
                }
            }
            _ => {}
        }
    }

    fn msix_read(&self, offset: u64, data: &mut [u8]) {
        let msix = self.interrupts.msix.lock().unwrap();
        let value = if offset >= PBA_OFFSET {
            let word = ((offset - PBA_OFFSET) / 8) as usize;
            let mut bits = 0u64;
            for (i, e) in msix.entries.iter().enumerate().skip(word * 64).take(64) {
                bits |= u64::from(e.pending) << (i % 64);
            }
            bits >> (8 * ((offset - PBA_OFFSET) % 8))
        } else {
            match msix.entries.get((offset / 16) as usize) {
                Some(e) => {
                    let raw = (u128::from(e.masked) << 96)
                        | (u128::from(e.data) << 64)
                        | u128::from(e.addr);
                    (raw >> (8 * (offset % 16))) as u64
                }
                None => 0,
            }
        };
        put_le(data, value);
    }

    fn msix_write(&self, offset: u64, data: &[u8]) {
        if offset >= PBA_OFFSET || data.len() != 4 || !offset.is_multiple_of(4) {
            return;
        }
        let value = le_value(data) as u32;
        let unmasked = {
            let mut msix = self.interrupts.msix.lock().unwrap();
            let Some(e) = msix.entries.get_mut((offset / 16) as usize) else {
                return;
            };
            match offset % 16 {
                0 => e.addr = (e.addr & !0xffff_ffff) | u64::from(value),
                4 => e.addr = (e.addr & 0xffff_ffff) | u64::from(value) << 32,
                8 => e.data = value,
                _ => e.masked = value & 1 != 0,
            }
            offset % 16 == 12 && !e.masked
        };
        if unmasked {
            self.interrupts.flush_pending();
        }
    }

    fn sync_msix_control(&self) {
        let control = self.config.u16_at(self.msix_cap + 2);
        {
            let mut msix = self.interrupts.msix.lock().unwrap();
            msix.enabled = control & MSIX_ENABLE != 0;
            msix.function_masked = control & MSIX_FUNCTION_MASK != 0;
            if msix.enabled {
                // INTx is not used while MSI-X is enabled.
                self.interrupts.lower_intx();
            }
        }
        self.interrupts.flush_pending();
    }
}

impl PciDevice for VirtioPci {
    fn config_read(&self, offset: usize, data: &mut [u8]) {
        self.config.read(offset, data);
    }

    fn config_write(&self, offset: usize, data: &[u8]) {
        if self.config.write(offset, data).is_some() {
            self.sync_msix_control();
        }
    }

    fn decode(&self, addr: u64) -> Option<(usize, u64)> {
        self.config.decode(addr)
    }

    fn bar_read(&self, bar: usize, offset: u64, data: &mut [u8]) {
        if bar == 1 {
            return self.msix_read(offset, data);
        }
        match offset {
            COMMON_OFFSET..ISR_OFFSET => self.common_read(offset - COMMON_OFFSET, data),
            ISR_OFFSET => {
                // Reading the ISR acknowledges a wired interrupt.
                let isr = self.interrupts.isr.swap(0, Ordering::AcqRel);
                self.interrupts.lower_intx();
                put_le(data, u64::from(isr));
            }
            DEVICE_OFFSET..NOTIFY_OFFSET => {
                data.fill(0);
                self.device.read_config(offset - DEVICE_OFFSET, data);
            }
            _ => data.fill(0),
        }
    }

    fn bar_write(&self, bar: usize, offset: u64, data: &[u8]) {
        if bar == 1 {
            return self.msix_write(offset, data);
        }
        match offset {
            COMMON_OFFSET..ISR_OFFSET => self.common_write(offset - COMMON_OFFSET, data),
            DEVICE_OFFSET..NOTIFY_OFFSET => self.device.write_config(offset - DEVICE_OFFSET, data),
            NOTIFY_OFFSET.. => {
                let queue = ((offset - NOTIFY_OFFSET) / u64::from(NOTIFY_MULTIPLIER)) as usize;
                // The hot path: no transport lock, only the device's own.
                if queue < self.max_sizes.len() && self.interrupts.live.load(Ordering::Acquire) {
                    self.device.notify(queue);
                }
            }
            _ => {}
        }
    }

    fn save(&self) -> state::Result<Vec<u8>> {
        let c = self.common.lock().unwrap();
        // The device first: from here on it raises no interrupt, so the
        // interrupt state read below is final.
        let device = self.device.save().map_err(StateError::new)?;
        let mut w = Writer::new();
        w.raw(&crate::pci::save_config(self));
        w.u32(c.device_feature_select);
        w.u32(c.driver_feature_select);
        w.u64(c.driver_features);
        w.u16(c.queue_select);
        w.u32(c.queues.len() as u32);
        for q in &c.queues {
            w.u16(q.size);
            w.bool(q.enabled);
            w.u64(q.desc);
            w.u64(q.avail);
            w.u64(q.used);
        }
        w.bool(c.activated);
        w.u8(self.interrupts.status.load(Ordering::Acquire));
        w.u8(self.interrupts.isr.load(Ordering::Acquire));
        w.u16(self.interrupts.config_vector.load(Ordering::Acquire));
        for v in &self.interrupts.queue_vectors {
            w.u16(v.load(Ordering::Acquire));
        }
        let msix = self.interrupts.msix.lock().unwrap();
        w.u32(msix.entries.len() as u32);
        for e in &msix.entries {
            w.u64(e.addr);
            w.u32(e.data);
            w.bool(e.masked);
            w.bool(e.pending);
        }
        device.encode(&mut w);
        Ok(w.finish())
    }

    fn thaw(&self) {
        self.device.thaw();
    }

    fn restore(&self, saved: &[u8]) -> state::Result<()> {
        let mut r = Reader::new(saved);
        let space = r.raw(256)?;
        let device_feature_select = r.u32()?;
        let driver_feature_select = r.u32()?;
        let driver_features = r.u64()?;
        let queue_select = r.u16()?;
        if r.u32()? as usize != self.max_sizes.len() {
            return Err(StateError::new(
                "saved transport has another number of queues",
            ));
        }
        let mut queues = Vec::with_capacity(self.max_sizes.len());
        for &max in &self.max_sizes {
            let q = QueueConfig {
                size: r.u16()?,
                enabled: r.bool()?,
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
        let isr = r.u8()?;
        let config_vector = r.u16()?;
        let mut queue_vectors = Vec::with_capacity(self.max_sizes.len());
        for _ in &self.max_sizes {
            queue_vectors.push(r.u16()?);
        }
        let table = self.interrupts.msix.lock().unwrap().entries.len();
        if r.u32()? as usize != table {
            return Err(StateError::new("saved MSI-X table has another size"));
        }
        let mut entries = Vec::with_capacity(table);
        for _ in 0..table {
            entries.push(MsixEntry {
                addr: r.u64()?,
                data: r.u32()?,
                masked: r.bool()?,
                pending: r.bool()?,
            });
        }
        let device = SavedDevice::decode(&mut r)?;
        r.end()?;
        if driver_features & !self.offered() != 0 {
            return Err(StateError::new(
                "the snapshot's driver accepted features this device does not offer",
            ));
        }
        // The driver has the device running unless it broke meanwhile.
        let running = activated && status & STATUS_NEEDS_RESET == 0;
        if running && status & STATUS_DRIVER_OK == 0 {
            return Err(StateError::new("saved device runs without DRIVER_OK"));
        }
        let activation = if running {
            let layout: Vec<QueueLayout> = queues
                .iter()
                .map(|q| QueueLayout {
                    enabled: q.enabled,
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

        // Everything was understood: apply it. The device comes up at rest
        // and starts working when the machine thaws it.
        let mut c = self.common.lock().unwrap();
        self.device
            .restore(activation, &device.extra)
            .map_err(StateError::new)?;
        crate::pci::restore_config(self, space);
        {
            let mut msix = self.interrupts.msix.lock().unwrap();
            msix.entries = entries;
        }
        c.device_feature_select = device_feature_select;
        c.driver_feature_select = driver_feature_select;
        c.driver_features = driver_features;
        c.queue_select = queue_select;
        c.queues = queues;
        c.activated = activated;
        self.interrupts.status.store(status, Ordering::Release);
        self.interrupts.isr.store(isr, Ordering::Release);
        self.interrupts
            .config_vector
            .store(config_vector, Ordering::Release);
        for (v, saved) in self.interrupts.queue_vectors.iter().zip(queue_vectors) {
            v.store(saved, Ordering::Release);
        }
        self.interrupts.live.store(activated, Ordering::Release);
        Ok(())
    }
}

/// Drives a [`VirtioPci`] the way a guest driver does. Shared by device
/// tests and fuzzers.
pub mod testing {
    use super::*;
    use crate::irq::RecordingIrqChip;
    use crate::virtio::queue::testing::Driver;
    use crate::virtio::{STATUS_ACKNOWLEDGE, STATUS_DRIVER};

    pub const BAR: u32 = 0x1000_0000;
    pub const MSI_ADDR: u64 = 0x0802_0040;
    /// MSI data of vector `n` is `MSI_BASE + n`.
    pub const MSI_BASE: u32 = 64;

    pub struct Harness {
        pub mem: GuestMemory,
        pub chip: Arc<RecordingIrqChip>,
        pub pci: VirtioPci,
    }

    impl Harness {
        pub fn new(device: Arc<dyn VirtioDevice>, mem: GuestMemory, intx: bool) -> Self {
            let chip = Arc::new(RecordingIrqChip::default());
            let pci = VirtioPci::new(
                device,
                mem.clone(),
                chip.clone(),
                BAR,
                intx.then_some((1, 35)),
            );
            Self { mem, chip, pci }
        }

        pub fn read(&self, offset: u64, size: usize) -> u64 {
            let mut b = [0u8; 8];
            self.pci.bar_read(0, offset, &mut b[..size]);
            u64::from_le_bytes(b)
        }
        pub fn write(&self, offset: u64, size: usize, value: u64) {
            self.pci.bar_write(0, offset, &value.to_le_bytes()[..size]);
        }
        pub fn status(&self) -> u8 {
            self.read(0x14, 1) as u8
        }
        pub fn offered_features(&self) -> u64 {
            self.write(0x00, 4, 0);
            let low = self.read(0x04, 4);
            self.write(0x00, 4, 1);
            low | self.read(0x04, 4) << 32
        }

        /// Enables MSI-X and gives every vector an unmasked entry.
        pub fn enable_msix(&self) {
            let vectors = self.pci.max_sizes.len() as u64 + 1;
            for v in 0..vectors {
                let at = 16 * v;
                self.pci.bar_write(1, at, &(MSI_ADDR as u32).to_le_bytes());
                self.pci.bar_write(1, at + 4, &0u32.to_le_bytes());
                self.pci
                    .bar_write(1, at + 8, &(MSI_BASE + v as u32).to_le_bytes());
                self.pci.bar_write(1, at + 12, &0u32.to_le_bytes());
            }
            self.pci
                .config_write(self.pci.msix_cap + 2, &MSIX_ENABLE.to_le_bytes());
        }

        /// Negotiates `features`, lays out every queue from `ring_base` (64
        /// KiB apart) and sets `DRIVER_OK`. With `msix`, vector 0 is the
        /// configuration vector and queue `n` uses vector `n + 1`.
        pub fn start(&self, features: u64, ring_base: u64, msix: bool) -> Vec<Driver> {
            self.write(0x14, 1, 0);
            self.write(0x14, 1, u64::from(STATUS_ACKNOWLEDGE | STATUS_DRIVER));
            self.write(0x08, 4, 0);
            self.write(0x0c, 4, features & 0xffff_ffff);
            self.write(0x08, 4, 1);
            self.write(0x0c, 4, features >> 32);
            self.write(0x14, 1, u64::from(STATUS_FEATURES_OK));
            assert_ne!(self.status() & STATUS_FEATURES_OK, 0, "features refused");
            if msix {
                self.enable_msix();
                self.write(0x10, 2, 0);
            }
            let mut drivers = Vec::new();
            for q in 0..self.pci.max_sizes.len() {
                self.write(0x16, 2, q as u64);
                let size = self.read(0x18, 2) as u16;
                // A driver starts from empty rings: after a reset the device
                // must not find what an earlier driver left in them.
                self.mem
                    .zero(ring_base + 0x10000 * q as u64, 0x10000)
                    .unwrap();
                let d = Driver::new(&self.mem, ring_base + 0x10000 * q as u64, size);
                self.write(0x20, 4, d.desc & 0xffff_ffff);
                self.write(0x24, 4, d.desc >> 32);
                self.write(0x28, 4, d.avail & 0xffff_ffff);
                self.write(0x2c, 4, d.avail >> 32);
                self.write(0x30, 4, d.used & 0xffff_ffff);
                self.write(0x34, 4, d.used >> 32);
                if msix {
                    self.write(0x1a, 2, q as u64 + 1);
                }
                self.write(0x1c, 2, 1);
                drivers.push(d);
            }
            self.write(0x14, 1, u64::from(STATUS_DRIVER_OK));
            drivers
        }

        pub fn notify(&self, queue: usize) {
            self.write(NOTIFY_OFFSET + 4 * queue as u64, 2, queue as u64);
        }

        /// The transport and its device as a capture saves them. The
        /// device stays at rest until `self.pci.thaw()`.
        pub fn save(&self) -> Vec<u8> {
            PciDevice::save(&self.pci).expect("the device can be saved")
        }

        /// Restores `saved` into this fresh transport and lets it work,
        /// after checking that damaged versions of it are refused and
        /// leave it as it was.
        pub fn restore_checked(&self, saved: &[u8]) {
            crate::state::testing::refuses_damage(saved, |s| PciDevice::restore(&self.pci, s));
            assert_eq!(self.status(), 0, "a refused state changed the device");
            PciDevice::restore(&self.pci, saved).expect("the intact state is accepted");
            PciDevice::thaw(&self.pci);
        }

        /// The whole configuration space.
        pub fn config_space(&self) -> Vec<u8> {
            crate::pci::save_config(&self.pci)
        }

        /// MSI data values delivered so far, drained.
        pub fn take_msis(&self) -> Vec<u32> {
            self.chip
                .msis
                .lock()
                .unwrap()
                .drain(..)
                .map(|(addr, data)| {
                    assert_eq!(addr, MSI_ADDR);
                    data
                })
                .collect()
        }

        /// The MSIs delivered, drained, once there are `count` of them (or
        /// five seconds have passed). A device that works on its own
        /// thread moves its used ring before it interrupts: a test that
        /// saw the ring move waits here for the interrupt.
        pub fn wait_msis(&self, count: usize) -> Vec<u32> {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while self.chip.msis.lock().unwrap().len() < count
                && std::time::Instant::now() < deadline
            {
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            self.take_msis()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::*;
    use super::*;
    use crate::virtio::{STATUS_ACKNOWLEDGE, STATUS_DRIVER};
    use std::sync::atomic::AtomicUsize;

    /// A device that records what the transport does to it.
    #[derive(Default)]
    struct Probe {
        activation: Mutex<Option<Activation>>,
        notified: AtomicUsize,
        resets: AtomicUsize,
        fail_activation: AtomicBool,
    }
    impl VirtioDevice for Probe {
        fn device_type(&self) -> u32 {
            4
        }
        fn queue_sizes(&self) -> &[u16] {
            &[64, 8]
        }
        fn features(&self) -> u64 {
            1 << 5
        }
        fn read_config(&self, offset: u64, data: &mut [u8]) {
            put_le(data, 0xa0 + offset);
        }
        fn activate(&self, activation: Activation) -> Result<(), String> {
            if self.fail_activation.load(Ordering::Relaxed) {
                return Err("refused".into());
            }
            *self.activation.lock().unwrap() = Some(activation);
            Ok(())
        }
        fn notify(&self, _queue: usize) {
            self.notified.fetch_add(1, Ordering::Relaxed);
        }
        fn reset(&self) {
            self.resets.fetch_add(1, Ordering::Relaxed);
            *self.activation.lock().unwrap() = None;
        }
    }

    fn harness(intx: bool) -> (Arc<Probe>, Harness) {
        let probe = Arc::new(Probe::default());
        let h = Harness::new(probe.clone(), GuestMemory::for_test(0, 0x40000), intx);
        (probe, h)
    }

    fn cfg(h: &Harness, offset: usize, size: usize) -> u32 {
        let mut b = [0u8; 4];
        h.pci.config_read(offset, &mut b[..size]);
        u32::from_le_bytes(b)
    }

    #[test]
    fn exposes_a_modern_device_with_its_capabilities() {
        let (_, h) = harness(false);
        assert_eq!(cfg(&h, 0, 4), 0x1044_1af4, "modern virtio-rng ID");
        assert_eq!(cfg(&h, 8, 1), 1, "revision 1: non-transitional");
        let mut seen = Vec::new();
        let mut at = cfg(&h, 0x34, 1) as usize;
        while at != 0 {
            let id = cfg(&h, at, 1);
            if id == u32::from(CAP_ID_VENDOR) {
                let kind = cfg(&h, at + 3, 1);
                let bar = cfg(&h, at + 4, 1);
                let offset = cfg(&h, at + 8, 4);
                seen.push((kind, bar, offset));
                if kind == u32::from(CAP_NOTIFY) {
                    assert_eq!(cfg(&h, at + 16, 4), 4, "notify multiplier");
                    assert_eq!(cfg(&h, at + 12, 4), 8, "two queues");
                }
            } else {
                assert_eq!(id, u32::from(CAP_ID_MSIX));
                assert_eq!(cfg(&h, at + 2, 2), 2, "three vectors, disabled");
                assert_eq!(cfg(&h, at + 4, 4), 1, "table in BAR 1");
                assert_eq!(cfg(&h, at + 8, 4), 0x801, "PBA in BAR 1");
            }
            at = cfg(&h, at + 1, 1) as usize;
        }
        seen.sort();
        assert_eq!(
            seen,
            [(1, 0, 0), (2, 0, 0x3000), (3, 0, 0x1000), (4, 0, 0x2000)]
        );
        assert_eq!(h.read(0x12, 2), 2, "num_queues");
        assert_eq!(
            h.read(DEVICE_OFFSET + 3, 1),
            0xa3,
            "device config passthrough"
        );
    }

    #[test]
    fn offers_transport_features_and_requires_version_1() {
        let (probe, h) = harness(false);
        assert_eq!(h.offered_features(), 1 << 5 | TRANSPORT_FEATURES);
        // Without VERSION_1 the device refuses FEATURES_OK.
        h.write(0x14, 1, u64::from(STATUS_ACKNOWLEDGE | STATUS_DRIVER));
        h.write(0x08, 4, 0);
        h.write(0x0c, 4, 1 << 5);
        h.write(0x14, 1, u64::from(STATUS_FEATURES_OK));
        assert_eq!(h.status() & STATUS_FEATURES_OK, 0);
        // A feature that was not offered is refused too.
        h.write(0x14, 1, 0);
        h.write(0x14, 1, u64::from(STATUS_ACKNOWLEDGE | STATUS_DRIVER));
        h.write(0x08, 4, 0);
        h.write(0x0c, 4, 1 << 6);
        h.write(0x08, 4, 1);
        h.write(0x0c, 4, 1);
        h.write(0x14, 1, u64::from(STATUS_FEATURES_OK));
        assert_eq!(h.status() & STATUS_FEATURES_OK, 0);
        // DRIVER_OK without FEATURES_OK does not activate.
        h.write(0x14, 1, u64::from(STATUS_DRIVER_OK));
        assert_eq!(h.status() & STATUS_DRIVER_OK, 0);
        assert!(probe.activation.lock().unwrap().is_none());
    }

    #[test]
    fn activates_with_the_negotiated_queues() {
        let (probe, h) = harness(false);
        let drivers = h.start(VIRTIO_F_VERSION_1 | VIRTIO_F_RING_EVENT_IDX, 0x10000, true);
        assert_eq!(drivers[0].size, 64);
        assert_eq!(drivers[1].size, 8);
        let guard = probe.activation.lock().unwrap();
        let a = guard.as_ref().unwrap();
        assert_eq!(a.features, VIRTIO_F_VERSION_1 | VIRTIO_F_RING_EVENT_IDX);
        assert_eq!(a.queues.len(), 2);
        assert_eq!(a.queues[0].as_ref().unwrap().size(), 64);
        drop(guard);
        h.notify(1);
        assert_eq!(probe.notified.load(Ordering::Relaxed), 1);
        h.notify(2);
        assert_eq!(probe.notified.load(Ordering::Relaxed), 1, "no such queue");
    }

    #[test]
    fn queue_registers_freeze_after_driver_ok() {
        let (_, h) = harness(false);
        let drivers = h.start(VIRTIO_F_VERSION_1, 0x10000, false);
        h.write(0x16, 2, 0);
        h.write(0x20, 4, 0xdead_0000);
        h.write(0x18, 2, 2);
        assert_eq!(h.read(0x20, 4), drivers[0].desc);
        assert_eq!(h.read(0x18, 2), 64);
    }

    #[test]
    fn rings_outside_memory_fail_activation() {
        let (probe, h) = harness(false);
        h.write(0x14, 1, u64::from(STATUS_ACKNOWLEDGE | STATUS_DRIVER));
        h.write(0x08, 4, 1);
        h.write(0x0c, 4, 1);
        h.write(0x14, 1, u64::from(STATUS_FEATURES_OK));
        h.write(0x16, 2, 0);
        h.write(0x20, 4, 0xffff_0000);
        h.write(0x1c, 2, 1);
        h.write(0x14, 1, u64::from(STATUS_DRIVER_OK));
        assert_ne!(h.status() & STATUS_NEEDS_RESET, 0);
        assert!(probe.activation.lock().unwrap().is_none());
        h.notify(0);
        assert_eq!(probe.notified.load(Ordering::Relaxed), 0);
        // The driver cannot clear NEEDS_RESET except by resetting.
        h.write(0x14, 1, u64::from(STATUS_ACKNOWLEDGE));
        assert_ne!(h.status() & STATUS_NEEDS_RESET, 0);
        h.write(0x14, 1, 0);
        assert_eq!(h.status(), 0);
    }

    #[test]
    fn a_device_that_refuses_activation_needs_reset() {
        let (probe, h) = harness(false);
        probe.fail_activation.store(true, Ordering::Relaxed);
        h.start(VIRTIO_F_VERSION_1, 0x10000, false);
        assert_ne!(h.status() & STATUS_NEEDS_RESET, 0);
        h.notify(0);
        assert_eq!(probe.notified.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn reset_stops_the_device_and_its_interrupts() {
        let (probe, h) = harness(false);
        h.start(VIRTIO_F_VERSION_1, 0x10000, true);
        let interrupt = probe
            .activation
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .interrupt
            .clone();
        interrupt.signal_queue(0);
        assert_eq!(h.take_msis(), [MSI_BASE + 1]);
        h.write(0x14, 1, 0);
        assert_eq!(probe.resets.load(Ordering::Relaxed), 1);
        // A worker that still holds the handle can no longer interrupt.
        interrupt.signal_queue(0);
        assert!(h.take_msis().is_empty());
        assert_eq!(h.read(0x1c, 2), 0, "queue disabled again");
        assert_eq!(h.read(0x1a, 2), u64::from(NO_VECTOR));
    }

    #[test]
    fn msix_routes_each_queue_to_its_vector() {
        let (probe, h) = harness(false);
        h.start(VIRTIO_F_VERSION_1, 0x10000, true);
        let a = probe.activation.lock().unwrap();
        let interrupt = &a.as_ref().unwrap().interrupt;
        interrupt.signal_queue(1);
        interrupt.signal_config();
        interrupt.signal_queue(0);
        assert_eq!(h.take_msis(), [MSI_BASE + 2, MSI_BASE, MSI_BASE + 1]);
        assert_eq!(h.read(ISR_OFFSET, 1), 0, "ISR is unused with MSI-X");
        assert!(h.chip.lines.lock().unwrap().is_empty());
    }

    #[test]
    fn a_masked_vector_is_delivered_on_unmask() {
        let (probe, h) = harness(false);
        h.start(VIRTIO_F_VERSION_1, 0x10000, true);
        let interrupt = probe
            .activation
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .interrupt
            .clone();
        // Mask vector 1 (queue 0).
        h.pci.bar_write(1, 16 + 12, &1u32.to_le_bytes());
        interrupt.signal_queue(0);
        interrupt.signal_queue(0);
        assert!(h.take_msis().is_empty());
        let mut pba = [0u8; 8];
        h.pci.bar_read(1, PBA_OFFSET, &mut pba);
        assert_eq!(u64::from_le_bytes(pba), 0b10);
        h.pci.bar_write(1, 16 + 12, &0u32.to_le_bytes());
        assert_eq!(h.take_msis(), [MSI_BASE + 1], "one interrupt, not two");
        h.pci.bar_read(1, PBA_OFFSET, &mut pba);
        assert_eq!(u64::from_le_bytes(pba), 0);
        // The function mask holds every vector back the same way.
        h.pci.config_write(
            h.pci.msix_cap + 2,
            &(MSIX_ENABLE | MSIX_FUNCTION_MASK).to_le_bytes(),
        );
        interrupt.signal_queue(1);
        assert!(h.take_msis().is_empty());
        h.pci
            .config_write(h.pci.msix_cap + 2, &MSIX_ENABLE.to_le_bytes());
        assert_eq!(h.take_msis(), [MSI_BASE + 2]);
    }

    #[test]
    fn a_queue_without_a_vector_is_silent() {
        let (probe, h) = harness(false);
        h.start(VIRTIO_F_VERSION_1, 0x10000, true);
        h.write(0x16, 2, 1);
        h.write(0x1a, 2, u64::from(NO_VECTOR));
        let a = probe.activation.lock().unwrap();
        a.as_ref().unwrap().interrupt.signal_queue(1);
        assert!(h.take_msis().is_empty());
        // A vector past the table reads back as NO_VECTOR.
        h.write(0x1a, 2, 9);
        assert_eq!(h.read(0x1a, 2), u64::from(NO_VECTOR));
    }

    #[test]
    fn intx_is_level_and_acknowledged_by_reading_the_isr() {
        let (probe, h) = harness(true);
        assert_eq!(cfg(&h, 0x3d, 1), 1, "INTA");
        h.start(VIRTIO_F_VERSION_1, 0x10000, false);
        h.chip.lines.lock().unwrap().clear();
        let a = probe.activation.lock().unwrap();
        a.as_ref().unwrap().interrupt.signal_queue(0);
        assert_eq!(*h.chip.lines.lock().unwrap(), [(35, true)]);
        assert_eq!(h.read(ISR_OFFSET, 1), 1);
        assert_eq!(h.chip.lines.lock().unwrap().last(), Some(&(35, false)));
        assert_eq!(h.read(ISR_OFFSET, 1), 0);
    }

    #[test]
    fn needs_reset_is_reported_once_through_the_config_vector() {
        let (probe, h) = harness(false);
        h.start(VIRTIO_F_VERSION_1, 0x10000, true);
        let a = probe.activation.lock().unwrap();
        let interrupt = &a.as_ref().unwrap().interrupt;
        interrupt.needs_reset("test");
        interrupt.needs_reset("test");
        assert_ne!(h.status() & STATUS_NEEDS_RESET, 0);
        assert_eq!(h.take_msis(), [MSI_BASE]);
    }
}
