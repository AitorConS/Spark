// SPDX-License-Identifier: Apache-2.0
//! A single-bus PCI host: configuration access (ECAM and x86 mechanism 1)
//! and decoding of the MMIO window into device BARs.
//!
//! The host owns the whole MMIO window as one bus range and finds the device
//! by its current BAR values, so a guest that moves a BAR never changes the
//! machine's address map.

use crate::bus::{BusDevice, le_value, put_le};
use crate::state::{self, Reader, Snapshot, StateError, Writer};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

pub const PCI_SLOTS: usize = 32;
const CONFIG_SIZE: usize = 256;

const REG_COMMAND: usize = 0x04;
const REG_STATUS: usize = 0x06;
const REG_BAR0: usize = 0x10;
const REG_CAP_PTR: usize = 0x34;
const REG_INT_LINE: usize = 0x3c;
const REG_INT_PIN: usize = 0x3d;
const COMMAND_MEM: u16 = 1 << 1;
const COMMAND_INTX_DISABLE: u16 = 1 << 10;
const STATUS_CAP_LIST: u16 = 1 << 4;
pub const CAP_ID_VENDOR: u8 = 0x09;
pub const CAP_ID_MSIX: u8 = 0x11;

/// A function on the bus.
pub trait PciDevice: Send + Sync {
    /// Reads `data.len()` (1, 2 or 4) bytes of configuration space.
    fn config_read(&self, offset: usize, data: &mut [u8]);
    fn config_write(&self, offset: usize, data: &[u8]);
    /// Maps a guest physical address to `(BAR index, offset)` when one of
    /// the device's enabled memory BARs covers it.
    fn decode(&self, addr: u64) -> Option<(usize, u64)>;
    fn bar_read(&self, bar: usize, offset: u64, data: &mut [u8]);
    fn bar_write(&self, bar: usize, offset: u64, data: &[u8]);

    /// The function's state for a snapshot. Called with every vCPU
    /// stopped. The default keeps the configuration space, which is all a
    /// function without registers of its own has.
    fn save(&self) -> state::Result<Vec<u8>> {
        Ok(save_config(self))
    }
    /// The VM continues after [`PciDevice::save`].
    fn thaw(&self) {}
    /// Puts a freshly built function in a saved state.
    fn restore(&self, saved: &[u8]) -> state::Result<()> {
        let mut r = Reader::new(saved);
        let space = r.raw(CONFIG_SIZE)?;
        r.end()?;
        restore_config(self, space);
        Ok(())
    }
}

/// The 256 bytes of a function's configuration space.
pub fn save_config<D: PciDevice + ?Sized>(device: &D) -> Vec<u8> {
    let mut space = vec![0u8; CONFIG_SIZE];
    for (i, chunk) in space.chunks_mut(4).enumerate() {
        device.config_read(i * 4, chunk);
    }
    space
}

/// Replays a saved configuration space as the writes a guest would make,
/// so read-only fields keep the values of this build and every side effect
/// of a register (BAR decoding, MSI-X control) takes place.
pub fn restore_config<D: PciDevice + ?Sized>(device: &D, space: &[u8]) {
    for bar in 0..6 {
        let at = REG_BAR0 + bar * 4;
        device.config_write(at, &space[at..at + 4]);
    }
    for at in (REG_COMMAND..CONFIG_SIZE).filter(|at| !(REG_BAR0..REG_BAR0 + 24).contains(at)) {
        device.config_write(at, &space[at..at + 1]);
    }
}

/// Identity of a function's configuration header.
#[derive(Debug, Clone, Copy)]
pub struct PciIdentity {
    pub vendor: u16,
    pub device: u16,
    pub revision: u8,
    /// Base class, subclass and programming interface.
    pub class: [u8; 3],
    pub subsystem_vendor: u16,
    pub subsystem: u16,
}

/// A type 0 configuration header with 32-bit memory BARs and a capability
/// list: the part every Spark PCI device shares.
pub struct PciConfig {
    space: Mutex<[u8; CONFIG_SIZE]>,
    /// Size of each BAR in bytes (a power of two, at least 4096), or 0.
    bar_size: [u32; 6],
    /// Current base of each BAR, readable without the lock on the MMIO path.
    bar_base: [AtomicU64; 6],
    mem_enabled: AtomicBool,
    intx_disabled: AtomicBool,
    /// Bytes of configuration space the guest may write, beyond the header
    /// fields handled here: capability registers owned by the device.
    writable: Mutex<[u8; CONFIG_SIZE]>,
    next_cap: AtomicU32,
}

impl PciConfig {
    pub fn new(id: PciIdentity) -> Self {
        let mut s = [0u8; CONFIG_SIZE];
        s[0..2].copy_from_slice(&id.vendor.to_le_bytes());
        s[2..4].copy_from_slice(&id.device.to_le_bytes());
        s[8] = id.revision;
        s[9] = id.class[2];
        s[10] = id.class[1];
        s[11] = id.class[0];
        s[0x2c..0x2e].copy_from_slice(&id.subsystem_vendor.to_le_bytes());
        s[0x2e..0x30].copy_from_slice(&id.subsystem.to_le_bytes());
        Self {
            space: Mutex::new(s),
            bar_size: [0; 6],
            bar_base: Default::default(),
            mem_enabled: AtomicBool::new(false),
            intx_disabled: AtomicBool::new(false),
            writable: Mutex::new([0; CONFIG_SIZE]),
            next_cap: AtomicU32::new(0x40),
        }
    }

    /// Declares a 32-bit memory BAR, already placed at `base` and enabled, as
    /// firmware would leave it.
    pub fn add_bar(&mut self, index: usize, base: u32, size: u32) {
        assert!(index < 6 && size.is_power_of_two() && size >= 4096 && base.is_multiple_of(size));
        self.bar_size[index] = size;
        self.bar_base[index] = AtomicU64::new(u64::from(base));
        let s = self.space.get_mut().unwrap();
        s[REG_BAR0 + 4 * index..][..4].copy_from_slice(&base.to_le_bytes());
        let command = u16::from_le_bytes([s[REG_COMMAND], s[REG_COMMAND + 1]]) | COMMAND_MEM;
        s[REG_COMMAND..][..2].copy_from_slice(&command.to_le_bytes());
        *self.mem_enabled.get_mut() = true;
    }

    /// Wires the legacy interrupt pin (1 = INTA) and line.
    pub fn set_interrupt_pin(&mut self, pin: u8, line: u8) {
        let s = self.space.get_mut().unwrap();
        s[REG_INT_PIN] = pin;
        s[REG_INT_LINE] = line;
    }

    /// Appends a capability. `body` follows the two-byte ID/next header;
    /// `writable_mask` has one bit set for every body bit the guest may
    /// change. Returns the capability's offset in configuration space.
    pub fn add_capability(&mut self, id: u8, body: &[u8], writable_mask: &[u8]) -> usize {
        let at = *self.next_cap.get_mut() as usize;
        let len = 2 + body.len();
        assert!(at + len <= CONFIG_SIZE && writable_mask.len() <= body.len());
        let s = self.space.get_mut().unwrap();
        // Link it at the head of the list.
        s[at] = id;
        s[at + 1] = s[REG_CAP_PTR];
        s[REG_CAP_PTR] = at as u8;
        s[at + 2..at + len].copy_from_slice(body);
        let status = u16::from_le_bytes([s[REG_STATUS], s[REG_STATUS + 1]]) | STATUS_CAP_LIST;
        s[REG_STATUS..][..2].copy_from_slice(&status.to_le_bytes());
        self.writable.get_mut().unwrap()[at + 2..at + 2 + writable_mask.len()]
            .copy_from_slice(writable_mask);
        *self.next_cap.get_mut() = ((at + len + 3) & !3) as u32;
        at
    }

    pub fn read(&self, offset: usize, data: &mut [u8]) {
        let s = self.space.lock().unwrap();
        for (i, b) in data.iter_mut().enumerate() {
            *b = s.get(offset + i).copied().unwrap_or(0);
        }
    }

    /// Applies a guest write. Returns the range of bytes that changed inside
    /// device-owned capability registers, if any.
    pub fn write(&self, offset: usize, data: &[u8]) -> Option<std::ops::Range<usize>> {
        if offset >= CONFIG_SIZE || offset + data.len() > CONFIG_SIZE {
            return None;
        }
        let mut s = self.space.lock().unwrap();
        // BARs are written as whole registers.
        if (REG_BAR0..REG_BAR0 + 24).contains(&offset) {
            let index = (offset - REG_BAR0) / 4;
            if data.len() == 4 && offset.is_multiple_of(4) {
                let size = self.bar_size[index];
                let value = if size == 0 {
                    0
                } else {
                    le_value(data) as u32 & !(size - 1)
                };
                s[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
                self.bar_base[index].store(u64::from(value), Ordering::Release);
            }
            return None;
        }
        let writable = self.writable.lock().unwrap();
        let mut changed: Option<std::ops::Range<usize>> = None;
        for (i, &byte) in data.iter().enumerate() {
            let at = offset + i;
            let mask = match at {
                // Memory decoding, bus mastering and INTx disable.
                REG_COMMAND => 0x06,
                0x05 => 0x04,
                REG_INT_LINE => 0xff,
                _ => writable[at],
            };
            if mask == 0 {
                continue;
            }
            let new = (s[at] & !mask) | (byte & mask);
            if new != s[at] && at >= 0x40 {
                changed = Some(match changed {
                    Some(r) => r.start..at + 1,
                    None => at..at + 1,
                });
            }
            s[at] = new;
        }
        let command = u16::from_le_bytes([s[REG_COMMAND], s[REG_COMMAND + 1]]);
        self.mem_enabled
            .store(command & COMMAND_MEM != 0, Ordering::Release);
        self.intx_disabled
            .store(command & COMMAND_INTX_DISABLE != 0, Ordering::Release);
        changed
    }

    /// One byte of configuration space, for device-owned capability registers.
    pub fn byte(&self, offset: usize) -> u8 {
        self.space.lock().unwrap()[offset]
    }

    pub fn u16_at(&self, offset: usize) -> u16 {
        let s = self.space.lock().unwrap();
        u16::from_le_bytes([s[offset], s[offset + 1]])
    }

    pub fn intx_disabled(&self) -> bool {
        self.intx_disabled.load(Ordering::Acquire)
    }

    pub fn decode(&self, addr: u64) -> Option<(usize, u64)> {
        if !self.mem_enabled.load(Ordering::Acquire) {
            return None;
        }
        for (i, &size) in self.bar_size.iter().enumerate() {
            if size == 0 {
                continue;
            }
            let base = self.bar_base[i].load(Ordering::Acquire);
            // A BAR being sized (all ones) or left at zero decodes nothing.
            if base != 0 && addr >= base && addr - base < u64::from(size) {
                return Some((i, addr - base));
            }
        }
        None
    }
}

/// The host bridge at 00:00.0. It has no registers of its own.
pub struct HostBridge {
    config: PciConfig,
}

impl Default for HostBridge {
    fn default() -> Self {
        Self {
            config: PciConfig::new(PciIdentity {
                vendor: 0x1b36,
                device: 0x0008,
                revision: 0,
                class: [0x06, 0x00, 0x00],
                subsystem_vendor: 0x1af4,
                subsystem: 0x1100,
            }),
        }
    }
}

impl PciDevice for HostBridge {
    fn config_read(&self, offset: usize, data: &mut [u8]) {
        self.config.read(offset, data);
    }
    fn config_write(&self, offset: usize, data: &[u8]) {
        self.config.write(offset, data);
    }
    fn decode(&self, _addr: u64) -> Option<(usize, u64)> {
        None
    }
    fn bar_read(&self, _bar: usize, _offset: u64, _data: &mut [u8]) {}
    fn bar_write(&self, _bar: usize, _offset: u64, _data: &[u8]) {}
}

/// Bus 0 and its devices.
pub struct PciHost {
    slots: [Option<Arc<dyn PciDevice>>; PCI_SLOTS],
    /// Address register of configuration mechanism 1 (x86 port 0xcf8).
    config_address: AtomicU32,
}

impl Default for PciHost {
    fn default() -> Self {
        Self::new()
    }
}

impl PciHost {
    pub fn new() -> Self {
        let mut slots: [Option<Arc<dyn PciDevice>>; PCI_SLOTS] = Default::default();
        slots[0] = Some(Arc::new(HostBridge::default()));
        Self {
            slots,
            config_address: AtomicU32::new(0),
        }
    }

    pub fn insert(&mut self, slot: usize, device: Arc<dyn PciDevice>) -> Result<(), &'static str> {
        match self.slots.get_mut(slot) {
            Some(entry @ None) => {
                *entry = Some(device);
                Ok(())
            }
            Some(Some(_)) => Err("PCI slot already in use"),
            None => Err("PCI slot out of range"),
        }
    }

    fn function(&self, bus: u32, slot: u32, function: u32) -> Option<&Arc<dyn PciDevice>> {
        if bus != 0 || function != 0 {
            return None;
        }
        self.slots.get(slot as usize)?.as_ref()
    }

    fn config_read(&self, bus: u32, slot: u32, function: u32, reg: usize, data: &mut [u8]) {
        match self.function(bus, slot, function) {
            // Past the 256 bytes of conventional configuration space there
            // are no extended capabilities: it reads as zero.
            Some(_) if reg >= CONFIG_SIZE => data.fill(0),
            Some(d) if data.len() <= 4 => d.config_read(reg, data),
            // No device answers: the bus floats high.
            _ => data.fill(0xff),
        }
    }

    fn config_write(&self, bus: u32, slot: u32, function: u32, reg: usize, data: &[u8]) {
        if let Some(d) = self.function(bus, slot, function)
            && reg < CONFIG_SIZE
            && data.len() <= 4
        {
            d.config_write(reg, data);
        }
    }
}

impl Snapshot for PciHost {
    fn thaw(&self) {
        for device in self.slots.iter().flatten() {
            device.thaw();
        }
    }

    fn save(&self) -> state::Result<Vec<u8>> {
        let mut w = Writer::new();
        w.u32(self.config_address.load(Ordering::Acquire));
        for (slot, device) in self.slots.iter().enumerate() {
            if let Some(device) = device {
                w.u8(slot as u8);
                w.bytes(
                    &device
                        .save()
                        .map_err(|e| StateError::new(format!("PCI device in slot {slot}: {e}")))?,
                );
            }
        }
        Ok(w.finish())
    }

    fn restore(&self, saved: &[u8]) -> state::Result<()> {
        let mut r = Reader::new(saved);
        let config_address = r.u32()?;
        // The saved functions must be exactly the ones this machine has.
        let mut states = Vec::new();
        for (slot, device) in self.slots.iter().enumerate() {
            if let Some(device) = device {
                if r.remaining() == 0 || r.u8()? != slot as u8 {
                    return Err(StateError::new(format!(
                        "the snapshot has no PCI device in slot {slot}"
                    )));
                }
                states.push((slot, device, r.bytes()?));
            }
        }
        if r.remaining() != 0 {
            return Err(StateError::new(
                "the snapshot has a PCI device this machine lacks",
            ));
        }
        for (slot, device, state) in states {
            device
                .restore(state)
                .map_err(|e| StateError::new(format!("PCI device in slot {slot}: {e}")))?;
        }
        self.config_address.store(config_address, Ordering::Release);
        Ok(())
    }
}

/// The ECAM region: one megabyte for bus 0.
pub struct Ecam(pub Arc<PciHost>);

impl Ecam {
    pub const SIZE: u64 = 1 << 20;
    fn split(offset: u64) -> (u32, u32, u32, usize) {
        (
            (offset >> 20) as u32,
            (offset >> 15) as u32 & 31,
            (offset >> 12) as u32 & 7,
            (offset & 0xfff) as usize,
        )
    }
}

impl BusDevice for Ecam {
    fn read(&self, offset: u64, data: &mut [u8]) {
        let (bus, slot, function, reg) = Self::split(offset);
        self.0.config_read(bus, slot, function, reg, data);
    }
    fn write(&self, offset: u64, data: &[u8]) {
        let (bus, slot, function, reg) = Self::split(offset);
        self.0.config_write(bus, slot, function, reg, data);
    }
}

/// The MMIO window that holds every BAR.
pub struct MmioWindow {
    pub host: Arc<PciHost>,
    pub base: u64,
}

impl BusDevice for MmioWindow {
    fn read(&self, offset: u64, data: &mut [u8]) {
        let addr = self.base + offset;
        for d in self.host.slots.iter().flatten() {
            if let Some((bar, at)) = d.decode(addr) {
                return d.bar_read(bar, at, data);
            }
        }
        // Nothing decodes this address.
        data.fill(0xff);
    }
    fn write(&self, offset: u64, data: &[u8]) {
        let addr = self.base + offset;
        for d in self.host.slots.iter().flatten() {
            if let Some((bar, at)) = d.decode(addr) {
                return d.bar_write(bar, at, data);
            }
        }
    }
}

/// Configuration mechanism 1: eight ports from 0xcf8 (x86 only).
pub struct ConfigPorts(pub Arc<PciHost>);

impl BusDevice for ConfigPorts {
    fn read(&self, offset: u64, data: &mut [u8]) {
        let address = self.0.config_address.load(Ordering::Acquire);
        if offset < 4 {
            return put_le(data, u64::from(address) >> (8 * offset));
        }
        if address & 0x8000_0000 == 0 {
            return data.fill(0xff);
        }
        let reg = (address & 0xfc) as usize + (offset - 4) as usize;
        self.0.config_read(
            (address >> 16) & 0xff,
            (address >> 11) & 31,
            (address >> 8) & 7,
            reg,
            data,
        );
    }
    fn write(&self, offset: u64, data: &[u8]) {
        if offset == 0 && data.len() == 4 {
            return self
                .0
                .config_address
                .store(le_value(data) as u32, Ordering::Release);
        }
        if offset < 4 {
            return;
        }
        let address = self.0.config_address.load(Ordering::Acquire);
        if address & 0x8000_0000 == 0 {
            return;
        }
        let reg = (address & 0xfc) as usize + (offset - 4) as usize;
        self.0.config_write(
            (address >> 16) & 0xff,
            (address >> 11) & 31,
            (address >> 8) & 7,
            reg,
            data,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Dummy {
        config: PciConfig,
        last: Mutex<Option<(usize, u64, u64)>>,
    }
    impl Dummy {
        fn new() -> Self {
            let mut config = PciConfig::new(PciIdentity {
                vendor: 0x1af4,
                device: 0x1042,
                revision: 1,
                class: [0x01, 0x80, 0x00],
                subsystem_vendor: 0x1af4,
                subsystem: 2,
            });
            config.add_bar(0, 0x1000_0000, 0x4000);
            config.add_capability(CAP_ID_VENDOR, &[0xaa, 0xbb, 0xcc], &[0x00, 0xff]);
            Self {
                config,
                last: Mutex::new(None),
            }
        }
    }
    impl PciDevice for Dummy {
        fn config_read(&self, offset: usize, data: &mut [u8]) {
            self.config.read(offset, data);
        }
        fn config_write(&self, offset: usize, data: &[u8]) {
            self.config.write(offset, data);
        }
        fn decode(&self, addr: u64) -> Option<(usize, u64)> {
            self.config.decode(addr)
        }
        fn bar_read(&self, _bar: usize, offset: u64, data: &mut [u8]) {
            put_le(data, offset);
        }
        fn bar_write(&self, bar: usize, offset: u64, data: &[u8]) {
            *self.last.lock().unwrap() = Some((bar, offset, le_value(data)));
        }
    }

    fn host() -> (Arc<PciHost>, Arc<Dummy>) {
        let dummy = Arc::new(Dummy::new());
        let mut host = PciHost::new();
        host.insert(8, dummy.clone()).unwrap();
        (Arc::new(host), dummy)
    }

    fn cfg32(ecam: &Ecam, slot: u64, reg: u64) -> u32 {
        let mut b = [0u8; 4];
        ecam.read(slot << 15 | reg, &mut b);
        u32::from_le_bytes(b)
    }

    #[test]
    fn a_saved_host_restores_configuration_space_and_address() {
        let (host, _) = host();
        let ecam = Ecam(host.clone());
        // What a guest does to a function: move its BAR, enable decoding.
        ecam.write(8 << 15 | 0x10, &0x2000_0000u32.to_le_bytes());
        ecam.write(8 << 15 | 0x04, &0x0006u16.to_le_bytes());
        ConfigPorts(host.clone()).write(0, &0x8000_4010u32.to_le_bytes());
        let saved = host.save().unwrap();

        let (fresh, dummy) = self::host();
        crate::state::testing::refuses_damage(&saved, |s| fresh.restore(s));
        assert_eq!(
            cfg32(&Ecam(fresh.clone()), 8, 0x10),
            0x1000_0000,
            "untouched"
        );
        fresh.restore(&saved).unwrap();
        fresh.thaw();
        let ecam = Ecam(fresh.clone());
        assert_eq!(cfg32(&ecam, 8, 0x10), 0x2000_0000);
        assert_eq!(cfg32(&ecam, 8, 0x04) & 0xffff, 0x0006);
        assert_eq!(
            dummy.decode(0x2000_0010),
            Some((0, 0x10)),
            "the BAR decodes where it was"
        );
        let mut address = [0u8; 4];
        ConfigPorts(fresh.clone()).read(0, &mut address);
        assert_eq!(u32::from_le_bytes(address), 0x8000_4010);
        assert_eq!(fresh.save().unwrap(), saved);
        crate::state::testing::survives_corruption(&saved, 1, |s| self::host().0.restore(s));
    }

    #[test]
    fn a_state_of_other_slots_is_refused() {
        let (host, _) = host();
        let saved = host.save().unwrap();
        let mut other = PciHost::new();
        other.insert(9, Arc::new(Dummy::new())).unwrap();
        assert!(other.restore(&saved).is_err());
        assert!(PciHost::new().restore(&saved).is_err());
    }

    #[test]
    fn enumerates_only_present_functions() {
        let (host, _) = host();
        let ecam = Ecam(host);
        assert_eq!(cfg32(&ecam, 0, 0), 0x0008_1b36);
        assert_eq!(cfg32(&ecam, 8, 0), 0x1042_1af4);
        assert_eq!(cfg32(&ecam, 8, 8), 0x0180_0001);
        assert_eq!(cfg32(&ecam, 1, 0), 0xffff_ffff, "empty slot");
        let mut b = [0u8; 4];
        ecam.read(8 << 15 | 1 << 12, &mut b);
        assert_eq!(b, [0xff; 4], "function 1 does not exist");
        ecam.read(8 << 15 | 0x100, &mut b);
        assert_eq!(b, [0; 4], "no extended configuration space");
    }

    #[test]
    fn sizes_and_moves_a_bar() {
        let (host, dummy) = host();
        let ecam = Ecam(host.clone());
        let window = MmioWindow {
            host,
            base: 0x1000_0000,
        };
        assert_eq!(cfg32(&ecam, 8, 0x10), 0x1000_0000);
        ecam.write(8 << 15 | 0x10, &0xffff_ffffu32.to_le_bytes());
        assert_eq!(cfg32(&ecam, 8, 0x10), 0xffff_c000, "16 KiB BAR");
        // While being sized the BAR decodes at the top of the address space,
        // not at its old address.
        window.write(0x10, &[1]);
        assert!(dummy.last.lock().unwrap().is_none());
        ecam.write(8 << 15 | 0x10, &0x1004_0000u32.to_le_bytes());
        window.write(0x4_0008, &[7, 0]);
        assert_eq!(*dummy.last.lock().unwrap(), Some((0, 8, 7)));
        let mut b = [0u8; 2];
        window.read(0x4_3ffe, &mut b);
        assert_eq!(u16::from_le_bytes(b), 0x3ffe);
        window.read(0x4_4000, &mut b);
        assert_eq!(b, [0xff; 2], "past the BAR");
    }

    #[test]
    fn memory_decoding_follows_the_command_register() {
        let (host, dummy) = host();
        let ecam = Ecam(host.clone());
        let window = MmioWindow {
            host,
            base: 0x1000_0000,
        };
        ecam.write(8 << 15 | 4, &0u16.to_le_bytes());
        window.write(0, &[1]);
        assert!(dummy.last.lock().unwrap().is_none());
        ecam.write(8 << 15 | 4, &2u16.to_le_bytes());
        window.write(0, &[1]);
        assert!(dummy.last.lock().unwrap().is_some());
    }

    #[test]
    fn only_masked_capability_bits_are_writable() {
        let (host, dummy) = host();
        let ecam = Ecam(host);
        let cap = cfg32(&ecam, 8, 0x34) as u64 & 0xff;
        assert_eq!(cap, 0x40);
        assert_eq!(cfg32(&ecam, 8, cap), 0xbbaa_0009);
        ecam.write(8 << 15 | cap, &[0, 0, 0x11, 0x22]);
        assert_eq!(dummy.config.byte(0x42), 0xaa, "read-only byte kept");
        assert_eq!(dummy.config.byte(0x43), 0x22, "writable byte changed");
        // Identity is read-only.
        ecam.write(8 << 15, &[0, 0, 0, 0]);
        assert_eq!(cfg32(&ecam, 8, 0), 0x1042_1af4);
    }

    #[test]
    fn mechanism_one_reaches_the_same_registers() {
        let (host, _) = host();
        let ports = ConfigPorts(host);
        ports.write(0, &(0x8000_0000u32 | 8 << 11).to_le_bytes());
        let mut b = [0u8; 4];
        ports.read(4, &mut b);
        assert_eq!(u32::from_le_bytes(b), 0x1042_1af4);
        let mut w = [0u8; 2];
        ports.read(6, &mut w);
        assert_eq!(u16::from_le_bytes(w), 0x1042);
        ports.write(0, &(8u32 << 11).to_le_bytes());
        ports.read(4, &mut b);
        assert_eq!(b, [0xff; 4], "enable bit clear");
    }

    #[test]
    fn a_slot_takes_one_device() {
        let mut host = PciHost::new();
        assert!(host.insert(0, Arc::new(HostBridge::default())).is_err());
        assert!(host.insert(32, Arc::new(HostBridge::default())).is_err());
        assert!(host.insert(31, Arc::new(HostBridge::default())).is_ok());
    }
}
