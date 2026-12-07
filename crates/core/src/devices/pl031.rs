// SPDX-License-Identifier: Apache-2.0
//! ARM PL031 real-time clock: read-only wall-clock seconds, no alarm.

use crate::bus::{BusDevice, put_le};
use crate::state::{self, Reader, Snapshot, Writer};
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const ID: [u8; 8] = [0x31, 0x10, 0x04, 0x00, 0x0d, 0xf0, 0x05, 0xb1];

#[derive(Default)]
pub struct Pl031 {
    /// Seconds subtracted from the host clock: time the guest spent paused.
    offset: AtomicI64,
}

impl Pl031 {
    pub const SIZE: u64 = 0x1000;

    pub fn new() -> Self {
        Self::default()
    }

    /// Hides `seconds` of host time from the guest (a pause).
    pub fn add_offset(&self, seconds: i64) {
        self.offset.fetch_add(seconds, Ordering::Relaxed);
    }

    pub fn offset(&self) -> i64 {
        self.offset.load(Ordering::Relaxed)
    }
}

impl Pl031 {
    fn host_seconds() -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as i64)
    }
}

impl BusDevice for Pl031 {
    fn read(&self, offset: u64, data: &mut [u8]) {
        if offset == 0 {
            return put_le(data, (Self::host_seconds() - self.offset()) as u32 as u64);
        }
        if (0xfe0..=0xffc).contains(&offset) && offset.is_multiple_of(4) {
            return put_le(data, u64::from(ID[((offset - 0xfe0) / 4) as usize]));
        }
        data.fill(0);
    }
    fn write(&self, _offset: u64, _data: &[u8]) {}
}

/// The saved state is the time the guest was reading, not the offset: a
/// restored guest's own clock continues from the capture, and its RTC must
/// agree with it however long the snapshot sat on disk.
impl Snapshot for Pl031 {
    fn save(&self) -> state::Result<Vec<u8>> {
        let mut w = Writer::new();
        w.i64(Self::host_seconds() - self.offset());
        Ok(w.finish())
    }

    fn restore(&self, saved: &[u8]) -> state::Result<()> {
        let mut r = Reader::new(saved);
        let guest_seconds = r.i64()?;
        r.end()?;
        let offset = Self::host_seconds()
            .checked_sub(guest_seconds)
            .ok_or_else(|| state::StateError::new("saved clock is out of range"))?;
        self.offset.store(offset, Ordering::Relaxed);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seconds(rtc: &Pl031) -> i64 {
        let mut b = [0u8; 4];
        rtc.read(0, &mut b);
        i64::from(u32::from_le_bytes(b))
    }

    #[test]
    fn a_restored_clock_continues_from_the_saved_time() {
        let rtc = Pl031::new();
        // An hour hidden from the guest, as by a long pause.
        rtc.add_offset(3600);
        let saved = rtc.save().unwrap();
        let fresh = Pl031::new();
        crate::state::testing::refuses_damage(&saved, |s| fresh.restore(s));
        assert_eq!(fresh.offset(), 0);
        fresh.restore(&saved).unwrap();
        assert!((seconds(&fresh) - seconds(&rtc)).abs() <= 1);
        // A snapshot that sat on disk for a day: the saved time is a day
        // old, and the guest goes on from it, not from the host's clock.
        let mut w = Writer::new();
        w.i64(Pl031::host_seconds() - 86_400);
        fresh.restore(&w.finish()).unwrap();
        assert!((Pl031::host_seconds() - seconds(&fresh) - 86_400).abs() <= 1);
        // A time no clock can be offset to is refused.
        let mut w = Writer::new();
        w.i64(i64::MIN);
        assert!(fresh.restore(&w.finish()).is_err());
    }
}
