// SPDX-License-Identifier: Apache-2.0
//! The encoding of device state in snapshots.
//!
//! Every device writes its guest-visible state as explicit little-endian
//! fields and reads it back with every length and value checked: a
//! snapshot is a file, and a truncated or corrupt one must be refused
//! rather than half applied. Devices therefore decode everything first and
//! only then change themselves.

/// Why a saved state was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateError(pub String);

impl StateError {
    pub fn new(what: impl Into<String>) -> Self {
        Self(what.into())
    }
}

impl std::fmt::Display for StateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for StateError {}

impl From<StateError> for String {
    fn from(e: StateError) -> Self {
        e.0
    }
}

pub type Result<T> = std::result::Result<T, StateError>;

/// Largest single byte string a state may carry.
pub const MAX_BYTES: usize = 64 << 20;

#[derive(Default)]
pub struct Writer(Vec<u8>);

impl Writer {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn u8(&mut self, v: u8) {
        self.0.push(v);
    }
    pub fn bool(&mut self, v: bool) {
        self.0.push(u8::from(v));
    }
    pub fn u16(&mut self, v: u16) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    pub fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    pub fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    pub fn i64(&mut self, v: i64) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    /// Bytes of a length the reader already knows.
    pub fn raw(&mut self, v: &[u8]) {
        self.0.extend_from_slice(v);
    }
    /// A length-prefixed byte string.
    pub fn bytes(&mut self, v: &[u8]) {
        self.u32(v.len() as u32);
        self.0.extend_from_slice(v);
    }
    pub fn finish(self) -> Vec<u8> {
        self.0
    }
}

pub struct Reader<'a> {
    data: &'a [u8],
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data }
    }
    pub fn raw(&mut self, len: usize) -> Result<&'a [u8]> {
        if len > self.data.len() {
            return Err(StateError::new("saved state is truncated"));
        }
        let (head, tail) = self.data.split_at(len);
        self.data = tail;
        Ok(head)
    }
    pub fn u8(&mut self) -> Result<u8> {
        Ok(self.raw(1)?[0])
    }
    /// A flag: anything but 0 or 1 is corruption.
    pub fn bool(&mut self) -> Result<bool> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(StateError::new("saved flag is neither 0 nor 1")),
        }
    }
    pub fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_le_bytes(self.raw(2)?.try_into().unwrap()))
    }
    pub fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.raw(4)?.try_into().unwrap()))
    }
    pub fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.raw(8)?.try_into().unwrap()))
    }
    pub fn i64(&mut self) -> Result<i64> {
        Ok(i64::from_le_bytes(self.raw(8)?.try_into().unwrap()))
    }
    pub fn bytes(&mut self) -> Result<&'a [u8]> {
        let len = self.u32()? as usize;
        if len > MAX_BYTES {
            return Err(StateError::new("saved byte string is too long"));
        }
        self.raw(len)
    }
    pub fn remaining(&self) -> usize {
        self.data.len()
    }
    /// The state must have been consumed exactly.
    pub fn end(&self) -> Result<()> {
        if self.data.is_empty() {
            Ok(())
        } else {
            Err(StateError::new("saved state has trailing bytes"))
        }
    }
}

/// A device with guest-visible state outside guest memory.
///
/// `save` is called with every vCPU stopped. `restore` is called on a
/// freshly built device of the same configuration, before any vCPU runs; it
/// must leave the device untouched when it fails.
pub trait Snapshot: Send + Sync {
    fn save(&self) -> Result<Vec<u8>>;
    fn restore(&self, state: &[u8]) -> Result<()>;
    /// The capture (or the restore) is over: the device may touch guest
    /// memory and raise interrupts again. Devices that `save` does not
    /// stop have nothing to do.
    fn thaw(&self) {}
}

/// Helpers for tests of saved states.
pub mod testing {
    /// Checks that `restore` refuses `saved` cut short at every length and
    /// with a byte too many. A restore that fails must change nothing, so
    /// the caller can go on to restore the intact state into the same
    /// device and expect it to work.
    pub fn refuses_damage<E>(saved: &[u8], restore: impl Fn(&[u8]) -> Result<(), E>) {
        for len in 0..saved.len() {
            assert!(
                restore(&saved[..len]).is_err(),
                "a state cut to {len} of {} bytes was accepted",
                saved.len()
            );
        }
        let mut long = saved.to_vec();
        long.push(0);
        assert!(restore(&long).is_err(), "trailing bytes were accepted");
    }

    /// Feeds `restore` the state with each byte inverted in turn (every
    /// `stride`th one). Some of these are valid states of another device;
    /// what matters is that none panics.
    pub fn survives_corruption<E>(
        saved: &[u8],
        stride: usize,
        restore: impl Fn(&[u8]) -> Result<(), E>,
    ) {
        for i in (0..saved.len()).step_by(stride) {
            let mut bad = saved.to_vec();
            bad[i] ^= 0xff;
            let _ = restore(&bad);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fields_round_trip_and_truncation_is_refused() {
        let mut w = Writer::new();
        w.u8(7);
        w.bool(true);
        w.u16(0x1234);
        w.u32(0xdead_beef);
        w.u64(u64::MAX - 1);
        w.i64(-5);
        w.bytes(b"abc");
        let blob = w.finish();
        let mut r = Reader::new(&blob);
        assert_eq!(r.u8().unwrap(), 7);
        assert!(r.bool().unwrap());
        assert_eq!(r.u16().unwrap(), 0x1234);
        assert_eq!(r.u32().unwrap(), 0xdead_beef);
        assert_eq!(r.u64().unwrap(), u64::MAX - 1);
        assert_eq!(r.i64().unwrap(), -5);
        assert_eq!(r.bytes().unwrap(), b"abc");
        r.end().unwrap();
        for cut in 0..blob.len() {
            let mut r = Reader::new(&blob[..cut]);
            let all = (|| {
                r.u8()?;
                r.bool()?;
                r.u16()?;
                r.u32()?;
                r.u64()?;
                r.i64()?;
                r.bytes()?;
                r.end()
            })();
            assert!(all.is_err(), "cut at {cut}");
        }
    }

    #[test]
    fn a_flag_is_zero_or_one_and_lengths_are_bounded() {
        assert!(Reader::new(&[2]).bool().is_err());
        assert!(Reader::new(&0xffff_ffffu32.to_le_bytes()).bytes().is_err());
        assert!(Reader::new(&[0, 0]).end().is_err());
    }
}
