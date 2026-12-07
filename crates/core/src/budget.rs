// SPDX-License-Identifier: Apache-2.0
//! Token buckets for device rate limits (bytes and operations per second).
//!
//! Taken from Spark's C `budget.h`: refill happens in whole milliseconds and
//! keeps the sub-token remainder, so charging in tiny polling intervals does
//! not starve a low-rate configuration.

use std::time::Instant;

#[derive(Debug, Clone)]
struct Bucket {
    rate: u64,
    capacity: u64,
    have: u64,
    fraction: u64,
}

impl Bucket {
    fn new(rate: u64, capacity: u64) -> Self {
        // A capacity below one millisecond of refill would impose a lower
        // effective rate than configured, even on a busy device.
        let per_ms = rate / 1000 + u64::from(!rate.is_multiple_of(1000));
        let capacity = capacity.max(per_ms);
        Self {
            rate,
            capacity,
            have: capacity,
            fraction: 0,
        }
    }
    fn refill(&mut self, elapsed_ns: u64) {
        let refill = u128::from(self.rate) * u128::from(elapsed_ns) + u128::from(self.fraction);
        let total = refill / 1_000_000_000 + u128::from(self.have);
        if total >= u128::from(self.capacity) {
            self.have = self.capacity;
            self.fraction = 0;
        } else {
            self.have = total as u64;
            self.fraction = (refill % 1_000_000_000) as u64;
        }
    }
}

/// A pair of buckets, one for bytes and one for operations. A rate of zero
/// means that dimension is unlimited.
#[derive(Debug, Clone)]
pub struct Budget {
    bytes: Bucket,
    ops: Bucket,
    last_ns: u64,
    origin: Instant,
}

impl Budget {
    pub fn new(bytes_per_s: u64, ops_per_s: u64, byte_burst: u64, op_burst: u64) -> Self {
        Self {
            bytes: Bucket::new(bytes_per_s, byte_burst),
            ops: Bucket::new(ops_per_s, op_burst),
            last_ns: 0,
            origin: Instant::now(),
        }
    }

    pub fn unlimited() -> Self {
        Self::new(0, 0, 0, 0)
    }

    pub fn is_unlimited(&self) -> bool {
        self.bytes.rate == 0 && self.ops.rate == 0
    }

    /// Charges `bytes` and `ops`. Returns false, charging nothing, when the
    /// allowance does not cover them yet.
    pub fn take(&mut self, bytes: u64, ops: u64) -> bool {
        let now = self.origin.elapsed().as_nanos() as u64;
        self.take_at(bytes, ops, now)
    }

    /// As [`Budget::take`], at an explicit time in nanoseconds.
    pub fn take_at(&mut self, bytes: u64, ops: u64, now_ns: u64) -> bool {
        if self.is_unlimited() {
            return true;
        }
        if now_ns > self.last_ns {
            let elapsed = (now_ns - self.last_ns) / 1_000_000 * 1_000_000;
            if elapsed != 0 {
                self.bytes.refill(elapsed);
                self.ops.refill(elapsed);
                self.last_ns += elapsed;
            }
        }
        if (self.bytes.rate != 0 && bytes > self.bytes.have)
            || (self.ops.rate != 0 && ops > self.ops.have)
        {
            return false;
        }
        if self.bytes.rate != 0 {
            self.bytes.have -= bytes;
        }
        if self.ops.rate != 0 {
            self.ops.have -= ops;
        }
        true
    }

    /// Returns a charge whose operation could not be carried out, so a retry
    /// of the same request is not charged twice.
    pub fn refund(&mut self, bytes: u64, ops: u64) {
        self.bytes.have = self
            .bytes
            .capacity
            .min(self.bytes.have.saturating_add(bytes));
        self.ops.have = self.ops.capacity.min(self.ops.have.saturating_add(ops));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const MS: u64 = 1_000_000;

    #[test]
    fn unlimited_never_refuses() {
        let mut b = Budget::unlimited();
        assert!(b.take_at(u64::MAX, u64::MAX, 0));
    }

    #[test]
    fn burst_then_refill_at_the_configured_rate() {
        let mut b = Budget::new(1000, 0, 100, 0);
        assert!(b.take_at(100, 1, 0));
        assert!(!b.take_at(1, 1, 0), "burst spent");
        assert!(!b.take_at(11, 1, 10 * MS), "10 ms refill 10 bytes");
        assert!(b.take_at(10, 1, 10 * MS));
        assert!(b.take_at(100, 1, 1000 * MS), "refill stops at the capacity");
        assert!(!b.take_at(1, 1, 1000 * MS));
    }

    #[test]
    fn sub_token_time_is_not_lost() {
        // 10 ops/s: one op every 100 ms, polled every millisecond.
        let mut b = Budget::new(0, 10, 0, 1);
        assert!(b.take_at(0, 1, 0));
        let mut granted = 0;
        for ms in 1..=1000 {
            if b.take_at(0, 1, ms * MS) {
                granted += 1;
            }
        }
        assert_eq!(granted, 10);
    }

    #[test]
    fn capacity_is_at_least_one_millisecond_of_rate() {
        let mut b = Budget::new(10_000_000, 0, 1, 0);
        assert!(b.take_at(10_000, 1, 0));
    }

    #[test]
    fn refund_restores_up_to_the_capacity() {
        let mut b = Budget::new(1000, 1000, 100, 10);
        assert!(b.take_at(60, 1, 0));
        b.refund(60, 1);
        assert!(b.take_at(100, 10, 0));
        b.refund(1000, 1000);
        assert!(b.take_at(100, 10, 0));
        assert!(!b.take_at(1, 0, 0));
    }

    #[test]
    fn a_refusal_charges_nothing() {
        let mut b = Budget::new(1000, 1000, 100, 1);
        assert!(!b.take_at(50, 2, 0), "ops refuse");
        assert!(b.take_at(100, 1, 0), "bytes were not charged");
    }
}
