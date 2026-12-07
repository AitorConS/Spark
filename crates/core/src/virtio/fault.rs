// SPDX-License-Identifier: Apache-2.0
//! Fault injection: a device that misbehaves on purpose, to test drivers.
//!
//! A development tool, never on by default. A [`FaultPlan`] belongs to one
//! device and is a list of rules `KIND@N`: the N-th time something happens
//! (1-based), the device does KIND instead of the right thing; `KIND@N+`
//! does it from the N-th time on. What is counted depends on the kind:
//!
//! - Queue faults count the completions the device publishes on one queue
//!   (queue 0 unless the rule says `/Q`), in the order it publishes them.
//!   Any virtio device can have them.
//! - Disk faults count the requests a disk takes from its queue, in ring
//!   order. Only virtio-blk has them.
//!
//! What each kind does is in [`Fault`]. The written form, as `--fault`
//! takes it: `DEVICE:KIND@N[+][/Q][,KIND@N...]`, for instance
//! `disk0:ioerr@40+` or `control:twice@3/1`.

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    // ---- Disk faults (virtio-blk).
    /// The request fails with `VIRTIO_BLK_S_IOERR`; nothing reaches the
    /// disk.
    IoError,
    /// The request is done, and its status byte is 0x7f, which no status
    /// is.
    BadStatus,
    /// Power is cut before the request: the VM ends at once and nothing
    /// more reaches the disk.
    Cut,
    // ---- Queue faults (any device).
    /// The completion names a descriptor the driver did not give (or, when
    /// every one is out, one outside the queue). The real request never
    /// completes.
    UnknownHead,
    /// The completion names descriptor 0xffffffff.
    HeadOutOfRange,
    /// `used.idx` moves by two for one completion: more completions than
    /// requests.
    Extra,
    /// The same request is completed twice.
    Twice,
    /// The completion says 0xffffffff bytes were written.
    BadLength,
    /// The descriptors of the request are overwritten with 0xff before it
    /// completes.
    Scribble,
    /// The request never completes.
    Drop,
}

impl Fault {
    fn parse(name: &str) -> Option<Self> {
        Some(match name {
            "ioerr" => Self::IoError,
            "status" => Self::BadStatus,
            "cut" => Self::Cut,
            "head" => Self::UnknownHead,
            "head-range" => Self::HeadOutOfRange,
            "extra" => Self::Extra,
            "twice" => Self::Twice,
            "len" => Self::BadLength,
            "scribble" => Self::Scribble,
            "drop" => Self::Drop,
            _ => return None,
        })
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::IoError => "ioerr",
            Self::BadStatus => "status",
            Self::Cut => "cut",
            Self::UnknownHead => "head",
            Self::HeadOutOfRange => "head-range",
            Self::Extra => "extra",
            Self::Twice => "twice",
            Self::BadLength => "len",
            Self::Scribble => "scribble",
            Self::Drop => "drop",
        }
    }

    /// Whether the fault belongs to the disk rather than to a queue.
    pub fn is_disk(self) -> bool {
        matches!(self, Self::IoError | Self::BadStatus | Self::Cut)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Rule {
    fault: Fault,
    at: u64,
    onwards: bool,
    queue: usize,
}

impl Rule {
    fn hits(&self, n: u64) -> bool {
        n == self.at || (self.onwards && n > self.at)
    }
}

/// The faults of one device, and the counts they are measured against.
pub struct FaultPlan {
    device: String,
    rules: Vec<Rule>,
    /// Completions published, per queue.
    completions: Vec<AtomicU64>,
    /// Disk requests taken.
    requests: AtomicU64,
    cut: AtomicBool,
    on_cut: Mutex<Option<Box<dyn Fn() + Send + Sync>>>,
}

impl std::fmt::Debug for FaultPlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FaultPlan")
            .field("device", &self.device)
            .field("rules", &self.rules)
            .finish_non_exhaustive()
    }
}

/// Queues a device may have: more than any device of the machine.
const MAX_QUEUES: usize = 16;

impl FaultPlan {
    /// Parses `DEVICE:KIND@N[+][/Q],...` into the device's name and its
    /// plan.
    pub fn parse(spec: &str) -> Result<(String, Self), String> {
        let (device, rules) = spec
            .split_once(':')
            .ok_or_else(|| format!("fault {spec:?}: DEVICE:KIND@N, e.g. disk0:ioerr@10"))?;
        if device.is_empty() {
            return Err(format!("fault {spec:?}: no device"));
        }
        let mut list = Vec::new();
        for rule in rules.split(',') {
            let bad = || {
                format!(
                    "fault {rule:?}: KIND@N[+][/Q], KIND one of ioerr, status, cut, head, \
                     head-range, extra, twice, len, scribble, drop"
                )
            };
            let (kind, when) = rule.split_once('@').ok_or_else(bad)?;
            let fault = Fault::parse(kind).ok_or_else(bad)?;
            let (when, queue) = match when.split_once('/') {
                Some((w, q)) => (w, q.parse::<usize>().map_err(|_| bad())?),
                None => (when, 0),
            };
            let (when, onwards) = match when.strip_suffix('+') {
                Some(w) => (w, true),
                None => (when, false),
            };
            let at = when
                .parse::<u64>()
                .ok()
                .filter(|&n| n > 0)
                .ok_or_else(bad)?;
            if queue >= MAX_QUEUES || (fault.is_disk() && queue != 0) {
                return Err(bad());
            }
            list.push(Rule {
                fault,
                at,
                onwards,
                queue,
            });
        }
        let device = device.to_string();
        let plan = Self {
            device: device.clone(),
            rules: list,
            completions: (0..MAX_QUEUES).map(|_| AtomicU64::new(0)).collect(),
            requests: AtomicU64::new(0),
            cut: AtomicBool::new(false),
            on_cut: Mutex::new(None),
        };
        Ok((device, plan))
    }

    pub fn device(&self) -> &str {
        &self.device
    }

    pub fn has_disk_faults(&self) -> bool {
        self.rules.iter().any(|r| r.fault.is_disk())
    }

    /// What ends the VM on a power cut.
    pub fn set_on_cut(&self, cut: Box<dyn Fn() + Send + Sync>) {
        *self.on_cut.lock().unwrap() = Some(cut);
    }

    /// Counts a completion on `queue` and returns the fault it must have.
    pub fn next_completion(&self, queue: usize) -> Option<Fault> {
        let counter = self.completions.get(queue)?;
        let n = counter.fetch_add(1, Ordering::SeqCst) + 1;
        self.rules
            .iter()
            .find(|r| !r.fault.is_disk() && r.queue == queue && r.hits(n))
            .map(|r| {
                eprintln!(
                    "fault: {} queue {queue}: {} at completion {n}",
                    self.device,
                    r.fault.name()
                );
                r.fault
            })
    }

    /// Counts a disk request and returns the fault it must have. After a
    /// power cut every request is refused (`Some(Cut)`) and counts no more.
    pub fn next_request(&self) -> Option<Fault> {
        if self.cut.load(Ordering::SeqCst) {
            return Some(Fault::Cut);
        }
        let n = self.requests.fetch_add(1, Ordering::SeqCst) + 1;
        let fault = self
            .rules
            .iter()
            .find(|r| r.fault.is_disk() && r.hits(n))
            .map(|r| r.fault)?;
        eprintln!("fault: {}: {} at request {n}", self.device, fault.name());
        if fault == Fault::Cut
            && !self.cut.swap(true, Ordering::SeqCst)
            && let Some(cut) = &*self.on_cut.lock().unwrap()
        {
            cut();
        }
        Some(fault)
    }

    /// Whether power has been cut.
    pub fn is_cut(&self) -> bool {
        self.cut.load(Ordering::SeqCst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_are_read() {
        let (dev, plan) = FaultPlan::parse("disk0:ioerr@3,twice@2+/1").unwrap();
        assert_eq!(dev, "disk0");
        assert!(plan.has_disk_faults());
        assert_eq!(plan.next_request(), None);
        assert_eq!(plan.next_request(), None);
        assert_eq!(plan.next_request(), Some(Fault::IoError));
        assert_eq!(plan.next_request(), None);
        assert_eq!(plan.next_completion(1), None);
        assert_eq!(plan.next_completion(1), Some(Fault::Twice));
        assert_eq!(plan.next_completion(1), Some(Fault::Twice));
        // Queue 0 counts on its own and has no rule.
        assert_eq!(plan.next_completion(0), None);
        assert_eq!(plan.next_completion(0), None);
    }

    #[test]
    fn bad_rules_are_refused() {
        for bad in [
            "disk0",
            ":ioerr@1",
            "disk0:ioerr",
            "disk0:ioerr@0",
            "disk0:what@1",
            "disk0:ioerr@1/1",
            "disk0:twice@1/99",
            "disk0:twice@x",
        ] {
            assert!(FaultPlan::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_cut_happens_once_and_refuses_the_rest() {
        let (_, plan) = FaultPlan::parse("disk0:cut@2").unwrap();
        let cuts = std::sync::Arc::new(AtomicU64::new(0));
        let seen = cuts.clone();
        plan.set_on_cut(Box::new(move || {
            seen.fetch_add(1, Ordering::SeqCst);
        }));
        assert_eq!(plan.next_request(), None);
        assert_eq!(plan.next_request(), Some(Fault::Cut));
        assert!(plan.is_cut());
        assert_eq!(plan.next_request(), Some(Fault::Cut));
        assert_eq!(cuts.load(Ordering::SeqCst), 1);
    }
}
