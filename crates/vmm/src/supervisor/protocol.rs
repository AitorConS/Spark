// SPDX-License-Identifier: Apache-2.0
//! The channel between the supervisor and its VMM child.
//!
//! The child's standard input is one end of a socket pair. Each direction
//! carries one JSON object per line: commands down, events up. The format is
//! internal to one build of the binary (supervisor and child are the same
//! executable), so it carries no version.
//!
//! Commands name the supervisor's operation they belong to, and the child
//! echoes it, so a late answer to an operation that was superseded is
//! recognised and dropped.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum Command {
    /// Ask the guest to shut down.
    Shutdown {
        op: u64,
    },
    Pause {
        op: u64,
    },
    Resume {
        op: u64,
    },
    /// Deliver a signal to the guest's program (the control channel's
    /// `SIGNAL`). Nothing answers: a guest that cannot take it is reported
    /// on the VMM's standard error.
    Signal {
        signal: u8,
    },
    /// Capture the paused VM into a directory.
    Snapshot {
        op: u64,
        path: PathBuf,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum Event {
    /// The VM was built and its vCPUs run.
    Ready,
    /// The VM was restored from a snapshot and is paused.
    Restored,
    /// The VM could not be built; the child exits after saying why.
    Failed {
        message: String,
    },
    /// The guest has been asked to shut down.
    ShutdownDelivered {
        op: u64,
    },
    Paused {
        op: u64,
    },
    Resumed {
        op: u64,
    },
    /// The capture is in the directory the command named; `components`
    /// is what it holds.
    Snapshotted {
        op: u64,
        components: crate::snapshot::Components,
    },
    SnapshotFailed {
        op: u64,
        message: String,
    },
    /// The guest's program has ended with `code` (the control channel's
    /// `EXIT`: its exit code, or 128 + the signal that killed it). Sent
    /// once, before the VM is torn down.
    ProgramExited {
        code: i32,
    },
    /// Counters, sent every [`METRICS_INTERVAL_MS`].
    Metrics {
        values: BTreeMap<String, u64>,
    },
}

pub const METRICS_INTERVAL_MS: u64 = 100;

/// Writes one message as a line. A message never contains a raw newline:
/// JSON escapes them.
pub fn send(stream: &mut impl Write, message: &impl Serialize) -> std::io::Result<()> {
    let mut line = serde_json::to_vec(message)?;
    line.push(b'\n');
    stream.write_all(&line)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_are_single_lines_that_round_trip() {
        let command = Command::Snapshot {
            op: 7,
            path: "/tmp/a\nb".into(),
        };
        let mut wire = Vec::new();
        send(&mut wire, &command).unwrap();
        assert_eq!(wire.iter().filter(|&&b| b == b'\n').count(), 1);
        assert_eq!(serde_json::from_slice::<Command>(&wire).unwrap(), command);
        let event = Event::Metrics {
            values: BTreeMap::from([("vcpu_0_exits_total".to_string(), 42)]),
        };
        let mut wire = Vec::new();
        send(&mut wire, &event).unwrap();
        assert_eq!(serde_json::from_slice::<Event>(&wire).unwrap(), event);
        assert_eq!(
            String::from_utf8(wire).unwrap(),
            "{\"event\":\"metrics\",\"values\":{\"vcpu_0_exits_total\":42}}\n"
        );
    }
}
