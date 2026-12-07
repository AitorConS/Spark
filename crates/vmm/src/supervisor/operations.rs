// SPDX-License-Identifier: Apache-2.0
//! The registry of asynchronous operations (`GET /operations`).
//!
//! Every action the API accepts with 202 gets an id the client can poll.
//! Only the newest operation can be pending: starting another one cancels
//! it, which is what `ForceStop` relies on.

use serde::Serialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, VecDeque};
use std::time::Instant;

/// Operations remembered; older ones answer 404.
pub const HISTORY: usize = 64;

#[derive(Serialize)]
pub struct Operation {
    pub id: u64,
    action: String,
    status: &'static str,
    elapsed_ms: u128,
    result: Option<Value>,
    #[serde(skip)]
    started: Instant,
}

#[derive(Default)]
struct Totals {
    completed: u64,
    failed: u64,
    cancelled: u64,
    seconds: f64,
    last_seconds: f64,
}

#[derive(Default)]
pub struct Operations {
    recent: VecDeque<Operation>,
    next: u64,
    totals: BTreeMap<String, Totals>,
}

impl Operations {
    pub fn begin(&mut self, action: &str) -> u64 {
        self.finish(
            "cancelled",
            Some(json!({"fault_code": "SUPERSEDED", "fault_message": "cancelled by ForceStop"})),
        );
        self.next += 1;
        if self.recent.len() == HISTORY {
            self.recent.pop_front();
        }
        self.recent.push_back(Operation {
            id: self.next,
            action: action.into(),
            status: "pending",
            elapsed_ms: 0,
            result: None,
            started: Instant::now(),
        });
        self.next
    }

    /// Settles the pending operation, if there is one.
    pub fn finish(&mut self, status: &'static str, result: Option<Value>) {
        if let Some(op) = self.recent.back_mut()
            && op.status == "pending"
        {
            op.status = status;
            op.elapsed_ms = op.started.elapsed().as_millis();
            op.result = result;
            let total = self.totals.entry(op.action.clone()).or_default();
            total.completed += 1;
            total.failed += u64::from(status == "failed");
            total.cancelled += u64::from(status == "cancelled");
            total.last_seconds = op.started.elapsed().as_secs_f64();
            total.seconds += total.last_seconds;
        }
    }

    pub fn metrics(&self, value: &mut Value) {
        value["operation_pending_seconds"] = json!(
            self.recent
                .back()
                .filter(|op| op.status == "pending")
                .map_or(0.0, |op| op.started.elapsed().as_secs_f64())
        );
        for (action, total) in &self.totals {
            let name = action.to_ascii_lowercase();
            value[format!("operation_{name}_completed_total")] = json!(total.completed);
            value[format!("operation_{name}_failed_total")] = json!(total.failed);
            value[format!("operation_{name}_cancelled_total")] = json!(total.cancelled);
            value[format!("operation_{name}_duration_seconds_total")] = json!(total.seconds);
            value[format!("operation_{name}_last_duration_seconds")] = json!(total.last_seconds);
        }
    }

    /// The VM is being killed on request: its non-zero exit is the outcome
    /// asked for, not a failure.
    pub fn expects_forced_exit(&self) -> bool {
        self.recent
            .back()
            .is_some_and(|op| op.action == "ForceStop")
    }

    pub fn exited(&mut self, success: bool, exit_code: Option<i32>) {
        let expected = self.expects_forced_exit();
        self.finish(
            if success || expected {
                "succeeded"
            } else {
                "failed"
            },
            Some(json!({"exit_code": exit_code})),
        );
    }

    pub fn get(&self, id: u64) -> Option<&Operation> {
        self.recent.iter().find(|op| op.id == id)
    }

    pub fn list(&self) -> &VecDeque<Operation> {
        &self.recent
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cancellation_and_retention() {
        let mut ops = Operations::default();
        let first = ops.begin("InstanceStart");
        ops.begin("ForceStop");
        assert_eq!(ops.get(first).unwrap().status, "cancelled");
        assert!(ops.expects_forced_exit());
        ops.exited(false, Some(137));
        assert_eq!(ops.list().back().unwrap().status, "succeeded");
        for _ in 0..HISTORY {
            ops.begin("InstanceStart");
            ops.finish("failed", None);
        }
        assert_eq!(ops.list().len(), HISTORY);
        assert!(ops.get(first).is_none());
        let mut metrics = json!({});
        ops.metrics(&mut metrics);
        assert_eq!(metrics["operation_instancestart_failed_total"], 64);
        assert_eq!(metrics["operation_pending_seconds"], 0.0);
    }

    #[test]
    fn only_a_pending_operation_is_settled() {
        let mut ops = Operations::default();
        let id = ops.begin("Pause");
        ops.finish("succeeded", None);
        ops.finish("failed", Some(json!({"late": true})));
        let op = ops.get(id).unwrap();
        assert_eq!(op.status, "succeeded");
        assert!(op.result.is_none());
    }
}
