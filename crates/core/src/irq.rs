// SPDX-License-Identifier: Apache-2.0
//! How devices raise interrupts, independent of the interrupt controller.

use std::sync::Mutex;

/// The interrupt controller of the machine, as devices see it.
///
/// Implemented by each hypervisor backend (in-kernel GIC or APIC). Calls come
/// from device worker threads and from vCPU threads.
pub trait IrqChip: Send + Sync {
    /// Sets the level of a wired interrupt line. On ARM64 `line` is a GIC
    /// INTID; on x86_64 it is an IOAPIC pin.
    fn set_line(&self, line: u32, level: bool);

    /// Delivers a message-signalled interrupt: `addr` and `data` are what the
    /// guest wrote into the MSI-X table entry.
    fn send_msi(&self, addr: u64, data: u32);
}

/// Records what devices raised, for tests.
#[derive(Default)]
pub struct RecordingIrqChip {
    pub lines: Mutex<Vec<(u32, bool)>>,
    pub msis: Mutex<Vec<(u64, u32)>>,
}

impl IrqChip for RecordingIrqChip {
    fn set_line(&self, line: u32, level: bool) {
        self.lines.lock().unwrap().push((line, level));
    }
    fn send_msi(&self, addr: u64, data: u32) {
        self.msis.lock().unwrap().push((addr, data));
    }
}
