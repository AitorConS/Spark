// SPDX-License-Identifier: Apache-2.0
//! The x86 debug-exit port (QEMU's `isa-debug-exit`).
//!
//! Writing a value `v` ends the VM with status `(v << 1) | 1`, truncated to
//! the eight bits a process exit status has. It is how a kernel without ACPI
//! power management reports its exit code.

use crate::bus::{BusDevice, le_value};
use std::sync::Arc;

pub struct DebugExit {
    on_exit: Arc<dyn Fn(u8) + Send + Sync>,
}

impl DebugExit {
    pub const PORT: u64 = 0x501;
    pub const PORTS: u64 = 1;

    /// `on_exit` receives the VM's exit status.
    pub fn new(on_exit: Arc<dyn Fn(u8) + Send + Sync>) -> Self {
        Self { on_exit }
    }

    /// The exit status for a written value.
    pub fn status(value: u32) -> u8 {
        ((value << 1) | 1) as u8
    }
}

impl BusDevice for DebugExit {
    fn read(&self, _offset: u64, data: &mut [u8]) {
        data.fill(0);
    }
    fn write(&self, _offset: u64, data: &[u8]) {
        (self.on_exit)(Self::status(le_value(data) as u32));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[test]
    fn a_write_ends_the_vm_with_the_encoded_status() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let dev = {
            let seen = seen.clone();
            DebugExit::new(Arc::new(move |code| seen.lock().unwrap().push(code)))
        };
        dev.write(0, &[0]);
        dev.write(0, &[3]);
        dev.write(0, &0x80u32.to_le_bytes());
        assert_eq!(*seen.lock().unwrap(), vec![1, 7, 1]);
    }
}
