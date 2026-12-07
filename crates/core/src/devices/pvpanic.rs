// SPDX-License-Identifier: Apache-2.0
//! QEMU's pvpanic PCI device, for the `legacy` profile: the guest writes
//! bit 0 to report a panic, which ends the VM with a failure status.

use crate::bus::le_value;
use crate::pci::{PciConfig, PciDevice, PciIdentity};
use std::sync::Arc;

pub struct PvPanic {
    config: PciConfig,
    on_panic: Arc<dyn Fn() + Send + Sync>,
}

impl PvPanic {
    pub fn new(bar_base: u32, on_panic: Arc<dyn Fn() + Send + Sync>) -> Self {
        let mut config = PciConfig::new(PciIdentity {
            vendor: 0x1b36,
            device: 0x0011,
            revision: 1,
            class: [0x08, 0x80, 0x00],
            subsystem_vendor: 0x1af4,
            subsystem: 0x1100,
        });
        config.add_bar(0, bar_base, 0x1000);
        Self { config, on_panic }
    }
}

impl PciDevice for PvPanic {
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
        data.fill(0);
        if offset == 0 {
            // Supported events: bit 0, "panicked".
            data[0] = 1;
        }
    }
    fn bar_write(&self, _bar: usize, offset: u64, data: &[u8]) {
        if offset == 0 && le_value(data) & 1 != 0 {
            (self.on_panic)();
        }
    }
}
