// SPDX-License-Identifier: Apache-2.0
//! The GICv2m MSI frame, for hypervisors that do not provide one.
//!
//! Hypervisor.framework has the frame in its GIC. KVM only translates MSIs
//! through an ITS, which the contract does not use, so there the frame is
//! emulated here: the guest discovers the SPI range from `MSI_TYPER`, and a
//! device's MSI-X message is a write of an INTID to `MSI_SETSPI_NS`. Devices
//! emulated in this process never go through the register; they call
//! [`IrqChip::send_msi`] directly. The register exists for a guest that
//! writes it itself.

use crate::bus::{BusDevice, le_value, put_le};
use crate::irq::IrqChip;
use std::sync::Arc;

const MSI_TYPER: u64 = 0x008;
const MSI_SETSPI_NS: u64 = 0x040;
const MSI_IIDR: u64 = 0xfcc;
/// Peripheral ID registers: an ARM GICv2m, revision 0.
const PIDR2: u64 = 0xfe8;

pub struct GicV2m {
    chip: Arc<dyn IrqChip>,
    /// Address of the frame, so the chip sees the same MSI address a device
    /// would have used.
    frame: u64,
    base: u32,
    count: u32,
}

impl GicV2m {
    pub const SIZE: u64 = 0x1000;

    /// A frame at `frame` that owns the INTIDs `base..base + count`.
    pub fn new(chip: Arc<dyn IrqChip>, frame: u64, base: u32, count: u32) -> Self {
        Self {
            chip,
            frame,
            base,
            count,
        }
    }
}

impl BusDevice for GicV2m {
    fn read(&self, offset: u64, data: &mut [u8]) {
        let value = match offset & !3 {
            MSI_TYPER => (self.base << 16) | self.count,
            // ARM's implementer code in JEP106 form.
            MSI_IIDR => 0x43b,
            // Architecture revision field: GICv2.
            PIDR2 => 0x2b,
            _ => 0,
        };
        put_le(data, u64::from(value) >> (8 * (offset & 3)));
    }

    fn write(&self, offset: u64, data: &[u8]) {
        if offset != MSI_SETSPI_NS || data.len() < 2 {
            return;
        }
        let intid = le_value(data) as u32 & 0x3ff;
        // An INTID outside the frame's range is not this frame's to raise.
        if intid >= self.base && intid - self.base < self.count {
            self.chip.send_msi(self.frame + MSI_SETSPI_NS, intid);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::irq::RecordingIrqChip;

    fn frame() -> (GicV2m, Arc<RecordingIrqChip>) {
        let chip = Arc::new(RecordingIrqChip::default());
        (GicV2m::new(chip.clone(), 0x0802_0000, 64, 64), chip)
    }

    fn read32(dev: &GicV2m, offset: u64) -> u32 {
        let mut b = [0u8; 4];
        dev.read(offset, &mut b);
        u32::from_le_bytes(b)
    }

    #[test]
    fn typer_describes_the_spi_range() {
        let (dev, _) = frame();
        assert_eq!(read32(&dev, MSI_TYPER), (64 << 16) | 64);
        assert_eq!(read32(&dev, MSI_IIDR), 0x43b);
        assert_eq!(read32(&dev, 0x100), 0);
    }

    #[test]
    fn setspi_raises_only_interrupts_of_the_frame() {
        let (dev, chip) = frame();
        dev.write(MSI_SETSPI_NS, &70u32.to_le_bytes());
        dev.write(MSI_SETSPI_NS, &63u32.to_le_bytes());
        dev.write(MSI_SETSPI_NS, &128u32.to_le_bytes());
        dev.write(MSI_TYPER, &70u32.to_le_bytes());
        assert_eq!(*chip.msis.lock().unwrap(), vec![(0x0802_0040, 70)]);
    }
}
