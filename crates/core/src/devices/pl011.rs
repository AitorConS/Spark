// SPDX-License-Identifier: Apache-2.0
//! ARM PL011 UART: transmit only.
//!
//! The registers a console driver touches are modelled; the transmitter is
//! always ready and the receiver always empty.

use super::console::ConsoleRing;
use crate::bus::{BusDevice, le_value, put_le};
use crate::irq::IrqChip;
use crate::state::{self, Reader, Snapshot, Writer};
use std::sync::{Arc, Mutex};

const DR: u64 = 0x00;
const FR: u64 = 0x18;
const IMSC: u64 = 0x38;
const RIS: u64 = 0x3c;
const MIS: u64 = 0x40;
const ICR: u64 = 0x44;
const TX_INTERRUPT: u32 = 1 << 5;
/// Transmit FIFO empty, receive FIFO empty.
const FR_IDLE: u64 = 0x90;
const ID: [u8; 8] = [0x11, 0x10, 0x14, 0x00, 0x0d, 0xf0, 0x05, 0xb1];

pub struct Pl011 {
    console: Arc<ConsoleRing>,
    chip: Arc<dyn IrqChip>,
    line: u32,
    /// Registers that are plain storage, indexed by offset / 4.
    regs: Mutex<[u32; 19]>,
}

impl Pl011 {
    pub const SIZE: u64 = 0x1000;

    pub fn new(console: Arc<ConsoleRing>, chip: Arc<dyn IrqChip>, line: u32) -> Self {
        Self {
            console,
            chip,
            line,
            regs: Mutex::new([0; 19]),
        }
    }
}

impl BusDevice for Pl011 {
    fn read(&self, offset: u64, data: &mut [u8]) {
        if (0xfe0..=0xffc).contains(&offset) && offset.is_multiple_of(4) {
            return put_le(data, u64::from(ID[((offset - 0xfe0) / 4) as usize]));
        }
        if offset > 0x48 || !offset.is_multiple_of(4) {
            return data.fill(0);
        }
        let regs = self.regs.lock().unwrap();
        let value = match offset {
            DR => 0,
            FR => FR_IDLE,
            // The transmitter is always ready, so its raw interrupt is set.
            RIS => u64::from(TX_INTERRUPT),
            MIS => u64::from(regs[(IMSC / 4) as usize] & TX_INTERRUPT),
            _ => u64::from(regs[(offset / 4) as usize]),
        };
        put_le(data, value);
    }

    fn write(&self, offset: u64, data: &[u8]) {
        if offset > 0x48 || !offset.is_multiple_of(4) {
            return;
        }
        let value = le_value(data);
        if offset == DR {
            return self.console.put(&[value as u8]);
        }
        let mut regs = self.regs.lock().unwrap();
        regs[(offset / 4) as usize] = value as u32;
        if offset == IMSC || offset == ICR {
            // Level interrupt: asserted while the driver has TX unmasked.
            let level = regs[(IMSC / 4) as usize] & TX_INTERRUPT != 0;
            drop(regs);
            self.chip.set_line(self.line, level);
        }
    }
}

impl Snapshot for Pl011 {
    fn save(&self) -> state::Result<Vec<u8>> {
        let mut w = Writer::new();
        for r in self.regs.lock().unwrap().iter() {
            w.u32(*r);
        }
        Ok(w.finish())
    }

    fn restore(&self, saved: &[u8]) -> state::Result<()> {
        let mut r = Reader::new(saved);
        let mut regs = [0u32; 19];
        for reg in &mut regs {
            *reg = r.u32()?;
        }
        r.end()?;
        // The interrupt line's level is part of the interrupt controller's
        // own saved state.
        *self.regs.lock().unwrap() = regs;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::irq::RecordingIrqChip;

    #[test]
    fn saved_registers_come_back_and_damage_is_refused() {
        let make = || {
            Pl011::new(
                Arc::new(ConsoleRing::new()),
                Arc::new(RecordingIrqChip::default()),
                33,
            )
        };
        let uart = make();
        // Line control, baud divisors, control and the interrupt mask.
        for (reg, value) in [
            (0x24u64, 0x1au32),
            (0x28, 0x3),
            (0x2c, 0x70),
            (0x30, 0x301),
            (IMSC, 0x20),
        ] {
            uart.write(reg, &value.to_le_bytes());
        }
        let saved = uart.save().unwrap();
        let fresh = make();
        let before = fresh.save().unwrap();
        crate::state::testing::refuses_damage(&saved, |s| fresh.restore(s));
        assert_eq!(
            fresh.save().unwrap(),
            before,
            "a refused state changed nothing"
        );
        fresh.restore(&saved).unwrap();
        for reg in (0..0x48u64).step_by(4).filter(|&r| r != DR) {
            let (mut a, mut b) = ([0u8; 4], [0u8; 4]);
            uart.read(reg, &mut a);
            fresh.read(reg, &mut b);
            assert_eq!(a, b, "register {reg:#x}");
        }
        assert_eq!(fresh.save().unwrap(), saved);
        crate::state::testing::survives_corruption(&saved, 1, |s| make().restore(s));
    }

    #[test]
    fn transmits_and_reports_an_idle_uart() {
        let console = Arc::new(ConsoleRing::new());
        let chip = Arc::new(RecordingIrqChip::default());
        let uart = Pl011::new(console.clone(), chip.clone(), 33);
        for b in b"hi" {
            uart.write(DR, &[*b, 0, 0, 0]);
        }
        let mut out = Vec::new();
        console.take(&mut out, 16);
        assert_eq!(out, b"hi");
        let mut v = [0u8; 4];
        uart.read(FR, &mut v);
        assert_eq!(u32::from_le_bytes(v), 0x90);
        uart.read(0xfe0, &mut v);
        assert_eq!(v[0], 0x11);
        uart.write(IMSC, &0x20u32.to_le_bytes());
        uart.write(IMSC, &0u32.to_le_bytes());
        assert_eq!(*chip.lines.lock().unwrap(), [(33, true), (33, false)]);
    }
}
