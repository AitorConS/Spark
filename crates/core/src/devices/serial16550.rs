// SPDX-License-Identifier: Apache-2.0
//! A 16550A UART that only transmits: the x86 console.
//!
//! Output goes to the [`ConsoleRing`] at once, so the transmitter is always
//! empty and a polling driver never waits. There is no receive path: the
//! guest has no shell to type into. Enough of the register file behaves like
//! the real part for drivers that probe it (scratch register, FIFO
//! detection, modem loopback) and for drivers that transmit from the
//! transmitter-empty interrupt.

use crate::bus::BusDevice;
use crate::devices::console::ConsoleRing;
use crate::irq::IrqChip;
use crate::state::{self, Reader, Snapshot, Writer};
use std::sync::{Arc, Mutex};

const IER_THRI: u8 = 0x02;
const IIR_NONE: u8 = 0x01;
const IIR_THRI: u8 = 0x02;
const LCR_DLAB: u8 = 0x80;
const MCR_LOOP: u8 = 0x10;
/// Transmitter holding register and shift register empty.
const LSR_IDLE: u8 = 0x60;

struct State {
    ier: u8,
    lcr: u8,
    mcr: u8,
    scratch: u8,
    divisor: u16,
    fifo: bool,
    /// The transmitter-empty interrupt has not been acknowledged.
    thre_pending: bool,
}

pub struct Serial16550 {
    console: Arc<ConsoleRing>,
    /// The interrupt line, on machines that wire one.
    irq: Option<(Arc<dyn IrqChip>, u32)>,
    state: Mutex<State>,
}

impl Serial16550 {
    pub const COM1: u64 = 0x3f8;
    pub const PORTS: u64 = 8;
    pub const COM1_IRQ: u32 = 4;

    pub fn new(console: Arc<ConsoleRing>, irq: Option<(Arc<dyn IrqChip>, u32)>) -> Self {
        Self {
            console,
            irq,
            state: Mutex::new(State {
                ier: 0,
                lcr: 0,
                mcr: 0,
                scratch: 0,
                // 115200 baud.
                divisor: 1,
                fifo: false,
                thre_pending: false,
            }),
        }
    }

    /// State lock held.
    fn update_irq(&self, s: &State) {
        if let Some((chip, line)) = &self.irq {
            chip.set_line(*line, s.thre_pending && s.ier & IER_THRI != 0);
        }
    }
}

impl BusDevice for Serial16550 {
    fn read(&self, offset: u64, data: &mut [u8]) {
        data.fill(0);
        let mut s = self.state.lock().unwrap();
        let dlab = s.lcr & LCR_DLAB != 0;
        data[0] = match offset {
            0 if dlab => s.divisor as u8,
            // Nothing is ever received.
            0 => 0,
            1 if dlab => (s.divisor >> 8) as u8,
            1 => s.ier,
            2 => {
                let fifo = if s.fifo { 0xc0 } else { 0 };
                if s.thre_pending && s.ier & IER_THRI != 0 {
                    // Reading the cause acknowledges it.
                    s.thre_pending = false;
                    self.update_irq(&s);
                    fifo | IIR_THRI
                } else {
                    fifo | IIR_NONE
                }
            }
            3 => s.lcr,
            4 => s.mcr,
            5 => LSR_IDLE,
            // In loopback the modem outputs feed the modem inputs; otherwise
            // the line looks connected (DCD, DSR and CTS asserted).
            6 if s.mcr & MCR_LOOP != 0 => {
                ((s.mcr & 0x0c) << 4) | ((s.mcr & 0x01) << 5) | ((s.mcr & 0x02) << 3)
            }
            6 => 0xb0,
            7 => s.scratch,
            _ => 0,
        };
    }

    fn write(&self, offset: u64, data: &[u8]) {
        let Some(&value) = data.first() else { return };
        let mut s = self.state.lock().unwrap();
        let dlab = s.lcr & LCR_DLAB != 0;
        match offset {
            0 if dlab => s.divisor = (s.divisor & 0xff00) | u16::from(value),
            0 => {
                // A byte sent in loopback goes to the (absent) receiver.
                if s.mcr & MCR_LOOP == 0 {
                    self.console.put(&[value]);
                }
                s.thre_pending = true;
                self.update_irq(&s);
            }
            1 if dlab => s.divisor = (s.divisor & 0x00ff) | (u16::from(value) << 8),
            1 => {
                // Enabling the transmitter-empty interrupt while the
                // transmitter is empty raises it, as on the real part.
                if value & IER_THRI != 0 && s.ier & IER_THRI == 0 {
                    s.thre_pending = true;
                }
                s.ier = value & 0x0f;
                self.update_irq(&s);
            }
            2 => s.fifo = value & 1 != 0,
            3 => s.lcr = value,
            4 => s.mcr = value & 0x1f,
            7 => s.scratch = value,
            _ => {}
        }
    }
}

impl Snapshot for Serial16550 {
    fn save(&self) -> state::Result<Vec<u8>> {
        let s = self.state.lock().unwrap();
        let mut w = Writer::new();
        w.u8(s.ier);
        w.u8(s.lcr);
        w.u8(s.mcr);
        w.u8(s.scratch);
        w.u16(s.divisor);
        w.bool(s.fifo);
        w.bool(s.thre_pending);
        Ok(w.finish())
    }

    fn restore(&self, saved: &[u8]) -> state::Result<()> {
        let mut r = Reader::new(saved);
        let state = State {
            ier: r.u8()?,
            lcr: r.u8()?,
            mcr: r.u8()?,
            scratch: r.u8()?,
            divisor: r.u16()?,
            fifo: r.bool()?,
            thre_pending: r.bool()?,
        };
        r.end()?;
        // The interrupt line's level is part of the interrupt controller's
        // own saved state.
        *self.state.lock().unwrap() = state;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::irq::RecordingIrqChip;

    fn uart() -> (Serial16550, Arc<ConsoleRing>, Arc<RecordingIrqChip>) {
        let console = Arc::new(ConsoleRing::new());
        let chip = Arc::new(RecordingIrqChip::default());
        let dev = Serial16550::new(console.clone(), Some((chip.clone(), 4)));
        (dev, console, chip)
    }

    fn rd(dev: &Serial16550, reg: u64) -> u8 {
        let mut b = [0u8];
        dev.read(reg, &mut b);
        b[0]
    }

    #[test]
    fn saved_registers_come_back_and_damage_is_refused() {
        let (dev, _, _) = uart();
        dev.write(3, &[0x83]); // DLAB with 8N1
        dev.write(0, &[0x0c]); // divisor 12
        dev.write(3, &[0x03]);
        dev.write(1, &[0x02]); // THRE interrupt
        dev.write(4, &[0x0b]);
        dev.write(7, &[0x5a]);
        let saved = dev.save().unwrap();
        let (fresh, _, _) = uart();
        let before = fresh.save().unwrap();
        crate::state::testing::refuses_damage(&saved, |s| fresh.restore(s));
        assert_eq!(
            fresh.save().unwrap(),
            before,
            "a refused state changed nothing"
        );
        fresh.restore(&saved).unwrap();
        // Registers without side effects on read.
        for reg in [1, 3, 4, 5, 6, 7] {
            assert_eq!(rd(&fresh, reg), rd(&dev, reg), "register {reg}");
        }
        assert_eq!(fresh.save().unwrap(), saved);
        crate::state::testing::survives_corruption(&saved, 1, |s| uart().0.restore(s));
    }

    #[test]
    fn a_polling_driver_transmits() {
        let (dev, console, _) = uart();
        for &b in b"hi\n" {
            assert_eq!(rd(&dev, 5) & 0x20, 0x20);
            dev.write(0, &[b]);
        }
        let mut out = Vec::new();
        console.take(&mut out, 16);
        assert_eq!(out, b"hi\n");
    }

    #[test]
    fn probing_sees_a_16550a() {
        let (dev, console, _) = uart();
        dev.write(7, &[0x5a]);
        assert_eq!(rd(&dev, 7), 0x5a);
        dev.write(1, &[0xff]);
        assert_eq!(rd(&dev, 1), 0x0f);
        dev.write(1, &[0]);
        dev.write(2, &[0x01]);
        assert_eq!(rd(&dev, 2) & 0xc0, 0xc0);
        // Divisor latch.
        dev.write(3, &[0x83]);
        dev.write(0, &[0x0c]);
        dev.write(1, &[0x00]);
        assert_eq!((rd(&dev, 0), rd(&dev, 1)), (0x0c, 0x00));
        dev.write(3, &[0x03]);
        // Modem loopback.
        dev.write(4, &[0x1a]);
        assert_eq!(rd(&dev, 6) & 0xf0, 0x90);
        dev.write(0, b"x");
        assert_eq!(console.pending(), 0);
        dev.write(4, &[0x03]);
        assert_eq!(rd(&dev, 6), 0xb0);
    }

    #[test]
    fn the_transmit_interrupt_follows_the_enable_and_the_acknowledge() {
        let (dev, _, chip) = uart();
        dev.write(0, b"a");
        assert_eq!(chip.lines.lock().unwrap().last(), Some(&(4, false)));
        dev.write(1, &[IER_THRI]);
        assert_eq!(chip.lines.lock().unwrap().last(), Some(&(4, true)));
        assert_eq!(rd(&dev, 2) & 0x0f, IIR_THRI);
        assert_eq!(chip.lines.lock().unwrap().last(), Some(&(4, false)));
        assert_eq!(rd(&dev, 2) & 0x0f, IIR_NONE);
        dev.write(0, b"b");
        assert_eq!(chip.lines.lock().unwrap().last(), Some(&(4, true)));
        dev.write(1, &[0]);
        assert_eq!(chip.lines.lock().unwrap().last(), Some(&(4, false)));
    }
}
