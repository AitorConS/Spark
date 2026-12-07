// SPDX-License-Identifier: Apache-2.0
//! virtio-input reduced to one key: the power button.
//!
//! The `legacy` profile has no control channel, so the host asks the guest
//! to shut down the way a machine does: `EV_KEY`/`KEY_POWER` pressed and
//! released. The C kernel powers off on the press.

use super::queue::{DescChain, Queue, QueueError};
use super::{Activation, SavedDevice, VirtioDevice, VirtioInterrupt};
use crate::mem::GuestMemory;
use crate::state::{Reader, Writer};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

pub const VIRTIO_ID_INPUT: u32 = 18;

const EVENTQ: usize = 0;
const STATUSQ: usize = 1;

const EV_SYN: u16 = 0;
const EV_KEY: u16 = 1;
const KEY_POWER: u16 = 116;
/// Bytes of one `virtio_input_event`: type, code, value.
const EVENT_SIZE: u64 = 8;

const CFG_ID_NAME: u8 = 0x01;
const CFG_ID_DEVIDS: u8 = 0x03;
const CFG_EV_BITS: u8 = 0x11;
/// `struct virtio_input_config`: select, subsel, size, five reserved bytes
/// and a 128-byte payload.
const CONFIG_SIZE: usize = 136;
const PAYLOAD: usize = 8;
const NAME: &[u8] = b"VMM Power Button\0";
const BUS_VIRTUAL: u16 = 6;

/// One press of the button, as the guest reads it: press, report, release,
/// report. Each event takes one buffer of the event queue.
const PRESS: [(u16, u16, u32); 4] = [
    (EV_KEY, KEY_POWER, 1),
    (EV_SYN, 0, 0),
    (EV_KEY, KEY_POWER, 0),
    (EV_SYN, 0, 0),
];

struct Run {
    mem: GuestMemory,
    events: Queue,
    status: Option<Queue>,
    interrupt: Arc<dyn VirtioInterrupt>,
}

struct State {
    run: Option<Run>,
    select: u8,
    subsel: u8,
    /// A press the guest has not been given yet.
    pending: bool,
    /// The VM is being captured: guest memory is not touched.
    frozen: bool,
}

pub struct PowerButton {
    state: Mutex<State>,
    delivered: AtomicU64,
}

impl Default for PowerButton {
    fn default() -> Self {
        Self::new()
    }
}

impl PowerButton {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(State {
                run: None,
                select: 0,
                subsel: 0,
                pending: false,
                frozen: false,
            }),
            delivered: AtomicU64::new(0),
        }
    }

    /// Presses the button. When the guest's driver is not ready to take the
    /// whole press, it stays pending and is delivered as soon as it is; a
    /// press requested while one is pending is the same press. Returns
    /// whether the guest has it now.
    pub fn press(&self) -> bool {
        let mut st = self.state.lock().unwrap();
        st.pending = true;
        self.deliver(&mut st);
        !st.pending
    }

    /// Presses the guest has been given since the VM started.
    pub fn delivered(&self) -> u64 {
        self.delivered.load(Ordering::Acquire)
    }

    fn fail(st: &mut State, error: QueueError) {
        if let Some(run) = st.run.take() {
            run.interrupt.needs_reset(&error.to_string());
        }
    }

    fn deliver(&self, st: &mut State) {
        if !st.pending || st.frozen {
            return;
        }
        let Some(run) = st.run.as_mut() else { return };
        let result = (|| {
            // All four events or none: half a press would leave the key
            // held down in the guest.
            if usize::from(run.events.available(&run.mem)?) < PRESS.len() {
                return Ok(false);
            }
            let mut chains: Vec<DescChain> = Vec::with_capacity(PRESS.len());
            for _ in 0..PRESS.len() {
                let chain = run.events.pop(&run.mem)?.ok_or(QueueError::BadIndex)?;
                // Every buffer is checked before anything is written.
                if chain.writable_len() < EVENT_SIZE {
                    return Err(QueueError::BadFlags);
                }
                chains.push(chain);
            }
            for (chain, &(kind, code, value)) in chains.iter().zip(&PRESS) {
                let mut event = [0u8; EVENT_SIZE as usize];
                event[0..2].copy_from_slice(&kind.to_le_bytes());
                event[2..4].copy_from_slice(&code.to_le_bytes());
                event[4..8].copy_from_slice(&value.to_le_bytes());
                let mut at = 0usize;
                for s in &chain.writable {
                    let n = (s.len as usize).min(event.len() - at);
                    run.mem.write(s.addr, &event[at..at + n])?;
                    at += n;
                    if at == event.len() {
                        break;
                    }
                }
                run.events
                    .add_used(&run.mem, chain.head, EVENT_SIZE as u32)?;
            }
            if run.events.needs_interrupt(&run.mem)? {
                run.interrupt.signal_queue(EVENTQ);
            }
            Ok(true)
        })();
        match result {
            Ok(true) => {
                st.pending = false;
                self.delivered.fetch_add(1, Ordering::AcqRel);
            }
            Ok(false) => {}
            Err(e) => Self::fail(st, e),
        }
    }

    /// The guest's status reports (LEDs) mean nothing to a button: the
    /// buffers are handed back unread.
    fn drain_status(st: &mut State) {
        let Some(run) = st.run.as_mut() else { return };
        let Run {
            mem,
            status,
            interrupt,
            ..
        } = run;
        let Some(queue) = status.as_mut() else { return };
        let result = (|| {
            let mut any = false;
            loop {
                while let Some(chain) = queue.pop(mem)? {
                    queue.add_used(mem, chain.head, 0)?;
                    any = true;
                }
                // Drained: ask for the next notification (with `EVENT_IDX`
                // a stale `avail_event` would suppress it), and look again
                // for a buffer that raced in.
                if !queue.enable_notification(mem)? {
                    break;
                }
            }
            if any && queue.needs_interrupt(mem)? {
                interrupt.signal_queue(STATUSQ);
            }
            Ok(())
        })();
        if let Err(e) = result {
            Self::fail(st, e);
        }
    }

    fn config(select: u8, subsel: u8) -> [u8; CONFIG_SIZE] {
        let mut c = [0u8; CONFIG_SIZE];
        c[0] = select;
        c[1] = subsel;
        match (select, subsel) {
            (CFG_ID_NAME, _) => {
                c[2] = NAME.len() as u8;
                c[PAYLOAD..PAYLOAD + NAME.len()].copy_from_slice(NAME);
            }
            (CFG_ID_DEVIDS, _) => {
                c[2] = 8;
                for (i, v) in [BUS_VIRTUAL, 0x1af4, 1, 1].into_iter().enumerate() {
                    c[PAYLOAD + 2 * i..PAYLOAD + 2 * i + 2].copy_from_slice(&v.to_le_bytes());
                }
            }
            // The bitmap of supported key codes: only KEY_POWER.
            (CFG_EV_BITS, s) if u16::from(s) == EV_KEY => {
                c[2] = (KEY_POWER / 8 + 1) as u8;
                c[PAYLOAD + usize::from(KEY_POWER / 8)] = 1 << (KEY_POWER % 8);
            }
            // Anything else has size zero: not supported.
            _ => {}
        }
        c
    }
}

impl VirtioDevice for PowerButton {
    fn device_type(&self) -> u32 {
        VIRTIO_ID_INPUT
    }
    fn queue_sizes(&self) -> &[u16] {
        &[64, 64]
    }
    fn features(&self) -> u64 {
        0
    }

    fn read_config(&self, offset: u64, data: &mut [u8]) {
        let (select, subsel) = {
            let st = self.state.lock().unwrap();
            (st.select, st.subsel)
        };
        let config = Self::config(select, subsel);
        for (i, byte) in data.iter_mut().enumerate() {
            *byte = usize::try_from(offset)
                .ok()
                .and_then(|o| config.get(o.checked_add(i)?))
                .copied()
                .unwrap_or(0);
        }
    }

    fn write_config(&self, offset: u64, data: &[u8]) {
        // Only the two selectors are writable, one byte each.
        let mut st = self.state.lock().unwrap();
        for (i, &byte) in data.iter().enumerate() {
            match offset.checked_add(i as u64) {
                Some(0) => st.select = byte,
                Some(1) => st.subsel = byte,
                _ => {}
            }
        }
    }

    fn activate(&self, mut activation: Activation) -> Result<(), String> {
        let mut take = |i: usize| activation.queues.get_mut(i).and_then(Option::take);
        let events = take(EVENTQ).ok_or("the event queue is not enabled")?;
        let status = take(STATUSQ);
        let mut st = self.state.lock().unwrap();
        st.run = Some(Run {
            mem: activation.mem,
            events,
            status,
            interrupt: activation.interrupt,
        });
        self.deliver(&mut st);
        Ok(())
    }

    fn save(&self) -> Result<SavedDevice, String> {
        let mut st = self.state.lock().unwrap();
        st.frozen = true;
        let queues = match st.run.as_ref() {
            Some(run) => vec![
                Some(run.events.state()),
                run.status.as_ref().map(Queue::state),
            ],
            None => vec![None, None],
        };
        let mut w = Writer::new();
        w.u8(st.select);
        w.u8(st.subsel);
        w.bool(st.pending);
        w.u64(self.delivered());
        Ok(SavedDevice {
            queues,
            extra: w.finish(),
        })
    }

    fn thaw(&self) {
        let mut st = self.state.lock().unwrap();
        st.frozen = false;
        // A press requested while the device rested is delivered now.
        self.deliver(&mut st);
        Self::drain_status(&mut st);
    }

    fn restore(&self, activation: Option<Activation>, extra: &[u8]) -> Result<(), String> {
        let mut r = Reader::new(extra);
        let (select, subsel, pending, delivered) = (r.u8()?, r.u8()?, r.bool()?, r.u64()?);
        r.end()?;
        {
            let mut st = self.state.lock().unwrap();
            // At rest until the machine thaws it.
            st.frozen = true;
            st.select = select;
            st.subsel = subsel;
            // A press requested of this VM since it was built is kept too.
            st.pending |= pending;
        }
        self.delivered.store(delivered, Ordering::Release);
        match activation {
            Some(activation) => self.activate(activation),
            None => Ok(()),
        }
    }

    fn notify(&self, queue: usize) {
        let mut st = self.state.lock().unwrap();
        match queue {
            // The driver posted event buffers: a pending press may fit now.
            EVENTQ => self.deliver(&mut st),
            STATUSQ => Self::drain_status(&mut st),
            _ => {}
        }
    }

    fn reset(&self) {
        // A pending press survives: it is the host's request, not the
        // driver's state, and the next driver must still see it.
        let mut st = self.state.lock().unwrap();
        st.run = None;
        st.select = 0;
        st.subsel = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bus::BusDevice;
    use crate::virtio::mmio::testing::Harness;
    use crate::virtio::{STATUS_NEEDS_RESET, VIRTIO_F_VERSION_1};

    fn setup() -> (Arc<PowerButton>, Harness) {
        let button = Arc::new(PowerButton::new());
        let h = Harness::new(button.clone(), GuestMemory::for_test(0, 0x100000));
        (button, h)
    }

    fn event(h: &Harness, addr: u64) -> (u16, u16, u32) {
        (
            h.mem.read_u16(addr).unwrap(),
            h.mem.read_u16(addr + 2).unwrap(),
            h.mem.read_u32(addr + 4).unwrap(),
        )
    }

    #[test]
    fn describes_a_power_key() {
        let (_, h) = setup();
        assert_eq!(h.read(0x008), VIRTIO_ID_INPUT);
        let cfg = |select: u8, subsel: u8| {
            h.mmio.write(0x100, &[select]);
            h.mmio.write(0x101, &[subsel]);
            let mut c = [0u8; CONFIG_SIZE];
            for (i, b) in c.iter_mut().enumerate() {
                h.mmio.read(0x100 + i as u64, std::slice::from_mut(b));
            }
            c
        };
        let name = cfg(CFG_ID_NAME, 0);
        assert_eq!(name[2], 17);
        assert_eq!(&name[8..24], b"VMM Power Button");
        let ids = cfg(CFG_ID_DEVIDS, 0);
        assert_eq!(ids[2], 8);
        assert_eq!(&ids[8..16], &[6, 0, 0xf4, 0x1a, 1, 0, 1, 0]);
        let keys = cfg(CFG_EV_BITS, 1);
        assert_eq!(keys[2], 15);
        assert_eq!(keys[8 + 14], 1 << 4);
        assert_eq!(keys.iter().skip(8).filter(|&&b| b != 0).count(), 1);
        // No other event type, and nothing past the structure.
        assert_eq!(cfg(CFG_EV_BITS, 2)[2], 0);
        let mut past = [0xffu8; 4];
        h.mmio.read(0x100 + CONFIG_SIZE as u64, &mut past);
        assert_eq!(past, [0; 4]);
    }

    #[test]
    fn a_saved_button_delivers_its_pending_press_after_the_restore() {
        use crate::state::Snapshot;
        let (button, h) = setup();
        let mut d = h.start(VIRTIO_F_VERSION_1, 0x10000).remove(0);
        // Pressed with too few buffers: the press is pending.
        d.add_chain(&[(0x40000, 8, true)]);
        h.notify(0);
        assert!(!button.press());
        let saved = h.mmio.save().unwrap();
        // At rest: more buffers change nothing yet.
        for i in 1..4 {
            d.add_chain(&[(0x40000 + 8 * i, 8, true)]);
        }
        h.notify(0);
        assert_eq!(button.delivered(), 0);

        let button2 = Arc::new(PowerButton::new());
        let h2 = Harness::new(button2.clone(), h.mem.clone());
        crate::state::testing::refuses_damage(&saved, |s| h2.mmio.restore(s));
        assert_eq!(h2.status(), 0, "a refused state changed nothing");
        h2.mmio.restore(&saved).unwrap();
        assert_eq!(button2.delivered(), 0, "at rest until the thaw");
        h2.mmio.thaw();
        assert_eq!(button2.delivered(), 1);
        assert!(h2.line());
        assert_eq!(event(&h, 0x40000), (1, 116, 1));
        assert_eq!(event(&h, 0x40010), (1, 116, 0));
        assert_eq!(h2.status(), h.status());
        crate::state::testing::survives_corruption(&saved, 1, |s| {
            Harness::new(Arc::new(PowerButton::new()), h.mem.clone())
                .mmio
                .restore(s)
        });
    }

    #[test]
    fn a_press_is_four_events() {
        let (button, h) = setup();
        let mut d = h.start(VIRTIO_F_VERSION_1, 0x10000).remove(0);
        for i in 0..4 {
            d.add_chain(&[(0x40000 + 8 * i, 8, true)]);
        }
        h.notify(0);
        assert_eq!(button.delivered(), 0);
        assert!(!h.line());
        assert!(button.press());
        assert_eq!(button.delivered(), 1);
        assert!(h.line());
        assert_eq!(event(&h, 0x40000), (1, 116, 1));
        assert_eq!(event(&h, 0x40008), (0, 0, 0));
        assert_eq!(event(&h, 0x40010), (1, 116, 0));
        assert_eq!(event(&h, 0x40018), (0, 0, 0));
        for _ in 0..4 {
            assert_eq!(d.take_used().unwrap().1, 8);
        }
        assert!(d.take_used().is_none());
    }

    #[test]
    fn a_press_waits_for_the_driver_and_for_four_buffers() {
        let (button, h) = setup();
        // Before the driver exists.
        assert!(!button.press());
        let mut d = h.start(VIRTIO_F_VERSION_1, 0x10000).remove(0);
        for i in 0..3 {
            d.add_chain(&[(0x40000 + 8 * i, 8, true)]);
        }
        h.notify(0);
        assert_eq!(button.delivered(), 0);
        assert_eq!(d.used_idx(), 0, "half a press must not be delivered");
        // A second request is the same press.
        assert!(!button.press());
        d.add_chain(&[(0x40018, 8, true)]);
        h.notify(0);
        assert_eq!(button.delivered(), 1);
        assert_eq!(d.used_idx(), 4);
        assert_eq!(event(&h, 0x40000), (1, 116, 1));
    }

    #[test]
    fn a_pending_press_survives_a_driver_reset() {
        let (button, h) = setup();
        h.start(VIRTIO_F_VERSION_1, 0x10000);
        assert!(!button.press());
        h.write(0x070, 0);
        let mut d = h.start(VIRTIO_F_VERSION_1, 0x10000).remove(0);
        for i in 0..4 {
            d.add_chain(&[(0x40000 + 8 * i, 8, true)]);
        }
        h.notify(0);
        assert_eq!(button.delivered(), 1);
    }

    #[test]
    fn a_short_buffer_needs_reset_and_writes_nothing() {
        let (button, h) = setup();
        let mut d = h.start(VIRTIO_F_VERSION_1, 0x10000).remove(0);
        for i in 0..3 {
            d.add_chain(&[(0x40000 + 8 * i, 8, true)]);
        }
        d.add_chain(&[(0x40018, 4, true)]);
        assert!(!button.press());
        assert_ne!(h.status() & STATUS_NEEDS_RESET, 0);
        assert_eq!(d.used_idx(), 0);
        assert_eq!(event(&h, 0x40000), (0, 0, 0));
    }

    #[test]
    fn status_buffers_are_returned() {
        let (_, h) = setup();
        let mut qs = h.start(VIRTIO_F_VERSION_1, 0x10000);
        let mut status = qs.remove(1);
        status.add_chain(&[(0x50000, 8, false)]);
        h.notify(1);
        assert_eq!(status.take_used().unwrap().1, 0);
    }
}
