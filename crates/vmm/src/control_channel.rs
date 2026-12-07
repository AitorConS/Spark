// SPDX-License-Identifier: Apache-2.0
//! The host end of the control channel (`contract/control.md`).
//!
//! The channel is a virtio-console in PCI slot 1. The guest opens it with
//! `HELLO`; the host answers with `CONFIG`, and from then on the two exchange
//! the guest's lifecycle: `READY`, `SHUTDOWN` and its acknowledgement,
//! signals, and `EXIT` with the program's exit code.
//!
//! Nothing the guest writes here can end the monitor: a frame that breaks
//! the protocol marks the device `DEVICE_NEEDS_RESET` and is logged. The VM
//! keeps running; a guest that wants the channel back resets the device and
//! says `HELLO` again.

use crate::config::VmSpec;
use crate::machine::{Control, SLOT_ROOT, SLOT_SHARE};
use spark_core::budget::Budget;
use spark_core::control::{
    Config, FEATURE_SIGNAL, FrameReader, GuestMessage, HOST_FEATURES, HostMessage, MAX_FRAME,
    MountConfig, NetConfig,
};
use spark_core::state::{self, Reader, Snapshot, StateError, Writer};
use spark_core::virtio::console::{Console, PortSink};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// How long the guest has to power off after `EXIT` before the host ends
/// the VM itself.
pub const EXIT_WAIT: Duration = Duration::from_secs(5);
/// Grace given to the program by a shutdown nobody put a number on.
pub const DEFAULT_GRACE_MS: u32 = 10_000;
const SIGTERM: u8 = 15;

/// What the channel knows about the guest, for the API.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Status {
    /// Name and version of the guest kernel, once it said `HELLO`.
    pub kernel: Option<String>,
    /// Contract version the guest announced.
    pub guest_version: u16,
    /// Features in force: those of `HELLO` this host also has.
    pub features: u32,
    /// Time from the creation of the channel to `READY`.
    pub ready_after: Option<Duration>,
    /// The program's exit code (or 128 + signal), once the guest sent `EXIT`.
    pub exit_code: Option<i32>,
    pub shutdown_requested: bool,
    pub shutdown_acked: bool,
    /// Times the guest broke the protocol.
    pub violations: u64,
}

struct Shutdown {
    id: u64,
    grace_ms: u32,
    signal: u8,
    /// Whether the guest of the current session has been told.
    sent: bool,
    acked: bool,
}

struct State {
    reader: FrameReader,
    /// Set between `HELLO` and the end of the session.
    configured: bool,
    status: Status,
    shutdown: Option<Shutdown>,
    next_id: u64,
    /// Guest log lines are diagnostics, never a way to flood the host.
    log: Budget,
    log_dropped: u64,
}

pub struct Channel {
    /// `CONFIG` as the spec determines it; the per-session fields are
    /// filled in when it is sent.
    config: Config,
    console: OnceLock<Weak<Console>>,
    state: Mutex<State>,
    /// Ends the VM with the given process exit status.
    finish: Arc<dyn Fn(u8) + Send + Sync>,
    exit_wait: Duration,
    created: Instant,
}

/// Builds `CONFIG` from what the VM was given.
pub fn guest_config(spec: &VmSpec) -> Config {
    let nets = match (&spec.net, spec.guest.address) {
        (Some(net), Some(a)) => vec![NetConfig {
            mac: net.mac,
            prefix: a.prefix,
            address: a.address,
            gateway: a.gateway,
            mtu: a.mtu,
        }],
        _ => Vec::new(),
    };
    let mounts = spec
        .guest
        .mounts
        .iter()
        .filter_map(|m| {
            Some(if m.shared_folder {
                let share = spec.shares.get(m.index)?;
                MountConfig {
                    class: 1,
                    read_only: share.read_only,
                    slot: (SLOT_SHARE + m.index) as u8,
                    tag: share.tag.clone(),
                    path: m.path.clone(),
                }
            } else if m.index == crate::config::GuestMount::BY_LABEL {
                // Slot 0 (the host bridge) stands for "whichever volume
                // carries this label".
                MountConfig {
                    class: 0,
                    read_only: false,
                    slot: 0,
                    tag: m.label.clone(),
                    path: m.path.clone(),
                }
            } else {
                let disk = spec.disks.get(m.index)?;
                MountConfig {
                    class: 0,
                    read_only: disk.read_only,
                    slot: (SLOT_ROOT + m.index) as u8,
                    tag: m.label.clone(),
                    path: m.path.clone(),
                }
            })
        })
        .collect();
    Config {
        version: spark_core::CONTRACT_VERSION,
        features: 0,
        boot_time_ns: 0,
        hostname: spec.guest.hostname.clone(),
        env: spec.guest.env.clone(),
        nets,
        mounts,
        dns: spec.guest.dns.clone(),
    }
}

/// Creates the channel of a `v1` VM and registers it as the way to ask the
/// guest to shut down. Returns it with the device for PCI slot 1.
pub fn attach(
    spec: &VmSpec,
    control: &Arc<Control>,
) -> Result<(Arc<Channel>, Arc<Console>), String> {
    // The channel must not keep the VM's control block alive: the control
    // block holds the shutdown request, which holds the channel.
    let weak = Arc::downgrade(control);
    let finish = Arc::new(move |code| {
        if let Some(control) = weak.upgrade() {
            control.finish(code);
        }
    });
    // ARM64 guests power off through PSCI after EXIT; x86_64 guests have
    // nothing to follow it with, so EXIT itself ends the VM.
    let exit_wait = if cfg!(target_arch = "x86_64") {
        Duration::ZERO
    } else {
        EXIT_WAIT
    };
    let (channel, console) = Channel::new(guest_config(spec), finish, exit_wait)?;
    let weak = Arc::downgrade(&channel);
    control.set_shutdown(Box::new(move || {
        if let Some(channel) = weak.upgrade() {
            channel.shutdown(DEFAULT_GRACE_MS, SIGTERM);
        }
    }));
    let weak = Arc::downgrade(&channel);
    control.set_signal(Box::new(move |signal| match weak.upgrade() {
        Some(channel) => channel.signal(signal),
        None => Err("the control channel is closed"),
    }));
    Ok((channel, console))
}

impl Channel {
    /// The channel and the device that carries it. `finish` ends the VM;
    /// with a zero `exit_wait` the guest's `EXIT` ends it at once (x86_64,
    /// where the guest has no power-off to follow it with).
    ///
    /// Fails when `config` cannot be put on the wire (a string or a list
    /// beyond what the frame format holds).
    pub fn new(
        config: Config,
        finish: Arc<dyn Fn(u8) + Send + Sync>,
        exit_wait: Duration,
    ) -> Result<(Arc<Self>, Arc<Console>), String> {
        HostMessage::Config(config.clone())
            .encode()
            .map_err(|e| format!("guest configuration: {e}"))?;
        let channel = Arc::new(Self {
            config,
            console: OnceLock::new(),
            state: Mutex::new(State {
                reader: FrameReader::default(),
                configured: false,
                status: Status::default(),
                shutdown: None,
                next_id: 1,
                log: Budget::new(64 * 1024, 50, 256 * 1024, 200),
                log_dropped: 0,
            }),
            finish,
            exit_wait,
            created: Instant::now(),
        });
        let console = Arc::new(Console::new(channel.clone()));
        // The device owns the channel; the channel only borrows the device.
        let _ = channel.console.set(Arc::downgrade(&console));
        Ok((channel, console))
    }

    pub fn status(&self) -> Status {
        self.state.lock().unwrap().status.clone()
    }

    fn send(&self, message: &HostMessage) -> bool {
        let Some(console) = self.console.get().and_then(Weak::upgrade) else {
            return false;
        };
        match message.encode() {
            Ok(frame) => {
                let queued = console.send(&frame);
                if !queued {
                    eprintln!("spark: control channel: the guest is not reading; message dropped");
                }
                queued
            }
            Err(e) => {
                eprintln!("spark: control channel: {e}");
                false
            }
        }
    }

    /// Asks the guest to stop its program with `signal`, wait at most
    /// `grace_ms` for it, and power off. A guest that has not said `HELLO`
    /// yet is told as soon as it does. Asking again changes nothing.
    /// Returns whether the guest has been told.
    pub fn shutdown(&self, grace_ms: u32, signal: u8) -> bool {
        let message = {
            let mut st = self.state.lock().unwrap();
            if st.shutdown.is_none() {
                let id = st.next_id;
                st.next_id += 1;
                st.shutdown = Some(Shutdown {
                    id,
                    grace_ms,
                    signal,
                    sent: false,
                    acked: false,
                });
                st.status.shutdown_requested = true;
            }
            let configured = st.configured;
            let s = st.shutdown.as_mut().unwrap();
            if s.sent {
                return true;
            }
            if !configured {
                return false;
            }
            s.sent = true;
            HostMessage::Shutdown {
                id: s.id,
                grace_ms: s.grace_ms,
                signal: s.signal,
            }
        };
        self.send(&message)
    }

    /// Delivers `signal` to the guest's program.
    pub fn signal(&self, signal: u8) -> Result<(), &'static str> {
        {
            let st = self.state.lock().unwrap();
            if !st.configured {
                return Err("the guest has not opened the control channel");
            }
            if st.status.features & FEATURE_SIGNAL == 0 {
                return Err("the guest kernel does not accept signals");
            }
        }
        if self.send(&HostMessage::Signal { signal }) {
            Ok(())
        } else {
            Err("the guest is not reading the control channel")
        }
    }

    /// Keeps the channel alive; the guest does not answer.
    #[cfg(test)]
    pub fn ping(&self, value: u64) -> bool {
        self.state.lock().unwrap().configured && self.send(&HostMessage::Ping(value))
    }

    /// Handles one message. `Err` is a protocol violation.
    fn handle(
        &self,
        st: &mut State,
        message: GuestMessage,
        replies: &mut Vec<HostMessage>,
    ) -> Result<(), String> {
        match message {
            GuestMessage::Hello {
                version,
                features,
                kernel,
            } => {
                if version == 0 {
                    return Err("HELLO with contract version 0".into());
                }
                // A second HELLO is a guest that started over (its driver
                // was reset): the session begins again.
                st.configured = true;
                st.status.kernel = Some(kernel);
                st.status.guest_version = version;
                st.status.features = features & HOST_FEATURES;
                st.status.ready_after = None;
                let boot_time_ns = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_or(0, |d| d.as_nanos() as u64);
                replies.push(HostMessage::Config(Config {
                    version: spark_core::CONTRACT_VERSION,
                    features: st.status.features,
                    boot_time_ns,
                    ..self.config.clone()
                }));
                // A stop requested before the guest was listening, or not
                // yet acknowledged by the session that ended.
                if let Some(s) = st.shutdown.as_mut().filter(|s| !s.acked) {
                    s.sent = true;
                    replies.push(HostMessage::Shutdown {
                        id: s.id,
                        grace_ms: s.grace_ms,
                        signal: s.signal,
                    });
                }
            }
            _ if !st.configured => return Err("message before HELLO".into()),
            GuestMessage::Ready => {
                if st.status.ready_after.is_none() {
                    st.status.ready_after = Some(self.created.elapsed());
                }
            }
            GuestMessage::Exit { code } => st.status.exit_code = Some(code),
            GuestMessage::ShutdownAck { id } => match st.shutdown.as_mut() {
                Some(s) if s.id == id && s.sent => {
                    s.acked = true;
                    st.status.shutdown_acked = true;
                }
                _ => return Err(format!("SHUTDOWN_ACK for unknown request {id}")),
            },
            GuestMessage::Log { level, text } => {
                if st.log.take(text.len() as u64, 1) {
                    if st.log_dropped != 0 {
                        eprintln!("guest: ({} log lines dropped)", st.log_dropped);
                        st.log_dropped = 0;
                    }
                    // The text is the guest's: keep it on one line.
                    let text: String = text
                        .chars()
                        .map(|c| if c.is_control() { ' ' } else { c })
                        .collect();
                    eprintln!("guest: <{level}> {text}");
                } else {
                    st.log_dropped += 1;
                }
            }
        }
        Ok(())
    }
}

/// The session with the guest: what it announced, what it was asked and
/// the bytes of a frame that had not arrived whole. `CONFIG` is not part of
/// it (the machine is rebuilt from the same configuration), and neither is
/// the log budget, which refills with time.
impl Snapshot for Channel {
    fn save(&self) -> state::Result<Vec<u8>> {
        let st = self.state.lock().unwrap();
        let mut w = Writer::new();
        w.bytes(st.reader.pending());
        w.bool(st.configured);
        w.bool(st.status.kernel.is_some());
        w.bytes(st.status.kernel.as_deref().unwrap_or("").as_bytes());
        w.u16(st.status.guest_version);
        w.u32(st.status.features);
        w.bool(st.status.ready_after.is_some());
        w.u64(st.status.ready_after.map_or(0, |d| d.as_nanos() as u64));
        w.bool(st.status.exit_code.is_some());
        w.u32(st.status.exit_code.unwrap_or(0) as u32);
        w.u64(st.status.violations);
        w.u64(st.next_id);
        w.bool(st.shutdown.is_some());
        if let Some(s) = &st.shutdown {
            w.u64(s.id);
            w.u32(s.grace_ms);
            w.u8(s.signal);
            w.bool(s.sent);
            w.bool(s.acked);
        }
        Ok(w.finish())
    }

    fn restore(&self, saved: &[u8]) -> state::Result<()> {
        let mut r = Reader::new(saved);
        let pending = r.bytes()?;
        // More than one frame never waits: whole frames are consumed as
        // they arrive.
        if pending.len() > 4 + MAX_FRAME {
            return Err(StateError::new("saved control frame is too long"));
        }
        let configured = r.bool()?;
        let has_kernel = r.bool()?;
        let kernel = std::str::from_utf8(r.bytes()?)
            .map_err(|_| StateError::new("saved kernel name is not UTF-8"))?
            .to_string();
        let guest_version = r.u16()?;
        let features = r.u32()?;
        let (was_ready, ready_ns) = (r.bool()?, r.u64()?);
        let (exited, exit_code) = (r.bool()?, r.u32()? as i32);
        let violations = r.u64()?;
        let next_id = r.u64()?;
        let shutdown = if r.bool()? {
            Some(Shutdown {
                id: r.u64()?,
                grace_ms: r.u32()?,
                signal: r.u8()?,
                sent: r.bool()?,
                acked: r.bool()?,
            })
        } else {
            None
        };
        r.end()?;
        if features & !HOST_FEATURES != 0 {
            return Err(StateError::new("saved control features are unknown"));
        }
        if shutdown.as_ref().is_some_and(|s| s.id >= next_id) || next_id == 0 {
            return Err(StateError::new("saved shutdown request is inconsistent"));
        }
        if exited {
            // A guest that had announced its exit was about to power off;
            // the timer that ends the VM for it is not part of a snapshot.
            return Err(StateError::new("the saved guest had already exited"));
        }
        let mut st = self.state.lock().unwrap();
        st.reader = FrameReader::default();
        st.reader.push(pending);
        st.configured = configured;
        st.status = Status {
            kernel: has_kernel.then_some(kernel),
            guest_version,
            features,
            ready_after: was_ready.then(|| Duration::from_nanos(ready_ns)),
            exit_code: exited.then_some(exit_code),
            shutdown_requested: shutdown.is_some(),
            shutdown_acked: shutdown.as_ref().is_some_and(|s| s.acked),
            violations,
        };
        st.shutdown = shutdown;
        st.next_id = next_id;
        Ok(())
    }
}

impl PortSink for Channel {
    fn guest_wrote(&self, data: &[u8]) {
        let mut replies = Vec::new();
        let mut violation = None;
        let exited = {
            let mut st = self.state.lock().unwrap();
            // After EXIT the host no longer reads the channel.
            if st.status.exit_code.is_some() {
                return;
            }
            st.reader.push(data);
            while violation.is_none() && st.status.exit_code.is_none() {
                let message = match st.reader.next_frame() {
                    Ok(Some((kind, body))) => GuestMessage::decode(kind, &body),
                    Ok(None) => break,
                    Err(e) => Err(e),
                };
                match message {
                    Ok(Some(m)) => violation = self.handle(&mut st, m, &mut replies).err(),
                    // An optional message this host does not know.
                    Ok(None) => {}
                    Err(e) => violation = Some(e.to_string()),
                }
            }
            if violation.is_some() {
                st.reader = FrameReader::default();
                st.configured = false;
                st.status.violations += 1;
            }
            st.status.exit_code.is_some()
        };
        for reply in &replies {
            self.send(reply);
        }
        if let Some(why) = violation {
            if let Some(console) = self.console.get().and_then(Weak::upgrade) {
                console.fail_device(&format!("control channel: {why}"));
            }
            return;
        }
        if exited {
            // The program is over and the guest has synced. The guest powers
            // off next; if it does not, the VM still ends, and cleanly.
            let (finish, wait) = (self.finish.clone(), self.exit_wait);
            if wait.is_zero() {
                finish(crate::EXIT_OK);
            } else {
                let spawned =
                    std::thread::Builder::new()
                        .name("guest-exit".into())
                        .spawn(move || {
                            std::thread::sleep(wait);
                            finish(crate::EXIT_OK);
                        });
                if spawned.is_err() {
                    (self.finish)(crate::EXIT_OK);
                }
            }
        }
    }

    fn driver_reset(&self) {
        // Half a frame from the driver that went away must not prefix what
        // the next one writes.
        let mut st = self.state.lock().unwrap();
        st.reader = FrameReader::default();
        st.configured = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use spark_core::mem::GuestMemory;
    use spark_core::virtio::pci::testing::Harness;
    use spark_core::virtio::queue::testing::Driver;
    use spark_core::virtio::{STATUS_NEEDS_RESET, VIRTIO_F_VERSION_1};

    /// A guest kernel reduced to its end of the channel.
    struct Guest {
        h: Harness,
        rx: Driver,
        tx: Driver,
        rx_next: u64,
        reader: FrameReader,
        finished: Arc<Mutex<Vec<u8>>>,
        channel: Arc<Channel>,
    }

    impl Guest {
        fn boot_with(config: Config, exit_wait: Duration) -> Self {
            let finished = Arc::new(Mutex::new(Vec::new()));
            let record = finished.clone();
            let (channel, console) = Channel::new(
                config,
                Arc::new(move |code| record.lock().unwrap().push(code)),
                exit_wait,
            )
            .unwrap();
            let h = Harness::new(console, GuestMemory::for_test(0, 0x200000), false);
            let mut queues = h.start(VIRTIO_F_VERSION_1, 0x10000, true);
            let tx = queues.remove(1);
            let rx = queues.remove(0);
            let mut guest = Self {
                h,
                rx,
                tx,
                rx_next: 0x100000,
                reader: FrameReader::default(),
                finished,
                channel,
            };
            for _ in 0..8 {
                guest.post_rx();
            }
            guest
        }

        fn boot() -> Self {
            Self::boot_with(Config::default(), Duration::ZERO)
        }

        fn post_rx(&mut self) {
            self.rx.add_chain(&[(self.rx_next, 4096, true)]);
            self.rx_next += 4096;
            self.h.notify(0);
        }

        fn write(&mut self, bytes: &[u8]) {
            self.h.mem.write(0x80000, bytes).unwrap();
            self.tx.add_chain(&[(0x80000, bytes.len() as u32, false)]);
            self.h.notify(1);
        }

        fn say(&mut self, message: GuestMessage) {
            self.write(&message.encode().unwrap());
        }

        fn hello(&mut self, features: u32) {
            self.say(GuestMessage::Hello {
                version: 1,
                features,
                kernel: "test 0.1".into(),
            });
        }

        /// Messages the host has sent since the last call.
        fn hear(&mut self) -> Vec<HostMessage> {
            while let Some((head, len)) = self.rx.take_used() {
                let mut buf = vec![0u8; len as usize];
                let addr = self.h.mem.read_u64(self.rx.desc + 16 * u64::from(head));
                self.h.mem.read(addr.unwrap(), &mut buf).unwrap();
                self.reader.push(&buf);
                self.post_rx();
            }
            let mut out = Vec::new();
            while let Some((kind, body)) = self.reader.next_frame().unwrap() {
                out.push(HostMessage::decode(kind, &body).unwrap().unwrap());
            }
            out
        }
    }

    #[test]
    fn hello_is_answered_with_config() {
        let config = Config {
            hostname: "web".into(),
            env: vec![("A".into(), "1".into())],
            dns: vec!["10.0.2.3".into()],
            ..Config::default()
        };
        let mut g = Guest::boot_with(config, Duration::ZERO);
        assert!(g.hear().is_empty());
        g.hello(0xffff_ffff);
        let heard = g.hear();
        let [HostMessage::Config(c)] = heard.as_slice() else {
            panic!("expected CONFIG, got {heard:?}");
        };
        assert_eq!(c.version, 1);
        // Only features both sides have.
        assert_eq!(c.features, HOST_FEATURES);
        assert_eq!(c.hostname, "web");
        assert_eq!(c.env, [("A".to_string(), "1".to_string())]);
        assert_eq!(c.dns, ["10.0.2.3"]);
        assert_ne!(c.boot_time_ns, 0);
        let status = g.channel.status();
        assert_eq!(status.kernel.as_deref(), Some("test 0.1"));
        assert_eq!(status.ready_after, None);
        g.say(GuestMessage::Ready);
        assert!(g.channel.status().ready_after.is_some());
        assert!(g.finished.lock().unwrap().is_empty());
    }

    #[test]
    fn frames_may_arrive_in_pieces_and_together() {
        let mut g = Guest::boot();
        let mut bytes = GuestMessage::Hello {
            version: 1,
            features: 0,
            kernel: "k".into(),
        }
        .encode()
        .unwrap();
        bytes.extend(GuestMessage::Ready.encode().unwrap());
        let (a, b) = bytes.split_at(3);
        g.write(a);
        assert!(g.hear().is_empty());
        g.write(b);
        assert_eq!(g.hear().len(), 1);
        assert!(g.channel.status().ready_after.is_some());
    }

    #[test]
    fn shutdown_is_sent_and_acknowledged() {
        let mut g = Guest::boot();
        g.hello(FEATURE_SIGNAL);
        g.hear();
        assert!(g.channel.shutdown(3000, 15));
        // Asking twice is one request.
        assert!(g.channel.shutdown(1, 9));
        let heard = g.hear();
        assert_eq!(
            heard,
            [HostMessage::Shutdown {
                id: 1,
                grace_ms: 3000,
                signal: 15
            }]
        );
        assert!(!g.channel.status().shutdown_acked);
        g.say(GuestMessage::ShutdownAck { id: 1 });
        assert!(g.channel.status().shutdown_acked);
        g.say(GuestMessage::Exit { code: 143 });
        assert_eq!(g.channel.status().exit_code, Some(143));
        assert_eq!(*g.finished.lock().unwrap(), [crate::EXIT_OK]);
        assert_eq!(g.h.status() & STATUS_NEEDS_RESET, 0);
    }

    #[test]
    fn a_shutdown_requested_early_follows_config() {
        let mut g = Guest::boot();
        assert!(!g.channel.shutdown(500, 15));
        assert!(g.hear().is_empty());
        g.hello(0);
        let heard = g.hear();
        assert!(matches!(heard[0], HostMessage::Config(_)));
        assert!(matches!(
            heard[1],
            HostMessage::Shutdown {
                id: 1,
                grace_ms: 500,
                ..
            }
        ));
    }

    #[test]
    fn the_guest_gets_time_to_power_off_after_exit() {
        let mut g = Guest::boot_with(Config::default(), Duration::from_millis(50));
        g.hello(0);
        g.say(GuestMessage::Exit { code: 0 });
        assert!(g.finished.lock().unwrap().is_empty());
        // Nothing is read after EXIT, not even garbage.
        g.write(&[0, 0, 0, 0]);
        assert_eq!(g.h.status() & STATUS_NEEDS_RESET, 0);
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(*g.finished.lock().unwrap(), [crate::EXIT_OK]);
    }

    #[test]
    fn signals_need_the_feature() {
        let mut g = Guest::boot();
        assert!(g.channel.signal(1).is_err());
        assert!(!g.channel.ping(7));
        g.hello(0);
        g.hear();
        assert!(g.channel.signal(1).is_err());
        assert!(g.channel.ping(7));
        assert_eq!(g.hear(), [HostMessage::Ping(7)]);
        // The guest starts over, this time accepting signals.
        g.hello(FEATURE_SIGNAL);
        g.hear();
        g.channel.signal(1).unwrap();
        assert_eq!(g.hear(), [HostMessage::Signal { signal: 1 }]);
    }

    #[test]
    fn violations_break_the_device_not_the_vm() {
        for bad in [
            // READY before HELLO.
            GuestMessage::Ready.encode().unwrap(),
            // A zero-length frame.
            vec![0, 0, 0, 0],
            // An unknown mandatory type.
            vec![1, 0, 0, 0, 0x7f],
            // A truncated HELLO body.
            vec![2, 0, 0, 0, 0x01, 1],
        ] {
            let mut g = Guest::boot();
            g.write(&bad);
            assert_ne!(g.h.status() & STATUS_NEEDS_RESET, 0, "{bad:?}");
            assert_eq!(g.channel.status().violations, 1);
            assert!(g.finished.lock().unwrap().is_empty());
            assert!(g.hear().is_empty());
        }
    }

    #[test]
    fn unknown_optional_messages_and_logs_are_harmless() {
        let mut g = Guest::boot();
        g.hello(0);
        g.write(&[2, 0, 0, 0, 0xf0, 9]);
        g.say(GuestMessage::Log {
            level: 3,
            text: "line\nbreak".into(),
        });
        g.say(GuestMessage::ShutdownAck { id: 9 });
        // The acknowledgement of a request never made is a violation.
        assert_ne!(g.h.status() & STATUS_NEEDS_RESET, 0);
        assert_eq!(g.channel.status().violations, 1);
    }

    #[test]
    fn a_configuration_that_does_not_fit_is_refused() {
        let config = Config {
            hostname: "x".repeat(70_000),
            ..Config::default()
        };
        assert!(Channel::new(config, Arc::new(|_| {}), Duration::ZERO).is_err());
    }
}
