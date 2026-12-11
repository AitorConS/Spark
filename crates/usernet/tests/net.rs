// SPDX-License-Identifier: Apache-2.0
//! The network end to end: a scripted guest (a second TCP/IP stack, plus
//! hand-made frames) talks to real sockets of this host through the same
//! length-prefixed byte streams the monitor uses.

use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{self, DeviceCapabilities, Medium};
use smoltcp::socket::tcp;
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{EthernetAddress, HardwareAddress, IpAddress, IpCidr, Ipv4Address};
use spark_usernet::config::Config;
use spark_usernet::engine::{GATEWAY_MAC, Stats};
use spark_usernet::frame::{push_frame, read_frame, read_start};
use spark_usernet::packet::{self, Guest, UdpAddrs};
use std::collections::VecDeque;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const GUEST_MAC: [u8; 6] = [2, 0, 0, 0, 0, 1];
const GUEST: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 15);
const GATEWAY: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 2);
const DNS: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 3);
const ALIAS: Ipv4Addr = Ipv4Addr::new(10, 53, 0, 53);

struct Wire {
    rx: VecDeque<Vec<u8>>,
    /// Frames the stack produced during a poll, written together after it.
    pending: Vec<u8>,
    out: Box<dyn Write + Send>,
}

impl Wire {
    fn flush(&mut self) {
        if !self.pending.is_empty() {
            self.out.write_all(&self.pending).unwrap();
            self.pending.clear();
        }
    }
}

/// A pipe as the monitor gives the network: the standard library's own,
/// except on Windows, where that one holds 4 KiB and a child's standard
/// streams (what the network really gets) hold 64 KiB.
#[cfg(not(windows))]
fn pipe() -> (Box<dyn Read + Send>, Box<dyn Write + Send>) {
    let (reader, writer) = std::io::pipe().unwrap();
    (Box::new(reader), Box::new(writer))
}

#[cfg(windows)]
fn pipe() -> (Box<dyn Read + Send>, Box<dyn Write + Send>) {
    use std::os::windows::io::FromRawHandle;
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::System::Pipes::CreatePipe;
    let (mut reader, mut writer): (HANDLE, HANDLE) = (std::ptr::null_mut(), std::ptr::null_mut());
    // SAFETY: two valid out-pointers and default security; on success
    // each handle is owned by exactly one `File` from here on.
    unsafe {
        assert_ne!(
            CreatePipe(&mut reader, &mut writer, std::ptr::null(), 64 * 1024),
            0,
            "{}",
            std::io::Error::last_os_error()
        );
        (
            Box::new(std::fs::File::from_raw_handle(reader)),
            Box::new(std::fs::File::from_raw_handle(writer)),
        )
    }
}
struct RxToken(Vec<u8>);
struct TxToken<'a>(&'a mut Vec<u8>);

impl phy::RxToken for RxToken {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}
impl phy::TxToken for TxToken<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        // Queued, and written by `Wire::flush` once per poll: a write for
        // each frame would measure the pipe, not the network.
        let at = self.0.len();
        self.0.extend_from_slice(&(len as u32).to_be_bytes());
        self.0.resize(at + 4 + len, 0);
        f(&mut self.0[at + 4..])
    }
}
impl phy::Device for Wire {
    type RxToken<'a> = RxToken;
    type TxToken<'a> = TxToken<'a>;
    fn receive(&mut self, _: SmolInstant) -> Option<(RxToken, TxToken<'_>)> {
        Some((RxToken(self.rx.pop_front()?), TxToken(&mut self.pending)))
    }
    fn transmit(&mut self, _: SmolInstant) -> Option<TxToken<'_>> {
        Some(TxToken(&mut self.pending))
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = 1514;
        caps
    }
}

/// The guest: a TCP/IP stack of its own, and a tap on everything it gets.
struct Sim {
    iface: Interface,
    sockets: SocketSet<'static>,
    wire: Wire,
    incoming: Receiver<Vec<u8>>,
    /// Every frame received, for the tests that look at raw frames.
    seen: Vec<Vec<u8>>,
    start: Instant,
    network: Option<JoinHandle<Result<Stats, String>>>,
    next_port: u16,
}

impl Sim {
    fn start(policy: &str, forwards: &str) -> Self {
        let config = Config::parse(&format!(
            r#"{{"mac":"02:00:00:00:00:01","mtu":1500,"guest_ip":"10.0.2.15","prefix":24,
               "gateway":"10.0.2.2","dns_ip":"10.0.2.3","dns_aliases":["10.53.0.53"],
               "forwards":{forwards},"policy":{policy}}}"#
        ))
        .unwrap();
        let (to_net_r, to_net_w) = pipe();
        let (to_guest_r, to_guest_w) = pipe();
        let network =
            std::thread::spawn(move || spark_usernet::run(config, to_net_r, to_guest_w, None));
        let (tx, incoming) = channel();
        std::thread::spawn(move || {
            let mut to_guest_r = std::io::BufReader::with_capacity(256 * 1024, to_guest_r);
            while let Ok(Some(frame)) = read_frame(&mut to_guest_r) {
                if tx.send(frame).is_err() {
                    break;
                }
            }
        });
        let mut wire = Wire {
            rx: VecDeque::new(),
            pending: Vec::new(),
            out: to_net_w,
        };
        let mut iface = Interface::new(
            IfaceConfig::new(HardwareAddress::Ethernet(EthernetAddress(GUEST_MAC))),
            &mut wire,
            SmolInstant::ZERO,
        );
        iface.update_ip_addrs(|a| {
            a.push(IpCidr::new(IpAddress::Ipv4(GUEST), 24)).unwrap();
        });
        iface.routes_mut().add_default_ipv4_route(GATEWAY).unwrap();
        Self {
            iface,
            sockets: SocketSet::new(Vec::new()),
            wire,
            incoming,
            seen: Vec::new(),
            start: Instant::now(),
            network: Some(network),
            next_port: 40000,
        }
    }

    fn poll(&mut self, wait: Duration) {
        match self.incoming.recv_timeout(wait) {
            Ok(frame) => {
                self.seen.push(frame.clone());
                self.wire.rx.push_back(frame);
                while let Ok(frame) = self.incoming.try_recv() {
                    self.seen.push(frame.clone());
                    self.wire.rx.push_back(frame);
                    if self.wire.rx.len() >= 512 {
                        break;
                    }
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => panic!("the network ended"),
        }
        let now = SmolInstant::from_micros(self.start.elapsed().as_micros() as i64);
        // The stack sends one segment for each socket in a poll; a guest
        // sends as long as it may.
        for _ in 0..64 {
            let queued = self.wire.pending.len();
            self.iface.poll(now, &mut self.wire, &mut self.sockets);
            if self.wire.pending.len() == queued {
                break;
            }
        }
        self.wire.flush();
    }

    /// Polls until `done` says so; panics after `limit`.
    fn until(&mut self, limit: Duration, what: &str, mut done: impl FnMut(&mut Self) -> bool) {
        let deadline = Instant::now() + limit;
        loop {
            if done(self) {
                return;
            }
            assert!(Instant::now() < deadline, "timed out waiting for {what}");
            self.poll(Duration::from_millis(1));
        }
    }

    /// Polls for `time`, to give something unwanted the chance to happen.
    fn settle(&mut self, time: Duration) {
        let deadline = Instant::now() + time;
        while Instant::now() < deadline {
            self.poll(Duration::from_millis(1));
        }
    }

    fn socket() -> tcp::Socket<'static> {
        let mut socket = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; 256 * 1024]),
            tcp::SocketBuffer::new(vec![0u8; 256 * 1024]),
        );
        socket.set_nagle_enabled(false);
        socket
    }

    fn connect(&mut self, to: Ipv4Addr, port: u16) -> SocketHandle {
        let mut socket = Self::socket();
        self.next_port += 1;
        socket
            .connect(
                self.iface.context(),
                (IpAddress::Ipv4(to), port),
                self.next_port,
            )
            .unwrap();
        self.sockets.add(socket)
    }

    fn tcp(&mut self, handle: SocketHandle) -> &mut tcp::Socket<'static> {
        self.sockets.get_mut::<tcp::Socket>(handle)
    }

    /// Connects and waits until the connection is up or refused.
    fn connect_wait(&mut self, to: Ipv4Addr, port: u16) -> (SocketHandle, bool) {
        let handle = self.connect(to, port);
        self.until(Duration::from_secs(10), "the connection to settle", |s| {
            s.tcp(handle).state() != tcp::State::SynSent
        });
        (handle, self.tcp(handle).state() == tcp::State::Established)
    }

    fn send_all(&mut self, handle: SocketHandle, data: &[u8]) {
        let mut sent = 0;
        self.until(Duration::from_secs(30), "the guest to send", |s| {
            let socket = s.tcp(handle);
            if socket.can_send() {
                sent += socket.send_slice(&data[sent..]).unwrap();
            }
            sent == data.len()
        });
    }

    /// Reads until the peer closes.
    fn read_to_end(&mut self, handle: SocketHandle) -> Vec<u8> {
        let mut data = Vec::new();
        self.until(Duration::from_secs(30), "the peer to close", |s| {
            let socket = s.tcp(handle);
            while socket.can_recv() {
                socket
                    .recv(|bytes| {
                        data.extend_from_slice(bytes);
                        (bytes.len(), ())
                    })
                    .unwrap();
            }
            !socket.may_recv()
        });
        data
    }

    fn send_raw(&mut self, frame: &[u8]) {
        let mut bytes = Vec::new();
        push_frame(&mut bytes, frame);
        self.wire.out.write_all(&bytes).unwrap();
    }

    fn send_udp(&mut self, src_port: u16, to: Ipv4Addr, port: u16, payload: &[u8]) {
        let addrs = UdpAddrs {
            src_mac: GUEST_MAC,
            dst_mac: GATEWAY_MAC,
            src: GUEST,
            dst: to,
            src_port,
            dst_port: port,
        };
        let mut frames = Vec::new();
        packet::udp_frames(&addrs, payload, 65535, 1, |f| frames.push(f.to_vec()));
        for frame in frames {
            self.send_raw(&frame);
        }
    }

    /// The first unfragmented UDP datagram for `guest_port` seen since
    /// `from`, as (source address, source port, payload).
    fn udp_seen(&self, from: usize, guest_port: u16) -> Option<(Ipv4Addr, u16, Vec<u8>)> {
        self.seen[from..]
            .iter()
            .find_map(|f| match packet::classify(f) {
                Guest::Udp {
                    src,
                    src_port,
                    dst_port,
                    payload,
                    ..
                } if dst_port == guest_port => Some((src, src_port, payload.to_vec())),
                _ => None,
            })
    }

    /// Ends the network by closing its input and returns its counters.
    fn finish(mut self) -> Stats {
        let network = self.network.take().unwrap();
        drop(self);
        network.join().unwrap().unwrap()
    }
}

/// A TCP server on the loopback that answers each connection with `reply`
/// after reading until the client stops sending. Returns its port and the
/// number of connections it has accepted.
fn tcp_server(reply: &'static [u8]) -> (u16, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = count.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            std::thread::spawn(move || {
                let mut request = Vec::new();
                let _ = stream.read_to_end(&mut request);
                let _ = stream.write_all(reply);
                let _ = stream.write_all(&request);
            });
        }
    });
    (port, count)
}

fn egress(protocol: &str, port: u16) -> String {
    format!(r#"{{"egress":[{{"protocol":"{protocol}","address":"127.0.0.1","port":{port}}}]}}"#)
}

/// A reproducible stream of bytes that is cheap to make and to check.
struct Pattern(u64);
impl Pattern {
    fn fill(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(8) {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            chunk.copy_from_slice(&self.0.to_le_bytes()[..chunk.len()]);
        }
    }
}

#[test]
fn tcp_reaches_what_the_policy_allows_and_nothing_else() {
    let (allowed, allowed_count) = tcp_server(b"reply:");
    let (blocked, blocked_count) = tcp_server(b"never");
    let mut sim = Sim::start(&egress("tcp", allowed), "[]");

    // Half-close: the request ends with the guest's FIN, and the reply
    // still arrives afterwards.
    let (h, up) = sim.connect_wait(GATEWAY, allowed);
    assert!(up);
    sim.send_all(h, b"hello over the wire");
    sim.tcp(h).close();
    assert_eq!(sim.read_to_end(h), b"reply:hello over the wire");

    // Not in the policy: refused, and the host server never hears of it.
    let (h, up) = sim.connect_wait(GATEWAY, blocked);
    assert!(!up);
    assert_eq!(sim.tcp(h).state(), tcp::State::Closed);
    // Allowed address, wrong protocol rule does not exist for another port.
    let (_, up) = sim.connect_wait(Ipv4Addr::new(93, 184, 216, 34), 80);
    assert!(!up);
    // The resolver address serves no TCP when no resolver is configured.
    let (_, up) = sim.connect_wait(DNS, 53);
    assert!(!up);
    sim.settle(Duration::from_millis(50));
    assert_eq!(blocked_count.load(std::sync::atomic::Ordering::SeqCst), 0);
    assert_eq!(allowed_count.load(std::sync::atomic::Ordering::SeqCst), 1);

    let stats = sim.finish();
    assert_eq!(stats.tcp_flows_opened, 1);
    assert_eq!(stats.drop_policy_tcp, 2);
    assert_eq!(stats.tcp_bytes_to_host, 19);
    assert_eq!(stats.tcp_bytes_to_guest, 25);
}

#[test]
fn a_refused_host_connection_resets_the_guest() {
    // A port that was just free: allowed by the policy, but nobody listens.
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut sim = Sim::start(&egress("tcp", port), "[]");
    let (h, up) = sim.connect_wait(GATEWAY, port);
    assert!(!up);
    assert_eq!(sim.tcp(h).state(), tcp::State::Closed);
    let stats = sim.finish();
    assert_eq!(stats.tcp_connect_failed, 1);
    assert_eq!(stats.tcp_flows_opened, 0);
}

#[test]
fn a_host_that_resets_resets_the_guest() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut byte = [0u8; 1];
        stream.read_exact(&mut byte).unwrap();
        // Closing with unread data pending makes the host send a reset.
        drop(stream);
    });
    let mut sim = Sim::start(r#"{"mode":"development"}"#, "[]");
    let (h, up) = sim.connect_wait(GATEWAY, port);
    assert!(up);
    sim.send_all(h, &[7u8; 4096]);
    sim.until(Duration::from_secs(10), "the server to close", |_| {
        server.is_finished()
    });
    server.join().unwrap();
    sim.until(Duration::from_secs(10), "the reset", |s| {
        let socket = s.tcp(h);
        // More data provokes the reset if the first write did not.
        if socket.can_send() {
            let _ = socket.send_slice(&[7u8; 1024]);
        }
        !socket.is_open()
    });
    sim.finish();
}

#[test]
fn large_transfers_arrive_intact_in_both_directions() {
    let size: usize = std::env::var("USERNET_TRANSFER_MIB")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(32)
        << 20;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        // Check what the guest sends, then send as much back.
        let (mut expect, mut got) = (Pattern(1), vec![0u8; 1 << 16]);
        let mut want = vec![0u8; 1 << 16];
        let mut left = size;
        while left > 0 {
            let n = left.min(got.len());
            stream.read_exact(&mut got[..n]).unwrap();
            expect.fill(&mut want[..n]);
            assert!(got[..n] == want[..n], "guest to host data differs");
            left -= n;
        }
        let mut source = Pattern(2);
        let mut left = size;
        while left > 0 {
            let n = left.min(want.len());
            source.fill(&mut want[..n]);
            stream.write_all(&want[..n]).unwrap();
            left -= n;
        }
        stream.shutdown(Shutdown::Write).unwrap();
        let _ = stream.read(&mut got);
    });
    let mut sim = Sim::start(r#"{"mode":"development"}"#, "[]");
    let (h, up) = sim.connect_wait(GATEWAY, port);
    assert!(up);

    let started = Instant::now();
    let mut source = Pattern(1);
    let mut chunk = vec![0u8; 1 << 16];
    let (mut at, mut filled, mut sent) = (0, 0, 0);
    sim.until(Duration::from_secs(300), "the upload", |s| {
        let socket = s.tcp(h);
        while socket.can_send() && sent < size {
            if at == filled {
                filled = (size - sent).min(chunk.len());
                source.fill(&mut chunk[..filled]);
                at = 0;
            }
            let n = socket.send_slice(&chunk[at..filled]).unwrap();
            if n == 0 {
                break;
            }
            at += n;
            sent += n;
        }
        sent == size && socket.send_queue() == 0
    });
    let up_rate = size as f64 * 8.0 / started.elapsed().as_secs_f64() / 1e9;

    let started = Instant::now();
    let mut expect = Pattern(2);
    let mut want = vec![0u8; 1 << 16];
    let mut carry: Vec<u8> = Vec::new();
    let mut received = 0;
    sim.until(Duration::from_secs(300), "the download", |s| {
        let socket = s.tcp(h);
        while socket.can_recv() {
            socket
                .recv(|bytes| {
                    carry.extend_from_slice(bytes);
                    (bytes.len(), ())
                })
                .unwrap();
            // The pattern is made eight bytes at a time.
            let whole = carry.len() & !7;
            for part in carry[..whole].chunks(want.len()) {
                expect.fill(&mut want[..part.len()]);
                assert!(part == &want[..part.len()], "host to guest data differs");
            }
            received += whole;
            carry.drain(..whole);
        }
        received + carry.len() == size
    });
    let down_rate = size as f64 * 8.0 / started.elapsed().as_secs_f64() / 1e9;
    assert!(carry.is_empty());
    sim.tcp(h).close();
    sim.settle(Duration::from_millis(50));
    server.join().unwrap();
    println!(
        "throughput over {} MiB: guest to host {up_rate:.2} Gbit/s, host to guest {down_rate:.2} Gbit/s",
        size >> 20
    );
    let stats = sim.finish();
    assert_eq!(stats.tcp_bytes_to_host, size as u64);
    assert_eq!(stats.tcp_bytes_to_guest, size as u64);
}

#[test]
fn udp_is_relayed_and_filtered() {
    let echo = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = echo.local_addr().unwrap().port();
    let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
    let silent_port = silent.local_addr().unwrap().port();
    silent.set_nonblocking(true).unwrap();
    std::thread::spawn(move || {
        let mut buffer = vec![0u8; 65536];
        while let Ok((n, from)) = echo.recv_from(&mut buffer) {
            let _ = echo.send_to(&buffer[..n], from);
        }
    });
    let mut sim = Sim::start(&egress("udp", port), "[]");
    sim.send_udp(5000, GATEWAY, port, b"ping");
    sim.until(Duration::from_secs(5), "the echo", |s| {
        s.udp_seen(0, 5000).is_some()
    });
    // The reply comes from the address the guest sent to.
    assert_eq!(
        sim.udp_seen(0, 5000).unwrap(),
        (GATEWAY, port, b"ping".to_vec())
    );

    // A datagram larger than the MTU comes back as fragments that add up.
    let big: Vec<u8> = (0..4000u32).map(|i| (i * 7) as u8).collect();
    let mark = sim.seen.len();
    sim.send_udp(5001, GATEWAY, port, &big);
    let mut rebuilt = Vec::new();
    sim.until(Duration::from_secs(5), "the fragments", |s| {
        rebuilt.clear();
        let mut complete = false;
        for frame in &s.seen[mark..] {
            if packet::classify(frame) != Guest::Fragment {
                continue;
            }
            let ip = &frame[14..];
            let word = u16::from_be_bytes([ip[6], ip[7]]);
            assert!(frame.len() <= 1514);
            assert_eq!(usize::from(word & 0x1fff) * 8, rebuilt.len());
            rebuilt.extend_from_slice(&ip[20..]);
            complete = word & 0x2000 == 0;
        }
        complete
    });
    assert_eq!(&rebuilt[8..], &big[..]);

    // Not in the policy: nothing reaches the host.
    sim.send_udp(5002, GATEWAY, silent_port, b"blocked");
    sim.send_udp(5002, Ipv4Addr::new(8, 8, 8, 8), 53, b"blocked");
    sim.send_udp(5002, DNS, 53, b"no resolver configured");
    sim.settle(Duration::from_millis(100));
    assert!(silent.recv_from(&mut [0u8; 64]).is_err());

    let stats = sim.finish();
    assert_eq!(stats.udp_datagrams_to_host, 2);
    assert_eq!(stats.udp_datagrams_to_guest, 2);
    assert_eq!(stats.drop_policy_udp, 2);
}

#[test]
fn dns_goes_to_the_configured_resolver_under_both_addresses() {
    let resolver = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = resolver.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let mut buffer = vec![0u8; 1500];
        while let Ok((n, from)) = resolver.recv_from(&mut buffer) {
            let q = packet::parse_dns_query(&buffer[..n]).unwrap();
            let answer = packet::dns_answer(&q, &[Ipv4Addr::new(192, 0, 2, 7)], 0);
            let _ = resolver.send_to(&answer, from);
        }
    });
    let policy = format!(r#"{{"dns":{{"address":"127.0.0.1","port":{port}}}}}"#);
    let mut sim = Sim::start(&policy, "[]");
    let mut query = vec![0xab, 0xcd, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    query.extend_from_slice(b"\x07example\x03com\x00\x00\x01\x00\x01");
    for (guest_port, asked) in [(6000, DNS), (6001, ALIAS)] {
        sim.send_udp(guest_port, asked, 53, &query);
        sim.until(Duration::from_secs(5), "the answer", |s| {
            s.udp_seen(0, guest_port).is_some()
        });
        let (from, from_port, answer) = sim.udp_seen(0, guest_port).unwrap();
        // The answer comes from the address that was asked.
        assert_eq!((from, from_port), (asked, 53));
        assert_eq!(&answer[..2], &[0xab, 0xcd]);
        assert_eq!(&answer[answer.len() - 4..], &[192, 0, 2, 7]);
    }
    // The resolver addresses serve nothing but DNS.
    sim.send_udp(6002, DNS, 5353, &query);
    sim.settle(Duration::from_millis(50));
    assert!(sim.udp_seen(0, 6002).is_none());
    let stats = sim.finish();
    assert_eq!(stats.dns_queries, 2);
}

#[test]
fn tcp_forwards_reach_a_listener_in_the_guest() {
    let host_port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let policy = format!(
        r#"{{"listeners":[{{"protocol":"tcp","address":"127.0.0.1","port":{host_port}}}]}}"#
    );
    let forwards = format!(
        r#"[{{"protocol":"tcp","host_addr":"127.0.0.1","host_port":{host_port},
             "guest_addr":"10.0.2.15","guest_port":80}}]"#
    );
    let mut sim = Sim::start(&policy, &forwards);
    let mut server = Sim::socket();
    server.listen(80).unwrap();
    let h = sim.sockets.add(server);

    let client = std::thread::spawn(move || {
        // The network binds its listeners as it starts.
        let mut stream = loop {
            match TcpStream::connect(("127.0.0.1", host_port)) {
                Ok(stream) => break stream,
                Err(_) => std::thread::sleep(Duration::from_millis(5)),
            }
        };
        stream.write_all(b"from the host").unwrap();
        stream.shutdown(Shutdown::Write).unwrap();
        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).unwrap();
        reply
    });
    sim.until(Duration::from_secs(10), "the forwarded connection", |s| {
        s.tcp(h).state() == tcp::State::Established || s.tcp(h).may_recv()
    });
    // A connection from the host's loopback appears to come from the router.
    let remote = sim.tcp(h).remote_endpoint().unwrap();
    assert_eq!(remote.addr, IpAddress::Ipv4(Ipv4Address::new(10, 0, 2, 2)));
    assert_eq!(sim.read_to_end(h), b"from the host");
    sim.send_all(h, b"from the guest");
    sim.tcp(h).close();
    sim.until(Duration::from_secs(10), "the client to finish", |_| {
        client.is_finished()
    });
    assert_eq!(client.join().unwrap(), b"from the guest");
    let stats = sim.finish();
    assert_eq!(stats.tcp_flows_inbound, 1);
}

/// What the network sent to the guest, without the guest's stack seeing
/// it: a guest whose card is not up yet.
fn unheard(sim: &mut Sim, limit: Duration, what: &str, done: impl Fn(&[u8]) -> bool) {
    let deadline = Instant::now() + limit;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        assert!(!left.is_zero(), "timed out waiting for {what}");
        if let Ok(frame) = sim.incoming.recv_timeout(left) {
            let found = done(&frame);
            sim.seen.push(frame);
            if found {
                return;
            }
        }
    }
}

#[test]
fn a_gratuitous_arp_of_the_guest_is_heard_at_once() {
    let host_port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let policy = format!(
        r#"{{"listeners":[{{"protocol":"tcp","address":"127.0.0.1","port":{host_port}}}]}}"#
    );
    let forwards = format!(
        r#"[{{"protocol":"tcp","host_addr":"127.0.0.1","host_port":{host_port},
             "guest_addr":"10.0.2.15","guest_port":80}}]"#
    );
    let mut sim = Sim::start(&policy, &forwards);
    let _client = std::thread::spawn(move || {
        loop {
            if let Ok(stream) = TcpStream::connect(("127.0.0.1", host_port)) {
                std::thread::sleep(Duration::from_secs(5));
                drop(stream);
                return;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    });
    // The network asks for the guest, which does not answer yet.
    let asks_for_the_guest = |f: &[u8]| {
        f.len() >= 42 && f[12..14] == [8, 6] && f[20..22] == [0, 1] && f[38..42] == GUEST.octets()
    };
    unheard(
        &mut sim,
        Duration::from_secs(10),
        "an ARP request for the guest",
        asks_for_the_guest,
    );
    // Its card comes up and it announces itself; the connection follows
    // without waiting for the network to ask again (a second later).
    let mut announce = arp_request(GUEST);
    announce[..6].copy_from_slice(&[0xff; 6]);
    let announced = Instant::now();
    sim.send_raw(&announce);
    let syn_to_the_guest = |f: &[u8]| {
        f.len() >= 54
            && f[12..14] == [8, 0]
            && f[23] == 6
            && f[30..34] == GUEST.octets()
            && f[36..38] == 80u16.to_be_bytes()
            && f[47] & 0x02 != 0
    };
    unheard(
        &mut sim,
        Duration::from_secs(5),
        "the SYN to the guest",
        syn_to_the_guest,
    );
    assert!(
        announced.elapsed() < Duration::from_millis(500),
        "the SYN came {:?} after the announcement",
        announced.elapsed()
    );
    // A claim to the guest's address from another card teaches nothing.
    let mut stranger = arp_request(GUEST);
    stranger[6..12].copy_from_slice(&[2, 0, 0, 0, 0, 9]);
    stranger[22..28].copy_from_slice(&[2, 0, 0, 0, 0, 9]);
    sim.send_raw(&stranger);
    sim.finish();
}

#[test]
fn udp_forwards_reach_the_guest_and_carry_the_reply_back() {
    let host_port = UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let policy = format!(
        r#"{{"listeners":[{{"protocol":"udp","address":"127.0.0.1","port":{host_port}}}]}}"#
    );
    let forwards = format!(
        r#"[{{"protocol":"udp","host_addr":"127.0.0.1","host_port":{host_port},
             "guest_addr":"10.0.2.15","guest_port":7000}}]"#
    );
    let mut sim = Sim::start(&policy, &forwards);
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    // The network binds its sockets as it starts, so the first knocks may
    // find nobody there.
    sim.until(Duration::from_secs(5), "the forwarded datagram", |s| {
        let _ = client.send_to(b"knock", ("127.0.0.1", host_port));
        s.udp_seen(0, 7000).is_some()
    });
    let (from, from_port, payload) = sim.udp_seen(0, 7000).unwrap();
    assert_eq!((from, payload.as_slice()), (GATEWAY, &b"knock"[..]));
    assert_eq!(from_port, client.local_addr().unwrap().port());
    // The guest answers the sender it saw, which no egress rule covers:
    // a forward's peers may be answered.
    sim.send_udp(7000, from, from_port, b"who is there");
    let mut buffer = [0u8; 64];
    // On Windows a knock that found nobody comes back as a failed receive.
    let (n, sender) = loop {
        match client.recv_from(&mut buffer) {
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => continue,
            other => break other.unwrap(),
        }
    };
    assert_eq!(&buffer[..n], b"who is there");
    assert_eq!(sender, SocketAddr::from(([127, 0, 0, 1], host_port)));
    sim.finish();
}

fn arp_request(target: Ipv4Addr) -> Vec<u8> {
    let mut f = vec![0xff; 6];
    f.extend_from_slice(&GUEST_MAC);
    f.extend_from_slice(&[8, 6, 0, 1, 8, 0, 6, 4, 0, 1]);
    f.extend_from_slice(&GUEST_MAC);
    f.extend_from_slice(&GUEST.octets());
    f.extend_from_slice(&[0; 6]);
    f.extend_from_slice(&target.octets());
    f
}

fn ping(to: Ipv4Addr) -> Vec<u8> {
    let mut icmp = vec![8, 0, 0, 0, 0x12, 0x34, 0, 1];
    icmp.extend_from_slice(b"spark usernet ping");
    let c = packet::checksum(&icmp);
    icmp[2..4].copy_from_slice(&c.to_be_bytes());
    let mut ip = vec![0x45, 0, 0, 0, 0, 1, 0, 0, 64, 1, 0, 0];
    ip.extend_from_slice(&GUEST.octets());
    ip.extend_from_slice(&to.octets());
    let total = (ip.len() + icmp.len()) as u16;
    ip[2..4].copy_from_slice(&total.to_be_bytes());
    let c = packet::checksum(&ip);
    ip[10..12].copy_from_slice(&c.to_be_bytes());
    let mut f = GATEWAY_MAC.to_vec();
    f.extend_from_slice(&GUEST_MAC);
    f.extend_from_slice(&[8, 0]);
    f.extend_from_slice(&ip);
    f.extend_from_slice(&icmp);
    f
}

#[test]
fn the_router_answers_arp_and_ping_for_itself_only() {
    let mut sim = Sim::start("{}", "[]");
    let arp_replies = |s: &Sim| {
        s.seen
            .iter()
            .filter(|f| f.len() >= 42 && f[12..14] == [8, 6] && f[20..22] == [0, 2])
            .map(|f| Ipv4Addr::new(f[28], f[29], f[30], f[31]))
            .collect::<Vec<_>>()
    };
    let echo_replies = |s: &Sim| {
        s.seen
            .iter()
            .filter(|f| f.len() > 34 && f[12..14] == [8, 0] && f[23] == 1 && f[34] == 0)
            .map(|f| Ipv4Addr::new(f[26], f[27], f[28], f[29]))
            .collect::<Vec<_>>()
    };
    // The guest's own address (a duplicate-address probe) and a neighbour
    // that does not exist are not answered; the router and resolver are.
    for target in [GUEST, Ipv4Addr::new(10, 0, 2, 99), GATEWAY, DNS] {
        sim.send_raw(&arp_request(target));
    }
    sim.until(Duration::from_secs(5), "two ARP replies", |s| {
        arp_replies(s).len() == 2
    });
    for target in [Ipv4Addr::new(8, 8, 8, 8), GATEWAY] {
        sim.send_raw(&ping(target));
    }
    sim.until(Duration::from_secs(5), "the echo reply", |s| {
        !echo_replies(s).is_empty()
    });
    sim.settle(Duration::from_millis(50));
    let mut answered = arp_replies(&sim);
    answered.sort();
    assert_eq!(answered, vec![GATEWAY, DNS]);
    assert_eq!(echo_replies(&sim), vec![GATEWAY]);
    sim.finish();
}

#[test]
fn garbage_and_floods_do_no_harm() {
    let (port, _) = tcp_server(b"still here:");
    let mut sim = Sim::start(&egress("tcp", port), "[]");
    let mut state = 0x2545_f491_4f6c_dd1du64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    // Random frames, many of them shaped like IPv4 or ARP from the guest.
    for _ in 0..30_000 {
        let len = 14 + (next() % 200) as usize;
        let mut frame: Vec<u8> = (0..len).map(|_| next() as u8).collect();
        match next() % 4 {
            0 => {}
            1 => frame[12..14].copy_from_slice(&[8, 6]),
            _ if len >= 34 => {
                frame[12..14].copy_from_slice(&[8, 0]);
                frame[14] = 0x45;
                let total = ((len - 14) as u16).to_be_bytes();
                frame[16..18].copy_from_slice(&total);
                frame[20] &= 0x40;
                frame[21] = 0;
                frame[23] = [1, 6, 17, 47][(next() % 4) as usize];
                frame[26..30].copy_from_slice(&GUEST.octets());
                if next() % 2 == 0 {
                    frame[30..34].copy_from_slice(&GATEWAY.octets());
                }
            }
            _ => {}
        }
        sim.send_raw(&frame);
        if next() % 64 == 0 {
            sim.poll(Duration::ZERO);
        }
    }
    // A flood of connection attempts from distinct ports: far more than
    // the flow table holds.
    let (probe, up) = sim.connect_wait(GATEWAY, port);
    assert!(up);
    let syn_of = |src_port: u16| {
        let mut tcp = vec![0u8; 20];
        tcp[..2].copy_from_slice(&src_port.to_be_bytes());
        tcp[2..4].copy_from_slice(&port.to_be_bytes());
        tcp[4..8].copy_from_slice(&u32::from(src_port).to_be_bytes());
        tcp[12] = 0x50;
        tcp[13] = 0x02;
        tcp[14..16].copy_from_slice(&[0xff, 0xff]);
        let mut pseudo = GUEST.octets().to_vec();
        pseudo.extend_from_slice(&GATEWAY.octets());
        pseudo.extend_from_slice(&[0, 6, 0, 20]);
        pseudo.extend_from_slice(&tcp);
        let c = packet::checksum(&pseudo);
        tcp[16..18].copy_from_slice(&c.to_be_bytes());
        let mut ip = vec![0x45, 0, 0, 40, 0, 1, 0x40, 0, 64, 6, 0, 0];
        ip.extend_from_slice(&GUEST.octets());
        ip.extend_from_slice(&GATEWAY.octets());
        let c = packet::checksum(&ip);
        ip[10..12].copy_from_slice(&c.to_be_bytes());
        let mut f = GATEWAY_MAC.to_vec();
        f.extend_from_slice(&GUEST_MAC);
        f.extend_from_slice(&[8, 0]);
        f.extend_from_slice(&ip);
        f.extend_from_slice(&tcp);
        f
    };
    for src_port in 1000..4000u16 {
        sim.send_raw(&syn_of(src_port));
        if src_port % 64 == 0 {
            sim.poll(Duration::ZERO);
        }
    }
    sim.settle(Duration::from_millis(300));
    // The connection made before the flood still works.
    sim.send_all(probe, b"alive");
    sim.tcp(probe).close();
    assert_eq!(sim.read_to_end(probe), b"still here:alive");
    let stats = sim.finish();
    assert!(stats.drop_flow_limit > 0, "{stats:?}");
    assert!(stats.tcp_flows_active <= 512, "{stats:?}");
    assert!(stats.drop_unsupported + stats.drop_spoofed_source + stats.drop_fragment > 0);
}

#[test]
fn a_bad_length_ends_the_process_with_an_error() {
    let config = Config::parse(
        r#"{"mac":"02:00:00:00:00:01","guest_ip":"10.0.2.15","prefix":24,
            "gateway":"10.0.2.2","dns_ip":"10.0.2.3"}"#,
    )
    .unwrap();
    let mut input = Vec::new();
    push_frame(&mut input, &[0u8; 60]);
    input.extend_from_slice(&70000u32.to_be_bytes());
    input.extend_from_slice(&[0; 128]);
    let result = spark_usernet::run(config, std::io::Cursor::new(input), std::io::sink(), None);
    assert!(result.unwrap_err().contains("frame length 70000"));
}

/// The `spark-usernet` binary: where Cargo built it, or, for a test binary
/// carried to another machine, beside the test.
fn binary() -> std::path::PathBuf {
    let built = std::path::PathBuf::from(env!("CARGO_BIN_EXE_spark-usernet"));
    if built.exists() {
        built
    } else {
        let name = built.file_name().unwrap();
        std::env::current_exe().unwrap().with_file_name(name)
    }
}

#[test]
fn the_binary_speaks_the_protocol_on_its_standard_streams() {
    use std::process::{Command, Stdio};
    let dir = std::env::temp_dir().join(format!("usernet-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let config = dir.join("config.json");
    let stats = dir.join("stats.json");
    std::fs::write(
        &config,
        r#"{"mac":"02:00:00:00:00:01","guest_ip":"10.0.2.15","prefix":24,
            "gateway":"10.0.2.2","dns_ip":"10.0.2.3","policy":{}}"#,
    )
    .unwrap();
    let binary = binary();
    let mut child = Command::new(&binary)
        .args([
            "--config",
            config.to_str().unwrap(),
            "--stats",
            stats.to_str().unwrap(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = child.stdout.take().unwrap();
    // The start report comes first, before any frame.
    assert_eq!(read_start(&mut stdout).unwrap(), Ok(()));
    let mut bytes = Vec::new();
    push_frame(&mut bytes, &arp_request(GATEWAY));
    stdin.write_all(&bytes).unwrap();
    let reply = read_frame(&mut stdout).unwrap().unwrap();
    assert_eq!(reply[12..14], [8, 6]);
    assert_eq!(reply[22..28], GATEWAY_MAC);
    // End of input is the order to exit.
    drop(stdin);
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("usernet: stats {"));
    let written: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&stats).unwrap()).unwrap();
    assert_eq!(written["guest_frames_in"], 1);
    assert_eq!(written["guest_frames_out"], 1);
    let _ = std::fs::remove_dir_all(&dir);

    // A configuration that does not validate is refused before anything
    // runs, and the report says why.
    let output = Command::new(&binary)
        .args(["--config", "/nonexistent/usernet.json"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let report = read_start(&mut &output.stdout[..]).unwrap().unwrap_err();
    assert!(
        report.starts_with("/nonexistent/usernet.json: "),
        "{report}"
    );
}

#[test]
fn a_published_port_already_taken_fails_the_start_and_leaves_nothing_open() {
    use std::process::{Command, Stdio};
    let dir = std::env::temp_dir().join(format!("usernet-taken-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    // A port that was free a moment ago, and one another process holds.
    let free = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let taken = TcpListener::bind("127.0.0.1:0").unwrap();
    let taken_port = taken.local_addr().unwrap().port();
    let config = dir.join("config.json");
    std::fs::write(
        &config,
        format!(
            r#"{{"mac":"02:00:00:00:00:01","guest_ip":"10.0.2.15","prefix":24,
                "gateway":"10.0.2.2","dns_ip":"10.0.2.3",
                "forwards":[
                  {{"protocol":"tcp","host_addr":"127.0.0.1","host_port":{free},
                    "guest_addr":"10.0.2.15","guest_port":80}},
                  {{"protocol":"tcp","host_addr":"127.0.0.1","host_port":{taken_port},
                    "guest_addr":"10.0.2.15","guest_port":81}}],
                "policy":{{"mode":"development"}}}}"#
        ),
    )
    .unwrap();
    let mut child = Command::new(binary())
        .args(["--config", config.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // With its input still open, the helper ends on its own: it does not
    // wait to be told.
    let _stdin = child.stdin.take().unwrap();
    let mut stdout = child.stdout.take().unwrap();
    let report = read_start(&mut stdout).unwrap().unwrap_err();
    assert!(
        report.starts_with(&format!("TCP forward 127.0.0.1:{taken_port}: ")),
        "{report}"
    );
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains(&report));
    // The forward it had opened is closed again.
    TcpListener::bind(("127.0.0.1", free)).expect("the first forward's port is free again");
    drop(taken);
    let _ = std::fs::remove_dir_all(&dir);
}
