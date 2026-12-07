// SPDX-License-Identifier: Apache-2.0
//! The network itself: what the guest sees on its side of the wire, and the
//! host sockets that stand behind it.
//!
//! TCP towards the guest is spoken by smoltcp, one socket per flow, with the
//! interface accepting packets for any address. A guest's SYN is held back
//! until the policy has allowed it and the host connection exists, so the
//! guest sees a refusal as a refusal. UDP needs no stack and is handled
//! here directly. Everything the guest can make this process allocate is
//! capped: flows, buffers, pending connections and queued output.

use crate::config::{Config, Protocol, parse_mac};
use crate::frame::{MAX_FRAME, push_frame};
use crate::hostnet::{LocalNetworks, system_resolver};
use crate::packet::{
    self, DnsQuestion, ETH_HEADER, Guest, TCP_ACK, TCP_FIN, TCP_RST, TCP_SYN, UdpAddrs,
};
use mio::net::{TcpListener, TcpStream, UdpSocket};
use mio::{Events, Interest, Poll, Token, Waker};
use serde::Serialize;
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{self, DeviceCapabilities, Medium};
use smoltcp::socket::tcp;
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{EthernetAddress, HardwareAddress, IpAddress, IpCidr, IpListenEndpoint};
use std::collections::{HashMap, VecDeque};
use std::hash::BuildHasher;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, SocketAddrV4, ToSocketAddrs};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// The MAC address of the virtual router.
pub const GATEWAY_MAC: [u8; 6] = [0x52, 0x55, 0x0a, 0x00, 0x02, 0x02];

/// TCP flows at once, counting those still connecting.
pub const MAX_TCP_FLOWS: usize = 512;
/// Host connections not yet established.
pub const MAX_TCP_CONNECTING: usize = 128;
/// Bytes buffered per TCP flow in each direction.
pub const TCP_BUFFER: usize = 128 * 1024;
/// UDP flows (guest source ports) at once, besides forwards.
pub const MAX_UDP_FLOWS: usize = 256;
/// Remote endpoints remembered per UDP flow.
pub const MAX_UDP_PEERS: usize = 32;
/// Output queued for the guest before more is refused.
pub const MAX_OUTPUT: usize = 4 << 20;
/// Frames from the guest waiting for the stack.
const MAX_INPUT_FRAMES: usize = 4096;
/// Rounds of the stack in one call of [`Engine::process`].
const PROCESS_ROUNDS: usize = 64;
/// Names being resolved through the host's own lookup.
const MAX_LOOKUPS: usize = 64;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const TCP_IDLE: Duration = Duration::from_secs(2 * 60 * 60);
const TCP_CLOSING_IDLE: Duration = Duration::from_secs(4 * 60);
const UDP_IDLE: Duration = Duration::from_secs(60);

const WAKER: Token = Token(0);

/// Counters, as written to the statistics file and to the log at exit.
#[derive(Debug, Default, Clone, Serialize, PartialEq, Eq)]
pub struct Stats {
    pub guest_frames_in: u64,
    pub guest_bytes_in: u64,
    pub guest_frames_out: u64,
    pub guest_bytes_out: u64,
    pub tcp_flows_active: u64,
    pub tcp_flows_opened: u64,
    pub tcp_flows_inbound: u64,
    pub tcp_bytes_to_host: u64,
    pub tcp_bytes_to_guest: u64,
    pub udp_flows_active: u64,
    pub udp_datagrams_to_host: u64,
    pub udp_datagrams_to_guest: u64,
    pub dns_queries: u64,
    pub drop_malformed: u64,
    pub drop_spoofed_source: u64,
    pub drop_unsupported: u64,
    pub drop_fragment: u64,
    pub drop_policy_tcp: u64,
    pub drop_policy_udp: u64,
    pub drop_flow_limit: u64,
    pub drop_input_overflow: u64,
    pub drop_output_overflow: u64,
    pub drop_host_busy: u64,
    pub tcp_connect_failed: u64,
    pub tcp_timeouts: u64,
}

/// smoltcp's view of the wire: frames queued in, framed bytes queued out.
struct Wire {
    rx: VecDeque<Vec<u8>>,
    tx: Vec<u8>,
    mtu: usize,
    frames_out: u64,
    bytes_out: u64,
}

struct WireRx(Vec<u8>);
struct WireTx<'a>(&'a mut Wire);

impl phy::RxToken for WireRx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

impl phy::TxToken for WireTx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let wire = self.0;
        let at = wire.tx.len();
        wire.tx.extend_from_slice(&(len as u32).to_be_bytes());
        wire.tx.resize(at + 4 + len, 0);
        wire.frames_out += 1;
        wire.bytes_out += len as u64;
        f(&mut wire.tx[at + 4..])
    }
}

impl phy::Device for Wire {
    type RxToken<'a> = WireRx;
    type TxToken<'a> = WireTx<'a>;

    fn receive(&mut self, _: SmolInstant) -> Option<(WireRx, WireTx<'_>)> {
        // A reply may be produced for every frame taken, so none is taken
        // while the output is full.
        if self.tx.len() >= MAX_OUTPUT {
            return None;
        }
        let frame = self.rx.pop_front()?;
        Some((WireRx(frame), WireTx(self)))
    }

    fn transmit(&mut self, _: SmolInstant) -> Option<WireTx<'_>> {
        (self.tx.len() < MAX_OUTPUT).then_some(WireTx(self))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = self.mtu + ETH_HEADER;
        caps
    }
}

/// Guest port, then the address and port at the other end as the guest
/// sees them. The guest's own address is always `guest_ip`.
type Tuple = (u16, Ipv4Addr, u16);

struct TcpFlow {
    tuple: Tuple,
    host: TcpStream,
    /// The guest-facing socket, once the host side is connected.
    socket: Option<SocketHandle>,
    /// The guest's SYN, held until the host connection is established.
    syn: Option<Vec<u8>>,
    /// The socket has left the listening state at least once.
    active: bool,
    readable: bool,
    writable: bool,
    host_eof: bool,
    host_shut: bool,
    /// Reset towards the guest; the socket is removed after the next poll.
    aborted: bool,
    since: Instant,
    last: Instant,
}

struct Peer {
    /// Where datagrams really go on the host side.
    host: SocketAddrV4,
    /// The address the guest uses for it.
    visible: SocketAddrV4,
    expires: Instant,
}

struct UdpFlow {
    socket: UdpSocket,
    guest_port: u16,
    /// A declared forward: it receives from anyone and never expires.
    listener: bool,
    peers: Vec<Peer>,
    next_peer: usize,
    readable: bool,
    last: Instant,
}

struct Forward {
    listener: TcpListener,
    guest_port: u16,
    ready: bool,
}

enum Owner {
    Tcp,
    Udp,
    Forward,
}

struct Lookup {
    question: DnsQuestion,
    guest_port: u16,
    /// The resolver address the guest asked.
    asked: Ipv4Addr,
}

/// Resolves names with the host's own lookup, off the network thread.
struct Resolver {
    jobs: SyncSender<Lookup>,
    done: Receiver<(Lookup, Option<Vec<Ipv4Addr>>)>,
}

impl Resolver {
    fn new(waker: Arc<Waker>) -> Self {
        let (jobs, job_rx) = sync_channel::<Lookup>(MAX_LOOKUPS);
        let (done_tx, done) = sync_channel(MAX_LOOKUPS);
        let job_rx = Arc::new(Mutex::new(job_rx));
        for i in 0..4 {
            let (job_rx, done_tx, waker) = (job_rx.clone(), done_tx.clone(), waker.clone());
            let spawned = std::thread::Builder::new()
                .name(format!("lookup{i}"))
                .spawn(move || {
                    loop {
                        let job = match job_rx.lock() {
                            Ok(rx) => rx.recv(),
                            Err(_) => return,
                        };
                        let Ok(job) = job else { return };
                        let found = (job.question.name.as_str(), 0u16)
                            .to_socket_addrs()
                            .ok()
                            .map(|addrs| {
                                addrs
                                    .filter_map(|a| match a {
                                        SocketAddr::V4(v4) => Some(*v4.ip()),
                                        SocketAddr::V6(_) => None,
                                    })
                                    .collect()
                            });
                        if done_tx.send((job, found)).is_err() {
                            return;
                        }
                        let _ = waker.wake();
                    }
                });
            if let Err(e) = spawned {
                eprintln!("usernet: lookup thread: {e}");
            }
        }
        Self { jobs, done }
    }
}

pub struct Engine {
    cfg: Config,
    guest_mac: [u8; 6],
    poll: Poll,
    waker: Arc<Waker>,
    iface: Interface,
    sockets: SocketSet<'static>,
    wire: Wire,
    owners: HashMap<usize, Owner>,
    tcp: HashMap<usize, TcpFlow>,
    tcp_by_tuple: HashMap<Tuple, usize>,
    connecting: usize,
    udp: HashMap<usize, UdpFlow>,
    udp_by_port: HashMap<u16, usize>,
    forwards: HashMap<usize, Forward>,
    next_token: usize,
    local: LocalNetworks,
    /// Where DNS queries of the guest are sent; `None` answers them from
    /// the host's own lookup.
    dns_upstream: Option<SocketAddrV4>,
    resolver: Option<Resolver>,
    start: Instant,
    housekeeping: Instant,
    ip_id: u16,
    scratch: Vec<u8>,
    /// Work is left that no event will announce.
    more: bool,
    pub stats: Stats,
}

fn v4(addr: SocketAddr) -> Option<SocketAddrV4> {
    match addr {
        SocketAddr::V4(a) => Some(a),
        SocketAddr::V6(_) => None,
    }
}

impl Engine {
    pub fn new(cfg: Config) -> Result<Self, String> {
        cfg.validate()?;
        let guest_mac = parse_mac(&cfg.mac)?;
        let poll = Poll::new().map_err(|e| format!("event queue: {e}"))?;
        let waker =
            Arc::new(Waker::new(poll.registry(), WAKER).map_err(|e| format!("waker: {e}"))?);
        let mut wire = Wire {
            rx: VecDeque::new(),
            tx: Vec::new(),
            mtu: usize::from(cfg.mtu),
            frames_out: 0,
            bytes_out: 0,
        };
        let start = Instant::now();
        let mut iface_cfg =
            IfaceConfig::new(HardwareAddress::Ethernet(EthernetAddress(GATEWAY_MAC)));
        // Initial sequence numbers must not be predictable across runs.
        iface_cfg.random_seed =
            std::collections::hash_map::RandomState::new().hash_one(std::process::id());
        let mut iface = Interface::new(iface_cfg, &mut wire, SmolInstant::ZERO);
        let mut failed = false;
        iface.update_ip_addrs(|addrs| {
            for own in [cfg.gateway, cfg.dns_ip] {
                failed |= addrs
                    .push(IpCidr::new(IpAddress::Ipv4(own), cfg.prefix))
                    .is_err();
            }
        });
        // The default route through our own address is what makes the
        // interface take packets addressed to anywhere.
        failed |= iface
            .routes_mut()
            .add_default_ipv4_route(cfg.gateway)
            .is_err();
        if failed {
            return Err("could not configure the virtual interface".into());
        }
        iface.set_any_ip(true);

        let dns_upstream = match &cfg.policy.dns {
            Some(dns) => Some(SocketAddrV4::new(dns.address, dns.port)),
            None => system_resolver().map(|ip| SocketAddrV4::new(ip, 53)),
        };
        let resolver = (cfg.policy.dns_enabled() && dns_upstream.is_none())
            .then(|| Resolver::new(waker.clone()));

        let mut engine = Self {
            guest_mac,
            poll,
            waker,
            iface,
            sockets: SocketSet::new(Vec::new()),
            wire,
            owners: HashMap::new(),
            tcp: HashMap::new(),
            tcp_by_tuple: HashMap::new(),
            connecting: 0,
            udp: HashMap::new(),
            udp_by_port: HashMap::new(),
            forwards: HashMap::new(),
            next_token: 1,
            local: LocalNetworks::default(),
            dns_upstream,
            resolver,
            start,
            housekeeping: start,
            ip_id: 0,
            scratch: vec![0; 65536],
            more: false,
            stats: Stats::default(),
            cfg,
        };
        engine.open_forwards()?;
        Ok(engine)
    }

    /// Wakes [`Engine::wait`] from another thread.
    pub fn waker(&self) -> Arc<Waker> {
        self.waker.clone()
    }

    fn now(&self) -> SmolInstant {
        SmolInstant::from_micros(self.start.elapsed().as_micros() as i64)
    }

    fn token(&mut self, owner: Owner) -> usize {
        let token = self.next_token;
        self.next_token += 1;
        self.owners.insert(token, owner);
        token
    }

    fn open_forwards(&mut self) -> Result<(), String> {
        for f in self.cfg.forwards.clone() {
            let at = SocketAddr::V4(SocketAddrV4::new(f.host_addr, f.host_port));
            match f.protocol {
                Protocol::Tcp => {
                    let mut listener =
                        TcpListener::bind(at).map_err(|e| format!("TCP forward {at}: {e}"))?;
                    let token = self.token(Owner::Forward);
                    self.poll
                        .registry()
                        .register(&mut listener, Token(token), Interest::READABLE)
                        .map_err(|e| format!("TCP forward {at}: {e}"))?;
                    self.forwards.insert(
                        token,
                        Forward {
                            listener,
                            guest_port: f.guest_port,
                            ready: true,
                        },
                    );
                }
                Protocol::Udp => {
                    if self.udp_by_port.contains_key(&f.guest_port) {
                        return Err(format!(
                            "two UDP forwards share guest port {}",
                            f.guest_port
                        ));
                    }
                    let mut socket =
                        UdpSocket::bind(at).map_err(|e| format!("UDP forward {at}: {e}"))?;
                    let token = self.token(Owner::Udp);
                    self.poll
                        .registry()
                        .register(&mut socket, Token(token), Interest::READABLE)
                        .map_err(|e| format!("UDP forward {at}: {e}"))?;
                    self.udp_by_port.insert(f.guest_port, token);
                    self.udp.insert(
                        token,
                        UdpFlow {
                            socket,
                            guest_port: f.guest_port,
                            listener: true,
                            peers: Vec::new(),
                            next_peer: 0,
                            readable: true,
                            last: Instant::now(),
                        },
                    );
                }
            }
        }
        Ok(())
    }

    fn is_dns_address(&self, addr: Ipv4Addr) -> bool {
        addr == self.cfg.dns_ip || self.cfg.dns_aliases.contains(&addr)
    }

    /// Where on the host a destination of the guest really is. `None` is a
    /// destination that leads nowhere.
    fn translate(&self, dst: Ipv4Addr, port: u16) -> Option<SocketAddrV4> {
        if self.is_dns_address(dst) {
            // The resolver addresses serve DNS and nothing else.
            return (port == 53 && self.cfg.policy.dns_enabled())
                .then_some(self.dns_upstream)
                .flatten();
        }
        if dst == self.cfg.gateway {
            return Some(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));
        }
        let first = dst.octets()[0];
        if first == 0 || first >= 224 || self.cfg.in_subnet(dst) {
            return None;
        }
        Some(SocketAddrV4::new(dst, port))
    }

    fn permits(&mut self, protocol: Protocol, to: SocketAddrV4) -> bool {
        let local = &mut self.local;
        self.cfg
            .policy
            .permits_egress(protocol, to, &mut |a| local.contains(a))
    }

    /// The address a host peer of a forward appears as inside the guest.
    fn visible_peer(&self, peer: SocketAddrV4) -> SocketAddrV4 {
        let ip = *peer.ip();
        if ip.is_loopback() || self.cfg.in_subnet(ip) || self.is_dns_address(ip) {
            SocketAddrV4::new(self.cfg.gateway, peer.port())
        } else {
            peer
        }
    }

    /// Takes one Ethernet frame from the guest.
    pub fn guest_frame(&mut self, frame: Vec<u8>) {
        self.stats.guest_frames_in += 1;
        self.stats.guest_bytes_in += frame.len() as u64;
        if frame.len() > MAX_FRAME {
            self.stats.drop_malformed += 1;
            return;
        }
        match packet::classify(&frame) {
            // Only our own addresses are claimed: answering for any other
            // would, among other things, contest the guest's own address
            // when it probes for duplicates.
            Guest::Arp { target } => {
                if target == self.cfg.gateway || target == self.cfg.dns_ip {
                    self.feed_stack(frame);
                } else if let Some(reply) = self.announcement(&frame) {
                    // smoltcp learns neighbours only from ARP aimed at its
                    // own addresses. Without this, a guest that announces
                    // itself when its card comes up is not heard, and a
                    // connection waiting for it (a published port reached
                    // during the boot) waits for the next ARP retry, a
                    // second later.
                    self.feed_stack(reply);
                } else {
                    self.stats.drop_unsupported += 1;
                }
            }
            Guest::Icmp { src, dst } => {
                // The router answers pings; there is no way to send one to
                // the outside without privileges.
                if src == self.cfg.guest_ip && (dst == self.cfg.gateway || dst == self.cfg.dns_ip) {
                    self.feed_stack(frame);
                } else {
                    self.stats.drop_unsupported += 1;
                }
            }
            Guest::Tcp {
                src,
                dst,
                src_port,
                dst_port,
                flags,
            } => {
                if src != self.cfg.guest_ip {
                    self.stats.drop_spoofed_source += 1;
                    return;
                }
                let tuple = (src_port, dst, dst_port);
                if let Some(token) = self.tcp_by_tuple.get(&tuple) {
                    // While the host connection is pending, the guest's
                    // retransmitted SYNs are simply not answered yet.
                    if self.tcp.get(token).is_some_and(|f| f.socket.is_some()) {
                        self.feed_stack(frame);
                    }
                } else if flags & (TCP_SYN | TCP_ACK | TCP_RST | TCP_FIN) == TCP_SYN {
                    self.open_outbound(tuple, frame);
                } else {
                    // Not part of any flow: the stack answers with a reset.
                    self.feed_stack(frame);
                }
            }
            Guest::Udp {
                src,
                dst,
                src_port,
                dst_port,
                payload,
            } => {
                if src != self.cfg.guest_ip {
                    self.stats.drop_spoofed_source += 1;
                    return;
                }
                let payload = payload.to_vec();
                self.udp_from_guest(src_port, SocketAddrV4::new(dst, dst_port), &payload);
            }
            Guest::Fragment => self.stats.drop_fragment += 1,
            Guest::Other => self.stats.drop_unsupported += 1,
        }
    }

    /// A gratuitous ARP of the guest (a request or a reply for its own
    /// address, from its own hardware address) turned into what teaches
    /// smoltcp the same thing: a reply aimed at the router, which smoltcp
    /// learns from and does not answer. Anything else, and
    /// in particular a claim to the guest's address from another hardware
    /// address, is `None`.
    fn announcement(&self, frame: &[u8]) -> Option<Vec<u8>> {
        let arp = frame.get(ETH_HEADER..ETH_HEADER + 28)?;
        let sender_mac = &arp[8..14];
        let sender_ip = Ipv4Addr::new(arp[14], arp[15], arp[16], arp[17]);
        let target_ip = Ipv4Addr::new(arp[24], arp[25], arp[26], arp[27]);
        let operation = u16::from_be_bytes([arp[6], arp[7]]);
        if !(operation == 1 || operation == 2)
            || frame[6..12] != self.guest_mac
            || sender_mac != self.guest_mac
            || sender_ip != self.cfg.guest_ip
            || target_ip != self.cfg.guest_ip
        {
            return None;
        }
        let mut reply = vec![0xff; 6];
        reply.extend_from_slice(&self.guest_mac);
        reply.extend_from_slice(&[8, 6, 0, 1, 8, 0, 6, 4, 0, 2]);
        reply.extend_from_slice(&self.guest_mac);
        reply.extend_from_slice(&self.cfg.guest_ip.octets());
        reply.extend_from_slice(&[0xff; 6]);
        reply.extend_from_slice(&self.cfg.gateway.octets());
        Some(reply)
    }

    fn feed_stack(&mut self, frame: Vec<u8>) {
        if self.wire.rx.len() >= MAX_INPUT_FRAMES {
            self.stats.drop_input_overflow += 1;
        } else {
            self.wire.rx.push_back(frame);
        }
    }

    /// A SYN of the guest for a destination it has no flow with.
    fn open_outbound(&mut self, tuple: Tuple, syn: Vec<u8>) {
        let (_, dst, dst_port) = tuple;
        let Some(host) = self.translate(dst, dst_port) else {
            // With no socket listening, the stack refuses the connection.
            return self.feed_stack(syn);
        };
        // The policy speaks before any host socket exists.
        if !self.permits(Protocol::Tcp, host) {
            self.stats.drop_policy_tcp += 1;
            return self.feed_stack(syn);
        }
        if self.tcp.len() >= MAX_TCP_FLOWS || self.connecting >= MAX_TCP_CONNECTING {
            self.stats.drop_flow_limit += 1;
            return self.feed_stack(syn);
        }
        let mut stream = match TcpStream::connect(SocketAddr::V4(host)) {
            Ok(stream) => stream,
            Err(_) => {
                self.stats.tcp_connect_failed += 1;
                return self.feed_stack(syn);
            }
        };
        let token = self.token(Owner::Tcp);
        if self
            .poll
            .registry()
            .register(
                &mut stream,
                Token(token),
                Interest::READABLE | Interest::WRITABLE,
            )
            .is_err()
        {
            self.owners.remove(&token);
            self.stats.tcp_connect_failed += 1;
            return self.feed_stack(syn);
        }
        let now = Instant::now();
        self.connecting += 1;
        self.tcp_by_tuple.insert(tuple, token);
        self.tcp.insert(
            token,
            TcpFlow {
                tuple,
                host: stream,
                socket: None,
                syn: Some(syn),
                active: false,
                readable: false,
                writable: false,
                host_eof: false,
                host_shut: false,
                aborted: false,
                since: now,
                last: now,
            },
        );
    }

    fn new_socket() -> tcp::Socket<'static> {
        let mut socket = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; TCP_BUFFER]),
            tcp::SocketBuffer::new(vec![0u8; TCP_BUFFER]),
        );
        // The host socket on the other side already batches as it sees fit.
        socket.set_nagle_enabled(false);
        socket
    }

    /// Progress of a host connection that was not yet established.
    fn connect_progress(&mut self, token: usize) {
        let Some(flow) = self.tcp.get_mut(&token) else {
            return;
        };
        if flow.socket.is_some() || flow.syn.is_none() {
            return;
        }
        let failed = match flow.host.take_error() {
            Ok(None) => match flow.host.peer_addr() {
                Ok(_) => false,
                Err(e)
                    if e.kind() == io::ErrorKind::NotConnected
                        || e.raw_os_error() == Some(libc_einprogress()) =>
                {
                    return;
                }
                Err(_) => true,
            },
            _ => true,
        };
        let (_, dst, dst_port) = flow.tuple;
        let syn = flow.syn.take();
        self.connecting -= 1;
        if failed {
            self.stats.tcp_connect_failed += 1;
            self.remove_tcp(token);
        } else {
            let _ = flow.host.set_nodelay(true);
            let mut socket = Self::new_socket();
            let at = IpListenEndpoint {
                addr: Some(IpAddress::Ipv4(dst)),
                port: dst_port,
            };
            if socket.listen(at).is_err() {
                self.remove_tcp(token);
            } else {
                flow.socket = Some(self.sockets.add(socket));
                flow.readable = true;
                flow.writable = true;
                flow.last = Instant::now();
                self.stats.tcp_flows_opened += 1;
            }
        }
        // Now the SYN is answered: by the new socket, or with a reset.
        if let Some(syn) = syn {
            self.feed_stack(syn);
        }
    }

    fn remove_tcp(&mut self, token: usize) {
        if let Some(mut flow) = self.tcp.remove(&token) {
            let _ = self.poll.registry().deregister(&mut flow.host);
            if flow.socket.is_none() && flow.syn.is_some() {
                self.connecting -= 1;
            }
            if let Some(handle) = flow.socket {
                self.sockets.remove(handle);
            }
            if self.tcp_by_tuple.get(&flow.tuple) == Some(&token) {
                self.tcp_by_tuple.remove(&flow.tuple);
            }
            self.owners.remove(&token);
        }
    }

    /// Connections waiting on a forward's listener.
    fn accept(&mut self, token: usize) {
        loop {
            let Some(forward) = self.forwards.get_mut(&token) else {
                return;
            };
            let guest_port = forward.guest_port;
            let (mut stream, peer) = match forward.listener.accept() {
                Ok(accepted) => accepted,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    forward.ready = false;
                    return;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                // Out of descriptors or the like: try again on a later turn
                // instead of spinning on the error.
                Err(_) => return,
            };
            let Some(peer) = v4(peer) else { continue };
            let visible = self.visible_peer(peer);
            let tuple = (guest_port, *visible.ip(), visible.port());
            if self.tcp.len() >= MAX_TCP_FLOWS || self.tcp_by_tuple.contains_key(&tuple) {
                self.stats.drop_flow_limit += 1;
                continue;
            }
            let mut socket = Self::new_socket();
            let guest = (IpAddress::Ipv4(self.cfg.guest_ip), guest_port);
            let local = (IpAddress::Ipv4(*visible.ip()), visible.port());
            if socket.connect(self.iface.context(), guest, local).is_err() {
                continue;
            }
            let id = self.token(Owner::Tcp);
            if self
                .poll
                .registry()
                .register(
                    &mut stream,
                    Token(id),
                    Interest::READABLE | Interest::WRITABLE,
                )
                .is_err()
            {
                self.owners.remove(&id);
                continue;
            }
            let _ = stream.set_nodelay(true);
            let now = Instant::now();
            self.tcp_by_tuple.insert(tuple, id);
            self.tcp.insert(
                id,
                TcpFlow {
                    tuple,
                    host: stream,
                    socket: Some(self.sockets.add(socket)),
                    syn: None,
                    active: true,
                    readable: true,
                    writable: true,
                    host_eof: false,
                    host_shut: false,
                    aborted: false,
                    since: now,
                    last: now,
                },
            );
            self.stats.tcp_flows_opened += 1;
            self.stats.tcp_flows_inbound += 1;
        }
    }

    /// Moves bytes between each flow's host socket and its guest socket.
    /// Returns whether anything moved.
    fn pump_tcp(&mut self) -> bool {
        use tcp::State;
        let mut moved = false;
        let mut finished = Vec::new();
        let now = Instant::now();
        for (&token, flow) in &mut self.tcp {
            let Some(handle) = flow.socket else { continue };
            if flow.aborted {
                // The reset left with the poll that followed the abort.
                finished.push(token);
                continue;
            }
            let socket = self.sockets.get_mut::<tcp::Socket>(handle);
            let state = socket.state();
            if state != State::Listen {
                flow.active = true;
            }
            // Closed by both sides, or reset by the guest. When the host
            // closed first, the guest's last bytes may still be queued here
            // after its FIN: they are passed on before the flow goes.
            let drained = socket.recv_queue() == 0 || state != State::TimeWait;
            if flow.active
                && drained
                && matches!(state, State::Closed | State::Listen | State::TimeWait)
            {
                if !flow.host_shut {
                    let _ = flow.host.shutdown(Shutdown::Write);
                }
                finished.push(token);
                continue;
            }
            let mut broken = false;

            // Host to guest.
            while flow.readable && !flow.host_eof && socket.may_send() && socket.can_send() {
                let host = &mut flow.host;
                let read = socket.send(|buffer| match host.read(buffer) {
                    Ok(n) => (n, Ok(n)),
                    Err(e) => (0, Err(e)),
                });
                match read {
                    Ok(Ok(0)) => {
                        flow.host_eof = true;
                        // The FIN follows whatever is still queued.
                        socket.close();
                        moved = true;
                    }
                    Ok(Ok(n)) => {
                        self.stats.tcp_bytes_to_guest += n as u64;
                        flow.last = now;
                        moved = true;
                    }
                    Ok(Err(e)) if e.kind() == io::ErrorKind::WouldBlock => flow.readable = false,
                    Ok(Err(e)) if e.kind() == io::ErrorKind::Interrupted => {}
                    _ => {
                        broken = true;
                        break;
                    }
                }
            }

            // Guest to host.
            while !broken && flow.writable && socket.can_recv() {
                let host = &mut flow.host;
                let wrote = socket.recv(|buffer| match host.write(buffer) {
                    Ok(n) => (n, Ok(n)),
                    Err(e) => (0, Err(e)),
                });
                match wrote {
                    Ok(Ok(0)) => {
                        broken = true;
                    }
                    Ok(Ok(n)) => {
                        self.stats.tcp_bytes_to_host += n as u64;
                        flow.last = now;
                        moved = true;
                    }
                    Ok(Err(e)) if e.kind() == io::ErrorKind::WouldBlock => flow.writable = false,
                    Ok(Err(e)) if e.kind() == io::ErrorKind::Interrupted => {}
                    _ => broken = true,
                }
            }

            // The guest finished sending and everything it sent was passed on.
            if !broken
                && !flow.host_shut
                && socket.recv_queue() == 0
                && matches!(
                    socket.state(),
                    State::CloseWait | State::LastAck | State::Closing | State::TimeWait
                )
            {
                flow.host_shut = true;
                let _ = flow.host.shutdown(Shutdown::Write);
                moved = true;
            }

            let limit = if socket.state() == State::Established {
                TCP_IDLE
            } else {
                TCP_CLOSING_IDLE
            };
            if now.duration_since(flow.last) > limit {
                self.stats.tcp_timeouts += 1;
                broken = true;
            }
            if broken {
                // The host side is gone: the guest gets a reset, sent by
                // the next poll, and the host socket closes now.
                socket.abort();
                flow.aborted = true;
                let _ = flow.host.shutdown(Shutdown::Both);
                moved = true;
            }
        }
        for token in finished {
            self.remove_tcp(token);
        }
        moved
    }

    fn udp_emit(&mut self, guest_port: u16, from: SocketAddrV4, payload: &[u8]) {
        if self.wire.tx.len() >= MAX_OUTPUT {
            self.stats.drop_output_overflow += 1;
            return;
        }
        let addrs = UdpAddrs {
            src_mac: GATEWAY_MAC,
            dst_mac: self.guest_mac,
            src: *from.ip(),
            dst: self.cfg.guest_ip,
            src_port: from.port(),
            dst_port: guest_port,
        };
        self.ip_id = self.ip_id.wrapping_add(1);
        let wire = &mut self.wire;
        packet::udp_frames(&addrs, payload, wire.mtu, self.ip_id, |frame| {
            push_frame(&mut wire.tx, frame);
            wire.frames_out += 1;
            wire.bytes_out += frame.len() as u64;
        });
        self.stats.udp_datagrams_to_guest += 1;
    }

    fn udp_from_guest(&mut self, guest_port: u16, to: SocketAddrV4, payload: &[u8]) {
        let dns = to.port() == 53 && self.is_dns_address(*to.ip());
        if dns {
            self.stats.dns_queries += 1;
            if self.cfg.policy.dns_enabled() && self.dns_upstream.is_none() {
                return self.lookup(guest_port, *to.ip(), payload);
            }
        }
        let now = Instant::now();
        let existing = self.udp_by_port.get(&guest_port).copied();
        // A reply to a peer that reached the guest through a forward goes
        // back to where it really came from.
        let known = existing
            .and_then(|t| self.udp.get(&t))
            .and_then(|f| f.peers.iter().find(|p| p.visible == to && p.expires > now))
            .map(|p| p.host);
        let host = match known {
            Some(host) => host,
            None => {
                let Some(host) = self.translate(*to.ip(), to.port()) else {
                    self.stats.drop_unsupported += 1;
                    return;
                };
                if !self.permits(Protocol::Udp, host) {
                    self.stats.drop_policy_udp += 1;
                    return;
                }
                host
            }
        };
        let token = match existing {
            Some(token) => token,
            None => match self.open_udp(guest_port) {
                Some(token) => token,
                None => return,
            },
        };
        let Some(flow) = self.udp.get_mut(&token) else {
            return;
        };
        flow.last = now;
        remember(flow, host, to, now);
        match flow.socket.send_to(payload, SocketAddr::V4(host)) {
            Ok(_) => self.stats.udp_datagrams_to_host += 1,
            // UDP may lose datagrams; the host's buffer being full is one way.
            Err(_) => self.stats.drop_host_busy += 1,
        }
    }

    fn open_udp(&mut self, guest_port: u16) -> Option<usize> {
        let flows = self.udp.values().filter(|f| !f.listener).count();
        if flows >= MAX_UDP_FLOWS {
            // Make room by retiring the flow that has been quiet longest,
            // unless every one of them is in active use.
            let oldest = self
                .udp
                .iter()
                .filter(|(_, f)| !f.listener)
                .min_by_key(|(_, f)| f.last)
                .map(|(&t, f)| (t, f.last));
            match oldest {
                Some((token, last)) if last.elapsed() > Duration::from_secs(5) => {
                    self.remove_udp(token);
                }
                _ => {
                    self.stats.drop_flow_limit += 1;
                    return None;
                }
            }
        }
        let any = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0));
        let mut socket = UdpSocket::bind(any).ok()?;
        let token = self.token(Owner::Udp);
        if self
            .poll
            .registry()
            .register(&mut socket, Token(token), Interest::READABLE)
            .is_err()
        {
            self.owners.remove(&token);
            return None;
        }
        self.udp_by_port.insert(guest_port, token);
        self.udp.insert(
            token,
            UdpFlow {
                socket,
                guest_port,
                listener: false,
                peers: Vec::new(),
                next_peer: 0,
                readable: false,
                last: Instant::now(),
            },
        );
        Some(token)
    }

    fn remove_udp(&mut self, token: usize) {
        if let Some(mut flow) = self.udp.remove(&token) {
            let _ = self.poll.registry().deregister(&mut flow.socket);
            if self.udp_by_port.get(&flow.guest_port) == Some(&token) {
                self.udp_by_port.remove(&flow.guest_port);
            }
            self.owners.remove(&token);
        }
    }

    /// Datagrams waiting on host sockets. Returns whether any arrived.
    fn pump_udp(&mut self) -> bool {
        let mut moved = false;
        let tokens: Vec<usize> = self
            .udp
            .iter()
            .filter(|(_, f)| f.readable)
            .map(|(&t, _)| t)
            .collect();
        let mut buffer = std::mem::take(&mut self.scratch);
        for token in tokens {
            // A bounded number per turn, so one busy flow cannot starve
            // the rest; what is left is taken up on the next turn.
            for _ in 0..64 {
                let Some(flow) = self.udp.get_mut(&token) else {
                    break;
                };
                let (len, from) = match flow.socket.recv_from(&mut buffer) {
                    Ok(received) => received,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    // Windows reports the ICMP "port unreachable" a previous
                    // send provoked as a failed receive. It says nothing
                    // about the datagrams queued behind it: keep reading.
                    Err(e) if e.kind() == io::ErrorKind::ConnectionReset => continue,
                    // Other errors a previous send can leave behind:
                    // nothing to read for now.
                    Err(e) => {
                        if e.kind() == io::ErrorKind::WouldBlock {
                            flow.readable = false;
                        }
                        break;
                    }
                };
                moved = true;
                let Some(from) = v4(from) else { continue };
                let now = Instant::now();
                let known = flow
                    .peers
                    .iter()
                    .find(|p| p.host == from && p.expires > now)
                    .map(|p| p.visible);
                let listener = flow.listener;
                let guest_port = flow.guest_port;
                let visible = match known {
                    Some(visible) => visible,
                    // A forward receives from anyone and remembers the
                    // sender for the reply. An outbound flow only receives
                    // from where the guest has sent to: `public_egress`
                    // must not let any public host reach the guest.
                    None if listener => self.visible_peer(from),
                    None => {
                        self.stats.drop_policy_udp += 1;
                        continue;
                    }
                };
                if let Some(flow) = self.udp.get_mut(&token) {
                    flow.last = now;
                    if listener {
                        remember(flow, from, visible, now);
                    }
                }
                self.udp_emit(guest_port, visible, &buffer[..len]);
            }
            if self.udp.get(&token).is_some_and(|f| f.readable) {
                self.more = true;
            }
        }
        self.scratch = buffer;
        moved
    }

    /// A DNS query answered from the host's own lookup.
    fn lookup(&mut self, guest_port: u16, asked: Ipv4Addr, payload: &[u8]) {
        let (Some(question), Some(resolver)) = (packet::parse_dns_query(payload), &self.resolver)
        else {
            self.stats.drop_unsupported += 1;
            return;
        };
        let job = Lookup {
            question,
            guest_port,
            asked,
        };
        if job.question.qtype != 1 {
            // Only IPv4 exists inside: other record types have no data.
            let answer = packet::dns_answer(&job.question, &[], 0);
            return self.udp_emit(guest_port, SocketAddrV4::new(asked, 53), &answer);
        }
        if let Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) =
            resolver.jobs.try_send(job)
        {
            self.stats.drop_host_busy += 1;
        }
    }

    fn finish_lookups(&mut self) {
        loop {
            let Some(resolver) = &self.resolver else {
                return;
            };
            let Ok((job, found)) = resolver.done.try_recv() else {
                return;
            };
            let answer = match found {
                Some(addresses) => packet::dns_answer(&job.question, &addresses, 0),
                // The host's lookup does not say why it failed.
                None => packet::dns_answer(&job.question, &[], 3),
            };
            self.udp_emit(job.guest_port, SocketAddrV4::new(job.asked, 53), &answer);
        }
    }

    fn housekeep(&mut self) {
        let now = Instant::now();
        if now.duration_since(self.housekeeping) < Duration::from_secs(1) {
            return;
        }
        self.housekeeping = now;
        let stale: Vec<usize> = self
            .tcp
            .iter()
            .filter(|(_, f)| {
                (f.socket.is_none() && now.duration_since(f.since) > CONNECT_TIMEOUT)
                    // A guest that never completes the handshake.
                    || (f.socket.is_some()
                        && !f.active
                        && now.duration_since(f.last) > CONNECT_TIMEOUT)
            })
            .map(|(&t, _)| t)
            .collect();
        for token in stale {
            self.stats.tcp_timeouts += 1;
            let syn = self.tcp.get_mut(&token).and_then(|f| f.syn.take());
            if syn.is_some() {
                self.connecting -= 1;
            }
            self.remove_tcp(token);
            if let Some(syn) = syn {
                self.feed_stack(syn);
            }
        }
        let quiet: Vec<usize> = self
            .udp
            .iter()
            .filter(|(_, f)| !f.listener && now.duration_since(f.last) > UDP_IDLE)
            .map(|(&t, _)| t)
            .collect();
        for token in quiet {
            self.remove_udp(token);
        }
        for flow in self.udp.values_mut() {
            flow.peers.retain(|p| p.expires > now);
        }
    }

    /// Does everything that can be done without waiting.
    pub fn process(&mut self) {
        self.more = false;
        let tokens: Vec<usize> = self
            .forwards
            .iter()
            .filter(|(_, f)| f.ready)
            .map(|(&t, _)| t)
            .collect();
        for token in tokens {
            self.accept(token);
        }
        self.finish_lookups();
        self.pump_udp();
        // Each round lets data that the previous one freed room for move
        // on. The stack sends one segment for each socket in a round, so a
        // round that sent something is followed by another: stopping there
        // would cost the caller a wait, a wake-up and a write to the guest
        // for every segment. The bound keeps busy flows from holding the
        // loop; what is left goes out on the next call, which the stack's
        // own timer (zero when it has more to send) brings at once.
        for _ in 0..PROCESS_ROUNDS {
            let before = self.wire.rx.len();
            let sent = self.wire.frames_out;
            self.pump_tcp();
            let now = self.now();
            self.iface.poll(now, &mut self.wire, &mut self.sockets);
            let moved = self.pump_tcp();
            if !moved && self.wire.rx.len() == before && self.wire.frames_out == sent {
                break;
            }
            if self.wire.tx.len() >= MAX_OUTPUT {
                break;
            }
        }
        if !self.wire.rx.is_empty() {
            self.more = true;
        }
        self.housekeep();
        self.stats.guest_frames_out = self.wire.frames_out;
        self.stats.guest_bytes_out = self.wire.bytes_out;
        self.stats.tcp_flows_active = self.tcp.len() as u64;
        self.stats.udp_flows_active = self.udp.len() as u64;
    }

    /// The framed bytes to write to the guest, if any.
    pub fn take_output(&mut self) -> Option<Vec<u8>> {
        if self.wire.tx.is_empty() {
            return None;
        }
        // Flows waiting for room in the output can go on once it is taken.
        if self.wire.tx.len() >= MAX_OUTPUT {
            self.more = true;
        }
        Some(std::mem::take(&mut self.wire.tx))
    }

    /// Waits for something to do: a host socket, a timer of the stack, or
    /// a wake-up. `busy` skips the wait when the caller already has work.
    pub fn wait(&mut self, events: &mut Events, busy: bool) -> io::Result<()> {
        let timeout = if busy || self.more {
            Duration::ZERO
        } else {
            let now = self.now();
            let stack = self
                .iface
                .poll_delay(now, &self.sockets)
                .map(|d| Duration::from_micros(d.total_micros()));
            stack
                .unwrap_or(Duration::from_secs(1))
                .min(Duration::from_secs(1))
        };
        match self.poll.poll(events, Some(timeout)) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::Interrupted => return Ok(()),
            Err(e) => return Err(e),
        }
        for event in events.iter() {
            let token = event.token().0;
            match self.owners.get(&token) {
                Some(Owner::Tcp) => {
                    if let Some(flow) = self.tcp.get_mut(&token) {
                        if flow.socket.is_none() {
                            self.connect_progress(token);
                            continue;
                        }
                        // Errors and hang-ups surface from the read.
                        if event.is_readable() || event.is_read_closed() || event.is_error() {
                            flow.readable = true;
                        }
                        if event.is_writable() {
                            flow.writable = true;
                        }
                    }
                }
                Some(Owner::Udp) => {
                    if let Some(flow) = self.udp.get_mut(&token) {
                        flow.readable = true;
                    }
                }
                Some(Owner::Forward) => {
                    if let Some(forward) = self.forwards.get_mut(&token) {
                        forward.ready = true;
                    }
                }
                None => {}
            }
        }
        Ok(())
    }
}

fn remember(flow: &mut UdpFlow, host: SocketAddrV4, visible: SocketAddrV4, now: Instant) {
    let expires = now + UDP_IDLE;
    if let Some(peer) = flow.peers.iter_mut().find(|p| p.host == host) {
        peer.visible = visible;
        peer.expires = expires;
        return;
    }
    let peer = Peer {
        host,
        visible,
        expires,
    };
    if flow.peers.len() < MAX_UDP_PEERS {
        flow.peers.push(peer);
    } else {
        // The table is a ring: the oldest entry makes room.
        let at = flow.next_peer % MAX_UDP_PEERS;
        flow.peers[at] = peer;
        flow.next_peer = flow.next_peer.wrapping_add(1);
    }
}

/// `EINPROGRESS`, which some systems report from `peer_addr` while a
/// connection is still being made.
fn libc_einprogress() -> i32 {
    if cfg!(target_os = "linux") {
        115
    } else if cfg!(windows) {
        10036
    } else {
        36
    }
}
