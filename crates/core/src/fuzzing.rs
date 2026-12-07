// SPDX-License-Identifier: Apache-2.0
//! Fuzzing harnesses for everything in this crate that reads bytes a guest
//! controls.
//!
//! Each harness is a function from arbitrary bytes to nothing: it must
//! return, and must not panic, whatever it is given. Two things drive them:
//!
//! - `spark/fuzz` (cargo-fuzz, coverage-guided, needs a nightly toolchain);
//! - the tests at the end of this file, which mutate a few valid inputs
//!   with a seeded generator. They run a short pass in every `cargo test`
//!   and a long one with `--features stress`, on any toolchain, and a
//!   failure names the seed and the iteration that reproduce it.
//!
//! The harnesses check what a caller relies on besides "no panic": that a
//! descriptor chain never leaves guest memory or exceeds its byte limit,
//! that a 9P reply fits the size the transport offered, that a control
//! message that decodes also encodes back to itself.

use crate::budget::Budget;
use crate::bus::BusDevice;
use crate::control::{FrameReader, GuestMessage, HostMessage};
use crate::devices::fw_cfg::FwCfg;
use crate::loader::elf;
use crate::mem::GuestMemory;
use crate::p9::memfs::MemFs;
use crate::p9::server::{Limits, Server, reply_reader};
use crate::p9::wire;
use crate::pci::PciDevice;
use crate::virtio::balloon::{Balloon, ReclaimBackend};
use crate::virtio::block::Block;
use crate::virtio::block::testing::MemDisk;
use crate::virtio::console::{Console, PortSink};
use crate::virtio::input::PowerButton;
use crate::virtio::net::Net;
use crate::virtio::p9::P9;
use crate::virtio::pci::testing::Harness;
use crate::virtio::queue::Queue;
use crate::virtio::queue::testing::Driver;
use crate::virtio::rng::{Entropy, Rng};
use crate::virtio::{VIRTIO_F_VERSION_1, VirtioDevice};
use std::sync::{Arc, Mutex};

const BASE: u64 = 0x4000_0000;
const MEMORY: usize = 2 << 20;

/// Reads a fuzz input as a stream of small fields; past the end it yields
/// zeroes, so every input is a complete program.
struct Input<'a> {
    data: &'a [u8],
    at: usize,
}

impl<'a> Input<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, at: 0 }
    }
    fn done(&self) -> bool {
        self.at >= self.data.len()
    }
    fn u8(&mut self) -> u8 {
        let v = self.data.get(self.at).copied().unwrap_or(0);
        self.at += 1;
        v
    }
    fn u16(&mut self) -> u16 {
        u16::from_le_bytes([self.u8(), self.u8()])
    }
    fn u32(&mut self) -> u32 {
        u32::from(self.u16()) | u32::from(self.u16()) << 16
    }
    fn u64(&mut self) -> u64 {
        u64::from(self.u32()) | u64::from(self.u32()) << 32
    }
    fn bytes(&mut self, n: usize) -> &'a [u8] {
        let start = self.at.min(self.data.len());
        let end = (start + n).min(self.data.len());
        self.at += n;
        &self.data[start..end]
    }
    /// An address that is usually inside guest memory and sometimes
    /// anywhere at all.
    fn addr(&mut self) -> u64 {
        let v = self.u64();
        if v >> 60 == 0xf {
            v
        } else {
            BASE + v % MEMORY as u64
        }
    }
}

/// A queue whose rings and descriptors are whatever the input says.
pub fn queue(data: &[u8]) {
    queue_chains(data);
}

/// [`queue`], returning how many chains the queue gave out.
fn queue_chains(data: &[u8]) -> usize {
    let mut input = Input::new(data);
    let mem = GuestMemory::for_test(BASE, 1 << 16);
    let size = 1u16 << (input.u8() % 9);
    let event_idx = input.u8() & 1 != 0;
    let limit = u64::from(input.u32());
    // The three rings anywhere, overlapping or not.
    let ring = |v: u16| BASE + u64::from(v);
    let (desc, avail, used) = (ring(input.u16()), ring(input.u16()), ring(input.u16()));
    // The rest of the input is the memory the rings lie in.
    let rest = input.bytes(1 << 16);
    mem.write(BASE, rest).unwrap();
    let Ok(mut queue) = Queue::new(&mem, size, desc, avail, used, event_idx) else {
        return 0;
    };
    let mut chains = 0;
    queue.set_max_chain_bytes(limit);
    // More pops than the ring holds: a queue must refuse to go around.
    for _ in 0..2 * usize::from(size) + 2 {
        let chain = match queue.pop(&mem) {
            Ok(Some(chain)) => chain,
            Ok(None) | Err(_) => break,
        };
        let mut total = 0u64;
        for segment in chain.readable.iter().chain(&chain.writable) {
            assert!(mem.check(segment.addr, u64::from(segment.len)).is_ok());
            total += u64::from(segment.len);
        }
        assert!(
            total <= limit,
            "a chain of {total} bytes passed a limit of {limit}"
        );
        assert_eq!(chain.readable_len() + chain.writable_len(), total);
        chains += 1;
        if queue.add_used(&mem, chain.head, total as u32).is_err() {
            break;
        }
        let _ = queue.needs_interrupt(&mem);
        let _ = queue.available(&mem);
    }
    let _ = queue.enable_notification(&mem);
    let _ = queue.disable_notification(&mem);
    chains
}

/// The virtio devices [`pci`] drives.
pub const DEVICES: [&str; 7] = ["rng", "console", "input", "net", "block", "9p", "balloon"];

struct Nothing;

impl Entropy for Nothing {
    fn fill(&self, buf: &mut [u8]) -> bool {
        buf.fill(0x5a);
        true
    }
}
impl PortSink for Nothing {
    fn guest_wrote(&self, _data: &[u8]) {}
}
impl ReclaimBackend for Nothing {
    fn discard(&self, mem: &GuestMemory, addr: u64, len: u64) -> std::io::Result<()> {
        // What the device promises its backend.
        assert!(mem.check(addr, len).is_ok());
        Ok(())
    }
}

fn device(kind: &str) -> Arc<dyn VirtioDevice> {
    match kind {
        "rng" => Arc::new(Rng::new(Arc::new(Nothing))),
        "console" => Arc::new(Console::new(Arc::new(Nothing))),
        "input" => Arc::new(PowerButton::new()),
        "net" => Arc::new(Net::new([2, 0, 0, 0, 0, 1], 1500, 0, 0)),
        "block" => Arc::new(
            Block::new(
                Arc::new(MemDisk::new(1 << 20)),
                false,
                "fuzz",
                Arc::new(Mutex::new(Budget::new(0, 0, 4 << 20, 1024))),
            )
            .expect("a valid disk"),
        ),
        "9p" => {
            let fs = MemFs::new();
            fs.add_dir(&["dir"]);
            fs.add_file(&["dir", "file"], b"contents", 0o644);
            let server = Server::new(Arc::new(fs), false, Limits::default());
            Arc::new(P9::new("fuzz", Arc::new(server)).expect("a valid tag"))
        }
        "balloon" => Arc::new(Balloon::new(Arc::new(Nothing))),
        other => panic!("no device named {other}"),
    }
}

/// One virtio-pci function and the guest memory it sees, kept across
/// inputs: the devices with worker threads are costly to build.
pub struct PciTarget {
    harness: Harness,
    queues: usize,
}

impl PciTarget {
    pub fn new(kind: &str) -> Self {
        let device = device(kind);
        let queues = device.queue_sizes().len();
        let harness = Harness::new(device, GuestMemory::for_test(BASE, MEMORY), false);
        Self { harness, queues }
    }

    /// Runs one input: a program of register accesses, writes to guest
    /// memory, well-formed driver set-ups and requests with arbitrary
    /// buffers.
    pub fn run(&mut self, data: &[u8]) {
        let mut input = Input::new(data);
        let harness = &self.harness;
        // Whatever the previous input left behind.
        harness.write(0x14, 1, 0);
        let mut drivers: Vec<Driver> = Vec::new();
        let mut steps = 0;
        while !input.done() && steps < 512 {
            steps += 1;
            let op = input.u8();
            let size = [1usize, 2, 4, 4][usize::from(op >> 6)];
            match op & 0x0f {
                // The common, notification, ISR and device configuration
                // structures, and a little beyond the BAR.
                0 | 1 => {
                    let offset = u64::from(input.u16()) % 0x4400;
                    harness.write(offset, size, u64::from(input.u32()));
                }
                2 => {
                    let offset = u64::from(input.u16()) % 0x4400;
                    harness.read(offset, size);
                }
                3 => {
                    let offset = usize::from(input.u8());
                    let value = input.u32().to_le_bytes();
                    harness
                        .pci
                        .config_write(offset & !(size - 1), &value[..size]);
                }
                4 => {
                    let offset = usize::from(input.u8());
                    let mut value = [0u8; 4];
                    harness
                        .pci
                        .config_read(offset & !(size - 1), &mut value[..size]);
                }
                // Guest memory under the device's feet: rings included.
                5 | 6 => {
                    let addr = input.addr();
                    let n = usize::from(input.u8() % 64);
                    let _ = harness.mem.write(addr, input.bytes(n));
                }
                // A driver that sets the device up properly, with any
                // subset of the features on offer.
                7 | 8 => {
                    let features = harness.offered_features() & (input.u64() | VIRTIO_F_VERSION_1);
                    harness.write(0x14, 1, 0);
                    drivers = harness.start(features, BASE, op & 0x10 != 0);
                }
                // A request with buffers anywhere.
                9..=12 => {
                    let queue = usize::from(input.u8()) % self.queues.max(1);
                    let count = usize::from(input.u8() % 4) + 1;
                    let mut buffers = Vec::new();
                    for _ in 0..count {
                        let addr = input.addr();
                        let len = input.u32() >> (input.u8() % 32);
                        buffers.push((addr, len, input.u8() & 1 != 0));
                    }
                    // Device-readable buffers come first in a chain.
                    buffers.sort_by_key(|b| b.2);
                    if let Some(driver) = drivers.get_mut(queue) {
                        driver.add_chain(&buffers);
                        harness.notify(queue);
                    }
                }
                _ => harness.notify(usize::from(input.u8() % 8)),
            }
        }
        harness.take_msis();
        harness.chip.lines.lock().unwrap().clear();
    }
}

/// [`PciTarget::run`] for the device the first byte selects, on a target
/// kept per thread.
pub fn pci(data: &[u8]) {
    thread_local! {
        static TARGETS: std::cell::RefCell<Vec<Option<PciTarget>>> =
            const { std::cell::RefCell::new(Vec::new()) };
    }
    let Some((&first, rest)) = data.split_first() else {
        return;
    };
    let index = usize::from(first) % DEVICES.len();
    TARGETS.with_borrow_mut(|targets| {
        targets.resize_with(DEVICES.len(), || None);
        targets[index]
            .get_or_insert_with(|| PciTarget::new(DEVICES[index]))
            .run(rest);
    });
}

/// The ELF loader, for both machines and both kinds of entry.
pub fn elf(data: &[u8]) {
    let mem = GuestMemory::for_test(BASE, 1 << 16);
    for machine in [183u16, 62] {
        for identity in [false, true] {
            if let Ok(loaded) = elf::load(data, &mem, machine, BASE + 0x1000, identity) {
                assert!(loaded.start >= BASE + 0x1000 && loaded.start < loaded.end);
                assert!(mem.check(loaded.start, loaded.end - loaded.start).is_ok());
            }
        }
    }
}

/// The 9P server: the input is a sequence of length-prefixed requests and
/// the reply size the transport offers for each.
pub fn p9(data: &[u8]) {
    p9_errors(data);
}

/// [`p9`], returning how many requests the server answered with an error.
fn p9_errors(data: &[u8]) -> usize {
    let fs = MemFs::new();
    fs.add_dir(&["dir"]);
    fs.add_file(&["dir", "file"], b"contents of the file", 0o644);
    fs.add_file(&["top"], &[7; 9000], 0o600);
    let server = Server::new(
        Arc::new(fs),
        false,
        Limits {
            fids: 64,
            open_files: 4,
        },
    );
    let mut input = Input::new(data);
    let mut requests = 0;
    let mut errors = 0;
    while !input.done() && requests < 64 {
        requests += 1;
        let reply_max = usize::from(input.u16());
        let len = usize::from(input.u16()) % 512;
        let reply = server.handle(input.bytes(len), reply_max);
        // An error reply is 11 bytes and is given whatever the room: the
        // transport reports the short buffer.
        assert!(
            reply.len() <= reply_max.max(11),
            "a reply of {} bytes for a buffer of {reply_max}",
            reply.len()
        );
        match reply_reader(&reply) {
            Ok((kind, _, _)) => errors += usize::from(kind == wire::RLERROR),
            Err(_) => panic!("a reply that does not parse"),
        }
    }
    errors
}

/// Valid 9P requests of a short session, as [`p9`] reads them.
pub fn p9_seed() -> Vec<u8> {
    const NOFID: u32 = u32::MAX;
    let mut out = Vec::new();
    let mut add = |message: Vec<u8>| {
        out.extend_from_slice(&8192u16.to_le_bytes());
        out.extend_from_slice(&(message.len() as u16).to_le_bytes());
        out.extend_from_slice(&message);
    };
    let request = |kind: u8| wire::Writer::new(kind, 1);
    let mut m = request(wire::TVERSION);
    m.u32(8192).string(b"9P2000.L");
    add(m.finish());
    let mut m = request(wire::TATTACH);
    m.u32(0).u32(NOFID).string(b"root").string(b"").u32(0);
    add(m.finish());
    let mut m = request(wire::TWALK);
    m.u32(0).u32(1).u16(2).string(b"dir").string(b"file");
    add(m.finish());
    let mut m = request(wire::TGETATTR);
    m.u32(1).u64(0x7ff);
    add(m.finish());
    let mut m = request(wire::TLOPEN);
    m.u32(1).u32(2);
    add(m.finish());
    let mut m = request(wire::TREAD);
    m.u32(1).u64(0).u32(4096);
    add(m.finish());
    let mut m = request(wire::TWRITE);
    m.u32(1).u64(3).u32(4).bytes(b"data");
    add(m.finish());
    let mut m = request(wire::TSETATTR);
    m.u32(1).u32(0x8).u32(0).u32(0).u32(0).u64(100);
    m.u64(0).u64(0).u64(0).u64(0);
    add(m.finish());
    let mut m = request(wire::TFSYNC);
    m.u32(1).u32(0);
    add(m.finish());
    let mut m = request(wire::TWALK);
    m.u32(0).u32(2).u16(1).string(b"dir");
    add(m.finish());
    let mut m = request(wire::TLCREATE);
    m.u32(2).string(b"new").u32(0x42).u32(0o644).u32(0);
    add(m.finish());
    let mut m = request(wire::TWALK);
    m.u32(0).u32(3).u16(1).string(b"dir");
    add(m.finish());
    let mut m = request(wire::TLOPEN);
    m.u32(3).u32(0);
    add(m.finish());
    let mut m = request(wire::TREADDIR);
    m.u32(3).u64(0).u32(4096);
    add(m.finish());
    let mut m = request(wire::TMKDIR);
    m.u32(0).string(b"made").u32(0o755).u32(0);
    add(m.finish());
    let mut m = request(wire::TRENAMEAT);
    m.u32(0).string(b"top").u32(0).string(b"moved");
    add(m.finish());
    let mut m = request(wire::TUNLINKAT);
    m.u32(0).string(b"moved").u32(0);
    add(m.finish());
    let mut m = request(wire::TSTATFS);
    m.u32(0);
    add(m.finish());
    for fid in [3, 2, 1, 0] {
        let mut m = request(wire::TCLUNK);
        m.u32(fid);
        add(m.finish());
    }
    out
}

/// The control channel: reassembly of frames that arrive in pieces, and
/// both decoders.
pub fn control(data: &[u8]) {
    let Some((&piece, stream)) = data.split_first() else {
        return;
    };
    let mut reader = FrameReader::default();
    for chunk in stream.chunks(usize::from(piece) + 1) {
        reader.push(chunk);
        loop {
            match reader.next_frame() {
                Ok(Some((kind, body))) => {
                    if let Ok(Some(message)) = GuestMessage::decode(kind, &body) {
                        let frame = message.encode().expect("a decoded message encodes");
                        assert_eq!(
                            GuestMessage::decode(frame[4], &frame[5..]),
                            Ok(Some(message))
                        );
                    }
                    if let Ok(Some(message)) = HostMessage::decode(kind, &body) {
                        let frame = message.encode().expect("a decoded message encodes");
                        assert_eq!(
                            HostMessage::decode(frame[4], &frame[5..]),
                            Ok(Some(message))
                        );
                    }
                }
                Ok(None) => break,
                // A stream with a bad frame is abandoned by its reader.
                Err(_) => return,
            }
        }
        assert!(reader.buffered() <= crate::control::MAX_FRAME + 4);
    }
}

/// Valid frames of both directions, as [`control`] reads them.
pub fn control_seed() -> Vec<u8> {
    use crate::control::{Config, MountConfig, NetConfig};
    let mut out = vec![6u8];
    let guest = [
        GuestMessage::Hello {
            version: 1,
            features: 3,
            kernel: "jerboa 1.0".into(),
        },
        GuestMessage::Ready,
        GuestMessage::Log {
            level: 2,
            text: "a line".into(),
        },
        GuestMessage::ShutdownAck { id: 9 },
        GuestMessage::Exit { code: -3 },
    ];
    for message in guest {
        out.extend(message.encode().unwrap());
    }
    let config = Config {
        hostname: "guest".into(),
        env: vec![("PATH".into(), "/bin".into())],
        nets: vec![NetConfig::default()],
        dns: vec!["10.0.2.3".into()],
        mounts: vec![MountConfig::default()],
        ..Config::default()
    };
    let host = [
        HostMessage::Config(config),
        HostMessage::Ping(77),
        HostMessage::Signal { signal: 15 },
        HostMessage::Shutdown {
            id: 9,
            grace_ms: 1000,
            signal: 15,
        },
    ];
    for message in host {
        out.extend(message.encode().unwrap());
    }
    out
}

/// fw_cfg, in both its forms: selector and data registers at any offset
/// and width.
pub fn fw_cfg(data: &[u8]) {
    let files = vec![
        ("opt/uni/env".to_string(), b"A=1\nB=2\n".to_vec()),
        (
            "opt/uni/network".to_string(),
            b"10.0.2.15/24,10.0.2.2".to_vec(),
        ),
        ("etc/empty".to_string(), Vec::new()),
    ];
    for mmio in [false, true] {
        let device = FwCfg::new(files.clone(), mmio).expect("valid files");
        let mut input = Input::new(data);
        let mut steps = 0;
        while !input.done() && steps < 256 {
            steps += 1;
            let op = input.u8();
            let size = [1usize, 2, 4, 8][usize::from(op >> 6)];
            let offset = u64::from(op & 0x1f);
            if op & 0x20 != 0 {
                device.write(offset, &input.u64().to_le_bytes()[..size]);
            } else {
                device.read(offset, &mut [0u8; 8][..size]);
            }
        }
    }
}

/// A minimal valid kernel image for [`elf`]: one executable segment.
pub fn elf_seed() -> Vec<u8> {
    let mut image = vec![0u8; 64 + 56];
    image[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    let put = |image: &mut Vec<u8>, at: usize, size: usize, value: u64| {
        image[at..at + size].copy_from_slice(&value.to_le_bytes()[..size]);
    };
    let load = BASE + 0x2000;
    put(&mut image, 16, 2, 2); // executable
    put(&mut image, 18, 2, 183); // AArch64
    put(&mut image, 24, 8, load); // entry
    put(&mut image, 32, 8, 64); // program headers
    put(&mut image, 54, 2, 56);
    put(&mut image, 56, 2, 1);
    put(&mut image, 64, 4, 1); // PT_LOAD
    put(&mut image, 68, 4, 5); // read and execute
    put(&mut image, 72, 8, 120); // file offset
    put(&mut image, 80, 8, load);
    put(&mut image, 88, 8, load);
    put(&mut image, 96, 8, 16);
    put(&mut image, 104, 8, 4096);
    image.extend_from_slice(&[0x1f, 0x20, 0x03, 0xd5].repeat(4));
    image
}

/// A reproducible generator (xorshift64*): the stress tests must find the
/// same inputs on every machine and toolchain.
pub struct Generator(u64);

impl Generator {
    pub fn new(seed: u64) -> Self {
        Self(seed.max(1))
    }
    pub fn next_u64(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    pub fn below(&mut self, n: usize) -> usize {
        (self.next_u64() % n.max(1) as u64) as usize
    }

    /// Changes `input` a little, the way a fuzzer without coverage does:
    /// flipped bits, interesting values, cut, repeated and spliced pieces.
    pub fn mutate(&mut self, input: &mut Vec<u8>, max_len: usize) {
        const INTERESTING: [u64; 12] = [
            0,
            1,
            0x7f,
            0x80,
            0xff,
            0x7fff,
            0x8000,
            0xffff,
            0x7fff_ffff,
            0x8000_0000,
            0xffff_ffff,
            u64::MAX,
        ];
        for _ in 0..1 + self.below(4) {
            if input.is_empty() {
                input.push(self.next_u64() as u8);
            }
            let at = self.below(input.len());
            match self.below(8) {
                0 => input[at] ^= 1 << self.below(8),
                1 => input[at] = self.next_u64() as u8,
                2 => {
                    let value = INTERESTING[self.below(INTERESTING.len())].to_le_bytes();
                    let size = [1, 2, 4, 8][self.below(4)];
                    for (slot, byte) in input[at..].iter_mut().zip(&value[..size]) {
                        *slot = *byte;
                    }
                }
                3 => {
                    let value = (self.next_u64() as u8 % 35).wrapping_sub(17);
                    input[at] = input[at].wrapping_add(value);
                }
                4 => input.truncate(at),
                5 => {
                    let n = 1 + self.below(16);
                    let fresh: Vec<u8> = (0..n).map(|_| self.next_u64() as u8).collect();
                    input.splice(at..at, fresh);
                }
                6 => {
                    let n = self.below(32).min(input.len() - at);
                    let piece = input[at..at + n].to_vec();
                    let to = self.below(input.len());
                    input.splice(to..to, piece);
                }
                _ => {
                    let n = self.below(16).min(input.len() - at);
                    input.drain(at..at + n);
                }
            }
        }
        input.truncate(max_len);
    }
}

/// Runs `target` on `iterations` inputs derived from `seeds`. Each input is
/// a seed, or a previous input, mutated; purely random inputs are mixed in.
/// The seed and iteration are printed before a failing input runs, since a
/// panic may not unwind.
pub fn stress(
    name: &str,
    seed: u64,
    iterations: u64,
    max_len: usize,
    seeds: &[Vec<u8>],
    mut target: impl FnMut(&[u8]),
) {
    let mut generator = Generator::new(seed);
    let mut pool: Vec<Vec<u8>> = seeds.to_vec();
    pool.push(Vec::new());
    let trace = std::env::var_os("SPARK_STRESS_TRACE").is_some();
    for iteration in 0..iterations {
        // Half of the inputs start from a seed: a pool of survivors alone
        // drifts towards short, meaningless inputs.
        let mut input = match generator.below(16) {
            0 => (0..generator.below(max_len.min(256)))
                .map(|_| generator.next_u64() as u8)
                .collect(),
            1..=8 if !seeds.is_empty() => seeds[generator.below(seeds.len())].clone(),
            _ => pool[generator.below(pool.len())].clone(),
        };
        generator.mutate(&mut input, max_len);
        if trace {
            eprintln!("{name}: seed {seed} iteration {iteration}: {input:02x?}");
        }
        target(&input);
        // Inputs that ran are kept now and then, so mutations accumulate.
        if generator.below(64) == 0 {
            if pool.len() < 256 {
                pool.push(input);
            } else {
                let slot = seeds.len() + generator.below(pool.len() - seeds.len());
                pool[slot] = input;
            }
        }
    }
}

/// How many inputs a stress test runs: a short pass normally, a long one
/// with the `stress` feature, or what `SPARK_STRESS_ITERATIONS` says.
pub fn iterations(short: u64, long: u64) -> u64 {
    std::env::var("SPARK_STRESS_ITERATIONS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(if cfg!(feature = "stress") {
            long
        } else {
            short
        })
}

/// The seed of a stress test: fixed, or what `SPARK_STRESS_SEED` says.
pub fn seed(default: u64) -> u64 {
    std::env::var("SPARK_STRESS_SEED")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

/// A valid queue for [`queue`]: two descriptors, a 4096-byte limit, the
/// rings at 0, 0x100 and 0x200; then the memory, with a chain of a readable
/// and a writable buffer published in the available ring.
pub fn queue_seed() -> Vec<u8> {
    let mut ring = vec![1, 0, 0, 0x10, 0, 0, 0, 0, 0x00, 0x01, 0x00, 0x02];
    ring.resize(12 + 0x300, 0);
    let desc = |ring: &mut Vec<u8>, i: usize, addr: u64, len: u32, flags: u16, next: u16| {
        let at = 12 + i * 16;
        ring[at..at + 8].copy_from_slice(&addr.to_le_bytes());
        ring[at + 8..at + 12].copy_from_slice(&len.to_le_bytes());
        ring[at + 12..at + 14].copy_from_slice(&flags.to_le_bytes());
        ring[at + 14..at + 16].copy_from_slice(&next.to_le_bytes());
    };
    desc(&mut ring, 0, BASE + 0x1000, 64, 1, 1);
    desc(&mut ring, 1, BASE + 0x2000, 64, 2, 0);
    ring[12 + 0x100 + 2] = 1;
    ring
}

/// A program for [`PciTarget::run`]: a driver sets the device up with all
/// its features, then puts a request on each of its first four queues.
pub fn pci_seed() -> Vec<u8> {
    let mut program = vec![0x07, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
    for queue in 0..4u8 {
        program.extend_from_slice(&[0x09, queue, 0]);
        program.extend_from_slice(&0x10_0000u64.to_le_bytes());
        program.extend_from_slice(&[64, 0, 0, 0, 0, queue & 1]);
    }
    program
}

/// A program for [`fw_cfg`]: select the file directory and read from it,
/// through the registers of both forms of the device.
pub fn fw_cfg_seed() -> Vec<u8> {
    vec![
        0x68, 0x19, 0, 0, 0, 0, 0, 0, 0, 0xc0, 0xc0, 0x60, 0x19, 0, 0, 0, 0, 0, 0, 0, 0xc0, 0x01,
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stress_queue() {
        let ring = queue_seed();
        assert_eq!(queue_chains(&ring), 1, "the seed is a valid queue");
        stress(
            "queue",
            seed(1),
            iterations(20_000, 20_000_000),
            1024,
            &[ring],
            queue,
        );
    }

    #[test]
    fn stress_pci() {
        let count = iterations(3_000, 1_000_000);
        for (i, kind) in DEVICES.iter().enumerate() {
            let mut target = PciTarget::new(kind);
            let program = pci_seed();
            target.run(&program);
            assert_ne!(
                target.harness.status() & crate::virtio::STATUS_DRIVER_OK,
                0,
                "the seed sets the {kind} device up"
            );
            stress(kind, seed(2 + i as u64), count, 512, &[program], |data| {
                target.run(data)
            });
        }
    }

    #[test]
    fn stress_elf() {
        // The loader must have accepted the seed for mutations to matter.
        let image = elf_seed();
        let mem = GuestMemory::for_test(BASE, 1 << 16);
        elf::load(&image, &mem, 183, BASE + 0x1000, true).expect("the seed is a valid image");
        stress(
            "elf",
            seed(20),
            iterations(20_000, 10_000_000),
            4096,
            &[image],
            elf,
        );
    }

    #[test]
    fn stress_p9() {
        // Every request of the seed must be one the server serves.
        let session = p9_seed();
        assert_eq!(p9_errors(&session), 0);
        stress(
            "9p",
            seed(30),
            iterations(5_000, 4_000_000),
            2048,
            &[session],
            p9,
        );
    }

    #[test]
    fn stress_control() {
        let frames = control_seed();
        stress(
            "control",
            seed(40),
            iterations(20_000, 20_000_000),
            2048,
            &[frames],
            control,
        );
    }

    #[test]
    fn stress_fw_cfg() {
        let program = fw_cfg_seed();
        stress(
            "fw_cfg",
            seed(50),
            iterations(20_000, 10_000_000),
            256,
            &[program],
            fw_cfg,
        );
    }

    /// Writes the seeds where cargo-fuzz looks for a corpus:
    /// `cargo test -p spark-core -- --ignored seed_corpus`.
    #[test]
    #[ignore = "writes files under fuzz/corpus"]
    fn seed_corpus() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus");
        let write = |target: &str, name: &str, data: &[u8]| {
            let dir = root.join(target);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join(name), data).unwrap();
        };
        write("queue", "seed", &queue_seed());
        write("elf", "seed", &elf_seed());
        write("p9", "seed", &p9_seed());
        write("control", "seed", &control_seed());
        write("fw_cfg", "seed", &fw_cfg_seed());
        for (i, kind) in DEVICES.iter().enumerate() {
            let mut program = vec![i as u8];
            program.extend(pci_seed());
            write("pci", kind, &program);
        }
    }
}
