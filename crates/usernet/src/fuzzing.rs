// SPDX-License-Identifier: Apache-2.0
//! Fuzzing harness for what the user-mode network reads from the guest:
//! Ethernet frames. See `spark_core::fuzzing` for how the harnesses are
//! driven.
//!
//! The engine runs with a policy that permits nothing, so no input opens a
//! host socket: the harness checks that too, since "a frame the policy
//! forbids reached the host" is the failure that matters most here.

use crate::config::Config;
use crate::engine::Engine;
use crate::packet::checksum;

const GUEST_MAC: [u8; 6] = [2, 0, 0, 0, 0, 1];
const GUEST_IP: [u8; 4] = [10, 0, 2, 15];
const GATEWAY: [u8; 4] = [10, 0, 2, 2];
const DNS: [u8; 4] = [10, 0, 2, 3];

/// A network whose guest may reach nothing but the router itself.
pub fn engine() -> Engine {
    let config = Config::parse(
        r#"{"mac":"02:00:00:00:00:01","mtu":1500,"guest_ip":"10.0.2.15","prefix":24,
            "gateway":"10.0.2.2","dns_ip":"10.0.2.3","dns_aliases":["10.53.0.53"],
            "forwards":[],"policy":{"mode":"hardened"}}"#,
    )
    .expect("a valid configuration");
    Engine::new(config).expect("an engine without host sockets")
}

/// Feeds `data` to `engine` as a sequence of length-prefixed frames, running
/// the engine and draining its output as the real loop does.
pub fn frames(engine: &mut Engine, data: &[u8]) {
    let mut rest = data;
    let mut count = 0;
    while rest.len() >= 2 && count < 32 {
        count += 1;
        let len = usize::from(u16::from_le_bytes([rest[0], rest[1]])) % 2048;
        let len = len.min(rest.len() - 2);
        let (frame, tail) = rest[2..].split_at(len);
        rest = tail;
        engine.guest_frame(frame.to_vec());
        if count % 4 == 0 {
            engine.process();
            while engine.take_output().is_some() {}
        }
    }
    engine.process();
    while engine.take_output().is_some() {}
    let stats = &engine.stats;
    assert_eq!(
        (stats.tcp_flows_opened, stats.udp_datagrams_to_host),
        (0, 0),
        "a frame got past a policy that permits nothing"
    );
}

/// [`frames`] on an engine kept per thread, for a fuzzer that calls with one
/// input at a time.
pub fn frames_fresh(data: &[u8]) {
    thread_local! {
        static ENGINE: std::cell::RefCell<Option<Engine>> = const { std::cell::RefCell::new(None) };
    }
    ENGINE.with_borrow_mut(|slot| frames(slot.get_or_insert_with(engine), data));
}

fn ethernet(ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut frame = vec![0xff; 6];
    frame.extend_from_slice(&GUEST_MAC);
    frame.extend_from_slice(&ethertype.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

fn ipv4(protocol: u8, dst: [u8; 4], payload: &[u8]) -> Vec<u8> {
    let mut packet = vec![0x45, 0, 0, 0, 0, 1, 0, 0, 64, protocol, 0, 0];
    packet[2..4].copy_from_slice(&((20 + payload.len()) as u16).to_be_bytes());
    packet.extend_from_slice(&GUEST_IP);
    packet.extend_from_slice(&dst);
    let sum = checksum(&packet);
    packet[10..12].copy_from_slice(&sum.to_be_bytes());
    packet.extend_from_slice(payload);
    ethernet(0x0800, &packet)
}

/// Valid frames of every kind the engine tells apart, as [`frames`] reads
/// them: an ARP request for the router, a ping, a TCP SYN and a UDP
/// datagram to the outside, a DNS query.
pub fn seed() -> Vec<u8> {
    let mut arp = vec![0, 1, 8, 0, 6, 4, 0, 1];
    arp.extend_from_slice(&GUEST_MAC);
    arp.extend_from_slice(&GUEST_IP);
    arp.extend_from_slice(&[0; 6]);
    arp.extend_from_slice(&GATEWAY);

    let mut ping = vec![8, 0, 0, 0, 0, 1, 0, 1, b'p', b'i', b'n', b'g'];
    let sum = checksum(&ping);
    ping[2..4].copy_from_slice(&sum.to_be_bytes());

    // Source port 40000, destination port 80, SYN, window 65535. The
    // checksum is left for the mutations: the policy decides before it.
    let mut syn = vec![
        0x9c, 0x40, 0, 80, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x02, 0xff, 0xff,
    ];
    syn.extend_from_slice(&[0; 4]);

    let mut udp = vec![0x9c, 0x41, 0x13, 0x88, 0, 12, 0, 0];
    udp.extend_from_slice(b"data");

    let mut query = vec![0x9c, 0x42, 0, 53, 0, 0, 0, 0];
    query.extend_from_slice(&[0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    query.extend_from_slice(b"\x07example\x03com\x00\x00\x01\x00\x01");
    let len = query.len() as u16;
    query[4..6].copy_from_slice(&len.to_be_bytes());

    let mut out = Vec::new();
    for frame in [
        ethernet(0x0806, &arp),
        ipv4(1, GATEWAY, &ping),
        ipv4(6, [93, 184, 216, 34], &syn),
        ipv4(6, GATEWAY, &syn),
        ipv4(17, [93, 184, 216, 34], &udp),
        ipv4(17, DNS, &query),
    ] {
        out.extend_from_slice(&(frame.len() as u16).to_le_bytes());
        out.extend_from_slice(&frame);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use spark_core::fuzzing::{iterations, seed as stress_seed, stress};

    #[test]
    fn stress_frames() {
        // The seed must reach the stack: the router answers ARP and ping.
        let mut network = engine();
        frames(&mut network, &seed());
        assert!(network.stats.guest_frames_out >= 2, "{:?}", network.stats);
        assert!(network.stats.drop_policy_tcp >= 1 && network.stats.drop_policy_udp >= 1);

        let count = iterations(20_000, 5_000_000);
        // A fresh engine now and then: what one input leaves in the stack
        // is part of what the next one meets, but not for ever.
        let mut network = engine();
        let mut ran = 0u64;
        stress("usernet", stress_seed(60), count, 4096, &[seed()], |data| {
            ran += 1;
            if ran.is_multiple_of(4096) {
                network = engine();
            }
            frames(&mut network, data);
        });
    }

    /// Writes the seed where cargo-fuzz looks for a corpus:
    /// `cargo test -p spark-usernet --features stress -- --ignored seed_corpus`.
    #[test]
    #[ignore = "writes files under fuzz/corpus"]
    fn seed_corpus() {
        let dir =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus/usernet");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("seed"), seed()).unwrap();
    }
}
