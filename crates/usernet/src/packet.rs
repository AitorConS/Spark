// SPDX-License-Identifier: Apache-2.0
//! The packets this process reads and writes without the TCP/IP stack: the
//! first look at every frame of the guest, UDP in both directions, and the
//! little DNS it answers itself.

use std::net::Ipv4Addr;

pub const ETH_HEADER: usize = 14;
pub const IPV4_HEADER: usize = 20;
pub const UDP_HEADER: usize = 8;
pub const ETHERTYPE_IPV4: u16 = 0x0800;
pub const ETHERTYPE_ARP: u16 = 0x0806;
pub const PROTO_ICMP: u8 = 1;
pub const PROTO_TCP: u8 = 6;
pub const PROTO_UDP: u8 = 17;

pub const TCP_FIN: u8 = 0x01;
pub const TCP_SYN: u8 = 0x02;
pub const TCP_RST: u8 = 0x04;
pub const TCP_ACK: u8 = 0x10;

/// The Internet checksum of `data` continued from `sum`, not yet folded.
fn sum(mut sum: u32, data: &[u8]) -> u32 {
    let mut chunks = data.chunks_exact(2);
    for pair in &mut chunks {
        sum += u32::from(u16::from_be_bytes([pair[0], pair[1]]));
    }
    if let [last] = chunks.remainder() {
        sum += u32::from(*last) << 8;
    }
    // Fold as we go so that no input length can overflow.
    (sum & 0xffff) + (sum >> 16)
}

fn fold(mut sum: u32) -> u16 {
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

pub fn checksum(data: &[u8]) -> u16 {
    fold(sum(0, data))
}

fn pseudo_header(src: Ipv4Addr, dst: Ipv4Addr, protocol: u8, len: usize) -> u32 {
    let mut s = sum(0, &src.octets());
    s = sum(s, &dst.octets());
    s + u32::from(protocol) + len as u32
}

/// What the guest sent, as far as the dispatcher needs to know.
#[derive(Debug, PartialEq, Eq)]
pub enum Guest<'a> {
    /// An ARP packet asking for or answering to `target`.
    Arp {
        target: Ipv4Addr,
    },
    Tcp {
        src: Ipv4Addr,
        dst: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
        flags: u8,
    },
    Udp {
        src: Ipv4Addr,
        dst: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
        payload: &'a [u8],
    },
    Icmp {
        src: Ipv4Addr,
        dst: Ipv4Addr,
    },
    /// An IPv4 fragment; they are not reassembled.
    Fragment,
    /// Anything else, including everything malformed.
    Other,
}

/// Classifies one Ethernet frame. Every length is checked against the
/// frame, so no later code indexes out of bounds on what a guest crafted.
pub fn classify(frame: &[u8]) -> Guest<'_> {
    if frame.len() < ETH_HEADER {
        return Guest::Other;
    }
    let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    let body = &frame[ETH_HEADER..];
    if ethertype == ETHERTYPE_ARP {
        // Ethernet/IPv4 ARP: hardware type 1, protocol 0x0800, sizes 6 and 4.
        if body.len() < 28 || body[..6] != [0, 1, 8, 0, 6, 4] {
            return Guest::Other;
        }
        return Guest::Arp {
            target: Ipv4Addr::new(body[24], body[25], body[26], body[27]),
        };
    }
    if ethertype != ETHERTYPE_IPV4 || body.len() < IPV4_HEADER || body[0] >> 4 != 4 {
        return Guest::Other;
    }
    let header = usize::from(body[0] & 15) * 4;
    let total = usize::from(u16::from_be_bytes([body[2], body[3]]));
    if header < IPV4_HEADER || total < header || total > body.len() {
        return Guest::Other;
    }
    let src = Ipv4Addr::new(body[12], body[13], body[14], body[15]);
    let dst = Ipv4Addr::new(body[16], body[17], body[18], body[19]);
    // More-fragments flag or a nonzero offset.
    if u16::from_be_bytes([body[6], body[7]]) & 0x3fff != 0 {
        return Guest::Fragment;
    }
    let l4 = &body[header..total];
    match body[9] {
        PROTO_TCP if l4.len() >= 20 => Guest::Tcp {
            src,
            dst,
            src_port: u16::from_be_bytes([l4[0], l4[1]]),
            dst_port: u16::from_be_bytes([l4[2], l4[3]]),
            flags: l4[13],
        },
        PROTO_UDP if l4.len() >= UDP_HEADER => {
            let len = usize::from(u16::from_be_bytes([l4[4], l4[5]]));
            if len < UDP_HEADER || len > l4.len() {
                return Guest::Other;
            }
            if checksum(&body[..header]) != 0 {
                return Guest::Other;
            }
            // A zero UDP checksum means "not computed".
            let sent = u16::from_be_bytes([l4[6], l4[7]]);
            if sent != 0 && fold(sum(pseudo_header(src, dst, PROTO_UDP, len), &l4[..len])) != 0 {
                return Guest::Other;
            }
            Guest::Udp {
                src,
                dst,
                src_port: u16::from_be_bytes([l4[0], l4[1]]),
                dst_port: u16::from_be_bytes([l4[2], l4[3]]),
                payload: &l4[UDP_HEADER..len],
            }
        }
        PROTO_ICMP => Guest::Icmp { src, dst },
        _ => Guest::Other,
    }
}

/// Addresses of a datagram sent to the guest.
#[derive(Debug, Clone, Copy)]
pub struct UdpAddrs {
    pub src_mac: [u8; 6],
    pub dst_mac: [u8; 6],
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub src_port: u16,
    pub dst_port: u16,
}

/// Builds the Ethernet frames of one UDP datagram, fragmented to `mtu`, and
/// hands each to `emit`. `id` identifies the datagram among its fragments.
pub fn udp_frames(a: &UdpAddrs, payload: &[u8], mtu: usize, id: u16, mut emit: impl FnMut(&[u8])) {
    let udp_len = UDP_HEADER + payload.len();
    if udp_len > 65535 - IPV4_HEADER {
        return;
    }
    let mut datagram = Vec::with_capacity(udp_len);
    datagram.extend_from_slice(&a.src_port.to_be_bytes());
    datagram.extend_from_slice(&a.dst_port.to_be_bytes());
    datagram.extend_from_slice(&(udp_len as u16).to_be_bytes());
    datagram.extend_from_slice(&[0, 0]);
    datagram.extend_from_slice(payload);
    let mut check = fold(sum(
        pseudo_header(a.src, a.dst, PROTO_UDP, udp_len),
        &datagram,
    ));
    if check == 0 {
        check = 0xffff;
    }
    datagram[6..8].copy_from_slice(&check.to_be_bytes());

    // Every fragment but the last carries a multiple of 8 bytes.
    let per_fragment = (mtu.max(IPV4_HEADER + 8) - IPV4_HEADER) & !7;
    let mut frame = Vec::with_capacity(ETH_HEADER + IPV4_HEADER + per_fragment.min(udp_len));
    let mut offset = 0;
    while offset < udp_len {
        let part = &datagram[offset..udp_len.min(offset + per_fragment)];
        let more = offset + part.len() < udp_len;
        frame.clear();
        frame.extend_from_slice(&a.dst_mac);
        frame.extend_from_slice(&a.src_mac);
        frame.extend_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
        let flags_offset = (offset / 8) as u16 | if more { 0x2000 } else { 0 };
        let mut ip = [0u8; IPV4_HEADER];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&((IPV4_HEADER + part.len()) as u16).to_be_bytes());
        ip[4..6].copy_from_slice(&id.to_be_bytes());
        ip[6..8].copy_from_slice(&flags_offset.to_be_bytes());
        ip[8] = 64;
        ip[9] = PROTO_UDP;
        ip[12..16].copy_from_slice(&a.src.octets());
        ip[16..20].copy_from_slice(&a.dst.octets());
        let check = checksum(&ip);
        ip[10..12].copy_from_slice(&check.to_be_bytes());
        frame.extend_from_slice(&ip);
        frame.extend_from_slice(part);
        emit(&frame);
        offset += part.len();
    }
}

/// A DNS question this process can answer from the host's own lookup.
#[derive(Debug, PartialEq, Eq)]
pub struct DnsQuestion {
    pub id: u16,
    pub name: String,
    /// 1 is A; everything else is answered empty.
    pub qtype: u16,
    /// The question section as sent, to echo in the answer.
    pub question: Vec<u8>,
    /// The client asked for recursion.
    pub rd: bool,
}

/// Parses a standard query with exactly one question.
pub fn parse_dns_query(packet: &[u8]) -> Option<DnsQuestion> {
    if packet.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    // A query (QR clear) with opcode 0 and one question.
    if flags & 0xf800 != 0 || u16::from_be_bytes([packet[4], packet[5]]) != 1 {
        return None;
    }
    let mut name = String::new();
    let mut at = 12;
    loop {
        let len = usize::from(*packet.get(at)?);
        at += 1;
        if len == 0 {
            break;
        }
        // Compression has no place in a question, and labels end at 63.
        if len > 63 {
            return None;
        }
        let label = packet.get(at..at + len)?;
        if !label
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
        {
            return None;
        }
        if !name.is_empty() {
            name.push('.');
        }
        name.push_str(std::str::from_utf8(label).ok()?);
        at += len;
        if name.len() > 253 {
            return None;
        }
    }
    let tail = packet.get(at..at + 4)?;
    let qtype = u16::from_be_bytes([tail[0], tail[1]]);
    if u16::from_be_bytes([tail[2], tail[3]]) != 1 || name.is_empty() {
        return None;
    }
    Some(DnsQuestion {
        id: u16::from_be_bytes([packet[0], packet[1]]),
        name,
        qtype,
        question: packet[12..at + 4].to_vec(),
        rd: flags & 0x0100 != 0,
    })
}

/// Builds the answer to `q`: `addresses` for an A question (none is "no such
/// data"), or the failure `rcode`.
pub fn dns_answer(q: &DnsQuestion, addresses: &[Ipv4Addr], rcode: u8) -> Vec<u8> {
    let answers = if q.qtype == 1 && rcode == 0 {
        &addresses[..addresses.len().min(16)]
    } else {
        &[]
    };
    let mut out = Vec::with_capacity(12 + q.question.len() + answers.len() * 16);
    out.extend_from_slice(&q.id.to_be_bytes());
    // Response, recursion available, recursion desired as asked.
    let flags = 0x8080 | if q.rd { 0x0100 } else { 0 } | u16::from(rcode & 15);
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&(answers.len() as u16).to_be_bytes());
    out.extend_from_slice(&[0; 4]);
    out.extend_from_slice(&q.question);
    for address in answers {
        // A pointer to the name at offset 12, type A, class IN, TTL 60 s.
        out.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
        out.extend_from_slice(&address.octets());
    }
    out
}

#[cfg(test)]
pub mod testing {
    use super::*;

    /// A UDP frame as a guest would send it.
    pub fn guest_udp(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let a = UdpAddrs {
            src_mac: [2, 0, 0, 0, 0, 1],
            dst_mac: [0x52, 0x55, 10, 0, 2, 2],
            src,
            dst,
            src_port,
            dst_port,
        };
        let mut out = Vec::new();
        udp_frames(&a, payload, 65535, 1, |f| out = f.to_vec());
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GUEST: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 15);
    const PEER: Ipv4Addr = Ipv4Addr::new(1, 2, 3, 4);

    #[test]
    fn checksum_matches_rfc_1071() {
        let data = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
        assert_eq!(checksum(&data), !0xddf2);
        // An odd trailing byte is padded on the right.
        assert_eq!(checksum(&[0xab]), !0xab00);
        // A block that includes its own checksum sums to zero.
        let mut ip = [
            0x45u8, 0, 0, 20, 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 2, 15, 1, 2, 3, 4,
        ];
        let c = checksum(&ip);
        ip[10..12].copy_from_slice(&c.to_be_bytes());
        assert_eq!(checksum(&ip), 0);
    }

    #[test]
    fn udp_round_trips_through_classify() {
        let frame = testing::guest_udp(GUEST, PEER, 5000, 53, b"hello");
        assert_eq!(
            classify(&frame),
            Guest::Udp {
                src: GUEST,
                dst: PEER,
                src_port: 5000,
                dst_port: 53,
                payload: b"hello"
            }
        );
        // A corrupted payload fails the checksum.
        let mut bad = frame.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert_eq!(classify(&bad), Guest::Other);
    }

    #[test]
    fn fragments_cover_the_datagram_exactly() {
        let payload: Vec<u8> = (0..4000u32).map(|i| i as u8).collect();
        let a = UdpAddrs {
            src_mac: [1; 6],
            dst_mac: [2; 6],
            src: PEER,
            dst: GUEST,
            src_port: 53,
            dst_port: 5000,
        };
        let mut frames = Vec::new();
        udp_frames(&a, &payload, 1500, 7, |f| frames.push(f.to_vec()));
        assert_eq!(frames.len(), 3);
        let mut rebuilt = Vec::new();
        for (i, f) in frames.iter().enumerate() {
            assert!(f.len() <= ETH_HEADER + 1500);
            let ip = &f[ETH_HEADER..];
            assert_eq!(checksum(&ip[..20]), 0);
            let word = u16::from_be_bytes([ip[6], ip[7]]);
            assert_eq!(usize::from(word & 0x1fff) * 8, rebuilt.len());
            assert_eq!(word & 0x2000 != 0, i + 1 < frames.len());
            assert_eq!(classify(f), Guest::Fragment);
            rebuilt.extend_from_slice(&ip[20..]);
        }
        assert_eq!(&rebuilt[UDP_HEADER..], &payload[..]);
    }

    #[test]
    fn classify_survives_anything() {
        // Deterministic pseudo-random frames, and every truncation of a
        // valid one: nothing may panic.
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for _ in 0..20_000 {
            let len = (next() % 120) as usize;
            let mut frame: Vec<u8> = (0..len).map(|_| next() as u8).collect();
            if len > 14 && next() % 2 == 0 {
                frame[12] = 8;
                frame[13] = if next() % 4 == 0 { 6 } else { 0 };
                frame[14] = 0x40 | (next() % 16) as u8;
            }
            let _ = classify(&frame);
        }
        let frame = testing::guest_udp(GUEST, PEER, 1, 2, &[0; 64]);
        for len in 0..frame.len() {
            assert!(!matches!(classify(&frame[..len]), Guest::Udp { .. }));
        }
    }

    #[test]
    fn dns_questions_parse_and_answer() {
        let mut query = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        query.extend_from_slice(b"\x07example\x03com\x00\x00\x01\x00\x01");
        let q = parse_dns_query(&query).unwrap();
        assert_eq!(
            (q.id, q.name.as_str(), q.qtype, q.rd),
            (0x1234, "example.com", 1, true)
        );
        let answer = dns_answer(&q, &[Ipv4Addr::new(93, 184, 216, 34)], 0);
        assert_eq!(&answer[..4], &[0x12, 0x34, 0x81, 0x80]);
        assert_eq!(&answer[6..8], &[0, 1]);
        assert_eq!(&answer[answer.len() - 4..], &[93, 184, 216, 34]);
        // A failure carries no answers.
        let failed = dns_answer(&q, &[Ipv4Addr::LOCALHOST], 3);
        assert_eq!((failed[3] & 15, failed[7]), (3, 0));
        // Responses, compression pointers and truncations are not questions.
        let mut response = query.clone();
        response[2] |= 0x80;
        assert!(parse_dns_query(&response).is_none());
        let mut pointer = query.clone();
        pointer[12] = 0xc0;
        assert!(parse_dns_query(&pointer).is_none());
        for len in 0..query.len() {
            assert!(parse_dns_query(&query[..len]).is_none());
        }
    }
}
