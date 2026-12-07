// SPDX-License-Identifier: Apache-2.0
//! virtio-net offloads at the edges that cannot take them: TCPv4
//! segmentation of TSO frames and completion of partial checksums.
//!
//! Pure functions over caller buffers. Frames come from guests and from the
//! network, so every offset is checked and a frame that does not fit is an
//! error for the caller to drop, never a panic.

/// Bytes of Ethernet header.
const ETH: usize = 14;
/// Segments one TSO frame may stand for. With the smallest sensible MSS a
/// 64 KiB frame is far below this; anything above is an attempt to multiply
/// work.
pub const GSO_MAX_SEGMENTS: usize = 256;

pub const F_NEEDS_CSUM: u8 = 1;
pub const F_DATA_VALID: u8 = 2;
pub const GSO_NONE: u8 = 0;
pub const GSO_TCPV4: u8 = 1;

/// Size of `struct virtio_net_hdr_v1`, the only header a modern device uses.
pub const HDR_LEN: usize = 12;

/// The offload fields of `struct virtio_net_hdr`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VnetHdr {
    pub flags: u8,
    pub gso_type: u8,
    pub hdr_len: u16,
    pub gso_size: u16,
    pub csum_start: u16,
    pub csum_offset: u16,
}

impl VnetHdr {
    pub fn decode(raw: &[u8; HDR_LEN]) -> Self {
        let le = |i: usize| u16::from_le_bytes([raw[i], raw[i + 1]]);
        Self {
            flags: raw[0],
            gso_type: raw[1],
            hdr_len: le(2),
            gso_size: le(4),
            csum_start: le(6),
            csum_offset: le(8),
        }
    }

    /// Encodes the header with `num_buffers` receive buffers.
    pub fn encode(&self, num_buffers: u16) -> [u8; HDR_LEN] {
        let mut raw = [0u8; HDR_LEN];
        raw[0] = self.flags;
        raw[1] = self.gso_type;
        raw[2..4].copy_from_slice(&self.hdr_len.to_le_bytes());
        raw[4..6].copy_from_slice(&self.gso_size.to_le_bytes());
        raw[6..8].copy_from_slice(&self.csum_start.to_le_bytes());
        raw[8..10].copy_from_slice(&self.csum_offset.to_le_bytes());
        raw[10..12].copy_from_slice(&num_buffers.to_le_bytes());
        raw
    }

    pub fn is_gso(&self) -> bool {
        self.gso_type != GSO_NONE
    }
    pub fn needs_csum(&self) -> bool {
        self.flags & F_NEEDS_CSUM != 0
    }
}

/// The frame cannot be processed as its header describes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Malformed;

fn be16(p: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([p[at], p[at + 1]])
}
fn put_be16(p: &mut [u8], at: usize, v: u16) {
    p[at..at + 2].copy_from_slice(&v.to_be_bytes());
}
fn be32(p: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([p[at], p[at + 1], p[at + 2], p[at + 3]])
}

/// One's-complement sum of big-endian 16-bit words; an odd tail is padded.
fn sum16(mut sum: u64, data: &[u8]) -> u64 {
    let (words, tail) = data.as_chunks::<2>();
    for w in words {
        sum += u64::from(u16::from_be_bytes(*w));
    }
    if let [last] = tail {
        sum += u64::from(*last) << 8;
    }
    sum
}

fn fold(mut sum: u64) -> u16 {
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}

/// The Internet checksum of `data`.
pub fn checksum(data: &[u8]) -> u16 {
    !fold(sum16(0, data))
}

/// Completes a `NEEDS_CSUM` frame in place: the checksum field already holds
/// the pseudo-header sum its sender seeded.
pub fn complete_csum(frame: &mut [u8], h: &VnetHdr) -> Result<(), Malformed> {
    let start = usize::from(h.csum_start);
    let at = start + usize::from(h.csum_offset);
    if start > frame.len() || at + 2 > frame.len() {
        return Err(Malformed);
    }
    let mut c = checksum(&frame[start..]);
    // UDP transmits a zero checksum as all ones (RFC 768).
    if c == 0
        && frame.len() >= ETH + 20
        && be16(frame, 12) == 0x0800
        && frame[ETH + 9] == 17
        && start == ETH + usize::from(frame[ETH] & 15) * 4
    {
        c = 0xffff;
    }
    put_be16(frame, at, c);
    Ok(())
}

/// Validates an IPv4/TCP TSO frame. Returns the length of its headers
/// (Ethernet, IP and TCP) and of its payload.
fn tcp4(frame: &[u8], h: &VnetHdr) -> Result<(usize, usize), Malformed> {
    if h.gso_type != GSO_TCPV4
        || h.gso_size == 0
        || frame.len() < ETH + 40
        || be16(frame, 12) != 0x0800
        || frame[ETH] >> 4 != 4
    {
        return Err(Malformed);
    }
    let ihl = usize::from(frame[ETH] & 15) * 4;
    if ihl < 20 || frame[ETH + 9] != 6 || frame.len() < ETH + ihl + 20 {
        return Err(Malformed);
    }
    let doff = usize::from(frame[ETH + ihl + 12] >> 4) * 4;
    if doff < 20 || frame.len() < ETH + ihl + doff {
        return Err(Malformed);
    }
    let headers = ETH + ihl + doff;
    let payload = frame.len() - headers;
    if payload == 0 {
        return Err(Malformed);
    }
    Ok((headers, payload))
}

/// Number of segments a TCPv4 TSO frame splits into.
pub fn gso_count(frame: &[u8], h: &VnetHdr) -> Result<usize, Malformed> {
    let (_, payload) = tcp4(frame, h)?;
    let count = payload.div_ceil(usize::from(h.gso_size));
    if count > GSO_MAX_SEGMENTS {
        return Err(Malformed);
    }
    Ok(count)
}

/// Bytes of Ethernet, IP and TCP headers of a TSO frame: what each of its
/// segments repeats on a wire.
pub fn gso_headers(frame: &[u8], h: &VnetHdr) -> Result<usize, Malformed> {
    Ok(tcp4(frame, h)?.0)
}

/// Turns a TCPv4 TSO frame into one oversized IPv4 packet: total length and
/// header checksum cover the whole frame; the TCP checksum stays partial.
pub fn gso_whole(frame: &mut [u8], h: &VnetHdr) -> Result<(), Malformed> {
    tcp4(frame, h)?;
    let Ok(total) = u16::try_from(frame.len() - ETH) else {
        return Err(Malformed);
    };
    let ihl = usize::from(frame[ETH] & 15) * 4;
    put_be16(frame, ETH + 2, total);
    put_be16(frame, ETH + 10, 0);
    let c = checksum(&frame[ETH..ETH + ihl]);
    put_be16(frame, ETH + 10, c);
    Ok(())
}

/// Describes an oversized IPv4/TCP packet with a partial TCP checksum as a
/// TSO frame of `mtu`-sized IP packets.
pub fn gso_describe(frame: &[u8], mtu: usize) -> Result<VnetHdr, Malformed> {
    let probe = VnetHdr {
        gso_type: GSO_TCPV4,
        gso_size: 1,
        ..VnetHdr::default()
    };
    let (headers, _) = tcp4(frame, &probe)?;
    if usize::from(be16(frame, ETH + 2)) != frame.len() - ETH || headers - ETH >= mtu {
        return Err(Malformed);
    }
    let ihl = usize::from(frame[ETH] & 15) * 4;
    Ok(VnetHdr {
        flags: F_NEEDS_CSUM,
        gso_type: GSO_TCPV4,
        hdr_len: headers as u16,
        gso_size: (mtu - (headers - ETH)) as u16,
        csum_start: (ETH + ihl) as u16,
        csum_offset: 16,
    })
}

/// Writes segment `index` (from zero) of a TCPv4 TSO frame to `out`, with
/// complete IPv4 and TCP checksums, and returns its length.
pub fn gso_segment(
    frame: &[u8],
    h: &VnetHdr,
    index: usize,
    out: &mut [u8],
) -> Result<usize, Malformed> {
    let (headers, payload) = tcp4(frame, h)?;
    let mss = usize::from(h.gso_size);
    let offset = index.checked_mul(mss).ok_or(Malformed)?;
    if offset >= payload {
        return Err(Malformed);
    }
    let n = (payload - offset).min(mss);
    let total = headers + n;
    if total > out.len() || total - ETH > 0xffff {
        return Err(Malformed);
    }
    let last = offset + n == payload;
    out[..headers].copy_from_slice(&frame[..headers]);
    out[headers..total].copy_from_slice(&frame[headers + offset..headers + offset + n]);
    let out = &mut out[..total];
    let ihl = usize::from(out[ETH] & 15) * 4;
    let tcp = ETH + ihl;
    put_be16(out, ETH + 2, (total - ETH) as u16);
    put_be16(
        out,
        ETH + 4,
        be16(frame, ETH + 4).wrapping_add(index as u16),
    );
    put_be16(out, ETH + 10, 0);
    let c = checksum(&out[ETH..tcp]);
    put_be16(out, ETH + 10, c);
    let seq = be32(frame, tcp + 4).wrapping_add(offset as u32);
    out[tcp + 4..tcp + 8].copy_from_slice(&seq.to_be_bytes());
    if !last {
        // FIN and PSH belong to the last segment only.
        out[tcp + 13] &= !0x09;
    }
    if index != 0 {
        // CWR belongs to the first.
        out[tcp + 13] &= !0x80;
    }
    let tcp_len = total - tcp;
    // Pseudo-header: addresses, protocol 6 and the TCP length.
    let pseudo = sum16(0, &out[ETH + 12..ETH + 20]) + 6 + tcp_len as u64;
    put_be16(out, tcp + 16, 0);
    let c = !fold(sum16(pseudo, &out[tcp..]));
    put_be16(out, tcp + 16, c);
    Ok(total)
}

/// Builders of frames for the tests of this module and of the device.
pub mod testing {
    use super::*;

    /// An Ethernet/IPv4/TCP frame with `payload`, complete checksums, IP
    /// identification 0x1000 and sequence number 1000.
    pub fn tcp_frame(payload: &[u8], flags: u8) -> Vec<u8> {
        let mut f = vec![0u8; ETH + 40 + payload.len()];
        f[0..6].copy_from_slice(&[2, 0, 0, 0, 0, 2]);
        f[6..12].copy_from_slice(&[2, 0, 0, 0, 0, 1]);
        f[12] = 0x08;
        f[ETH] = 0x45;
        put_be16(&mut f, ETH + 2, (40 + payload.len()) as u16);
        put_be16(&mut f, ETH + 4, 0x1000);
        f[ETH + 8] = 64;
        f[ETH + 9] = 6;
        f[ETH + 12..ETH + 16].copy_from_slice(&[10, 0, 2, 15]);
        f[ETH + 16..ETH + 20].copy_from_slice(&[10, 0, 2, 2]);
        let c = checksum(&f[ETH..ETH + 20]);
        put_be16(&mut f, ETH + 10, c);
        let tcp = ETH + 20;
        put_be16(&mut f, tcp, 40000);
        put_be16(&mut f, tcp + 2, 80);
        f[tcp + 4..tcp + 8].copy_from_slice(&1000u32.to_be_bytes());
        f[tcp + 12] = 0x50;
        f[tcp + 13] = flags;
        put_be16(&mut f, tcp + 14, 0xffff);
        f[tcp + 20..].copy_from_slice(payload);
        let c = tcp_checksum(&f);
        put_be16(&mut f, tcp + 16, c);
        f
    }

    /// The TCP checksum `frame` should carry, computed from scratch.
    pub fn tcp_checksum(frame: &[u8]) -> u16 {
        let ihl = usize::from(frame[ETH] & 15) * 4;
        let tcp = ETH + ihl;
        let mut seg = frame[tcp..].to_vec();
        seg[16] = 0;
        seg[17] = 0;
        let pseudo = sum16(0, &frame[ETH + 12..ETH + 20]) + 6 + seg.len() as u64;
        !fold(sum16(pseudo, &seg))
    }

    /// Rewrites `frame` the way a guest with checksum offload sends it: the
    /// TCP checksum field holds only the pseudo-header sum. With `mss`, the
    /// frame is described as a TSO frame of that segment size.
    pub fn offload(frame: &mut [u8], mss: Option<u16>) -> VnetHdr {
        let tcp = ETH + 20;
        let tcp_len = (frame.len() - tcp) as u64;
        let pseudo = sum16(0, &frame[ETH + 12..ETH + 20]) + 6 + tcp_len;
        put_be16(frame, tcp + 16, fold(pseudo));
        VnetHdr {
            flags: F_NEEDS_CSUM,
            gso_type: if mss.is_some() { GSO_TCPV4 } else { GSO_NONE },
            hdr_len: (tcp + 20) as u16,
            gso_size: mss.unwrap_or(0),
            csum_start: tcp as u16,
            csum_offset: 16,
        }
    }

    /// Whether the IPv4 header and TCP checksums of `frame` are correct.
    pub fn checksums_ok(frame: &[u8]) -> bool {
        let ihl = usize::from(frame[ETH] & 15) * 4;
        fold(sum16(0, &frame[ETH..ETH + ihl])) == 0xffff
            && be16(frame, ETH + ihl + 16) == tcp_checksum(frame)
            && usize::from(be16(frame, ETH + 2)) == frame.len() - ETH
    }
}

#[cfg(test)]
mod tests {
    use super::testing::*;
    use super::*;

    #[test]
    fn checksum_matches_rfc1071_example() {
        // RFC 1071 section 3: the sum of these words is 0xddf2.
        let data = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
        assert_eq!(checksum(&data), !0xddf2);
        // A known IPv4 header (from the Wikipedia worked example).
        let ip = [
            0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11, 0x00, 0x00, 0xc0, 0xa8,
            0x00, 0x01, 0xc0, 0xa8, 0x00, 0xc7,
        ];
        assert_eq!(checksum(&ip), 0xb861);
    }

    #[test]
    fn header_round_trips() {
        let h = VnetHdr {
            flags: 1,
            gso_type: 1,
            hdr_len: 54,
            gso_size: 1460,
            csum_start: 34,
            csum_offset: 16,
        };
        let raw = h.encode(3);
        assert_eq!(VnetHdr::decode(&raw), h);
        assert_eq!(&raw[10..], &[3, 0]);
    }

    #[test]
    fn completes_a_partial_checksum() {
        let payload: Vec<u8> = (0..333u32).map(|i| i as u8).collect();
        let good = tcp_frame(&payload, 0x18);
        let mut f = good.clone();
        let h = offload(&mut f, None);
        assert_ne!(f, good);
        complete_csum(&mut f, &h).unwrap();
        assert_eq!(f, good);
        let bad = VnetHdr {
            csum_start: 400,
            ..h
        };
        assert_eq!(complete_csum(&mut f, &bad), Err(Malformed));
    }

    #[test]
    fn segments_carry_the_stream_with_good_checksums() {
        let payload: Vec<u8> = (0..3001u32).map(|i| (i * 7) as u8).collect();
        // FIN|PSH|ACK|CWR
        let mut f = tcp_frame(&payload, 0x99);
        let h = offload(&mut f, Some(1000));
        assert_eq!(gso_count(&f, &h), Ok(4));
        assert_eq!(gso_headers(&f, &h), Ok(54));
        let mut joined = Vec::new();
        let mut out = [0u8; 2048];
        for i in 0..4 {
            let n = gso_segment(&f, &h, i, &mut out).unwrap();
            let s = &out[..n];
            assert!(checksums_ok(s), "segment {i}");
            assert_eq!(be16(s, ETH + 4), 0x1000 + i as u16);
            assert_eq!(be32(s, ETH + 24), 1000 + 1000 * i as u32);
            let flags = s[ETH + 33];
            assert_eq!(flags & 0x09 != 0, i == 3, "FIN/PSH only on the last");
            assert_eq!(flags & 0x80 != 0, i == 0, "CWR only on the first");
            assert_ne!(flags & 0x10, 0);
            joined.extend_from_slice(&s[54..]);
        }
        assert_eq!(joined, payload);
        assert_eq!(gso_segment(&f, &h, 4, &mut out), Err(Malformed));
        assert_eq!(gso_segment(&f, &h, 0, &mut out[..100]), Err(Malformed));
    }

    #[test]
    fn rejects_what_is_not_tcp4_tso() {
        let mut f = tcp_frame(&[1; 100], 0x10);
        let h = offload(&mut f, Some(10));
        let mut udp = f.clone();
        udp[ETH + 9] = 17;
        assert_eq!(gso_count(&udp, &h), Err(Malformed));
        let mut v6 = f.clone();
        v6[12..14].copy_from_slice(&[0x86, 0xdd]);
        assert_eq!(gso_count(&v6, &h), Err(Malformed));
        assert_eq!(gso_count(&f[..60], &h), Ok(1));
        assert_eq!(gso_count(&f[..54], &h), Err(Malformed), "no payload");
        let zero = VnetHdr { gso_size: 0, ..h };
        assert_eq!(gso_count(&f, &zero), Err(Malformed));
        // One byte per segment over a large payload exceeds the segment cap.
        let mut big = tcp_frame(&[0; 1000], 0x10);
        let h1 = offload(&mut big, Some(1));
        assert_eq!(gso_count(&big, &h1), Err(Malformed));
        let mut options = f.clone();
        options[ETH + 32] = 0xf0;
        assert_eq!(
            gso_count(&options[..80], &h),
            Err(Malformed),
            "data offset past the end"
        );
    }

    #[test]
    fn whole_and_describe_are_inverse_views() {
        let payload = vec![0x5a; 4000];
        let mut f = tcp_frame(&payload, 0x18);
        let h = offload(&mut f, Some(1460));
        // A guest leaves the IP total length of a TSO frame unspecified.
        put_be16(&mut f, ETH + 2, 0);
        gso_whole(&mut f, &h).unwrap();
        assert_eq!(usize::from(be16(&f, ETH + 2)), f.len() - ETH);
        assert_eq!(fold(sum16(0, &f[ETH..ETH + 20])), 0xffff);
        let d = gso_describe(&f, 1500).unwrap();
        assert_eq!(d, h);
        assert_eq!(gso_count(&f, &d), Ok(3));
        let mut out = [0u8; 2048];
        for i in 0..3 {
            let n = gso_segment(&f, &d, i, &mut out).unwrap();
            assert!(n <= 1514);
            assert!(checksums_ok(&out[..n]));
        }
        // Not oversized IP: the length field must cover the frame.
        let mut short = f.clone();
        put_be16(&mut short, ETH + 2, 100);
        assert_eq!(gso_describe(&short, 1500), Err(Malformed));
        assert_eq!(gso_describe(&f, 40), Err(Malformed));
    }
}
