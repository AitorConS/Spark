// SPDX-License-Identifier: Apache-2.0
//! The control channel's wire protocol (`contract/control.md`).
//!
//! Frames are `u32 length | u8 type | body`, little-endian. This module
//! only encodes and decodes; the VMM decides what to do with messages.

pub const MAX_FRAME: usize = 1 << 20;

pub const FEATURE_SIGNAL: u32 = 1 << 0;
pub const FEATURE_FORK: u32 = 1 << 1;
/// Features this host understands.
pub const HOST_FEATURES: u32 = FEATURE_SIGNAL | FEATURE_FORK;

const T_HELLO: u8 = 0x01;
const T_READY: u8 = 0x02;
const T_EXIT: u8 = 0x03;
const T_SHUTDOWN_ACK: u8 = 0x04;
const T_LOG: u8 = 0x81;
const T_CONFIG: u8 = 0x10;
const T_SHUTDOWN: u8 = 0x11;
const T_SIGNAL: u8 = 0x12;
const T_PING: u8 = 0x90;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtocolError {
    /// A frame of length zero or above [`MAX_FRAME`].
    BadLength(u32),
    /// A mandatory message type (bit 7 clear) this side does not know.
    UnknownType(u8),
    /// A body that ends early, has trailing bytes or is not valid UTF-8.
    Malformed(u8),
}

impl std::fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProtocolError::BadLength(n) => write!(f, "control frame of {n} bytes"),
            ProtocolError::UnknownType(t) => write!(f, "unknown control message {t:#04x}"),
            ProtocolError::Malformed(t) => write!(f, "malformed control message {t:#04x}"),
        }
    }
}
impl std::error::Error for ProtocolError {}

/// Guest to host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuestMessage {
    Hello {
        version: u16,
        features: u32,
        kernel: String,
    },
    Ready,
    Exit {
        code: i32,
    },
    ShutdownAck {
        id: u64,
    },
    Log {
        level: u8,
        text: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NetConfig {
    pub mac: [u8; 6],
    pub prefix: u8,
    pub address: [u8; 4],
    /// `0.0.0.0` for none.
    pub gateway: [u8; 4],
    pub mtu: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MountConfig {
    /// 0: virtio-blk volume. 1: virtio-9p shared directory.
    pub class: u8,
    pub read_only: bool,
    pub slot: u8,
    pub tag: String,
    pub path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Config {
    pub version: u16,
    pub features: u32,
    pub boot_time_ns: u64,
    pub hostname: String,
    pub env: Vec<(String, String)>,
    pub nets: Vec<NetConfig>,
    pub mounts: Vec<MountConfig>,
    pub dns: Vec<String>,
}

/// Host to guest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostMessage {
    Config(Config),
    Shutdown { id: u64, grace_ms: u32, signal: u8 },
    Signal { signal: u8 },
    Ping(u64),
}

struct Writer(Vec<u8>);

impl Writer {
    fn new(kind: u8) -> Self {
        Self(vec![0, 0, 0, 0, kind])
    }
    fn u8(&mut self, v: u8) {
        self.0.push(v);
    }
    fn u16(&mut self, v: u16) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn bytes(&mut self, v: &[u8]) {
        self.0.extend_from_slice(v);
    }
    fn str(&mut self, v: &str) -> Result<(), ProtocolError> {
        let len = u16::try_from(v.len()).map_err(|_| ProtocolError::Malformed(self.0[4]))?;
        self.u16(len);
        self.bytes(v.as_bytes());
        Ok(())
    }
    fn count(&mut self, n: usize) -> Result<(), ProtocolError> {
        self.u16(u16::try_from(n).map_err(|_| ProtocolError::Malformed(self.0[4]))?);
        Ok(())
    }
    fn finish(mut self) -> Result<Vec<u8>, ProtocolError> {
        let len = self.0.len() - 4;
        if len > MAX_FRAME {
            return Err(ProtocolError::BadLength(len as u32));
        }
        self.0[..4].copy_from_slice(&(len as u32).to_le_bytes());
        Ok(self.0)
    }
}

struct Reader<'a> {
    kind: u8,
    data: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], ProtocolError> {
        if self.data.len() < n {
            return Err(ProtocolError::Malformed(self.kind));
        }
        let (head, tail) = self.data.split_at(n);
        self.data = tail;
        Ok(head)
    }
    fn u8(&mut self) -> Result<u8, ProtocolError> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, ProtocolError> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }
    fn u32(&mut self) -> Result<u32, ProtocolError> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> Result<u64, ProtocolError> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N], ProtocolError> {
        Ok(self.take(N)?.try_into().unwrap())
    }
    fn str(&mut self) -> Result<String, ProtocolError> {
        let len = usize::from(self.u16()?);
        String::from_utf8(self.take(len)?.to_vec()).map_err(|_| ProtocolError::Malformed(self.kind))
    }
    fn end(self) -> Result<(), ProtocolError> {
        if self.data.is_empty() {
            Ok(())
        } else {
            Err(ProtocolError::Malformed(self.kind))
        }
    }
}

impl GuestMessage {
    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        let w = match self {
            GuestMessage::Hello {
                version,
                features,
                kernel,
            } => {
                let mut w = Writer::new(T_HELLO);
                w.u16(*version);
                w.u32(*features);
                w.str(kernel)?;
                w
            }
            GuestMessage::Ready => Writer::new(T_READY),
            GuestMessage::Exit { code } => {
                let mut w = Writer::new(T_EXIT);
                w.u32(*code as u32);
                w
            }
            GuestMessage::ShutdownAck { id } => {
                let mut w = Writer::new(T_SHUTDOWN_ACK);
                w.u64(*id);
                w
            }
            GuestMessage::Log { level, text } => {
                let mut w = Writer::new(T_LOG);
                w.u8(*level);
                w.str(text)?;
                w
            }
        };
        w.finish()
    }

    /// Decodes one frame body. `Ok(None)` for an optional type this side
    /// does not know.
    pub fn decode(kind: u8, body: &[u8]) -> Result<Option<Self>, ProtocolError> {
        let mut r = Reader { kind, data: body };
        let message = match kind {
            T_HELLO => GuestMessage::Hello {
                version: r.u16()?,
                features: r.u32()?,
                kernel: r.str()?,
            },
            T_READY => GuestMessage::Ready,
            T_EXIT => GuestMessage::Exit {
                code: r.u32()? as i32,
            },
            T_SHUTDOWN_ACK => GuestMessage::ShutdownAck { id: r.u64()? },
            T_LOG => GuestMessage::Log {
                level: r.u8()?,
                text: r.str()?,
            },
            k if k & 0x80 != 0 => return Ok(None),
            k => return Err(ProtocolError::UnknownType(k)),
        };
        r.end()?;
        Ok(Some(message))
    }
}

impl HostMessage {
    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        let w = match self {
            HostMessage::Config(c) => {
                let mut w = Writer::new(T_CONFIG);
                w.u16(c.version);
                w.u32(c.features);
                w.u64(c.boot_time_ns);
                w.str(&c.hostname)?;
                w.count(c.env.len())?;
                for (k, v) in &c.env {
                    w.str(k)?;
                    w.str(v)?;
                }
                w.count(c.nets.len())?;
                for n in &c.nets {
                    w.bytes(&n.mac);
                    w.u8(n.prefix);
                    w.bytes(&n.address);
                    w.bytes(&n.gateway);
                    w.u16(n.mtu);
                }
                w.count(c.mounts.len())?;
                for m in &c.mounts {
                    w.u8(m.class);
                    w.u8(u8::from(m.read_only));
                    w.u8(m.slot);
                    w.str(&m.tag)?;
                    w.str(&m.path)?;
                }
                w.count(c.dns.len())?;
                for d in &c.dns {
                    w.str(d)?;
                }
                w
            }
            HostMessage::Shutdown {
                id,
                grace_ms,
                signal,
            } => {
                let mut w = Writer::new(T_SHUTDOWN);
                w.u64(*id);
                w.u32(*grace_ms);
                w.u8(*signal);
                w
            }
            HostMessage::Signal { signal } => {
                let mut w = Writer::new(T_SIGNAL);
                w.u8(*signal);
                w
            }
            HostMessage::Ping(v) => {
                let mut w = Writer::new(T_PING);
                w.u64(*v);
                w
            }
        };
        w.finish()
    }

    pub fn decode(kind: u8, body: &[u8]) -> Result<Option<Self>, ProtocolError> {
        let mut r = Reader { kind, data: body };
        let message = match kind {
            T_CONFIG => {
                let mut c = Config {
                    version: r.u16()?,
                    features: r.u32()?,
                    boot_time_ns: r.u64()?,
                    hostname: r.str()?,
                    ..Default::default()
                };
                for _ in 0..r.u16()? {
                    c.env.push((r.str()?, r.str()?));
                }
                for _ in 0..r.u16()? {
                    c.nets.push(NetConfig {
                        mac: r.array()?,
                        prefix: r.u8()?,
                        address: r.array()?,
                        gateway: r.array()?,
                        mtu: r.u16()?,
                    });
                }
                for _ in 0..r.u16()? {
                    c.mounts.push(MountConfig {
                        class: r.u8()?,
                        read_only: r.u8()? & 1 != 0,
                        slot: r.u8()?,
                        tag: r.str()?,
                        path: r.str()?,
                    });
                }
                for _ in 0..r.u16()? {
                    c.dns.push(r.str()?);
                }
                HostMessage::Config(c)
            }
            T_SHUTDOWN => HostMessage::Shutdown {
                id: r.u64()?,
                grace_ms: r.u32()?,
                signal: r.u8()?,
            },
            T_SIGNAL => HostMessage::Signal { signal: r.u8()? },
            T_PING => HostMessage::Ping(r.u64()?),
            k if k & 0x80 != 0 => return Ok(None),
            k => return Err(ProtocolError::UnknownType(k)),
        };
        r.end()?;
        Ok(Some(message))
    }
}

/// Reassembles frames from a byte stream that arrives in arbitrary pieces.
#[derive(Default)]
pub struct FrameReader {
    buffer: Vec<u8>,
}

impl FrameReader {
    /// The bytes of a frame that has not arrived whole yet.
    pub fn pending(&self) -> &[u8] {
        &self.buffer
    }

    pub fn push(&mut self, data: &[u8]) {
        self.buffer.extend_from_slice(data);
    }

    /// The next complete frame as `(type, body)`. The length is checked
    /// before any of the body is buffered beyond it.
    pub fn next_frame(&mut self) -> Result<Option<(u8, Vec<u8>)>, ProtocolError> {
        if self.buffer.len() < 4 {
            return Ok(None);
        }
        let len = u32::from_le_bytes(self.buffer[..4].try_into().unwrap());
        if len == 0 || len as usize > MAX_FRAME {
            return Err(ProtocolError::BadLength(len));
        }
        let end = 4 + len as usize;
        if self.buffer.len() < end {
            return Ok(None);
        }
        let kind = self.buffer[4];
        let body = self.buffer[5..end].to_vec();
        self.buffer.drain(..end);
        Ok(Some((kind, body)))
    }

    /// Bytes buffered towards an incomplete frame.
    pub fn buffered(&self) -> usize {
        self.buffer.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> Config {
        Config {
            version: 1,
            features: FEATURE_SIGNAL,
            boot_time_ns: 1_700_000_000_000_000_000,
            hostname: "web".into(),
            env: vec![
                ("PORT".into(), "8080".into()),
                ("EMPTY".into(), String::new()),
            ],
            nets: vec![NetConfig {
                mac: [2, 0, 0, 0, 0, 1],
                prefix: 24,
                address: [10, 0, 0, 2],
                gateway: [10, 0, 0, 1],
                mtu: 9000,
            }],
            mounts: vec![MountConfig {
                class: 0,
                read_only: true,
                slot: 9,
                tag: "data".into(),
                path: "/var/lib/data".into(),
            }],
            dns: vec!["10.0.0.1".into()],
        }
    }

    fn split(frame: &[u8]) -> (u8, &[u8]) {
        assert_eq!(
            u32::from_le_bytes(frame[..4].try_into().unwrap()) as usize,
            frame.len() - 4
        );
        (frame[4], &frame[5..])
    }

    #[test]
    fn host_messages_round_trip() {
        for m in [
            HostMessage::Config(config()),
            HostMessage::Config(Config::default()),
            HostMessage::Shutdown {
                id: 7,
                grace_ms: 30_000,
                signal: 15,
            },
            HostMessage::Signal { signal: 10 },
            HostMessage::Ping(u64::MAX),
        ] {
            let frame = m.encode().unwrap();
            let (kind, body) = split(&frame);
            assert_eq!(HostMessage::decode(kind, body).unwrap(), Some(m));
        }
    }

    #[test]
    fn guest_messages_round_trip() {
        for m in [
            GuestMessage::Hello {
                version: 1,
                features: 3,
                kernel: "jerboa-kernel 0.1".into(),
            },
            GuestMessage::Ready,
            GuestMessage::Exit { code: -1 },
            GuestMessage::Exit { code: 137 },
            GuestMessage::ShutdownAck { id: 9 },
            GuestMessage::Log {
                level: 2,
                text: "mounted /data".into(),
            },
        ] {
            let frame = m.encode().unwrap();
            let (kind, body) = split(&frame);
            assert_eq!(GuestMessage::decode(kind, body).unwrap(), Some(m));
        }
    }

    #[test]
    fn every_truncation_of_a_body_is_rejected() {
        let frame = HostMessage::Config(config()).encode().unwrap();
        let (kind, body) = split(&frame);
        for n in 0..body.len() {
            assert_eq!(
                HostMessage::decode(kind, &body[..n]),
                Err(ProtocolError::Malformed(kind)),
                "length {n}"
            );
        }
        let mut long = body.to_vec();
        long.push(0);
        assert!(HostMessage::decode(kind, &long).is_err(), "trailing byte");
    }

    #[test]
    fn unknown_types_are_ignored_only_when_optional() {
        assert_eq!(GuestMessage::decode(0xf0, b"anything"), Ok(None));
        assert_eq!(
            GuestMessage::decode(0x70, b""),
            Err(ProtocolError::UnknownType(0x70))
        );
        assert_eq!(HostMessage::decode(0xf0, b""), Ok(None));
        assert_eq!(
            HostMessage::decode(0x01, b""),
            Err(ProtocolError::UnknownType(0x01))
        );
    }

    #[test]
    fn rejects_text_that_is_not_utf8() {
        let mut body = vec![1, 0, 0, 0, 0, 0, 2, 0, 0xff, 0xfe];
        assert!(GuestMessage::decode(T_HELLO, &body).is_err());
        body[8] = b'o';
        body[9] = b'k';
        assert!(GuestMessage::decode(T_HELLO, &body).is_ok());
    }

    #[test]
    fn reassembles_frames_from_any_fragmentation() {
        let mut stream = GuestMessage::Ready.encode().unwrap();
        stream.extend(GuestMessage::Exit { code: 3 }.encode().unwrap());
        for chunk in 1..stream.len() {
            let mut reader = FrameReader::default();
            let mut seen = Vec::new();
            for piece in stream.chunks(chunk) {
                reader.push(piece);
                while let Some((kind, body)) = reader.next_frame().unwrap() {
                    seen.push(GuestMessage::decode(kind, &body).unwrap().unwrap());
                }
            }
            assert_eq!(seen, [GuestMessage::Ready, GuestMessage::Exit { code: 3 }]);
            assert_eq!(reader.buffered(), 0);
        }
    }

    #[test]
    fn rejects_frame_lengths_before_buffering_them() {
        let mut reader = FrameReader::default();
        reader.push(&0u32.to_le_bytes());
        assert_eq!(reader.next_frame(), Err(ProtocolError::BadLength(0)));
        let mut reader = FrameReader::default();
        reader.push(&(MAX_FRAME as u32 + 1).to_le_bytes());
        assert!(reader.next_frame().is_err());
        let mut reader = FrameReader::default();
        reader.push(&(MAX_FRAME as u32).to_le_bytes());
        assert_eq!(reader.next_frame(), Ok(None));
    }

    #[test]
    fn refuses_to_encode_what_the_format_cannot_carry() {
        let m = GuestMessage::Log {
            level: 0,
            text: "x".repeat(70_000),
        };
        assert!(m.encode().is_err());
    }
}
