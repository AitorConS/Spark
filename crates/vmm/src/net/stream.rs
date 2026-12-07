// SPDX-License-Identifier: Apache-2.0
//! Ethernet over a byte stream: each frame is a `u32` big-endian length
//! followed by that many bytes (14 to 65536), the framing of QEMU's stream
//! netdev and of the Jerboa switch.
//!
//! A [`Link`] is the device's backend. Connections come and go under it: a
//! Unix socket that is reconnected, or the pipes of a helper process. While
//! there is none the guest's frames are discarded, as on an unplugged cable.

use spark_core::virtio::net::{
    LinkCaps, MAX_FRAME, MIN_FRAME, Net, NetBackend, SWITCH_CAPS_ETHERTYPE,
};
use std::collections::VecDeque;
use std::io::{self, BufWriter, Read, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};

/// Bytes of frames queued for a connection that is slow to take them. Past
/// this the device keeps the frame in the guest's queue: backpressure, not
/// loss.
pub const TX_QUEUE_BYTES: usize = 1 << 20;

/// Version of the capability protocol this monitor speaks.
const CAPS_VERSION: u8 = 1;
/// The sender takes whole TSO frames.
const CAPS_LARGE: u8 = 1;
/// Size of the answer: a minimum Ethernet frame.
const CAPS_ANSWER: usize = 60;

struct Tx {
    connected: bool,
    queue: VecDeque<Vec<u8>>,
    bytes: usize,
}

/// The backend of one virtio-net device.
pub struct Link {
    net: Arc<Net>,
    tx: Mutex<Tx>,
    wake: Condvar,
    /// Guest frames discarded because no connection was up.
    pub dropped_packets: AtomicU64,
    pub dropped_bytes: AtomicU64,
}

impl NetBackend for Link {
    fn send(&self, frame: &[u8]) -> bool {
        let mut tx = self.tx.lock().unwrap();
        if !tx.connected {
            self.count_drop(frame.len());
            return true;
        }
        if tx.bytes + frame.len() > TX_QUEUE_BYTES {
            return false;
        }
        tx.bytes += frame.len();
        tx.queue.push_back(frame.to_vec());
        self.wake.notify_all();
        true
    }
}

/// Parses the switch's capability frame addressed to `mac`. `None` for a
/// frame that is malformed or meant for someone else.
fn parse_caps(frame: &[u8], mac: &[u8; 6]) -> Option<LinkCaps> {
    if frame.len() < 22 || &frame[14..18] != b"JRBC" || frame[18] != CAPS_VERSION {
        return None;
    }
    let mtu = u16::from_be_bytes([frame[20], frame[21]]);
    if frame[..6] != mac[..] || !(576..=9000).contains(&mtu) {
        return None;
    }
    Some(LinkCaps {
        mtu,
        large: frame[19] & CAPS_LARGE != 0,
        gateway: frame[6..12].try_into().unwrap(),
    })
}

/// The monitor's answer: it takes whole frames too (the device segments
/// them for a guest that does not).
fn caps_answer(caps: &LinkCaps, mac: &[u8; 6]) -> Vec<u8> {
    let mut f = vec![0u8; CAPS_ANSWER];
    f[..6].copy_from_slice(&caps.gateway);
    f[6..12].copy_from_slice(mac);
    f[12..14].copy_from_slice(&SWITCH_CAPS_ETHERTYPE.to_be_bytes());
    f[14..18].copy_from_slice(b"JRBC");
    f[18] = CAPS_VERSION;
    f[19] = CAPS_LARGE;
    f
}

impl Link {
    /// Creates the link and makes it the backend of `net`.
    pub fn new(net: Arc<Net>) -> Arc<Self> {
        let link = Arc::new(Self {
            net: net.clone(),
            tx: Mutex::new(Tx {
                connected: false,
                queue: VecDeque::new(),
                bytes: 0,
            }),
            wake: Condvar::new(),
            dropped_packets: AtomicU64::new(0),
            dropped_bytes: AtomicU64::new(0),
        });
        net.attach(link.clone());
        link
    }

    fn count_drop(&self, len: usize) {
        self.dropped_packets.fetch_add(1, Ordering::Relaxed);
        self.dropped_bytes.fetch_add(len as u64, Ordering::Relaxed);
    }

    /// Ends the current connection's transmit side and discards what was
    /// queued for it.
    fn disconnect(&self) {
        let mut tx = self.tx.lock().unwrap();
        tx.connected = false;
        for frame in std::mem::take(&mut tx.queue) {
            self.count_drop(frame.len());
        }
        tx.bytes = 0;
        self.wake.notify_all();
    }

    /// Writes queued frames until the connection ends.
    fn write_loop(&self, writer: impl Write) -> io::Result<()> {
        let mut writer = BufWriter::with_capacity(128 * 1024, writer);
        let result = self.write_frames(&mut writer);
        // The connection is over: what is still buffered has nowhere to go,
        // and flushing it on drop could block on a peer that stopped reading.
        drop(writer.into_parts());
        result
    }

    fn write_frames(&self, writer: &mut BufWriter<impl Write>) -> io::Result<()> {
        loop {
            let frame = {
                let mut tx = self.tx.lock().unwrap();
                loop {
                    if !tx.connected {
                        return Ok(());
                    }
                    if let Some(frame) = tx.queue.pop_front() {
                        tx.bytes -= frame.len();
                        break Some(frame);
                    }
                    // Nothing else queued: what was written must leave now.
                    if !writer.buffer().is_empty() {
                        break None;
                    }
                    tx = self.wake.wait(tx).unwrap();
                }
            };
            match frame {
                Some(frame) => {
                    writer.write_all(&(frame.len() as u32).to_be_bytes())?;
                    writer.write_all(&frame)?;
                }
                None => writer.flush()?,
            }
        }
    }

    /// Reads frames into the device until the stream ends or breaks its
    /// framing.
    fn read_loop(&self, reader: impl Read) -> io::Result<()> {
        // One read takes every frame the stream holds, instead of two
        // reads for each. Nothing waits in the buffer: a read returns
        // with what there is.
        let mut reader = std::io::BufReader::with_capacity(128 * 1024, reader);
        let mac = self.net.mac();
        let mut frame = vec![0u8; MAX_FRAME];
        let mut first = true;
        loop {
            let mut length = [0u8; 4];
            reader.read_exact(&mut length)?;
            let len = u32::from_be_bytes(length) as usize;
            if !(MIN_FRAME..=MAX_FRAME).contains(&len) {
                // The stream cannot be resynchronised after a bad length.
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("frame of {len} bytes"),
                ));
            }
            let frame = &mut frame[..len];
            reader.read_exact(frame)?;
            let capability = u16::from_be_bytes([frame[12], frame[13]]) == SWITCH_CAPS_ETHERTYPE;
            if capability {
                // Capabilities are the switch's word only as the first frame
                // of a link; anywhere else the frame is not its
                // announcement, and it never reaches the guest.
                if first && let Some(caps) = parse_caps(frame, &mac) {
                    self.net.set_link(Some(caps));
                    // Queued ahead of anything the guest sends on this link
                    // only by chance; the switch accepts it at any time.
                    self.send(&caps_answer(&caps, &mac));
                }
            } else {
                self.net.receive(frame);
            }
            first = false;
        }
    }

    /// Serves one connection until it ends, then leaves the link down.
    /// `hangup` must make a blocked read of `reader` return; it is called
    /// when the write side fails first.
    pub fn serve(
        &self,
        reader: impl Read,
        writer: impl Write + Send,
        hangup: impl Fn() + Sync,
    ) -> io::Error {
        {
            let mut tx = self.tx.lock().unwrap();
            tx.connected = true;
        }
        self.net.set_link(None);
        let hangup = &hangup;
        let error = std::thread::scope(|scope| {
            let writing = scope.spawn(move || {
                let result = self.write_loop(writer);
                if result.is_err() {
                    hangup();
                }
                result
            });
            let read = self.read_loop(reader);
            self.disconnect();
            let wrote = writing.join().unwrap_or(Ok(()));
            // The write error, when there is one, is the cause.
            wrote.err().or(read.err())
        });
        self.net.set_link(None);
        error.unwrap_or_else(|| io::ErrorKind::UnexpectedEof.into())
    }

    /// Whether a connection is up.
    #[cfg(test)]
    pub fn connected(&self) -> bool {
        self.tx.lock().unwrap().connected
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::time::Duration;

    const MAC: [u8; 6] = [2, 0, 0, 0, 0, 1];
    const GW: [u8; 6] = [2, 0, 0, 0, 0, 2];

    /// One direction of an in-process byte pipe.
    struct PipeReader(mpsc::Receiver<Vec<u8>>, Vec<u8>);
    struct PipeWriter(mpsc::Sender<Vec<u8>>);
    fn pipe() -> (PipeWriter, PipeReader) {
        let (tx, rx) = mpsc::channel();
        (PipeWriter(tx), PipeReader(rx, Vec::new()))
    }
    impl Read for PipeReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.1.is_empty() {
                match self.0.recv() {
                    Ok(bytes) => self.1 = bytes,
                    Err(_) => return Ok(0),
                }
            }
            let n = buf.len().min(self.1.len());
            buf[..n].copy_from_slice(&self.1[..n]);
            self.1.drain(..n);
            Ok(n)
        }
    }
    impl Write for PipeWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0
                .send(buf.to_vec())
                .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn framed(frame: &[u8]) -> Vec<u8> {
        let mut out = (frame.len() as u32).to_be_bytes().to_vec();
        out.extend_from_slice(frame);
        out
    }

    fn read_frame(r: &mut PipeReader) -> Vec<u8> {
        let mut len = [0u8; 4];
        r.read_exact(&mut len).unwrap();
        let mut frame = vec![0; u32::from_be_bytes(len) as usize];
        r.read_exact(&mut frame).unwrap();
        frame
    }

    fn caps_frame(mtu: u16) -> Vec<u8> {
        let mut f = vec![0u8; 60];
        f[..6].copy_from_slice(&MAC);
        f[6..12].copy_from_slice(&GW);
        f[12..14].copy_from_slice(&[0x88, 0xb5]);
        f[14..18].copy_from_slice(b"JRBC");
        f[18] = 1;
        f[19] = 1;
        f[20..22].copy_from_slice(&mtu.to_be_bytes());
        f
    }

    #[test]
    fn capability_frames_parse_strictly() {
        let caps = parse_caps(&caps_frame(9000), &MAC).unwrap();
        assert_eq!(
            caps,
            LinkCaps {
                mtu: 9000,
                large: true,
                gateway: GW
            }
        );
        assert!(parse_caps(&caps_frame(500), &MAC).is_none());
        assert!(parse_caps(&caps_frame(9001), &MAC).is_none());
        assert!(parse_caps(&caps_frame(1500), &[2, 0, 0, 0, 0, 7]).is_none());
        let mut v2 = caps_frame(1500);
        v2[18] = 2;
        assert!(parse_caps(&v2, &MAC).is_none());
        assert!(parse_caps(&caps_frame(1500)[..21], &MAC).is_none());
        let answer = caps_answer(&caps, &MAC);
        assert_eq!(answer.len(), 60);
        assert_eq!(&answer[..6], &GW);
        assert_eq!(&answer[6..12], &MAC);
        assert_eq!(&answer[12..20], b"\x88\xb5JRBC\x01\x01");
    }

    #[test]
    fn a_link_carries_frames_answers_capabilities_and_goes_down() {
        let net = Arc::new(Net::new(MAC, 1500, 0, 0));
        let link = Link::new(net.clone());
        // Down: the frame is taken and discarded.
        assert!(link.send(&[0; 60]));
        assert_eq!(link.dropped_packets.load(Ordering::SeqCst), 1);

        let (to_link, link_reads) = pipe();
        let (link_writes, mut from_link) = pipe();
        let serving = {
            let link = link.clone();
            std::thread::spawn(move || link.serve(link_reads, link_writes, || {}))
        };
        // The switch announces itself; the monitor answers.
        to_link.0.send(framed(&caps_frame(1500))).unwrap();
        let answer = read_frame(&mut from_link);
        assert_eq!(&answer[12..20], b"\x88\xb5JRBC\x01\x01");
        assert!(link.connected());
        // Guest frames leave in order, each with its length.
        let mut a = vec![0xaa; 100];
        a[12] = 8;
        assert!(link.send(&a));
        assert!(link.send(&[0xbb; 64]));
        assert_eq!(read_frame(&mut from_link), a);
        assert_eq!(read_frame(&mut from_link), vec![0xbb; 64]);
        // A capability frame later in the link is not delivered or obeyed,
        // and frames for a device without a driver are counted as drops.
        to_link.0.send(framed(&caps_frame(9000))).unwrap();
        to_link.0.send(framed(&[0x11; 60])).unwrap();
        for _ in 0..1000 {
            if net.stats().rx_dropped_packets.load(Ordering::SeqCst) == 1 {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(net.stats().rx_dropped_packets.load(Ordering::SeqCst), 1);
        // A length outside the framing ends the link.
        to_link.0.send(13u32.to_be_bytes().to_vec()).unwrap();
        let error = serving.join().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(!link.connected());
        assert!(link.send(&[0; 60]));
        assert_eq!(link.dropped_packets.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn a_slow_peer_is_backpressure_until_the_link_drops() {
        let net = Arc::new(Net::new(MAC, 1500, 0, 0));
        let link = Link::new(net);
        struct Stuck(mpsc::Receiver<()>);
        impl Write for Stuck {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                let _ = self.0.recv();
                Err(io::ErrorKind::BrokenPipe.into())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let (release, held) = mpsc::channel();
        let (to_link, link_reads) = pipe();
        let hung = Arc::new(Mutex::new(Some(to_link)));
        let serving = {
            let (link, hung) = (link.clone(), hung.clone());
            std::thread::spawn(move || {
                link.serve(link_reads, Stuck(held), move || {
                    hung.lock().unwrap().take();
                })
            })
        };
        while !link.connected() {
            std::thread::sleep(Duration::from_millis(1));
        }
        let frame = vec![0u8; 60000];
        let mut accepted = 0;
        while link.send(&frame) {
            accepted += 1;
            assert!(accepted < 1000, "the queue must be bounded");
        }
        assert!(accepted >= TX_QUEUE_BYTES / frame.len());
        // The writer fails: it hangs up the reader and the link goes down.
        release.send(()).unwrap();
        let error = serving.join().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
        assert!(link.send(&frame), "down again: discarded");
    }
}
