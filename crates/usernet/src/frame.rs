// SPDX-License-Identifier: Apache-2.0
//! The stream framing shared with the monitor: a `u32` big-endian length
//! followed by one Ethernet frame.
//!
//! Before its first frame the helper's output carries one start report,
//! so that the monitor runs no guest on a network that failed to open (a
//! published port already taken, say). Its first four bytes are a length
//! no frame can have: zero for "started", `u32::MAX` for "failed", then a
//! `u32` big-endian length and that many bytes of UTF-8 saying why.

use std::io::{self, Read, Write};

pub const MIN_FRAME: usize = 14;
pub const MAX_FRAME: usize = 65536;

/// Reads one frame. `Ok(None)` is a clean end of stream at a frame
/// boundary; a length outside the valid range is an error, because after it
/// the stream can no longer be trusted to be in step.
pub fn read_frame(reader: &mut impl Read) -> io::Result<Option<Vec<u8>>> {
    let mut header = [0u8; 4];
    let mut got = 0;
    while got < 4 {
        match reader.read(&mut header[got..]) {
            Ok(0) if got == 0 => return Ok(None),
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => got += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    let len = u32::from_be_bytes(header) as usize;
    if !(MIN_FRAME..=MAX_FRAME).contains(&len) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("frame length {len} is outside {MIN_FRAME}..={MAX_FRAME}"),
        ));
    }
    let mut frame = vec![0u8; len];
    reader.read_exact(&mut frame)?;
    Ok(Some(frame))
}

/// Bytes of a failure report's message at most; a longer one is cut.
pub const MAX_REPORT: usize = 4096;

const STARTED: u32 = 0;
const FAILED: u32 = u32::MAX;

/// Writes the report that the network is up: everything it opens at start
/// is open, and frames follow.
pub fn write_started(out: &mut impl Write) -> io::Result<()> {
    out.write_all(&STARTED.to_be_bytes())?;
    out.flush()
}

/// Writes the report that the network could not start, and why.
pub fn write_failed(out: &mut impl Write, message: &str) -> io::Result<()> {
    let mut end = message.len().min(MAX_REPORT);
    while !message.is_char_boundary(end) {
        end -= 1;
    }
    let message = &message.as_bytes()[..end];
    let mut bytes = FAILED.to_be_bytes().to_vec();
    bytes.extend_from_slice(&(message.len() as u32).to_be_bytes());
    bytes.extend_from_slice(message);
    out.write_all(&bytes)?;
    out.flush()
}

/// Reads the start report: `Ok(Ok(()))` when the network started,
/// `Ok(Err(why))` when it said it could not. An end of stream or anything
/// else is an error: the helper died, or is not speaking this protocol.
pub fn read_start(reader: &mut impl Read) -> io::Result<Result<(), String>> {
    let mut word = [0u8; 4];
    reader.read_exact(&mut word)?;
    match u32::from_be_bytes(word) {
        STARTED => Ok(Ok(())),
        FAILED => {
            reader.read_exact(&mut word)?;
            let len = u32::from_be_bytes(word) as usize;
            if len > MAX_REPORT {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("start report of {len} bytes"),
                ));
            }
            let mut message = vec![0u8; len];
            reader.read_exact(&mut message)?;
            Ok(Err(String::from_utf8_lossy(&message).into_owned()))
        }
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{other:#x} where a start report belongs"),
        )),
    }
}

/// Appends `frame` with its length prefix to `out`.
pub fn push_frame(out: &mut Vec<u8>, frame: &[u8]) {
    debug_assert!((MIN_FRAME..=MAX_FRAME).contains(&frame.len()));
    out.extend_from_slice(&(frame.len() as u32).to_be_bytes());
    out.extend_from_slice(frame);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_and_ends_cleanly() {
        let mut bytes = Vec::new();
        push_frame(&mut bytes, &[7u8; 14]);
        push_frame(&mut bytes, &[9u8; 1514]);
        let mut reader = &bytes[..];
        assert_eq!(read_frame(&mut reader).unwrap().unwrap(), vec![7u8; 14]);
        assert_eq!(read_frame(&mut reader).unwrap().unwrap().len(), 1514);
        assert!(read_frame(&mut reader).unwrap().is_none());
    }

    #[test]
    fn rejects_bad_lengths_and_truncation() {
        for len in [0u32, 13, 65537, u32::MAX] {
            let bytes = len.to_be_bytes();
            assert!(read_frame(&mut &bytes[..]).is_err(), "{len}");
        }
        // End of stream inside a header or a frame is not a clean end.
        assert!(read_frame(&mut &[0u8, 0][..]).is_err());
        let mut bytes = 100u32.to_be_bytes().to_vec();
        bytes.extend_from_slice(&[0; 50]);
        assert!(read_frame(&mut &bytes[..]).is_err());
    }

    #[test]
    fn start_reports_round_trip_and_are_never_frames() {
        let mut bytes = Vec::new();
        write_started(&mut bytes).unwrap();
        assert_eq!(read_start(&mut &bytes[..]).unwrap(), Ok(()));
        assert!(read_frame(&mut &bytes[..]).is_err());

        let mut bytes = Vec::new();
        write_failed(&mut bytes, "TCP forward 0.0.0.0:8080: in use").unwrap();
        assert_eq!(
            read_start(&mut &bytes[..]).unwrap(),
            Err("TCP forward 0.0.0.0:8080: in use".to_string())
        );
        assert!(read_frame(&mut &bytes[..]).is_err());

        // A long message is cut, on a character boundary.
        let mut bytes = Vec::new();
        write_failed(&mut bytes, &"é".repeat(MAX_REPORT)).unwrap();
        let message = read_start(&mut &bytes[..]).unwrap().unwrap_err();
        assert_eq!(message.len(), MAX_REPORT);

        // A frame, nothing at all, or a report too long are not reports.
        let mut bytes = Vec::new();
        push_frame(&mut bytes, &[7u8; 14]);
        assert!(read_start(&mut &bytes[..]).is_err());
        assert!(read_start(&mut &[][..]).is_err());
        let mut bytes = u32::MAX.to_be_bytes().to_vec();
        bytes.extend_from_slice(&(MAX_REPORT as u32 + 1).to_be_bytes());
        assert!(read_start(&mut &bytes[..]).is_err());
    }
}
