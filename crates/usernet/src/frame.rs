// SPDX-License-Identifier: Apache-2.0
//! The stream framing shared with the monitor: a `u32` big-endian length
//! followed by one Ethernet frame.

use std::io::{self, Read};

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
}
