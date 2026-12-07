// SPDX-License-Identifier: Apache-2.0
//! A record of every write a disk is sent, for power-cut testing.
//!
//! The format is Linux's `dm-log-writes`, which is also what QEMU's
//! `blklogwrites` driver writes, so the tools that read one read the other:
//! a 512-byte sector with a header (magic, version 1, the number of
//! entries, the sector size), then per request a sector with where, how
//! many sectors and what kind (`flags`), followed by the data of a write.
//! Requests are recorded in the order the disk completes them; a flush is
//! recorded once it has succeeded, so every write before it in the record
//! is one the flush covered. Write-zeroes is recorded as a write of zeros,
//! the way QEMU records it.
//!
//! A development tool: the record holds every byte written.

use super::block::DiskBackend;
use crate::mem::HostSlice;
use std::fs::File;
use std::io::{self, Seek, SeekFrom, Write};
use std::sync::{Arc, Mutex};

const SECTOR: u64 = 512;
const MAGIC: u64 = 0x6a_7366_7773_6872;
const FLAG_FLUSH: u64 = 1;
const FLAG_DISCARD: u64 = 4;

struct Log {
    file: File,
    entries: u64,
    /// Where the next entry goes.
    end: u64,
}

impl Log {
    fn header(&mut self) -> io::Result<()> {
        let mut h = [0u8; SECTOR as usize];
        h[0..8].copy_from_slice(&MAGIC.to_le_bytes());
        h[8..16].copy_from_slice(&1u64.to_le_bytes());
        h[16..24].copy_from_slice(&self.entries.to_le_bytes());
        h[24..28].copy_from_slice(&(SECTOR as u32).to_le_bytes());
        self.file.seek(SeekFrom::Start(0))?;
        self.file.write_all(&h)
    }

    /// Appends one entry and counts it in the header, so a record cut
    /// short (the VM killed) still reads up to its last whole entry.
    fn append(&mut self, sector: u64, sectors: u64, flags: u64, data: &[u8]) -> io::Result<()> {
        let mut e = [0u8; SECTOR as usize];
        e[0..8].copy_from_slice(&sector.to_le_bytes());
        e[8..16].copy_from_slice(&sectors.to_le_bytes());
        e[16..24].copy_from_slice(&flags.to_le_bytes());
        e[24..32].copy_from_slice(&(data.len() as u64).to_le_bytes());
        self.file.seek(SeekFrom::Start(self.end))?;
        self.file.write_all(&e)?;
        self.file.write_all(data)?;
        self.end += SECTOR + data.len() as u64;
        self.entries += 1;
        self.header()
    }
}

/// A disk that records what it is sent.
pub struct LoggedDisk {
    inner: Arc<dyn DiskBackend>,
    log: Mutex<Log>,
}

impl LoggedDisk {
    /// Records the writes to `inner` in `file`, which is emptied first.
    pub fn new(inner: Arc<dyn DiskBackend>, file: File) -> io::Result<Self> {
        file.set_len(0)?;
        let mut log = Log {
            file,
            entries: 0,
            end: SECTOR,
        };
        log.header()?;
        Ok(Self {
            inner,
            log: Mutex::new(log),
        })
    }

    fn record(&self, sector: u64, sectors: u64, flags: u64, data: &[u8]) -> io::Result<()> {
        self.log
            .lock()
            .unwrap()
            .append(sector, sectors, flags, data)
            .map_err(|e| io::Error::new(e.kind(), format!("write log: {e}")))
    }
}

impl DiskBackend for LoggedDisk {
    fn len(&self) -> u64 {
        self.inner.len()
    }

    fn read_at(&self, bufs: &[HostSlice], offset: u64) -> io::Result<usize> {
        self.inner.read_at(bufs, offset)
    }

    /// Copies the data first, so the record holds exactly what reached the
    /// disk even if the guest changes its buffers meanwhile, and writes all
    /// of it before recording one entry.
    fn write_at(&self, bufs: &[HostSlice], offset: u64) -> io::Result<usize> {
        let mut data = Vec::with_capacity(bufs.iter().map(|b| b.len).sum());
        for b in bufs {
            // SAFETY: a range of guest memory the device validated; it stays
            // mapped while the request is in flight.
            data.extend_from_slice(unsafe { std::slice::from_raw_parts(b.ptr, b.len) });
        }
        if !offset.is_multiple_of(SECTOR) || !(data.len() as u64).is_multiple_of(SECTOR) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "write log: a write not in whole sectors",
            ));
        }
        let mut done = 0;
        while done < data.len() {
            let slice = HostSlice {
                ptr: data[done..].as_mut_ptr(),
                len: data.len() - done,
            };
            match self.inner.write_at(&[slice], offset + done as u64) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => done += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        self.record(offset / SECTOR, data.len() as u64 / SECTOR, 0, &data)?;
        Ok(data.len())
    }

    fn flush(&self) -> io::Result<()> {
        self.inner.flush()?;
        self.record(0, 0, FLAG_FLUSH, &[])
    }

    fn start_writeback(&self) -> io::Result<()> {
        self.inner.start_writeback()
    }

    fn supports_discard(&self) -> bool {
        self.inner.supports_discard()
    }

    fn copy_to(&self, target: &std::path::Path) -> io::Result<()> {
        self.inner.copy_to(target)
    }

    fn discard(&self, offset: u64, len: u64) -> io::Result<()> {
        self.inner.discard(offset, len)?;
        self.record(offset / SECTOR, len / SECTOR, FLAG_DISCARD, &[])
    }

    fn write_zeroes(&self, offset: u64, len: u64, unmap: bool) -> io::Result<()> {
        self.inner.write_zeroes(offset, len, unmap)?;
        let zeros = vec![0u8; usize::try_from(len).map_err(|_| io::ErrorKind::InvalidInput)?];
        self.record(offset / SECTOR, len / SECTOR, 0, &zeros)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A disk in memory that transfers at most `chunk` bytes per call.
    struct Mem {
        bytes: Mutex<Vec<u8>>,
        chunk: AtomicUsize,
    }

    impl DiskBackend for Mem {
        fn len(&self) -> u64 {
            self.bytes.lock().unwrap().len() as u64
        }
        fn read_at(&self, bufs: &[HostSlice], offset: u64) -> io::Result<usize> {
            let b = self.bytes.lock().unwrap();
            // SAFETY: the test's own buffer, of this length.
            let dst = unsafe { std::slice::from_raw_parts_mut(bufs[0].ptr, bufs[0].len) };
            dst.copy_from_slice(&b[offset as usize..offset as usize + dst.len()]);
            Ok(dst.len())
        }
        fn write_at(&self, bufs: &[HostSlice], offset: u64) -> io::Result<usize> {
            let n = bufs[0].len.min(self.chunk.load(Ordering::SeqCst));
            // SAFETY: the test's own buffer, at least `n` bytes long.
            let src = unsafe { std::slice::from_raw_parts(bufs[0].ptr, n) };
            self.bytes.lock().unwrap()[offset as usize..offset as usize + n].copy_from_slice(src);
            Ok(n)
        }
        fn flush(&self) -> io::Result<()> {
            Ok(())
        }
        fn supports_discard(&self) -> bool {
            true
        }
        fn discard(&self, _offset: u64, _len: u64) -> io::Result<()> {
            Ok(())
        }
        fn write_zeroes(&self, offset: u64, len: u64, _unmap: bool) -> io::Result<()> {
            self.bytes.lock().unwrap()[offset as usize..(offset + len) as usize].fill(0);
            Ok(())
        }
    }

    fn word(b: &[u8], at: usize) -> u64 {
        u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
    }

    #[test]
    fn the_record_has_the_dm_log_writes_layout() {
        let disk = Arc::new(Mem {
            bytes: Mutex::new(vec![0; 64 * 512]),
            chunk: AtomicUsize::new(300),
        });
        let path = std::env::temp_dir().join(format!("spark-blklog-{}", std::process::id()));
        let logged = LoggedDisk::new(
            disk.clone(),
            File::options()
                .create(true)
                .read(true)
                .write(true)
                .truncate(true)
                .open(&path)
                .unwrap(),
        )
        .unwrap();
        let mut data = vec![7u8; 1024];
        let slice = HostSlice {
            ptr: data.as_mut_ptr(),
            len: data.len(),
        };
        // Written whole even though the disk takes 300 bytes at a time.
        assert_eq!(logged.write_at(&[slice], 8 * 512).unwrap(), 1024);
        logged.flush().unwrap();
        logged.discard(16 * 512, 4 * 512).unwrap();
        logged.write_zeroes(8 * 512, 512, false).unwrap();
        let log = std::fs::read(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        // The second sector keeps the write; write-zeroes took the first.
        assert_eq!(
            &disk.bytes.lock().unwrap()[8 * 512..10 * 512],
            &[[0u8; 512], [7u8; 512]].concat()[..]
        );
        assert_eq!(word(&log, 0), MAGIC);
        assert_eq!(word(&log, 8), 1);
        assert_eq!(word(&log, 16), 4);
        assert_eq!(word(&log, 24) as u32, 512);
        // The write: entry, then two sectors of data.
        assert_eq!(
            (word(&log, 512), word(&log, 520), word(&log, 528)),
            (8, 2, 0)
        );
        assert_eq!(&log[1024..2048], &[7u8; 1024][..]);
        // The flush, the discard, the zeros.
        assert_eq!(
            (word(&log, 2048), word(&log, 2056), word(&log, 2064)),
            (0, 0, FLAG_FLUSH)
        );
        assert_eq!(
            (word(&log, 2560), word(&log, 2568), word(&log, 2576)),
            (16, 4, FLAG_DISCARD)
        );
        assert_eq!(
            (word(&log, 3072), word(&log, 3080), word(&log, 3088)),
            (8, 1, 0)
        );
        assert_eq!(&log[3584..4096], &[0u8; 512][..]);
        assert_eq!(log.len(), 4096);
    }
}
