// SPDX-License-Identifier: Apache-2.0
use spark_core::mem::{HostMapping, HostSlice};
use spark_core::virtio::block::DiskBackend;
use spark_core::virtio::rng::Entropy;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::path::Path;

/// Anonymous, zero-filled, page-aligned memory for the guest. The host
/// commits pages as the guest touches them.
pub struct AnonMapping {
    ptr: *mut u8,
    len: usize,
}

// SAFETY: the mapping is plain memory owned by this value, not tied to the
// thread that made it; it is unmapped once, on drop.
unsafe impl Send for AnonMapping {}
// SAFETY: a shared reference only hands out the pointer and length; the
// memory behind them is guest memory, shared between threads by design and
// only reached through bounded raw copies.
unsafe impl Sync for AnonMapping {}

impl AnonMapping {
    pub fn new(len: usize) -> io::Result<Self> {
        // SAFETY: a fresh private mapping; no existing memory is affected.
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANON,
                -1,
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            ptr: ptr.cast(),
            len,
        })
    }
}

// SAFETY: `ptr` maps `len` readable and writable bytes until `drop`.
unsafe impl HostMapping for AnonMapping {
    fn as_ptr(&self) -> *mut u8 {
        self.ptr
    }
    fn len(&self) -> usize {
        self.len
    }
}

impl Drop for AnonMapping {
    fn drop(&mut self) {
        // SAFETY: exactly the mapping created in `new`.
        unsafe { libc::munmap(self.ptr.cast(), self.len) };
    }
}

/// Guest memory that starts as the contents of a file (the RAM of a
/// snapshot). The mapping is private: the guest's writes go to anonymous
/// copies of the pages and never reach the file, and pages it only reads
/// stay shared with the page cache, so a restore costs what it touches.
pub struct FileMapping {
    ptr: *mut u8,
    len: usize,
}

// SAFETY: the mapping is plain memory owned by this value.
unsafe impl Send for FileMapping {}
// SAFETY: as above; sharing it shares only the address.
unsafe impl Sync for FileMapping {}

impl FileMapping {
    /// Maps `len` bytes of `file` from `offset`, which must lie within it:
    /// a mapping past the end of a file faults when it is touched.
    pub fn private(file: &File, offset: u64, len: usize) -> io::Result<Self> {
        let size = file.metadata()?.len();
        let within = offset
            .checked_add(len as u64)
            .is_some_and(|end| end <= size);
        if !within || len == 0 || i64::try_from(offset).is_err() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the file is shorter than the memory it backs",
            ));
        }
        // SAFETY: a fresh mapping of a descriptor that is open for reading;
        // no existing memory is affected.
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE,
                file.as_raw_fd(),
                offset as libc::off_t,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            ptr: ptr.cast(),
            len,
        })
    }
}

// SAFETY: `ptr` maps `len` readable and writable bytes until `drop`.
unsafe impl HostMapping for FileMapping {
    fn as_ptr(&self) -> *mut u8 {
        self.ptr
    }
    fn len(&self) -> usize {
        self.len
    }
}

impl Drop for FileMapping {
    fn drop(&mut self) {
        // SAFETY: exactly the mapping created in `private`.
        unsafe { libc::munmap(self.ptr.cast(), self.len) };
    }
}

fn retry<T: PartialEq + From<i8>>(mut call: impl FnMut() -> T) -> io::Result<T> {
    loop {
        let r = call();
        if r != T::from(-1) {
            return Ok(r);
        }
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
}

/// A disk image in a regular file or block device.
pub struct FileDisk {
    file: File,
    len: u64,
    discard: bool,
}

impl FileDisk {
    /// Opens `path` and takes a lock on it for the life of the VM: two VMs
    /// writing one image would corrupt it.
    pub fn open(path: &Path, read_only: bool) -> io::Result<Self> {
        let file = OpenOptions::new().read(true).write(!read_only).open(path)?;
        let how = if read_only {
            libc::LOCK_SH
        } else {
            libc::LOCK_EX
        };
        // SAFETY: a valid descriptor.
        if unsafe { libc::flock(file.as_raw_fd(), how | libc::LOCK_NB) } != 0 {
            let e = io::Error::last_os_error();
            return Err(io::Error::new(
                e.kind(),
                format!("{} is in use by another process", path.display()),
            ));
        }
        let meta = file.metadata()?;
        let len = meta.len() & !511;
        Ok(Self {
            file,
            len,
            discard: !read_only && meta.file_type().is_file(),
        })
    }

    /// The open image.
    pub fn file(&self) -> &File {
        &self.file
    }

    fn vectored(&self, bufs: &[HostSlice], offset: u64, write: bool) -> io::Result<usize> {
        // `HostSlice` and `iovec` describe the same thing; the kernel checks
        // the addresses, and they stay mapped while the request is in flight.
        let iov: Vec<libc::iovec> = bufs
            .iter()
            .take(1024)
            .map(|b| libc::iovec {
                iov_base: b.ptr.cast(),
                iov_len: b.len,
            })
            .collect();
        let fd = self.file.as_raw_fd();
        let offset = offset as libc::off_t;
        // SAFETY: `iov` holds `iov.len()` valid entries.
        let n = retry(|| unsafe {
            if write {
                libc::pwritev(fd, iov.as_ptr(), iov.len() as i32, offset)
            } else {
                libc::preadv(fd, iov.as_ptr(), iov.len() as i32, offset)
            }
        })?;
        Ok(n as usize)
    }
}

impl DiskBackend for FileDisk {
    fn copy_to(&self, target: &Path) -> io::Result<()> {
        use std::os::unix::fs::{FileExt, OpenOptionsExt};
        #[cfg(target_os = "macos")]
        {
            use std::os::unix::ffi::OsStrExt;
            let name = std::ffi::CString::new(target.as_os_str().as_bytes())?;
            // SAFETY: an open descriptor and a terminated path; the call
            // creates `target` and touches nothing else.
            let cloned = unsafe {
                libc::fclonefileat(self.file.as_raw_fd(), libc::AT_FDCWD, name.as_ptr(), 0)
            };
            if cloned == 0 {
                return Ok(());
            }
            // No clones on this file system, or another volume: the bytes
            // have to be copied.
        }
        let out = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(target)?;
        let mut buffer = vec![0u8; 1 << 20];
        let mut offset = 0u64;
        loop {
            let n = self.file.read_at(&mut buffer, offset)?;
            if n == 0 {
                break;
            }
            // Blocks of zeros stay holes, as in most disk images.
            if buffer[..n].iter().any(|&b| b != 0) {
                out.write_all_at(&buffer[..n], offset)?;
            }
            offset += n as u64;
        }
        out.set_len(offset)
    }

    fn len(&self) -> u64 {
        self.len
    }
    fn read_at(&self, bufs: &[HostSlice], offset: u64) -> io::Result<usize> {
        self.vectored(bufs, offset, false)
    }
    fn write_at(&self, bufs: &[HostSlice], offset: u64) -> io::Result<usize> {
        self.vectored(bufs, offset, true)
    }

    fn flush(&self) -> io::Result<()> {
        let fd = self.file.as_raw_fd();
        // macOS: `fsync` leaves data in the drive's cache; only F_FULLFSYNC
        // is durable, and a weaker call must never stand in for it.
        #[cfg(target_os = "macos")]
        // SAFETY: a valid descriptor.
        retry(|| unsafe { libc::fcntl(fd, libc::F_FULLFSYNC) })?;
        #[cfg(not(target_os = "macos"))]
        // SAFETY: a valid descriptor.
        retry(|| unsafe { libc::fdatasync(fd) })?;
        Ok(())
    }

    fn start_writeback(&self) -> io::Result<()> {
        let fd = self.file.as_raw_fd();
        #[cfg(target_os = "linux")]
        // SAFETY: a valid descriptor. Starts writeback of the whole file
        // without waiting for it.
        retry(|| unsafe { libc::sync_file_range(fd, 0, 0, libc::SYNC_FILE_RANGE_WRITE) })?;
        // macOS has no asynchronous equivalent: `fsync` pushes dirty pages
        // to the drive, which is not durability and is not reported as such.
        #[cfg(not(target_os = "linux"))]
        // SAFETY: a valid descriptor.
        retry(|| unsafe { libc::fsync(fd) })?;
        Ok(())
    }

    fn supports_discard(&self) -> bool {
        self.discard
    }

    fn discard(&self, offset: u64, len: u64) -> io::Result<()> {
        punch(self.file.as_raw_fd(), offset, len)
    }

    fn write_zeroes(&self, offset: u64, len: u64, _unmap: bool) -> io::Result<()> {
        // A hole reads as zeros, which is all the guest asked for.
        punch(self.file.as_raw_fd(), offset, len)
    }
}

#[cfg(target_os = "macos")]
fn punch(fd: i32, offset: u64, len: u64) -> io::Result<()> {
    // F_PUNCHHOLE needs file-system-block alignment; the unaligned edges are
    // written as zeros instead.
    const ALIGN: u64 = 4096;
    let start = offset.next_multiple_of(ALIGN);
    let end = (offset + len) & !(ALIGN - 1);
    if start >= end {
        return zero(fd, offset, len);
    }
    zero(fd, offset, start - offset)?;
    zero(fd, end, offset + len - end)?;
    let hole = libc::fpunchhole_t {
        fp_flags: 0,
        reserved: 0,
        fp_offset: start as libc::off_t,
        fp_length: (end - start) as libc::off_t,
    };
    // SAFETY: a valid descriptor and argument structure.
    match retry(|| unsafe { libc::fcntl(fd, libc::F_PUNCHHOLE, &hole) }) {
        Ok(_) => Ok(()),
        // Not every file system can punch holes.
        Err(_) => zero(fd, start, end - start),
    }
}

#[cfg(target_os = "linux")]
fn punch(fd: i32, offset: u64, len: u64) -> io::Result<()> {
    let mode = libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE;
    // SAFETY: a valid descriptor.
    match retry(|| unsafe { libc::fallocate(fd, mode, offset as libc::off_t, len as libc::off_t) })
    {
        Ok(_) => Ok(()),
        Err(_) => zero(fd, offset, len),
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn punch(fd: i32, offset: u64, len: u64) -> io::Result<()> {
    zero(fd, offset, len)
}

fn zero(fd: i32, mut offset: u64, mut len: u64) -> io::Result<()> {
    static ZEROS: [u8; 64 * 1024] = [0; 64 * 1024];
    while len > 0 {
        let chunk = len.min(ZEROS.len() as u64) as usize;
        // SAFETY: `ZEROS` holds at least `chunk` bytes.
        let n = retry(|| unsafe {
            libc::pwrite(fd, ZEROS.as_ptr().cast(), chunk, offset as libc::off_t)
        })?;
        if n == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        offset += n as u64;
        len -= n as u64;
    }
    Ok(())
}

/// The kernel's random generator.
pub struct OsEntropy;

impl Entropy for OsEntropy {
    fn fill(&self, buf: &mut [u8]) -> bool {
        // At most 256 bytes per call: the size both interfaces serve whole.
        buf.chunks_mut(256).all(|chunk| {
            // Linux: getrandom(2), which blocks only until the pool has
            // been seeded once; the C library's getentropy is not present
            // in every libc Spark is built against.
            #[cfg(target_os = "linux")]
            // SAFETY: `chunk` is valid for writes of its length.
            let filled =
                retry(|| unsafe { libc::getrandom(chunk.as_mut_ptr().cast(), chunk.len(), 0) })
                    .is_ok_and(|n| n as usize == chunk.len());
            #[cfg(not(target_os = "linux"))]
            // SAFETY: `chunk` is valid for writes of its length.
            let filled = unsafe { libc::getentropy(chunk.as_mut_ptr().cast(), chunk.len()) == 0 };
            filled
        })
    }
}

/// Returns guest memory to the host with `madvise`, for the balloon.
pub struct HostReclaim {
    page: u64,
}

impl HostReclaim {
    pub fn new() -> Self {
        // SAFETY: no arguments to get wrong.
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        Self {
            page: u64::try_from(page)
                .ok()
                .filter(|p| p.is_power_of_two())
                .unwrap_or(4096),
        }
    }
}

impl spark_core::virtio::balloon::ReclaimBackend for HostReclaim {
    fn discard(&self, mem: &spark_core::mem::GuestMemory, addr: u64, len: u64) -> io::Result<()> {
        // The balloon counts in 4 KiB pages and the host may not (16 KiB on
        // Apple silicon): only host pages that lie whole inside the range
        // can go, or memory the guest still uses would go with them. Guest
        // RAM is mapped at host-page-aligned guest addresses, so aligning
        // the guest address aligns the host one.
        let start = addr.next_multiple_of(self.page);
        let end = (addr + len) & !(self.page - 1);
        if end <= start {
            return Ok(());
        }
        let slice = mem
            .host_slice(start, (end - start) as usize)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        // Linux drops the pages at once and gives zeroes (or, for the RAM
        // of a restored snapshot, the snapshot's contents) on the next
        // touch. macOS frees nothing at once for any advice; "reusable"
        // is the one that takes the pages out of the process's footprint
        // (measured: 242 MB to 54 MB for 188 MiB of dirtied guest memory)
        // and lets the system have them when it wants them. The resident
        // size only falls then.
        #[cfg(target_os = "macos")]
        const ADVICE: libc::c_int = libc::MADV_FREE_REUSABLE;
        #[cfg(not(target_os = "macos"))]
        const ADVICE: libc::c_int = libc::MADV_DONTNEED;
        // SAFETY: the range is guest RAM, which only the guest reads and
        // which it has declared free; the mapping itself is unchanged.
        if unsafe { libc::madvise(slice.ptr.cast(), slice.len, ADVICE) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}
