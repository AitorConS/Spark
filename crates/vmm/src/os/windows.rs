// SPDX-License-Identifier: Apache-2.0
use spark_core::mem::{HostMapping, HostSlice};
use spark_core::virtio::block::DiskBackend;
use spark_core::virtio::rng::Entropy;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use windows_sys::Win32::Foundation::{ERROR_HANDLE_EOF, ERROR_SHARING_VIOLATION, HANDLE};
use windows_sys::Win32::Security::Cryptography::{
    BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_SHARE_READ, FlushFileBuffers, ReadFile, WriteFile,
};
use windows_sys::Win32::System::IO::{DeviceIoControl, OVERLAPPED};
use windows_sys::Win32::System::Ioctl::{
    FILE_ZERO_DATA_INFORMATION, FSCTL_SET_SPARSE, FSCTL_SET_ZERO_DATA,
};
use windows_sys::Win32::System::Memory::{
    DiscardVirtualMemory, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc,
    VirtualFree,
};

/// Anonymous, zero-filled, page-aligned memory for the guest. Committing it
/// charges the page file, but the host only backs pages with physical memory
/// as the guest touches them.
pub struct AnonMapping {
    ptr: *mut u8,
    len: usize,
}

// SAFETY: the mapping is plain memory owned by this value.
unsafe impl Send for AnonMapping {}
// SAFETY: as above; access is through raw pointers only.
unsafe impl Sync for AnonMapping {}

impl AnonMapping {
    pub fn new(len: usize) -> io::Result<Self> {
        // SAFETY: a fresh allocation; no existing memory is affected.
        let ptr = unsafe {
            VirtualAlloc(
                std::ptr::null(),
                len,
                MEM_RESERVE | MEM_COMMIT,
                PAGE_READWRITE,
            )
        };
        if ptr.is_null() {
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
        // SAFETY: exactly the allocation made in `new`; MEM_RELEASE takes a
        // size of zero.
        unsafe { VirtualFree(self.ptr.cast(), 0, MEM_RELEASE) };
    }
}

/// Guest memory that starts as `len` bytes of a file from `offset` (a
/// snapshot's memory), private to this process: what the guest writes
/// never reaches the file.
///
/// It is anonymous memory with the file's data read into it, not a
/// copy-on-write view of the file: the hypervisor maps ordinary committed
/// memory into the partition. Only the ranges the file has allocated are
/// read: a snapshot leaves pages of zeros as holes, and those are already
/// zero here, so a restore reads what the guest had written.
pub struct FileMapping(AnonMapping);

impl FileMapping {
    pub fn private(file: &File, offset: u64, len: usize) -> io::Result<Self> {
        use windows_sys::Win32::System::Ioctl::{
            FILE_ALLOCATED_RANGE_BUFFER, FSCTL_QUERY_ALLOCATED_RANGES,
        };
        let size = file.metadata()?.len();
        let within = offset
            .checked_add(len as u64)
            .is_some_and(|end| end <= size);
        if !within || len == 0 || i64::try_from(offset + len as u64).is_err() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the file is shorter than the memory it backs",
            ));
        }
        let memory = AnonMapping::new(len)?;
        let handle = file.as_raw_handle() as HANDLE;
        let end = offset + len as u64;
        // The allocated ranges of [offset, end), a batch at a time; a file
        // system without sparse files reports the whole range.
        let mut from = offset;
        while from < end {
            let query = FILE_ALLOCATED_RANGE_BUFFER {
                FileOffset: from as i64,
                Length: (end - from) as i64,
            };
            // SAFETY: every bit pattern is a valid range buffer.
            let mut ranges: [FILE_ALLOCATED_RANGE_BUFFER; 64] = unsafe { std::mem::zeroed() };
            let mut returned = 0u32;
            // SAFETY: a valid handle; the input and output buffers are
            // valid for the sizes passed.
            let ok = unsafe {
                DeviceIoControl(
                    handle,
                    FSCTL_QUERY_ALLOCATED_RANGES,
                    (&raw const query).cast(),
                    size_of::<FILE_ALLOCATED_RANGE_BUFFER>() as u32,
                    ranges.as_mut_ptr().cast(),
                    size_of_val(&ranges) as u32,
                    &mut returned,
                    std::ptr::null_mut(),
                )
            };
            let more = ok == 0
                && io::Error::last_os_error().raw_os_error()
                    == Some(windows_sys::Win32::Foundation::ERROR_MORE_DATA as i32);
            if ok == 0 && !more {
                return Err(io::Error::last_os_error());
            }
            let count = returned as usize / size_of::<FILE_ALLOCATED_RANGE_BUFFER>();
            if count == 0 {
                break;
            }
            for range in &ranges[..count] {
                let start = (range.FileOffset as u64).max(from);
                let stop = (range.FileOffset as u64 + range.Length as u64).min(end);
                if start < stop {
                    read_into(
                        handle,
                        &memory,
                        (start - offset) as usize,
                        start,
                        stop - start,
                    )?;
                }
                from = from.max(stop);
            }
            if !more {
                break;
            }
        }
        Ok(Self(memory))
    }
}

/// Reads `len` bytes of the file at `position` into `memory` at `at`.
fn read_into(
    handle: HANDLE,
    memory: &AnonMapping,
    mut at: usize,
    mut position: u64,
    mut len: u64,
) -> io::Result<()> {
    while len > 0 {
        let chunk = len.min(1 << 30) as u32;
        let mut moved = 0u32;
        let mut overlapped = self::at(position);
        // SAFETY: `at + chunk` lies within the mapping, which nothing else
        // uses yet; the kernel writes to it, no Rust reference exists.
        let ok = unsafe {
            ReadFile(
                handle,
                memory.ptr.add(at),
                chunk,
                &mut moved,
                &mut overlapped,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        if moved == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        at += moved as usize;
        position += u64::from(moved);
        len -= u64::from(moved);
    }
    Ok(())
}

// SAFETY: the inner mapping maps `len` readable and writable bytes.
unsafe impl HostMapping for FileMapping {
    fn as_ptr(&self) -> *mut u8 {
        self.0.ptr
    }
    fn len(&self) -> usize {
        self.0.len
    }
}

/// An `OVERLAPPED` that carries only a file offset. On a handle opened for
/// synchronous I/O it makes `ReadFile` and `WriteFile` positional, so
/// concurrent requests never share a file pointer.
fn at(offset: u64) -> OVERLAPPED {
    // SAFETY: every bit pattern is a valid OVERLAPPED.
    let mut o: OVERLAPPED = unsafe { std::mem::zeroed() };
    o.Anonymous.Anonymous.Offset = offset as u32;
    o.Anonymous.Anonymous.OffsetHigh = (offset >> 32) as u32;
    o
}

/// A disk image in a regular file.
pub struct FileDisk {
    file: File,
    len: u64,
    discard: bool,
}

impl FileDisk {
    /// Opens `path` and denies conflicting access for the life of the VM:
    /// two VMs writing one image would corrupt it. A writable disk is opened
    /// with no sharing at all; a read-only one lets others read.
    pub fn open(path: &Path, read_only: bool) -> io::Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(!read_only)
            .share_mode(if read_only { FILE_SHARE_READ } else { 0 })
            .open(path)
            .map_err(|e| {
                if e.raw_os_error() == Some(ERROR_SHARING_VIOLATION as i32) {
                    io::Error::new(
                        e.kind(),
                        format!("{} is in use by another process", path.display()),
                    )
                } else {
                    e
                }
            })?;
        let meta = file.metadata()?;
        let len = meta.len() & !511;
        let mut disk = Self {
            file,
            len,
            discard: false,
        };
        if !read_only && meta.is_file() {
            // Zeroed ranges are only deallocated in a sparse file. Where the
            // file system cannot do that (FAT, some network shares) discard
            // is simply not offered.
            let mut returned = 0u32;
            // SAFETY: a valid handle; this control code takes no buffers
            // when it sets the flag.
            disk.discard = unsafe {
                DeviceIoControl(
                    disk.handle(),
                    FSCTL_SET_SPARSE,
                    std::ptr::null(),
                    0,
                    std::ptr::null_mut(),
                    0,
                    &mut returned,
                    std::ptr::null_mut(),
                )
            } != 0;
        }
        Ok(disk)
    }

    /// The open image.
    pub fn file(&self) -> &File {
        &self.file
    }

    fn handle(&self) -> HANDLE {
        self.file.as_raw_handle() as HANDLE
    }

    /// Transfers the buffers one after another from `offset`, and stops at
    /// the first short transfer. Windows has no vectored positional I/O for
    /// cached files (`ReadFileScatter` needs unbuffered, page-sized
    /// segments), so each buffer is its own call.
    fn vectored(&self, bufs: &[HostSlice], mut offset: u64, write: bool) -> io::Result<usize> {
        let handle = self.handle();
        let mut total = 0usize;
        for buf in bufs {
            let mut done = 0usize;
            while done < buf.len {
                let chunk = (buf.len - done).min(1 << 30) as u32;
                let mut position = at(offset);
                let mut moved = 0u32;
                // SAFETY: `buf` describes guest memory that stays mapped
                // while the request is in flight, and `done + chunk` is
                // within it. The kernel copies to or from it; no Rust
                // reference to it is created.
                let ok = unsafe {
                    let ptr = buf.ptr.add(done);
                    if write {
                        WriteFile(handle, ptr.cast_const(), chunk, &mut moved, &mut position)
                    } else {
                        ReadFile(handle, ptr, chunk, &mut moved, &mut position)
                    }
                };
                if ok == 0 {
                    let e = io::Error::last_os_error();
                    // Reading at the end of the file is a short read.
                    if !write && e.raw_os_error() == Some(ERROR_HANDLE_EOF as i32) {
                        return Ok(total);
                    }
                    // What was transferred before the failure stands; the
                    // device comes back for the rest and sees the error.
                    return if total > 0 { Ok(total) } else { Err(e) };
                }
                if moved == 0 {
                    return Ok(total);
                }
                done += moved as usize;
                total += moved as usize;
                offset += u64::from(moved);
            }
        }
        Ok(total)
    }

    fn zero_data(&self, offset: u64, len: u64) -> io::Result<()> {
        let range = FILE_ZERO_DATA_INFORMATION {
            FileOffset: offset as i64,
            BeyondFinalZero: (offset + len) as i64,
        };
        let mut returned = 0u32;
        // SAFETY: a valid handle and an input buffer of the size passed.
        let ok = unsafe {
            DeviceIoControl(
                self.handle(),
                FSCTL_SET_ZERO_DATA,
                (&raw const range).cast(),
                size_of::<FILE_ZERO_DATA_INFORMATION>() as u32,
                std::ptr::null_mut(),
                0,
                &mut returned,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Zeros a range: by deallocating it where the file system can, by
    /// writing zeros where it cannot.
    fn zero(&self, mut offset: u64, mut len: u64) -> io::Result<()> {
        if self.zero_data(offset, len).is_ok() {
            return Ok(());
        }
        static ZEROS: [u8; 64 * 1024] = [0; 64 * 1024];
        while len > 0 {
            let chunk = len.min(ZEROS.len() as u64) as u32;
            let mut position = at(offset);
            let mut moved = 0u32;
            // SAFETY: `ZEROS` holds at least `chunk` bytes.
            let ok = unsafe {
                WriteFile(
                    self.handle(),
                    ZEROS.as_ptr(),
                    chunk,
                    &mut moved,
                    &mut position,
                )
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            if moved == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            offset += u64::from(moved);
            len -= u64::from(moved);
        }
        Ok(())
    }
}

impl DiskBackend for FileDisk {
    /// Copies from the handle this disk holds (a confined VMM cannot open
    /// the image by name again) into a new sparse file: blocks of zeros
    /// stay holes, as in most disk images.
    fn copy_to(&self, target: &Path) -> io::Result<()> {
        use std::os::windows::fs::FileExt;
        // In a confined VMM the target is in its work directory, which it
        // reaches only through the handle it holds.
        let out = open_in_work(target, Disposition::New)?;
        let mut returned = 0u32;
        // SAFETY: a valid handle; this control code takes no buffers when
        // it sets the flag. Where the file system has no sparse files the
        // copy is simply whole.
        unsafe {
            DeviceIoControl(
                out.as_raw_handle() as HANDLE,
                FSCTL_SET_SPARSE,
                std::ptr::null(),
                0,
                std::ptr::null_mut(),
                0,
                &mut returned,
                std::ptr::null_mut(),
            )
        };
        let size = self.file.metadata()?.len();
        let mut buffer = vec![0u8; 1 << 20];
        let mut offset = 0u64;
        while offset < size {
            let want = (size - offset).min(buffer.len() as u64) as u32;
            let mut moved = 0u32;
            let mut position = at(offset);
            // SAFETY: `buffer` is writable for `want` bytes.
            let ok = unsafe {
                ReadFile(
                    self.handle(),
                    buffer.as_mut_ptr(),
                    want,
                    &mut moved,
                    &mut position,
                )
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            if moved == 0 {
                break;
            }
            let data = &buffer[..moved as usize];
            if data.iter().any(|&b| b != 0) {
                let mut done = 0;
                while done < data.len() {
                    let n = out.seek_write(&data[done..], offset + done as u64)?;
                    if n == 0 {
                        return Err(io::ErrorKind::WriteZero.into());
                    }
                    done += n;
                }
            }
            offset += u64::from(moved);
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
        // FlushFileBuffers writes the file's cached data and metadata and
        // asks the drive to empty its write cache. Nothing weaker is ever
        // reported as a flush.
        // SAFETY: a valid handle.
        if unsafe { FlushFileBuffers(self.handle()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    // `start_writeback` keeps its default: Windows has no call that starts
    // writeback without waiting for it, and the cache manager's lazy writer
    // already trickles dirty pages out within about a second.

    fn supports_discard(&self) -> bool {
        self.discard
    }

    fn discard(&self, offset: u64, len: u64) -> io::Result<()> {
        self.zero(offset, len)
    }

    fn write_zeroes(&self, offset: u64, len: u64, _unmap: bool) -> io::Result<()> {
        // A hole reads as zeros, which is all the guest asked for.
        self.zero(offset, len)
    }
}

/// The system's random generator.
pub struct OsEntropy;

impl Entropy for OsEntropy {
    fn fill(&self, buf: &mut [u8]) -> bool {
        buf.chunks_mut(1 << 20).all(|chunk| {
            // SAFETY: `chunk` is valid for writes of its length; a null
            // algorithm handle goes with the system-preferred generator.
            let status = unsafe {
                BCryptGenRandom(
                    std::ptr::null_mut(),
                    chunk.as_mut_ptr(),
                    chunk.len() as u32,
                    BCRYPT_USE_SYSTEM_PREFERRED_RNG,
                )
            };
            status >= 0
        })
    }
}

/// Returns guest memory to the host, for the balloon.
pub struct HostReclaim;

impl HostReclaim {
    pub fn new() -> Self {
        Self
    }
}

impl spark_core::virtio::balloon::ReclaimBackend for HostReclaim {
    fn discard(&self, mem: &spark_core::mem::GuestMemory, addr: u64, len: u64) -> io::Result<()> {
        // Windows pages are 4 KiB on every architecture it runs on, the
        // unit of the balloon, so ranges arrive aligned; a range that is
        // not is trimmed to the pages that lie whole inside it.
        const PAGE: u64 = 4096;
        let start = addr.next_multiple_of(PAGE);
        let end = (addr + len) & !(PAGE - 1);
        if end <= start {
            return Ok(());
        }
        let slice = mem
            .host_slice(start, (end - start) as usize)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        // The pages stay committed and mapped in the partition; their
        // contents are dropped and the system may take the physical memory
        // at once. The next access gets usable pages again.
        // SAFETY: the range is guest RAM committed by `AnonMapping`, which
        // only the guest reads and which it has declared free.
        let status = unsafe { DiscardVirtualMemory(slice.ptr.cast(), slice.len) };
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        Ok(())
    }
}

/// Replaces the access list of `path` with one entry: everything, for the
/// user this process runs as. Nothing is inherited from the directory, so
/// other users of the machine cannot open the file whatever the directory
/// allows. (Administrators can still take ownership, as of any file.)
pub fn restrict_to_user(path: &Path) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{
        DACL_SECURITY_INFORMATION, GetTokenInformation, PROTECTED_DACL_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR, SetKernelObjectSecurity, TOKEN_QUERY, TOKEN_USER, TokenUser,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING, READ_CONTROL, WRITE_DAC,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: a valid out-pointer; the process pseudo-handle is always valid.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // A TOKEN_USER and its SID fit comfortably; u64 storage aligns it.
    let mut user = [0u64; 32];
    let mut used = 0u32;
    // SAFETY: `user` is writable for the size given. The string SID and
    // the descriptor are allocated by the system and freed below.
    unsafe {
        let got = GetTokenInformation(
            token,
            TokenUser,
            user.as_mut_ptr().cast(),
            size_of_val(&user) as u32,
            &mut used,
        );
        CloseHandle(token);
        if got == 0 {
            return Err(io::Error::last_os_error());
        }
        let sid = (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid;
        let mut text: *mut u16 = std::ptr::null_mut();
        if ConvertSidToStringSidW(sid, &mut text) == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut len = 0;
        while *text.add(len) != 0 {
            len += 1;
        }
        let sid_text = String::from_utf16_lossy(std::slice::from_raw_parts(text, len));
        LocalFree(text.cast());
        // A protected list (nothing inherited) with full access for one SID.
        let sddl: Vec<u16> = format!("D:P(A;;FA;;;{sid_text})")
            .encode_utf16()
            .chain([0])
            .collect();
        let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            std::ptr::null_mut(),
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
        // The object itself, whatever it is: a socket's file is a reparse
        // point that cannot be opened through, and a directory needs the
        // backup flag to be opened at all.
        let object = CreateFileW(
            wide.as_ptr(),
            READ_CONTROL | WRITE_DAC,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
            std::ptr::null_mut(),
        );
        if object == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
            let error = io::Error::last_os_error();
            LocalFree(descriptor);
            return Err(error);
        }
        let set = SetKernelObjectSecurity(
            object,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            descriptor,
        );
        let error = io::Error::last_os_error();
        CloseHandle(object);
        LocalFree(descriptor);
        if set == 0 { Err(error) } else { Ok(()) }
    }
}

/// The VMM's work directory, held open from before it confines itself.
///
/// A confined VMM keeps no privilege to walk a path, so once it has given
/// up its initial token it cannot open any file by name: not even in the
/// directory it is allowed to write. What it writes there (a snapshot's
/// capture) is opened relative to this handle instead, one name at a time,
/// which needs no walk. Elsewhere, and in a VMM that holds nothing, the
/// functions below open by path as usual.
static WORK: std::sync::OnceLock<(std::path::PathBuf, std::os::windows::io::OwnedHandle)> =
    std::sync::OnceLock::new();

/// Holds `path` open for the rest of the process; see [`WORK`].
pub fn hold_work_directory(path: &Path) -> io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS;
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)?;
    let _ = WORK.set((path.to_path_buf(), dir.into()));
    Ok(())
}

/// The names that lead from the held work directory to `path`, when
/// `path` is below it. Compared as the volume compares names: without
/// regard to case, and whether or not either is written in the `\\?\`
/// form.
fn beneath_work(path: &Path) -> Option<(HANDLE, Vec<std::ffi::OsString>)> {
    use std::path::Component;
    let (base, handle) = WORK.get()?;
    let words = |p: &Path| -> Vec<String> {
        p.components()
            .filter_map(|c| match c {
                Component::Prefix(prefix) => {
                    let text = prefix.as_os_str().to_string_lossy().to_lowercase();
                    Some(text.trim_start_matches(r"\\?\").to_string())
                }
                Component::Normal(name) => Some(name.to_string_lossy().to_lowercase()),
                Component::RootDir | Component::CurDir => None,
                // A `..` is never taken on trust.
                Component::ParentDir => Some("..".into()),
            })
            .collect()
    };
    let (base_words, path_words) = (words(base), words(path));
    if path_words.contains(&"..".to_string())
        || path_words.len() <= base_words.len()
        || path_words[..base_words.len()] != base_words[..]
    {
        return None;
    }
    let rest = path
        .components()
        .filter_map(|c| match c {
            Component::Normal(name) => Some(name.to_os_string()),
            _ => None,
        })
        .collect::<Vec<_>>();
    let rest = rest[rest.len() - (path_words.len() - base_words.len())..].to_vec();
    Some((handle.as_raw_handle() as HANDLE, rest))
}

/// Whether `path` is below the held work directory, and so is opened
/// relative to it.
pub fn in_work(path: &Path) -> bool {
    beneath_work(path).is_some()
}

/// How [`open_in_work`] opens the last name.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Disposition {
    /// An existing file, never through a link.
    Existing,
    /// A new file; the name must be free.
    New,
    /// A new directory, or the existing one.
    Directory,
}

/// `NtCreateFile` of one name relative to `dir`, never following a
/// reparse point.
fn open_relative(
    dir: HANDLE,
    name: &std::ffi::OsStr,
    access: u32,
    disposition: u32,
    options: u32,
) -> io::Result<std::os::windows::io::OwnedHandle> {
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::FromRawHandle;
    use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
    use windows_sys::Wdk::Storage::FileSystem::{
        FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT, NtCreateFile,
    };
    use windows_sys::Win32::Foundation::{
        OBJ_CASE_INSENSITIVE, RtlNtStatusToDosError, UNICODE_STRING,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_NORMAL, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_WRITE,
        SYNCHRONIZE,
    };
    use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
    let wide: Vec<u16> = name.encode_wide().collect();
    if wide.is_empty()
        || wide
            .iter()
            .any(|&c| c == u16::from(b'\\') || c == u16::from(b'/'))
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let unicode = UNICODE_STRING {
        Length: (wide.len() * 2) as u16,
        MaximumLength: (wide.len() * 2) as u16,
        Buffer: wide.as_ptr().cast_mut(),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: dir,
        ObjectName: &unicode,
        Attributes: OBJ_CASE_INSENSITIVE,
        SecurityDescriptor: std::ptr::null(),
        SecurityQualityOfService: std::ptr::null(),
    };
    let mut handle: HANDLE = std::ptr::null_mut();
    // SAFETY: every bit pattern is a valid status block.
    let mut status: IO_STATUS_BLOCK = unsafe { std::mem::zeroed() };
    // SAFETY: every pointer refers to a live local; the name outlives the
    // call. A relative name free of separators reaches only an entry of
    // `dir`.
    let r = unsafe {
        NtCreateFile(
            &mut handle,
            access | SYNCHRONIZE | FILE_READ_ATTRIBUTES,
            &attributes,
            &mut status,
            std::ptr::null(),
            FILE_ATTRIBUTE_NORMAL,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            disposition,
            options | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
            std::ptr::null(),
            0,
        )
    };
    if r < 0 {
        // SAFETY: a pure conversion.
        return Err(io::Error::from_raw_os_error(
            unsafe { RtlNtStatusToDosError(r) } as i32,
        ));
    }
    // SAFETY: a handle just returned and owned by nobody else.
    Ok(unsafe { std::os::windows::io::OwnedHandle::from_raw_handle(handle.cast()) })
}

/// Opens `path` to read and write (or creates it, as `disposition` says)
/// relative to the held work directory when it is below it, and by path
/// otherwise. Directories come back as a handle of their own too.
pub fn open_in_work(path: &Path, disposition: Disposition) -> io::Result<File> {
    use windows_sys::Wdk::Storage::FileSystem::{
        FILE_CREATE, FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_IF,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_LIST_DIRECTORY,
        FILE_TRAVERSE,
    };
    let Some((mut dir, names)) = beneath_work(path) else {
        return match disposition {
            Disposition::Existing => OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .open(path),
            Disposition::New => OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .open(path),
            Disposition::Directory => {
                match std::fs::create_dir(path) {
                    Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
                    _ => {}
                }
                OpenOptions::new()
                    .read(true)
                    .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
                    .open(path)
            }
        };
    };
    let walk_access = FILE_TRAVERSE | FILE_LIST_DIRECTORY | FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY;
    let mut held = Vec::new();
    let (last, parents) = names.split_last().ok_or(io::ErrorKind::InvalidInput)?;
    for name in parents {
        let next = open_relative(dir, name, walk_access, FILE_OPEN, FILE_DIRECTORY_FILE)?;
        dir = next.as_raw_handle() as HANDLE;
        held.push(next);
    }
    let handle = match disposition {
        Disposition::Existing => open_relative(
            dir,
            last,
            FILE_GENERIC_READ | FILE_GENERIC_WRITE,
            FILE_OPEN,
            FILE_NON_DIRECTORY_FILE,
        )?,
        Disposition::New => open_relative(
            dir,
            last,
            FILE_GENERIC_READ | FILE_GENERIC_WRITE,
            FILE_CREATE,
            FILE_NON_DIRECTORY_FILE,
        )?,
        Disposition::Directory => {
            open_relative(dir, last, walk_access, FILE_OPEN_IF, FILE_DIRECTORY_FILE)?
        }
    };
    Ok(File::from(handle))
}
