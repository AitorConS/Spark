// SPDX-License-Identifier: Apache-2.0
//! A shared folder on Windows.
//!
//! Win32 paths are the wrong tool here: they are parsed (`..`, device
//! names, alternate streams) and they follow reparse points — symbolic
//! links, junctions, mount points — wherever one appears. So every step
//! goes through `NtCreateFile` with a single name relative to the handle of
//! the directory opened by the previous step, with
//! `FILE_OPEN_REPARSE_POINT`: the object named is opened as it is, never
//! what it redirects to, and a reparse point found on the way is refused.
//! The check is made on the open handle, so nothing can be swapped between
//! the check and the use.
//!
//! Names are compared the way the volume does, which on NTFS means without
//! regard to case: the guest sees a case-insensitive directory. Names that
//! Win32 programs could not use (`CON`, a trailing dot, a colon...) are
//! refused rather than created, so that nothing the guest makes is a trap
//! for the user's own tools.
//!
//! Reparse points appear to the guest as symbolic links it cannot read;
//! creating symbolic links is not offered (it needs a privilege, and their
//! Windows semantics differ from what a Unix guest expects).

use spark_core::p9::{
    Attr, DirEntry, Errno, FileKind, HostFile, HostFs, OpenMode, Result, SetAttr, SetTime, StatFs,
    Time,
};
use std::ffi::c_void;
use std::fs::File;
use std::io;
use std::mem::{offset_of, size_of};
use std::os::windows::fs::{FileExt, OpenOptionsExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_CREATE, FILE_DIRECTORY_FILE, FILE_DISPOSITION_DELETE, FILE_DISPOSITION_INFORMATION_EX,
    FILE_DISPOSITION_POSIX_SEMANTICS, FILE_LINK_INFORMATION, FILE_NON_DIRECTORY_FILE, FILE_OPEN,
    FILE_OPEN_FOR_BACKUP_INTENT, FILE_OPEN_IF, FILE_OPEN_REPARSE_POINT, FILE_OVERWRITE,
    FILE_OVERWRITE_IF, FILE_RENAME_INFORMATION, FILE_RENAME_POSIX_SEMANTICS,
    FILE_RENAME_REPLACE_IF_EXISTS, FILE_SYNCHRONOUS_IO_NONALERT, FileDispositionInformation,
    FileDispositionInformationEx, FileFsFullSizeInformation, FileLinkInformation,
    FileRenameInformation, FileRenameInformationEx, NtCreateFile, NtQueryVolumeInformationFile,
    NtSetInformationFile,
};
use windows_sys::Win32::Foundation::{
    ERROR_NO_MORE_FILES, GetLastError, HANDLE, NTSTATUS, OBJ_CASE_INSENSITIVE,
    RtlNtStatusToDosError, UNICODE_STRING,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, DELETE, FILE_APPEND_DATA, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_BASIC_INFO,
    FILE_END_OF_FILE_INFO, FILE_FLAG_BACKUP_SEMANTICS, FILE_GENERIC_READ, FILE_ID_BOTH_DIR_INFO,
    FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, FILE_TRAVERSE, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, FileBasicInfo,
    FileEndOfFileInfo, FileIdBothDirectoryInfo, FileIdBothDirectoryRestartInfo,
    GetFileInformationByHandle, GetFileInformationByHandleEx, SYNCHRONIZE,
    SetFileInformationByHandle,
};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

const STATUS_OBJECT_NAME_COLLISION: NTSTATUS = 0xC000_0035_u32 as i32;
const STATUS_FILE_IS_A_DIRECTORY: NTSTATUS = 0xC000_00BA_u32 as i32;
const STATUS_DIRECTORY_NOT_EMPTY: NTSTATUS = 0xC000_0101_u32 as i32;
const STATUS_NOT_A_DIRECTORY: NTSTATUS = 0xC000_0103_u32 as i32;
const STATUS_INVALID_PARAMETER: NTSTATUS = 0xC000_000D_u32 as i32;
const STATUS_INVALID_INFO_CLASS: NTSTATUS = 0xC000_0003_u32 as i32;
const STATUS_NOT_SUPPORTED: NTSTATUS = 0xC000_00BB_u32 as i32;

const SHARE_ALL: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
/// Between 1601 and 1970, in the 100 ns units of a `FILETIME`.
const EPOCH_DELTA: i64 = 116_444_736_000_000_000;

/// Translates a Win32 error into the Linux number the protocol carries.
fn win32(code: u32) -> Errno {
    match code {
        2 | 3 => Errno::ENOENT,       // FILE_NOT_FOUND, PATH_NOT_FOUND
        4 => Errno::EMFILE,           // TOO_MANY_OPEN_FILES
        5 => Errno::EACCES,           // ACCESS_DENIED
        6 => Errno::EBADF,            // INVALID_HANDLE
        8 | 14 => Errno::ENOMEM,      // NOT_ENOUGH_MEMORY, OUTOFMEMORY
        17 => Errno::EXDEV,           // NOT_SAME_DEVICE
        19 => Errno::EROFS,           // WRITE_PROTECT
        32 | 33 => Errno::EBUSY,      // SHARING_VIOLATION, LOCK_VIOLATION
        39 | 112 => Errno::ENOSPC,    // HANDLE_DISK_FULL, DISK_FULL
        80 | 183 => Errno::EEXIST,    // FILE_EXISTS, ALREADY_EXISTS
        87 | 123 => Errno::EINVAL,    // INVALID_PARAMETER, INVALID_NAME
        145 => Errno::ENOTEMPTY,      // DIR_NOT_EMPTY
        206 => Errno::ENAMETOOLONG,   // FILENAME_EXCED_RANGE
        267 => Errno::ENOTDIR,        // DIRECTORY
        1142 => Errno::EMLINK,        // TOO_MANY_LINKS
        1295 | 1296 => Errno::EDQUOT, // quota
        _ => Errno::EIO,
    }
}

fn nt(status: NTSTATUS) -> Errno {
    match status {
        STATUS_OBJECT_NAME_COLLISION => Errno::EEXIST,
        STATUS_FILE_IS_A_DIRECTORY => Errno::EISDIR,
        STATUS_NOT_A_DIRECTORY => Errno::ENOTDIR,
        STATUS_DIRECTORY_NOT_EMPTY => Errno::ENOTEMPTY,
        // SAFETY: a pure conversion.
        _ => win32(unsafe { RtlNtStatusToDosError(status) }),
    }
}

fn last() -> Errno {
    // SAFETY: reads this thread's last error.
    win32(unsafe { GetLastError() })
}

fn io_error(e: io::Error) -> Errno {
    win32(e.raw_os_error().unwrap_or(0) as u32)
}

/// A name as the object manager takes it, after refusing everything that
/// is more than a plain name to some layer of Windows.
fn wide(name: &str) -> Result<Vec<u16>> {
    let reserved = |n: &str| {
        let stem = n.split('.').next().unwrap_or("").trim_end_matches(' ');
        let stem = stem.to_ascii_uppercase();
        matches!(
            stem.as_str(),
            "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
        ) || (stem.len() == 4
            && (stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.as_bytes()[3].is_ascii_digit())
    };
    if name.is_empty()
        || name == "."
        || name == ".."
        // Separators, the stream separator, wildcards and control characters.
        || name.chars().any(|c| (c as u32) < 0x20 || r#"\/:*?"<>|"#.contains(c))
        // Win32 strips these, so two names would mean one file.
        || name.ends_with(['.', ' '])
        || reserved(name)
    {
        return Err(Errno::EINVAL);
    }
    let w: Vec<u16> = name.encode_utf16().collect();
    if w.len() > 255 {
        return Err(Errno::ENAMETOOLONG);
    }
    Ok(w)
}

struct Info {
    attributes: u32,
    attr: Attr,
}

fn filetime(t: windows_sys::Win32::Foundation::FILETIME) -> Time {
    let ticks = ((i64::from(t.dwHighDateTime) << 32) | i64::from(t.dwLowDateTime)) - EPOCH_DELTA;
    let ticks = ticks.max(0) as u64;
    Time {
        sec: ticks / 10_000_000,
        nsec: (ticks % 10_000_000) * 100,
    }
}

fn to_filetime(t: Time) -> i64 {
    (t.sec.min(i64::MAX as u64 / 20_000_000) as i64) * 10_000_000
        + (t.nsec.min(999_999_999) / 100) as i64
        + EPOCH_DELTA
}

fn info(handle: HANDLE) -> Result<Info> {
    // SAFETY: an all-zero structure is valid for the call to fill.
    let mut i: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: a valid handle and out-pointer.
    if unsafe { GetFileInformationByHandle(handle, &mut i) } == 0 {
        return Err(last());
    }
    let kind = if i.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        FileKind::Symlink
    } else if i.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
        FileKind::Dir
    } else {
        FileKind::File
    };
    let read_only = i.dwFileAttributes & FILE_ATTRIBUTE_READONLY != 0;
    // Windows has no mode bits; these are what a Unix guest expects of
    // files it may use freely, less the write bits of a read-only file.
    let perm = match (kind, read_only) {
        (FileKind::Dir, _) => 0o755,
        (FileKind::Symlink, _) => 0o777,
        (_, true) => 0o555,
        (_, false) => 0o755,
    };
    let size = (u64::from(i.nFileSizeHigh) << 32) | u64::from(i.nFileSizeLow);
    let mtime = filetime(i.ftLastWriteTime);
    Ok(Info {
        attributes: i.dwFileAttributes,
        attr: Attr {
            kind,
            perm,
            nlink: u64::from(i.nNumberOfLinks),
            size,
            blocks: size.div_ceil(512),
            blksize: 4096,
            atime: filetime(i.ftLastAccessTime),
            mtime,
            ctime: mtime,
            ino: (u64::from(i.nFileIndexHigh) << 32) | u64::from(i.nFileIndexLow),
        },
    })
}

/// Opens exactly `name` in the directory `dir`, without following it.
fn open_at(
    dir: HANDLE,
    name: &[u16],
    access: u32,
    disposition: u32,
    options: u32,
) -> Result<OwnedHandle> {
    let name = UNICODE_STRING {
        Length: (name.len() * 2) as u16,
        MaximumLength: (name.len() * 2) as u16,
        Buffer: name.as_ptr().cast_mut(),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: dir,
        ObjectName: &name,
        Attributes: OBJ_CASE_INSENSITIVE,
        SecurityDescriptor: std::ptr::null(),
        SecurityQualityOfService: std::ptr::null(),
    };
    let mut handle: HANDLE = std::ptr::null_mut();
    let mut status = IO_STATUS_BLOCK::default();
    // SAFETY: every pointer refers to a live local; the name buffer
    // outlives the call. A relative open with a name free of separators
    // can only reach an entry of `dir`.
    let r = unsafe {
        NtCreateFile(
            &mut handle,
            access | SYNCHRONIZE | FILE_READ_ATTRIBUTES,
            &attributes,
            &mut status,
            std::ptr::null(),
            FILE_ATTRIBUTE_NORMAL,
            SHARE_ALL,
            disposition,
            options
                | FILE_OPEN_REPARSE_POINT
                | FILE_SYNCHRONOUS_IO_NONALERT
                | FILE_OPEN_FOR_BACKUP_INTENT,
            std::ptr::null(),
            0,
        )
    };
    if r < 0 {
        return Err(nt(r));
    }
    // SAFETY: a handle just returned to us and owned by nobody else.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle.cast()) })
}

fn raw(h: &OwnedHandle) -> HANDLE {
    h.as_raw_handle().cast()
}

/// Sets a variable-length rename or link information: flags, the handle of
/// the destination directory and the new name relative to it.
fn set_name_info(file: HANDLE, class: i32, flags: u32, dir: HANDLE, name: &[u16]) -> NTSTATUS {
    // The two structures share one layout.
    const _: () = assert!(
        offset_of!(FILE_RENAME_INFORMATION, FileName)
            == offset_of!(FILE_LINK_INFORMATION, FileName)
            && offset_of!(FILE_RENAME_INFORMATION, RootDirectory)
                == offset_of!(FILE_LINK_INFORMATION, RootDirectory)
    );
    let name_at = offset_of!(FILE_RENAME_INFORMATION, FileName);
    let len = name_at + name.len() * 2;
    // u64 elements give the alignment the structure needs.
    let mut buf = vec![0u64; len.div_ceil(8) + 1];
    let p = buf.as_mut_ptr().cast::<u8>();
    // SAFETY: `buf` holds at least `len` bytes, suitably aligned; the
    // fields are written at the offsets of the structure.
    unsafe {
        p.cast::<u32>().write(flags);
        p.add(offset_of!(FILE_RENAME_INFORMATION, RootDirectory))
            .cast::<HANDLE>()
            .write(dir);
        p.add(offset_of!(FILE_RENAME_INFORMATION, FileNameLength))
            .cast::<u32>()
            .write((name.len() * 2) as u32);
        std::ptr::copy_nonoverlapping(name.as_ptr().cast::<u8>(), p.add(name_at), name.len() * 2);
    }
    let mut status = IO_STATUS_BLOCK::default();
    // SAFETY: the buffer is valid for `len` bytes.
    unsafe { NtSetInformationFile(file, &mut status, p.cast::<c_void>(), len as u32, class) }
}

fn unsupported(status: NTSTATUS) -> bool {
    matches!(
        status,
        STATUS_INVALID_PARAMETER | STATUS_INVALID_INFO_CLASS | STATUS_NOT_SUPPORTED
    )
}

pub struct ShareFs {
    root: OwnedHandle,
    read_only: bool,
}

struct ShareFile(File);

impl HostFile for ShareFile {
    fn read_at(&self, buf: &mut [u8], offset: u64) -> Result<usize> {
        match self.0.seek_read(buf, offset) {
            // Reading at or past the end is how Windows says end of file.
            Err(e) if e.raw_os_error() == Some(38) => Ok(0),
            r => r.map_err(io_error),
        }
    }
    fn write_at(&self, buf: &[u8], offset: u64) -> Result<usize> {
        self.0.seek_write(buf, offset).map_err(io_error)
    }
    fn sync(&self) -> Result<()> {
        // FlushFileBuffers: data and metadata reach the device.
        self.0.sync_all().map_err(io_error)
    }
}

impl ShareFs {
    /// Shares the directory at `path`. The path itself is the user's choice
    /// and is resolved normally; nothing below it is.
    pub fn open(path: &Path, read_only: bool) -> io::Result<Self> {
        let dir = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(SHARE_ALL)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)?;
        if !dir.metadata()?.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "not a directory",
            ));
        }
        Ok(Self {
            root: dir.into(),
            read_only,
        })
    }

    fn writable(&self) -> Result<()> {
        if self.read_only {
            Err(Errno::EROFS)
        } else {
            Ok(())
        }
    }

    /// Opens the directory `path` names, one name at a time, refusing any
    /// reparse point on the way.
    fn dir(&self, path: &[String]) -> Result<Option<OwnedHandle>> {
        let mut at: Option<OwnedHandle> = None;
        for name in path {
            let parent = at.as_ref().map_or(raw(&self.root), raw);
            let next = open_at(
                parent,
                &wide(name)?,
                FILE_LIST_DIRECTORY | FILE_TRAVERSE,
                FILE_OPEN,
                FILE_DIRECTORY_FILE,
            )?;
            if info(raw(&next))?.attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Err(Errno::ELOOP);
            }
            at = Some(next);
        }
        Ok(at)
    }

    fn handle<'a>(&'a self, dir: &'a Option<OwnedHandle>) -> HANDLE {
        dir.as_ref().map_or(raw(&self.root), raw)
    }

    /// Opens the object `path` names, whatever it is, as it is.
    fn object(&self, path: &[String], access: u32) -> Result<OwnedHandle> {
        match path.split_last() {
            Some((name, parent)) => {
                let dir = self.dir(parent)?;
                open_at(self.handle(&dir), &wide(name)?, access, FILE_OPEN, 0)
            }
            // The root again, with the access asked for.
            None => open_at(raw(&self.root), &[], access, FILE_OPEN, 0),
        }
    }

    fn regular(
        &self,
        dir: HANDLE,
        name: &[u16],
        mode: OpenMode,
        disposition: u32,
    ) -> Result<Arc<dyn HostFile>> {
        let mut access = 0;
        if mode.read {
            access |= FILE_GENERIC_READ;
        }
        if mode.write {
            // Append-only handles write at the end whatever the offset.
            access |= FILE_WRITE_ATTRIBUTES
                | if mode.append {
                    FILE_APPEND_DATA
                } else {
                    FILE_WRITE_DATA | FILE_APPEND_DATA
                };
        }
        let handle = open_at(dir, name, access, disposition, FILE_NON_DIRECTORY_FILE)?;
        if info(raw(&handle))?.attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(Errno::ELOOP);
        }
        Ok(Arc::new(ShareFile(File::from(handle))))
    }
}

impl HostFs for ShareFs {
    fn stat(&self, path: &[String]) -> Result<Attr> {
        if path.is_empty() {
            return Ok(info(raw(&self.root))?.attr);
        }
        Ok(info(raw(&self.object(path, 0)?))?.attr)
    }

    fn open(&self, path: &[String], mode: OpenMode) -> Result<Arc<dyn HostFile>> {
        if mode.write || mode.truncate {
            self.writable()?;
        }
        let (name, parent) = path.split_last().ok_or(Errno::EISDIR)?;
        let dir = self.dir(parent)?;
        let disposition = if mode.truncate {
            FILE_OVERWRITE
        } else {
            FILE_OPEN
        };
        self.regular(self.handle(&dir), &wide(name)?, mode, disposition)
    }

    fn create(
        &self,
        dir: &[String],
        name: &str,
        mode: OpenMode,
        _perm: u32,
        excl: bool,
    ) -> Result<Arc<dyn HostFile>> {
        self.writable()?;
        let dir = self.dir(dir)?;
        let disposition = match (excl, mode.truncate) {
            (true, _) => FILE_CREATE,
            (false, true) => FILE_OVERWRITE_IF,
            (false, false) => FILE_OPEN_IF,
        };
        self.regular(self.handle(&dir), &wide(name)?, mode, disposition)
    }

    fn mkdir(&self, dir: &[String], name: &str, _perm: u32) -> Result<()> {
        self.writable()?;
        let dir = self.dir(dir)?;
        open_at(
            self.handle(&dir),
            &wide(name)?,
            FILE_LIST_DIRECTORY,
            FILE_CREATE,
            FILE_DIRECTORY_FILE,
        )?;
        Ok(())
    }

    fn symlink(&self, _dir: &[String], _name: &str, _target: &[u8]) -> Result<()> {
        self.writable()?;
        Err(Errno::EPERM)
    }

    fn read_link(&self, _path: &[String]) -> Result<Vec<u8>> {
        Err(Errno::EOPNOTSUPP)
    }

    fn link(&self, target: &[String], dir: &[String], name: &str) -> Result<()> {
        self.writable()?;
        let file = self.object(target, 0)?;
        let dir = self.dir(dir)?;
        match set_name_info(
            raw(&file),
            FileLinkInformation,
            0,
            self.handle(&dir),
            &wide(name)?,
        ) {
            r if r < 0 => Err(nt(r)),
            _ => Ok(()),
        }
    }

    fn rename(&self, from: &[String], from_name: &str, to: &[String], to_name: &str) -> Result<()> {
        self.writable()?;
        let from = self.dir(from)?;
        let file = open_at(self.handle(&from), &wide(from_name)?, DELETE, FILE_OPEN, 0)?;
        let to = self.dir(to)?;
        let (to, name) = (self.handle(&to), wide(to_name)?);
        // POSIX semantics replace a destination that is open, as a Unix
        // guest expects; older systems only have the plain form.
        let posix = FILE_RENAME_REPLACE_IF_EXISTS | FILE_RENAME_POSIX_SEMANTICS;
        let mut r = set_name_info(raw(&file), FileRenameInformationEx, posix, to, &name);
        if unsupported(r) {
            r = set_name_info(raw(&file), FileRenameInformation, 1, to, &name);
        }
        if r < 0 { Err(nt(r)) } else { Ok(()) }
    }

    fn unlink(&self, parent: &[String], name: &str, dir: bool) -> Result<()> {
        self.writable()?;
        let parent = self.dir(parent)?;
        let file = open_at(self.handle(&parent), &wide(name)?, DELETE, FILE_OPEN, 0)?;
        let i = info(raw(&file))?;
        // A reparse point is removed as the link it is, whatever it is to.
        if i.attr.kind == FileKind::Dir && !dir {
            return Err(Errno::EISDIR);
        }
        if i.attr.kind == FileKind::File && dir {
            return Err(Errno::ENOTDIR);
        }
        let mut status = IO_STATUS_BLOCK::default();
        let ex = FILE_DISPOSITION_INFORMATION_EX {
            Flags: FILE_DISPOSITION_DELETE | FILE_DISPOSITION_POSIX_SEMANTICS,
        };
        // SAFETY: `ex` is the structure of this information class.
        let mut r = unsafe {
            NtSetInformationFile(
                raw(&file),
                &mut status,
                (&raw const ex).cast(),
                size_of::<FILE_DISPOSITION_INFORMATION_EX>() as u32,
                FileDispositionInformationEx,
            )
        };
        if unsupported(r) {
            let delete = 1u8;
            // SAFETY: FILE_DISPOSITION_INFORMATION is one BOOLEAN.
            r = unsafe {
                NtSetInformationFile(
                    raw(&file),
                    &mut status,
                    (&raw const delete).cast(),
                    1,
                    FileDispositionInformation,
                )
            };
        }
        if r < 0 { Err(nt(r)) } else { Ok(()) }
    }

    fn set_attr(&self, path: &[String], set: &SetAttr) -> Result<()> {
        self.writable()?;
        if let Some(size) = set.size {
            let file = self.object(path, FILE_WRITE_DATA)?;
            match info(raw(&file))?.attr.kind {
                FileKind::File => {}
                FileKind::Dir => return Err(Errno::EISDIR),
                _ => return Err(Errno::ELOOP),
            }
            let end = FILE_END_OF_FILE_INFO {
                EndOfFile: i64::try_from(size).map_err(|_| Errno::EFBIG)?,
            };
            // SAFETY: `end` is the structure of this information class.
            let ok = unsafe {
                SetFileInformationByHandle(
                    raw(&file),
                    FileEndOfFileInfo,
                    (&raw const end).cast(),
                    size_of::<FILE_END_OF_FILE_INFO>() as u32,
                )
            };
            if ok == 0 {
                return Err(last());
            }
        }
        if set.perm.is_none() && set.atime.is_none() && set.mtime.is_none() {
            return Ok(());
        }
        let file = self.object(path, FILE_WRITE_ATTRIBUTES)?;
        let i = info(raw(&file))?;
        if i.attr.kind == FileKind::Symlink {
            // Nothing of a link is changed on behalf of the guest.
            return Ok(());
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let now = Time {
            sec: now.as_secs(),
            nsec: u64::from(now.subsec_nanos()),
        };
        // Zero leaves a time as it is.
        let time = |t: Option<SetTime>| match t {
            None => 0,
            Some(SetTime::Now) => to_filetime(now),
            Some(SetTime::At(t)) => to_filetime(t),
        };
        // The one permission Windows files have is the read-only attribute.
        let attributes = match set.perm {
            Some(perm) if i.attr.kind == FileKind::File => {
                let a = if perm & 0o200 == 0 {
                    i.attributes | FILE_ATTRIBUTE_READONLY
                } else {
                    i.attributes & !FILE_ATTRIBUTE_READONLY
                };
                if a == 0 { FILE_ATTRIBUTE_NORMAL } else { a }
            }
            // Zero leaves the attributes as they are.
            _ => 0,
        };
        let basic = FILE_BASIC_INFO {
            CreationTime: 0,
            LastAccessTime: time(set.atime),
            LastWriteTime: time(set.mtime),
            ChangeTime: 0,
            FileAttributes: attributes,
        };
        // SAFETY: `basic` is the structure of this information class.
        let ok = unsafe {
            SetFileInformationByHandle(
                raw(&file),
                FileBasicInfo,
                (&raw const basic).cast(),
                size_of::<FILE_BASIC_INFO>() as u32,
            )
        };
        if ok == 0 { Err(last()) } else { Ok(()) }
    }

    fn stat_fs(&self) -> Result<StatFs> {
        /// `FILE_FS_FULL_SIZE_INFORMATION`.
        #[repr(C)]
        #[derive(Default)]
        struct FullSize {
            total_units: i64,
            caller_available_units: i64,
            actual_available_units: i64,
            sectors_per_unit: u32,
            bytes_per_sector: u32,
        }
        let mut size = FullSize::default();
        let mut status = IO_STATUS_BLOCK::default();
        // SAFETY: `size` has the layout of this information class.
        let r = unsafe {
            NtQueryVolumeInformationFile(
                raw(&self.root),
                &mut status,
                (&raw mut size).cast(),
                size_of::<FullSize>() as u32,
                FileFsFullSizeInformation,
            )
        };
        if r < 0 {
            return Err(nt(r));
        }
        Ok(StatFs {
            bsize: size.sectors_per_unit.saturating_mul(size.bytes_per_sector),
            blocks: size.total_units.max(0) as u64,
            bfree: size.actual_available_units.max(0) as u64,
            bavail: size.caller_available_units.max(0) as u64,
            // NTFS does not count files in advance.
            files: 0,
            ffree: 0,
            namelen: 255,
        })
    }

    fn read_dir(&self, path: &[String]) -> Result<Vec<DirEntry>> {
        // A handle of its own: the enumeration position belongs to it.
        let dir = match path.split_last() {
            Some(_) => self.dir(path)?.ok_or(Errno::EIO)?,
            None => open_at(
                raw(&self.root),
                &[],
                FILE_LIST_DIRECTORY,
                FILE_OPEN,
                FILE_DIRECTORY_FILE,
            )?,
        };
        let mut entries = Vec::new();
        // u64 elements give the alignment the entries need.
        let mut buf = vec![0u64; 8192];
        let mut class = FileIdBothDirectoryRestartInfo;
        loop {
            // SAFETY: the buffer is valid for the length given.
            let ok = unsafe {
                GetFileInformationByHandleEx(
                    raw(&dir),
                    class,
                    buf.as_mut_ptr().cast(),
                    (buf.len() * 8) as u32,
                )
            };
            if ok == 0 {
                // SAFETY: reads this thread's last error.
                let code = unsafe { GetLastError() };
                if code == ERROR_NO_MORE_FILES {
                    return Ok(entries);
                }
                return Err(win32(code));
            }
            class = FileIdBothDirectoryInfo;
            let base = buf.as_ptr().cast::<u8>();
            let limit = buf.len() * 8;
            let mut at = 0usize;
            loop {
                let name_at = at + offset_of!(FILE_ID_BOTH_DIR_INFO, FileName);
                if name_at > limit {
                    break;
                }
                // SAFETY: the fixed part of the entry lies inside the
                // buffer (checked above) and entries are 8-byte aligned.
                let e = unsafe { &*base.add(at).cast::<FILE_ID_BOTH_DIR_INFO>() };
                let name_len = e.FileNameLength as usize;
                if name_at + name_len <= limit {
                    // SAFETY: the name lies inside the buffer.
                    let name = unsafe {
                        std::slice::from_raw_parts(base.add(name_at).cast::<u16>(), name_len / 2)
                    };
                    let kind = if e.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                        FileKind::Symlink
                    } else if e.FileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
                        FileKind::Dir
                    } else {
                        FileKind::File
                    };
                    // Names the guest could not use back (see `wide`) are
                    // left out, like `.` and `..`.
                    if let Ok(name) = String::from_utf16(name)
                        && wide(&name).is_ok()
                    {
                        entries.push(DirEntry {
                            name,
                            kind,
                            ino: e.FileId as u64,
                        });
                    }
                }
                match e.NextEntryOffset as usize {
                    0 => break,
                    next => at += next,
                }
            }
        }
    }
}
