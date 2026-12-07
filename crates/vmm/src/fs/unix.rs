// SPDX-License-Identifier: Apache-2.0
//! A shared folder on macOS and Linux.
//!
//! Every path is walked one name at a time with `openat(O_NOFOLLOW |
//! O_DIRECTORY)` from a descriptor of the shared root, and the last name is
//! used with an `*at` call that does not follow links either. A symbolic
//! link inside the share is therefore only ever an object the guest can
//! read with `readlink` and resolve itself, inside its own view; the host
//! never resolves one on its behalf, whoever created it and whenever.
//!
//! Files appear to the guest as owned by its root. What the guest creates
//! belongs to the user running Spark, who always keeps access to it.

use spark_core::p9::{
    Attr, DirEntry, Errno, FileKind, HostFile, HostFs, OpenMode, Result, SetAttr, SetTime, StatFs,
    Time,
};
use std::ffi::{CStr, CString};
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::sync::Arc;

/// The Linux number of the host's last error.
fn last() -> Errno {
    errno(
        io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO),
    )
}

/// Translates a host `errno` into the Linux number the protocol carries.
/// On Linux they are the same; macOS numbers differ above 34.
fn errno(host: i32) -> Errno {
    if cfg!(target_os = "linux") {
        return Errno(host as u32);
    }
    match host {
        libc::EPERM => Errno::EPERM,
        libc::ENOENT => Errno::ENOENT,
        libc::EIO => Errno::EIO,
        libc::EBADF => Errno::EBADF,
        libc::ENOMEM => Errno::ENOMEM,
        libc::EACCES => Errno::EACCES,
        libc::EBUSY => Errno::EBUSY,
        libc::EEXIST => Errno::EEXIST,
        libc::EXDEV => Errno::EXDEV,
        libc::ENOTDIR => Errno::ENOTDIR,
        libc::EISDIR => Errno::EISDIR,
        libc::EINVAL => Errno::EINVAL,
        libc::ENFILE => Errno::ENFILE,
        libc::EMFILE => Errno::EMFILE,
        libc::EFBIG => Errno::EFBIG,
        libc::ENOSPC => Errno::ENOSPC,
        libc::EROFS => Errno::EROFS,
        libc::EMLINK => Errno::EMLINK,
        libc::ENAMETOOLONG => Errno::ENAMETOOLONG,
        libc::ENOTEMPTY => Errno::ENOTEMPTY,
        libc::ELOOP => Errno::ELOOP,
        libc::EOVERFLOW => Errno::EOVERFLOW,
        libc::ENOTSUP => Errno::EOPNOTSUPP,
        libc::ESTALE => Errno::ESTALE,
        libc::EDQUOT => Errno::EDQUOT,
        // The numbers up to 34 are the same everywhere.
        n if (1..=34).contains(&n) => Errno(n as u32),
        _ => Errno::EIO,
    }
}

/// Runs a call until it is not interrupted. `-1` is failure.
fn retry<T: PartialEq + From<i8>>(mut call: impl FnMut() -> T) -> Result<T> {
    loop {
        let r = call();
        if r != T::from(-1) {
            return Ok(r);
        }
        if io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            return Err(last());
        }
    }
}

/// A name the server has already checked, checked again: this is the last
/// line before the host, and it costs nothing.
fn cname(name: &str) -> Result<CString> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') {
        return Err(Errno::EINVAL);
    }
    CString::new(name).map_err(|_| Errno::EINVAL)
}

/// A directory reached from the root: the root itself, or one opened on
/// the way and closed when dropped.
enum Dir<'a> {
    Root(&'a OwnedFd),
    Opened(OwnedFd),
}

impl Dir<'_> {
    fn fd(&self) -> RawFd {
        match self {
            Dir::Root(fd) => fd.as_raw_fd(),
            Dir::Opened(fd) => fd.as_raw_fd(),
        }
    }
}

fn open_at(dir: RawFd, name: &CStr, flags: i32, perm: u32) -> Result<OwnedFd> {
    let flags = flags | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    // SAFETY: `name` is a valid C string; the descriptor is checked by the
    // kernel.
    let fd = retry(|| unsafe { libc::openat(dir, name.as_ptr(), flags, perm as libc::c_uint) })?;
    // SAFETY: a descriptor just returned to us and owned by nobody else.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn fstat(fd: RawFd) -> Result<libc::stat> {
    // SAFETY: an all-zero `stat` is a valid value for the call to fill.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: a valid out-pointer.
    retry(|| unsafe { libc::fstat(fd, &mut st) })?;
    Ok(st)
}

fn kind_of(mode: libc::mode_t) -> FileKind {
    match mode & libc::S_IFMT {
        libc::S_IFDIR => FileKind::Dir,
        libc::S_IFLNK => FileKind::Symlink,
        libc::S_IFIFO => FileKind::Fifo,
        libc::S_IFSOCK => FileKind::Socket,
        libc::S_IFCHR => FileKind::CharDevice,
        libc::S_IFBLK => FileKind::BlockDevice,
        _ => FileKind::File,
    }
}

// The field types of `stat` differ between hosts; the casts are for all.
#[allow(clippy::unnecessary_cast, clippy::useless_conversion)]
fn attr(st: &libc::stat) -> Attr {
    let time = |sec: i64, nsec: i64| Time {
        sec: sec.max(0) as u64,
        nsec: nsec.clamp(0, 999_999_999) as u64,
    };
    Attr {
        kind: kind_of(st.st_mode),
        perm: st.st_mode as u32 & 0o7777,
        nlink: st.st_nlink as u64,
        size: st.st_size.max(0) as u64,
        blocks: st.st_blocks.max(0) as u64,
        blksize: st.st_blksize as u32,
        atime: time(st.st_atime, st.st_atime_nsec),
        mtime: time(st.st_mtime, st.st_mtime_nsec),
        ctime: time(st.st_ctime, st.st_ctime_nsec),
        ino: st.st_ino,
    }
}

pub struct ShareFs {
    root: OwnedFd,
    read_only: bool,
}

struct ShareFile(File);

impl HostFile for ShareFile {
    fn read_at(&self, buf: &mut [u8], offset: u64) -> Result<usize> {
        loop {
            match self.0.read_at(buf, offset) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                r => return r.map_err(|e| errno(e.raw_os_error().unwrap_or(libc::EIO))),
            }
        }
    }
    fn write_at(&self, buf: &[u8], offset: u64) -> Result<usize> {
        loop {
            match self.0.write_at(buf, offset) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                r => return r.map_err(|e| errno(e.raw_os_error().unwrap_or(libc::EIO))),
            }
        }
    }
    fn sync(&self) -> Result<()> {
        let fd = self.0.as_raw_fd();
        // macOS: `fsync` leaves data in the drive's cache; only F_FULLFSYNC
        // is what a guest means by fsync.
        #[cfg(target_os = "macos")]
        // SAFETY: a valid descriptor.
        retry(|| unsafe { libc::fcntl(fd, libc::F_FULLFSYNC) })?;
        #[cfg(not(target_os = "macos"))]
        // SAFETY: a valid descriptor.
        retry(|| unsafe { libc::fsync(fd) })?;
        Ok(())
    }
}

impl ShareFs {
    /// Shares the directory at `path`. The path itself is the user's choice
    /// and is resolved normally; nothing below it is.
    pub fn open(path: &Path, read_only: bool) -> io::Result<Self> {
        let dir = std::fs::File::open(path)?;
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

    /// Opens the directory `path` names, one name at a time.
    fn dir(&self, path: &[String]) -> Result<Dir<'_>> {
        let mut at = Dir::Root(&self.root);
        for name in path {
            let next = open_at(
                at.fd(),
                &cname(name)?,
                libc::O_RDONLY | libc::O_DIRECTORY,
                0,
            )?;
            at = Dir::Opened(next);
        }
        Ok(at)
    }

    /// The directory holding the last name of `path`, and that name.
    fn parent(&self, path: &[String]) -> Result<Option<(Dir<'_>, CString)>> {
        match path.split_last() {
            Some((name, dir)) => Ok(Some((self.dir(dir)?, cname(name)?))),
            None => Ok(None),
        }
    }

    fn writable(&self) -> Result<()> {
        if self.read_only {
            Err(Errno::EROFS)
        } else {
            Ok(())
        }
    }

    /// Opens a regular file, and nothing else: opening a FIFO or a device
    /// of the host would hand the guest a host object.
    fn regular(&self, dir: RawFd, name: &CStr, flags: i32, perm: u32) -> Result<Arc<dyn HostFile>> {
        // Non-blocking so that a FIFO cannot stall the open; it makes no
        // difference to the regular files that pass the check below.
        let fd = open_at(dir, name, flags | libc::O_NONBLOCK, perm)?;
        match kind_of(fstat(fd.as_raw_fd())?.st_mode) {
            FileKind::File => Ok(Arc::new(ShareFile(File::from(fd)))),
            FileKind::Dir => Err(Errno::EISDIR),
            _ => Err(Errno::EOPNOTSUPP),
        }
    }
}

fn open_flags(mode: OpenMode) -> i32 {
    let mut flags = match (mode.read, mode.write) {
        (_, false) => libc::O_RDONLY,
        (false, true) => libc::O_WRONLY,
        (true, true) => libc::O_RDWR,
    };
    if mode.append {
        flags |= libc::O_APPEND;
    }
    if mode.truncate {
        flags |= libc::O_TRUNC;
    }
    flags
}

impl HostFs for ShareFs {
    fn stat(&self, path: &[String]) -> Result<Attr> {
        let Some((dir, name)) = self.parent(path)? else {
            return Ok(attr(&fstat(self.root.as_raw_fd())?));
        };
        // SAFETY: an all-zero `stat` is a valid value for the call to fill.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: valid C string and out-pointer.
        retry(|| unsafe {
            libc::fstatat(dir.fd(), name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW)
        })?;
        Ok(attr(&st))
    }

    fn open(&self, path: &[String], mode: OpenMode) -> Result<Arc<dyn HostFile>> {
        if mode.write || mode.truncate {
            self.writable()?;
        }
        let (dir, name) = self.parent(path)?.ok_or(Errno::EISDIR)?;
        self.regular(dir.fd(), &name, open_flags(mode), 0)
    }

    fn create(
        &self,
        dir: &[String],
        name: &str,
        mode: OpenMode,
        perm: u32,
        excl: bool,
    ) -> Result<Arc<dyn HostFile>> {
        self.writable()?;
        let dir = self.dir(dir)?;
        let mut flags = open_flags(mode) | libc::O_CREAT;
        if excl {
            flags |= libc::O_EXCL;
        }
        // The host user keeps access whatever mode the guest asked for:
        // otherwise the server could not reopen the file for the guest.
        self.regular(dir.fd(), &cname(name)?, flags, (perm & 0o777) | 0o600)
    }

    fn mkdir(&self, dir: &[String], name: &str, perm: u32) -> Result<()> {
        self.writable()?;
        let (dir, name) = (self.dir(dir)?, cname(name)?);
        let perm = ((perm & 0o777) | 0o700) as libc::mode_t;
        // SAFETY: a valid C string.
        retry(|| unsafe { libc::mkdirat(dir.fd(), name.as_ptr(), perm) })?;
        Ok(())
    }

    fn symlink(&self, dir: &[String], name: &str, target: &[u8]) -> Result<()> {
        self.writable()?;
        let (dir, name) = (self.dir(dir)?, cname(name)?);
        // The target is stored, never interpreted: the host does not follow
        // links in a share, so where this one points is the guest's affair.
        let target = CString::new(target).map_err(|_| Errno::EINVAL)?;
        // SAFETY: two valid C strings.
        retry(|| unsafe { libc::symlinkat(target.as_ptr(), dir.fd(), name.as_ptr()) })?;
        Ok(())
    }

    fn read_link(&self, path: &[String]) -> Result<Vec<u8>> {
        let (dir, name) = self.parent(path)?.ok_or(Errno::EINVAL)?;
        let mut buf = vec![0u8; 4096];
        // SAFETY: `buf` is valid for writes of its length.
        let n = retry(|| unsafe {
            libc::readlinkat(dir.fd(), name.as_ptr(), buf.as_mut_ptr().cast(), buf.len())
        })?;
        buf.truncate(n as usize);
        Ok(buf)
    }

    fn link(&self, target: &[String], dir: &[String], name: &str) -> Result<()> {
        self.writable()?;
        let (from, from_name) = self.parent(target)?.ok_or(Errno::EPERM)?;
        let (dir, name) = (self.dir(dir)?, cname(name)?);
        // Without AT_SYMLINK_FOLLOW a link to a symbolic link links the
        // link itself.
        // SAFETY: two valid C strings.
        retry(|| unsafe {
            libc::linkat(from.fd(), from_name.as_ptr(), dir.fd(), name.as_ptr(), 0)
        })?;
        Ok(())
    }

    fn rename(&self, from: &[String], from_name: &str, to: &[String], to_name: &str) -> Result<()> {
        self.writable()?;
        let (from, from_name) = (self.dir(from)?, cname(from_name)?);
        let (to, to_name) = (self.dir(to)?, cname(to_name)?);
        // SAFETY: two valid C strings.
        retry(|| unsafe {
            libc::renameat(from.fd(), from_name.as_ptr(), to.fd(), to_name.as_ptr())
        })?;
        Ok(())
    }

    fn unlink(&self, parent: &[String], name: &str, dir: bool) -> Result<()> {
        self.writable()?;
        let (parent, name) = (self.dir(parent)?, cname(name)?);
        let flags = if dir { libc::AT_REMOVEDIR } else { 0 };
        // SAFETY: a valid C string.
        match retry(|| unsafe { libc::unlinkat(parent.fd(), name.as_ptr(), flags) }) {
            // macOS reports a directory removed as a file with EPERM.
            Err(Errno::EPERM) if !dir && is_dir_at(parent.fd(), &name) => Err(Errno::EISDIR),
            r => r.map(|_| ()),
        }
    }

    fn set_attr(&self, path: &[String], set: &SetAttr) -> Result<()> {
        self.writable()?;
        let target = self.parent(path)?;
        if let Some(size) = set.size {
            let (dir, name) = target.as_ref().ok_or(Errno::EISDIR)?;
            let fd = open_at(dir.fd(), name, libc::O_WRONLY | libc::O_NONBLOCK, 0)?;
            match kind_of(fstat(fd.as_raw_fd())?.st_mode) {
                FileKind::File => {}
                FileKind::Dir => return Err(Errno::EISDIR),
                _ => return Err(Errno::EINVAL),
            }
            let size = libc::off_t::try_from(size).map_err(|_| Errno::EFBIG)?;
            // SAFETY: a valid descriptor.
            retry(|| unsafe { libc::ftruncate(fd.as_raw_fd(), size) })?;
        }
        if let Some(perm) = set.perm {
            // The host user keeps access, as when the file was created.
            let perm = perm & 0o7777;
            match &target {
                None => {
                    // SAFETY: a valid descriptor.
                    retry(|| unsafe {
                        libc::fchmod(self.root.as_raw_fd(), (perm | 0o700) as libc::mode_t)
                    })?;
                }
                Some((dir, name)) => chmod_at(dir.fd(), name, perm)?,
            }
        }
        if set.atime.is_some() || set.mtime.is_some() {
            let spec = |t: Option<SetTime>| match t {
                None => libc::timespec {
                    tv_sec: 0,
                    tv_nsec: libc::UTIME_OMIT,
                },
                Some(SetTime::Now) => libc::timespec {
                    tv_sec: 0,
                    tv_nsec: libc::UTIME_NOW,
                },
                Some(SetTime::At(t)) => libc::timespec {
                    tv_sec: t.sec.min(i64::MAX as u64) as _,
                    tv_nsec: t.nsec.min(999_999_999) as _,
                },
            };
            let times = [spec(set.atime), spec(set.mtime)];
            match &target {
                // SAFETY: `times` holds the two entries the call reads.
                None => retry(|| unsafe { libc::futimens(self.root.as_raw_fd(), times.as_ptr()) })?,
                // SAFETY: a valid C string and two entries.
                Some((dir, name)) => retry(|| unsafe {
                    libc::utimensat(
                        dir.fd(),
                        name.as_ptr(),
                        times.as_ptr(),
                        libc::AT_SYMLINK_NOFOLLOW,
                    )
                })?,
            };
        }
        Ok(())
    }

    fn stat_fs(&self) -> Result<StatFs> {
        // SAFETY: an all-zero `statfs` is a valid value for the call to fill.
        let mut st: libc::statfs = unsafe { std::mem::zeroed() };
        // SAFETY: a valid out-pointer.
        retry(|| unsafe { libc::fstatfs(self.root.as_raw_fd(), &mut st) })?;
        Ok(StatFs {
            bsize: st.f_bsize as u32,
            blocks: st.f_blocks as u64,
            bfree: st.f_bfree as u64,
            bavail: st.f_bavail as u64,
            files: st.f_files as u64,
            ffree: st.f_ffree as u64,
            namelen: 255,
        })
    }

    fn read_dir(&self, path: &[String]) -> Result<Vec<DirEntry>> {
        let dir = self.dir(path)?;
        // `fdopendir` takes over a descriptor, and its position is shared
        // with duplicates: open a fresh one for this listing.
        let fd = open_at(dir.fd(), c".", libc::O_RDONLY | libc::O_DIRECTORY, 0)?;
        let raw = fd.as_raw_fd();
        // SAFETY: a valid directory descriptor.
        let stream = unsafe { libc::fdopendir(raw) };
        if stream.is_null() {
            return Err(last());
        }
        // The stream owns the descriptor from here on.
        std::mem::forget(fd);
        let mut entries = Vec::new();
        loop {
            // SAFETY: `stream` is the open stream; the entry it returns is
            // valid until the next call on it.
            let entry = unsafe { libc::readdir(stream) };
            if entry.is_null() {
                break;
            }
            // SAFETY: a non-null entry with a NUL-terminated name.
            let (name, ino, kind) = unsafe {
                let e = &*entry;
                (CStr::from_ptr(e.d_name.as_ptr()), e.d_ino, e.d_type)
            };
            // Names that are not UTF-8 cannot be offered to every guest.
            let Ok(name_str) = name.to_str() else {
                continue;
            };
            if name_str == "." || name_str == ".." {
                continue;
            }
            let kind = match kind {
                libc::DT_DIR => FileKind::Dir,
                libc::DT_REG => FileKind::File,
                libc::DT_LNK => FileKind::Symlink,
                libc::DT_FIFO => FileKind::Fifo,
                libc::DT_SOCK => FileKind::Socket,
                libc::DT_CHR => FileKind::CharDevice,
                libc::DT_BLK => FileKind::BlockDevice,
                // The file system does not say: ask.
                _ => {
                    // SAFETY: an all-zero `stat` is valid to fill.
                    let mut st: libc::stat = unsafe { std::mem::zeroed() };
                    // SAFETY: valid C string and out-pointer.
                    let r = unsafe {
                        libc::fstatat(raw, name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW)
                    };
                    if r != 0 {
                        continue;
                    }
                    kind_of(st.st_mode)
                }
            };
            entries.push(DirEntry {
                name: name_str.to_string(),
                kind,
                ino,
            });
        }
        // SAFETY: the stream opened above, closed once; it closes `raw`.
        unsafe { libc::closedir(stream) };
        Ok(entries)
    }
}

/// Changes the permissions of one name without ever following a link.
#[cfg(not(target_os = "linux"))]
fn chmod_at(dir: RawFd, name: &CStr, perm: u32) -> Result<()> {
    let keep = if is_dir_at(dir, name) { 0o700 } else { 0o600 };
    let perm = (perm | keep) as libc::mode_t;
    // SAFETY: a valid C string. With AT_SYMLINK_NOFOLLOW a link's own mode
    // changes, which is harmless.
    retry(|| unsafe { libc::fchmodat(dir, name.as_ptr(), perm, libc::AT_SYMLINK_NOFOLLOW) })?;
    Ok(())
}

/// Linux has no `fchmodat(AT_SYMLINK_NOFOLLOW)` before 6.6. The name is
/// opened as a path handle without following links, checked not to be a
/// link, and changed through that handle.
#[cfg(target_os = "linux")]
fn chmod_at(dir: RawFd, name: &CStr, perm: u32) -> Result<()> {
    let fd = open_at(dir, name, libc::O_PATH, 0)?;
    let kind = kind_of(fstat(fd.as_raw_fd())?.st_mode);
    if kind == FileKind::Symlink {
        // A link has no mode of its own on Linux.
        return Ok(());
    }
    let keep = if kind == FileKind::Dir { 0o700 } else { 0o600 };
    let perm = (perm | keep) as libc::mode_t;
    let proc_path = CString::new(format!("/proc/self/fd/{}", fd.as_raw_fd())).unwrap();
    // SAFETY: a valid C string. The magic link resolves to the very file
    // the handle holds, whatever happened to its name since.
    match retry(|| unsafe { libc::chmod(proc_path.as_ptr(), perm) }) {
        Ok(_) => Ok(()),
        // No /proc (a sandbox): open the file itself, which the check
        // above showed is not a link and O_NOFOLLOW keeps from becoming one.
        Err(Errno::ENOENT) => {
            let fd = open_at(dir, name, libc::O_RDONLY | libc::O_NONBLOCK, 0)?;
            // SAFETY: a valid descriptor.
            retry(|| unsafe { libc::fchmod(fd.as_raw_fd(), perm) })?;
            Ok(())
        }
        Err(e) => Err(e),
    }
}

fn is_dir_at(dir: RawFd, name: &CStr) -> bool {
    // SAFETY: an all-zero `stat` is valid to fill.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: valid C string and out-pointer.
    let r = unsafe { libc::fstatat(dir, name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) };
    r == 0 && kind_of(st.st_mode) == FileKind::Dir
}
