// SPDX-License-Identifier: Apache-2.0
//! 9P2000.L: the protocol behind shared folders.
//!
//! [`wire`] is the message codec, [`server`] the file server, and
//! [`HostFs`] what the server asks of the host. Nothing here touches an
//! operating system: the host file system lives behind the trait, so the
//! server is tested against an in-memory one and behaves the same on every
//! host. In particular every error leaves here as a Linux `errno` number,
//! which is what the protocol carries, whatever the host calls it.
//!
//! The server identifies a file by its path below the shared root, as a list
//! of names it has checked one by one. It never hands the host a string
//! containing a separator, `.` or `..`; the host side resolves each name
//! relative to the previous directory without following symbolic links, so
//! no sequence of requests reaches outside the root.

pub mod server;
pub mod wire;

#[cfg(any(test, feature = "stress"))]
pub mod memfs;

use std::sync::Arc;

/// A Linux `errno` value, as 9P2000.L carries it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Errno(pub u32);

impl Errno {
    pub const EPERM: Errno = Errno(1);
    pub const ENOENT: Errno = Errno(2);
    pub const EIO: Errno = Errno(5);
    pub const EBADF: Errno = Errno(9);
    pub const ENOMEM: Errno = Errno(12);
    pub const EACCES: Errno = Errno(13);
    pub const EBUSY: Errno = Errno(16);
    pub const EEXIST: Errno = Errno(17);
    pub const EXDEV: Errno = Errno(18);
    pub const ENOTDIR: Errno = Errno(20);
    pub const EISDIR: Errno = Errno(21);
    pub const EINVAL: Errno = Errno(22);
    pub const ENFILE: Errno = Errno(23);
    pub const EMFILE: Errno = Errno(24);
    pub const EFBIG: Errno = Errno(27);
    pub const ENOSPC: Errno = Errno(28);
    pub const EROFS: Errno = Errno(30);
    pub const EMLINK: Errno = Errno(31);
    pub const ENAMETOOLONG: Errno = Errno(36);
    pub const ENOTEMPTY: Errno = Errno(39);
    pub const ELOOP: Errno = Errno(40);
    pub const EOVERFLOW: Errno = Errno(75);
    pub const EOPNOTSUPP: Errno = Errno(95);
    pub const ESTALE: Errno = Errno(116);
    pub const EDQUOT: Errno = Errno(122);
}

impl std::fmt::Display for Errno {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "errno {}", self.0)
    }
}

pub type Result<T> = std::result::Result<T, Errno>;

/// What a directory entry is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    File,
    Dir,
    Symlink,
    Fifo,
    Socket,
    CharDevice,
    BlockDevice,
}

impl FileKind {
    /// The `S_IFMT` bits of a Linux `st_mode`.
    pub fn mode_bits(self) -> u32 {
        match self {
            FileKind::Fifo => 0o010000,
            FileKind::CharDevice => 0o020000,
            FileKind::Dir => 0o040000,
            FileKind::BlockDevice => 0o060000,
            FileKind::File => 0o100000,
            FileKind::Symlink => 0o120000,
            FileKind::Socket => 0o140000,
        }
    }
    /// The `d_type` of a Linux directory entry.
    pub fn dirent_type(self) -> u8 {
        (self.mode_bits() >> 12) as u8
    }
    /// The type byte of a qid.
    pub fn qid_type(self) -> u8 {
        match self {
            FileKind::Dir => wire::QID_DIR,
            FileKind::Symlink => wire::QID_SYMLINK,
            _ => wire::QID_FILE,
        }
    }
}

/// Seconds and nanoseconds since the Unix epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Time {
    pub sec: u64,
    pub nsec: u64,
}

/// What `lstat` says about a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Attr {
    pub kind: FileKind,
    /// Permission bits (`0o7777`).
    pub perm: u32,
    pub nlink: u64,
    pub size: u64,
    /// 512-byte blocks allocated.
    pub blocks: u64,
    pub blksize: u32,
    pub atime: Time,
    pub mtime: Time,
    pub ctime: Time,
    /// The host's identity of the file. It becomes the qid path, so it must
    /// be stable for the life of the file and the same in a directory
    /// listing as in `stat`.
    pub ino: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetTime {
    Now,
    At(Time),
}

/// The changes of one `Tsetattr`. Ownership is not here: the guest's users
/// do not exist on the host, so changes of owner are accepted and dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SetAttr {
    pub perm: Option<u32>,
    pub size: Option<u64>,
    pub atime: Option<SetTime>,
    pub mtime: Option<SetTime>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StatFs {
    pub bsize: u32,
    pub blocks: u64,
    pub bfree: u64,
    pub bavail: u64,
    pub files: u64,
    pub ffree: u64,
    pub namelen: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirEntry {
    pub name: String,
    pub kind: FileKind,
    pub ino: u64,
}

/// How a file is opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct OpenMode {
    pub read: bool,
    pub write: bool,
    pub append: bool,
    pub truncate: bool,
}

/// An open regular file.
pub trait HostFile: Send + Sync {
    /// Reads at `offset`; zero bytes means end of file.
    fn read_at(&self, buf: &mut [u8], offset: u64) -> Result<usize>;
    fn write_at(&self, buf: &[u8], offset: u64) -> Result<usize>;
    /// Makes completed writes durable, with the same strength as a disk
    /// flush (`F_FULLFSYNC`, `fsync`, `FlushFileBuffers`).
    fn sync(&self) -> Result<()>;
}

/// The shared directory.
///
/// A path is the list of names from the shared root; the empty list is the
/// root itself. The server guarantees that every name is non-empty, at most
/// 255 bytes, and contains no `/`, no NUL and is neither `.` nor `..`. The
/// implementation guarantees that no call resolves a symbolic link (or any
/// other redirection the host has) while walking a path or at its end.
pub trait HostFs: Send + Sync {
    fn stat(&self, path: &[String]) -> Result<Attr>;
    /// Opens a regular file. Anything else is an error: directories are read
    /// with [`HostFs::read_dir`], and devices, FIFOs and sockets of the host
    /// are never opened on behalf of a guest.
    fn open(&self, path: &[String], mode: OpenMode) -> Result<Arc<dyn HostFile>>;
    /// Creates and opens a regular file; fails if `name` exists and `excl`.
    fn create(
        &self,
        dir: &[String],
        name: &str,
        mode: OpenMode,
        perm: u32,
        excl: bool,
    ) -> Result<Arc<dyn HostFile>>;
    fn mkdir(&self, dir: &[String], name: &str, perm: u32) -> Result<()>;
    fn symlink(&self, dir: &[String], name: &str, target: &[u8]) -> Result<()>;
    fn read_link(&self, path: &[String]) -> Result<Vec<u8>>;
    fn link(&self, target: &[String], dir: &[String], name: &str) -> Result<()>;
    fn rename(&self, from: &[String], from_name: &str, to: &[String], to_name: &str) -> Result<()>;
    /// Removes a name; `dir` says whether it must be a directory.
    fn unlink(&self, parent: &[String], name: &str, dir: bool) -> Result<()>;
    fn set_attr(&self, path: &[String], set: &SetAttr) -> Result<()>;
    fn stat_fs(&self) -> Result<StatFs>;
    /// Every entry of a directory except `.` and `..`.
    fn read_dir(&self, path: &[String]) -> Result<Vec<DirEntry>>;
}
