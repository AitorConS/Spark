// SPDX-License-Identifier: Apache-2.0
//! The 9P2000.L messages, as bytes.
//!
//! Every message is `size[4] type[1] tag[2]` followed by its fields, all
//! little-endian; strings are `len[2]` and bytes. The reader never trusts a
//! length: it only hands out bytes that are inside the message.

use super::{Errno, Result};

pub const HEADER: usize = 7;
/// Bytes of `Rread`/`Twrite` around the data: the header, and a count
/// (plus fid and offset in the request).
pub const IO_HEADER: u32 = 24;
pub const NOTAG: u16 = 0xffff;
pub const NOFID: u32 = 0xffff_ffff;
pub const VERSION: &str = "9P2000.L";
pub const NAME_MAX: usize = 255;
/// Names in one `Twalk`.
pub const MAX_WALK: usize = 16;

pub const QID_DIR: u8 = 0x80;
pub const QID_SYMLINK: u8 = 0x02;
pub const QID_FILE: u8 = 0x00;

pub const RLERROR: u8 = 7;
pub const TSTATFS: u8 = 8;
pub const TLOPEN: u8 = 12;
pub const TLCREATE: u8 = 14;
pub const TSYMLINK: u8 = 16;
pub const TMKNOD: u8 = 18;
pub const TRENAME: u8 = 20;
pub const TREADLINK: u8 = 22;
pub const TGETATTR: u8 = 24;
pub const TSETATTR: u8 = 26;
pub const TXATTRWALK: u8 = 30;
pub const TXATTRCREATE: u8 = 32;
pub const TREADDIR: u8 = 40;
pub const TFSYNC: u8 = 50;
pub const TLOCK: u8 = 52;
pub const TGETLOCK: u8 = 54;
pub const TLINK: u8 = 70;
pub const TMKDIR: u8 = 72;
pub const TRENAMEAT: u8 = 74;
pub const TUNLINKAT: u8 = 76;
pub const TVERSION: u8 = 100;
pub const TAUTH: u8 = 102;
pub const TATTACH: u8 = 104;
pub const TFLUSH: u8 = 108;
pub const TWALK: u8 = 110;
pub const TREAD: u8 = 116;
pub const TWRITE: u8 = 118;
pub const TCLUNK: u8 = 120;
pub const TREMOVE: u8 = 122;

/// Linux `open` flags the server understands; the rest are ignored.
pub const O_ACCMODE: u32 = 3;
pub const O_WRONLY: u32 = 1;
pub const O_RDWR: u32 = 2;
pub const O_CREAT: u32 = 0o100;
pub const O_EXCL: u32 = 0o200;
pub const O_TRUNC: u32 = 0o1000;
pub const O_APPEND: u32 = 0o2000;

pub const AT_REMOVEDIR: u32 = 0x200;

pub const SETATTR_MODE: u32 = 1 << 0;
pub const SETATTR_UID: u32 = 1 << 1;
pub const SETATTR_GID: u32 = 1 << 2;
pub const SETATTR_SIZE: u32 = 1 << 3;
pub const SETATTR_ATIME: u32 = 1 << 4;
pub const SETATTR_MTIME: u32 = 1 << 5;
pub const SETATTR_CTIME: u32 = 1 << 6;
pub const SETATTR_ATIME_SET: u32 = 1 << 7;
pub const SETATTR_MTIME_SET: u32 = 1 << 8;

/// `Rgetattr.valid` for everything `stat` returns.
pub const GETATTR_BASIC: u64 = 0x7ff;

pub const LOCK_SUCCESS: u8 = 0;
pub const LOCK_TYPE_UNLCK: u8 = 2;

/// The server's unique identity of a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Qid {
    pub kind: u8,
    pub version: u32,
    pub path: u64,
}

/// A request, decoded. Names are checked by the server, not here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    Version {
        msize: u32,
        version: String,
    },
    Auth,
    Attach {
        fid: u32,
        afid: u32,
        uname: String,
        aname: String,
        n_uname: u32,
    },
    Flush {
        oldtag: u16,
    },
    Walk {
        fid: u32,
        newfid: u32,
        names: Vec<String>,
    },
    Lopen {
        fid: u32,
        flags: u32,
    },
    Lcreate {
        fid: u32,
        name: String,
        flags: u32,
        mode: u32,
        gid: u32,
    },
    Read {
        fid: u32,
        offset: u64,
        count: u32,
    },
    /// `data` is the range of the payload inside the message.
    Write {
        fid: u32,
        offset: u64,
        data: std::ops::Range<usize>,
    },
    Clunk {
        fid: u32,
    },
    Remove {
        fid: u32,
    },
    Statfs {
        fid: u32,
    },
    Symlink {
        dfid: u32,
        name: String,
        target: String,
        gid: u32,
    },
    Mknod {
        dfid: u32,
        name: String,
        mode: u32,
        major: u32,
        minor: u32,
        gid: u32,
    },
    Rename {
        fid: u32,
        dfid: u32,
        name: String,
    },
    Readlink {
        fid: u32,
    },
    Getattr {
        fid: u32,
        mask: u64,
    },
    Setattr {
        fid: u32,
        valid: u32,
        mode: u32,
        uid: u32,
        gid: u32,
        size: u64,
        atime: (u64, u64),
        mtime: (u64, u64),
    },
    Xattrwalk {
        fid: u32,
        newfid: u32,
        name: String,
    },
    Xattrcreate {
        fid: u32,
        name: String,
        size: u64,
        flags: u32,
    },
    Readdir {
        fid: u32,
        offset: u64,
        count: u32,
    },
    Fsync {
        fid: u32,
        datasync: u32,
    },
    Lock {
        fid: u32,
        kind: u8,
        flags: u32,
        start: u64,
        length: u64,
        proc_id: u32,
        client: String,
    },
    Getlock {
        fid: u32,
        kind: u8,
        start: u64,
        length: u64,
        proc_id: u32,
        client: String,
    },
    Link {
        dfid: u32,
        fid: u32,
        name: String,
    },
    Mkdir {
        dfid: u32,
        name: String,
        mode: u32,
        gid: u32,
    },
    Renameat {
        olddfid: u32,
        oldname: String,
        newdfid: u32,
        newname: String,
    },
    Unlinkat {
        dfid: u32,
        name: String,
        flags: u32,
    },
}

/// Reads fields out of one message.
pub struct Reader<'a> {
    buf: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, at: 0 }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.at.checked_add(n).ok_or(Errno::EINVAL)?;
        let s = self.buf.get(self.at..end).ok_or(Errno::EINVAL)?;
        self.at = end;
        Ok(s)
    }
    pub fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    pub fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }
    pub fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    pub fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    /// A string. Names that are not UTF-8 are refused: every host can then
    /// store what the guest asks for.
    pub fn string(&mut self) -> Result<String> {
        let n = usize::from(self.u16()?);
        let bytes = self.take(n)?;
        String::from_utf8(bytes.to_vec()).map_err(|_| Errno::EINVAL)
    }
    pub fn position(&self) -> usize {
        self.at
    }
    pub fn remaining(&self) -> usize {
        self.buf.len() - self.at
    }
}

/// Builds one message. The size field is filled in by [`Writer::finish`].
pub struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    pub fn new(kind: u8, tag: u16) -> Self {
        let mut buf = Vec::with_capacity(64);
        buf.extend_from_slice(&[0; 4]);
        buf.push(kind);
        buf.extend_from_slice(&tag.to_le_bytes());
        Self { buf }
    }
    pub fn u8(&mut self, v: u8) -> &mut Self {
        self.buf.push(v);
        self
    }
    pub fn u16(&mut self, v: u16) -> &mut Self {
        self.buf.extend_from_slice(&v.to_le_bytes());
        self
    }
    pub fn u32(&mut self, v: u32) -> &mut Self {
        self.buf.extend_from_slice(&v.to_le_bytes());
        self
    }
    pub fn u64(&mut self, v: u64) -> &mut Self {
        self.buf.extend_from_slice(&v.to_le_bytes());
        self
    }
    /// A string of at most 65535 bytes; longer ones are cut, which no
    /// caller relies on.
    pub fn string(&mut self, s: &[u8]) -> &mut Self {
        let s = &s[..s.len().min(usize::from(u16::MAX))];
        self.u16(s.len() as u16);
        self.buf.extend_from_slice(s);
        self
    }
    pub fn bytes(&mut self, b: &[u8]) -> &mut Self {
        self.buf.extend_from_slice(b);
        self
    }
    pub fn qid(&mut self, q: Qid) -> &mut Self {
        self.u8(q.kind).u32(q.version).u64(q.path)
    }
    pub fn len(&self) -> usize {
        self.buf.len()
    }
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }
    /// Room for `n` more bytes, returned for the caller to fill.
    pub fn reserve(&mut self, n: usize) -> &mut [u8] {
        let at = self.buf.len();
        self.buf.resize(at + n, 0);
        &mut self.buf[at..]
    }
    pub fn truncate(&mut self, len: usize) {
        self.buf.truncate(len);
    }
    /// Overwrites a `u32` written earlier (a count known only afterwards).
    pub fn patch_u32(&mut self, at: usize, v: u32) {
        self.buf[at..at + 4].copy_from_slice(&v.to_le_bytes());
    }
    pub fn finish(mut self) -> Vec<u8> {
        let size = self.buf.len() as u32;
        self.buf[..4].copy_from_slice(&size.to_le_bytes());
        self.buf
    }
}

/// The header of a message: its type and tag. `msg` must be the whole
/// message and nothing else.
pub fn header(msg: &[u8]) -> Result<(u8, u16)> {
    let mut r = Reader::new(msg);
    let size = r.u32()? as usize;
    if size != msg.len() {
        return Err(Errno::EINVAL);
    }
    Ok((r.u8()?, r.u16()?))
}

impl Request {
    /// Decodes the body of a message of type `kind`. `msg` is the whole
    /// message. Unknown types are `EOPNOTSUPP`; a body that is short or has
    /// bytes left over is `EINVAL`.
    pub fn decode(kind: u8, msg: &[u8]) -> Result<Request> {
        let mut r = Reader::new(msg);
        r.take(HEADER)?;
        let request = match kind {
            TVERSION => Request::Version {
                msize: r.u32()?,
                version: r.string()?,
            },
            TAUTH => {
                // afid, uname, aname, n_uname: authentication is not offered.
                r.u32()?;
                r.string()?;
                r.string()?;
                r.u32()?;
                Request::Auth
            }
            TATTACH => Request::Attach {
                fid: r.u32()?,
                afid: r.u32()?,
                uname: r.string()?,
                aname: r.string()?,
                n_uname: r.u32()?,
            },
            TFLUSH => Request::Flush { oldtag: r.u16()? },
            TWALK => {
                let (fid, newfid) = (r.u32()?, r.u32()?);
                let n = usize::from(r.u16()?);
                if n > MAX_WALK {
                    return Err(Errno::EINVAL);
                }
                let names = (0..n).map(|_| r.string()).collect::<Result<_>>()?;
                Request::Walk { fid, newfid, names }
            }
            TLOPEN => Request::Lopen {
                fid: r.u32()?,
                flags: r.u32()?,
            },
            TLCREATE => Request::Lcreate {
                fid: r.u32()?,
                name: r.string()?,
                flags: r.u32()?,
                mode: r.u32()?,
                gid: r.u32()?,
            },
            TREAD => Request::Read {
                fid: r.u32()?,
                offset: r.u64()?,
                count: r.u32()?,
            },
            TWRITE => {
                let (fid, offset, count) = (r.u32()?, r.u64()?, r.u32()? as usize);
                let start = r.position();
                r.take(count)?;
                Request::Write {
                    fid,
                    offset,
                    data: start..start + count,
                }
            }
            TCLUNK => Request::Clunk { fid: r.u32()? },
            TREMOVE => Request::Remove { fid: r.u32()? },
            TSTATFS => Request::Statfs { fid: r.u32()? },
            TSYMLINK => Request::Symlink {
                dfid: r.u32()?,
                name: r.string()?,
                target: r.string()?,
                gid: r.u32()?,
            },
            TMKNOD => Request::Mknod {
                dfid: r.u32()?,
                name: r.string()?,
                mode: r.u32()?,
                major: r.u32()?,
                minor: r.u32()?,
                gid: r.u32()?,
            },
            TRENAME => Request::Rename {
                fid: r.u32()?,
                dfid: r.u32()?,
                name: r.string()?,
            },
            TREADLINK => Request::Readlink { fid: r.u32()? },
            TGETATTR => Request::Getattr {
                fid: r.u32()?,
                mask: r.u64()?,
            },
            TSETATTR => Request::Setattr {
                fid: r.u32()?,
                valid: r.u32()?,
                mode: r.u32()?,
                uid: r.u32()?,
                gid: r.u32()?,
                size: r.u64()?,
                atime: (r.u64()?, r.u64()?),
                mtime: (r.u64()?, r.u64()?),
            },
            TXATTRWALK => Request::Xattrwalk {
                fid: r.u32()?,
                newfid: r.u32()?,
                name: r.string()?,
            },
            TXATTRCREATE => Request::Xattrcreate {
                fid: r.u32()?,
                name: r.string()?,
                size: r.u64()?,
                flags: r.u32()?,
            },
            TREADDIR => Request::Readdir {
                fid: r.u32()?,
                offset: r.u64()?,
                count: r.u32()?,
            },
            TFSYNC => Request::Fsync {
                fid: r.u32()?,
                datasync: r.u32()?,
            },
            TLOCK => Request::Lock {
                fid: r.u32()?,
                kind: r.u8()?,
                flags: r.u32()?,
                start: r.u64()?,
                length: r.u64()?,
                proc_id: r.u32()?,
                client: r.string()?,
            },
            TGETLOCK => Request::Getlock {
                fid: r.u32()?,
                kind: r.u8()?,
                start: r.u64()?,
                length: r.u64()?,
                proc_id: r.u32()?,
                client: r.string()?,
            },
            TLINK => Request::Link {
                dfid: r.u32()?,
                fid: r.u32()?,
                name: r.string()?,
            },
            TMKDIR => Request::Mkdir {
                dfid: r.u32()?,
                name: r.string()?,
                mode: r.u32()?,
                gid: r.u32()?,
            },
            TRENAMEAT => Request::Renameat {
                olddfid: r.u32()?,
                oldname: r.string()?,
                newdfid: r.u32()?,
                newname: r.string()?,
            },
            TUNLINKAT => Request::Unlinkat {
                dfid: r.u32()?,
                name: r.string()?,
                flags: r.u32()?,
            },
            _ => return Err(Errno::EOPNOTSUPP),
        };
        if r.remaining() != 0 {
            return Err(Errno::EINVAL);
        }
        Ok(request)
    }

    /// Encodes the request as a client would send it. `payload` is the data
    /// of a `Write`, whose range is ignored.
    pub fn encode(&self, tag: u16, payload: &[u8]) -> Vec<u8> {
        let s = |w: &mut Writer, v: &String| {
            w.string(v.as_bytes());
        };
        match self {
            Request::Version { msize, version } => {
                let mut w = Writer::new(TVERSION, tag);
                w.u32(*msize);
                s(&mut w, version);
                w
            }
            Request::Auth => {
                let mut w = Writer::new(TAUTH, tag);
                w.u32(NOFID).string(b"").string(b"").u32(0);
                w
            }
            Request::Attach {
                fid,
                afid,
                uname,
                aname,
                n_uname,
            } => {
                let mut w = Writer::new(TATTACH, tag);
                w.u32(*fid).u32(*afid);
                s(&mut w, uname);
                s(&mut w, aname);
                w.u32(*n_uname);
                w
            }
            Request::Flush { oldtag } => {
                let mut w = Writer::new(TFLUSH, tag);
                w.u16(*oldtag);
                w
            }
            Request::Walk { fid, newfid, names } => {
                let mut w = Writer::new(TWALK, tag);
                w.u32(*fid).u32(*newfid).u16(names.len() as u16);
                for n in names {
                    s(&mut w, n);
                }
                w
            }
            Request::Lopen { fid, flags } => {
                let mut w = Writer::new(TLOPEN, tag);
                w.u32(*fid).u32(*flags);
                w
            }
            Request::Lcreate {
                fid,
                name,
                flags,
                mode,
                gid,
            } => {
                let mut w = Writer::new(TLCREATE, tag);
                w.u32(*fid);
                s(&mut w, name);
                w.u32(*flags).u32(*mode).u32(*gid);
                w
            }
            Request::Read { fid, offset, count } => {
                let mut w = Writer::new(TREAD, tag);
                w.u32(*fid).u64(*offset).u32(*count);
                w
            }
            Request::Write { fid, offset, .. } => {
                let mut w = Writer::new(TWRITE, tag);
                w.u32(*fid)
                    .u64(*offset)
                    .u32(payload.len() as u32)
                    .bytes(payload);
                w
            }
            Request::Clunk { fid } => {
                let mut w = Writer::new(TCLUNK, tag);
                w.u32(*fid);
                w
            }
            Request::Remove { fid } => {
                let mut w = Writer::new(TREMOVE, tag);
                w.u32(*fid);
                w
            }
            Request::Statfs { fid } => {
                let mut w = Writer::new(TSTATFS, tag);
                w.u32(*fid);
                w
            }
            Request::Symlink {
                dfid,
                name,
                target,
                gid,
            } => {
                let mut w = Writer::new(TSYMLINK, tag);
                w.u32(*dfid);
                s(&mut w, name);
                s(&mut w, target);
                w.u32(*gid);
                w
            }
            Request::Mknod {
                dfid,
                name,
                mode,
                major,
                minor,
                gid,
            } => {
                let mut w = Writer::new(TMKNOD, tag);
                w.u32(*dfid);
                s(&mut w, name);
                w.u32(*mode).u32(*major).u32(*minor).u32(*gid);
                w
            }
            Request::Rename { fid, dfid, name } => {
                let mut w = Writer::new(TRENAME, tag);
                w.u32(*fid).u32(*dfid);
                s(&mut w, name);
                w
            }
            Request::Readlink { fid } => {
                let mut w = Writer::new(TREADLINK, tag);
                w.u32(*fid);
                w
            }
            Request::Getattr { fid, mask } => {
                let mut w = Writer::new(TGETATTR, tag);
                w.u32(*fid).u64(*mask);
                w
            }
            Request::Setattr {
                fid,
                valid,
                mode,
                uid,
                gid,
                size,
                atime,
                mtime,
            } => {
                let mut w = Writer::new(TSETATTR, tag);
                w.u32(*fid)
                    .u32(*valid)
                    .u32(*mode)
                    .u32(*uid)
                    .u32(*gid)
                    .u64(*size);
                w.u64(atime.0).u64(atime.1).u64(mtime.0).u64(mtime.1);
                w
            }
            Request::Xattrwalk { fid, newfid, name } => {
                let mut w = Writer::new(TXATTRWALK, tag);
                w.u32(*fid).u32(*newfid);
                s(&mut w, name);
                w
            }
            Request::Xattrcreate {
                fid,
                name,
                size,
                flags,
            } => {
                let mut w = Writer::new(TXATTRCREATE, tag);
                w.u32(*fid);
                s(&mut w, name);
                w.u64(*size).u32(*flags);
                w
            }
            Request::Readdir { fid, offset, count } => {
                let mut w = Writer::new(TREADDIR, tag);
                w.u32(*fid).u64(*offset).u32(*count);
                w
            }
            Request::Fsync { fid, datasync } => {
                let mut w = Writer::new(TFSYNC, tag);
                w.u32(*fid).u32(*datasync);
                w
            }
            Request::Lock {
                fid,
                kind,
                flags,
                start,
                length,
                proc_id,
                client,
            } => {
                let mut w = Writer::new(TLOCK, tag);
                w.u32(*fid)
                    .u8(*kind)
                    .u32(*flags)
                    .u64(*start)
                    .u64(*length)
                    .u32(*proc_id);
                s(&mut w, client);
                w
            }
            Request::Getlock {
                fid,
                kind,
                start,
                length,
                proc_id,
                client,
            } => {
                let mut w = Writer::new(TGETLOCK, tag);
                w.u32(*fid).u8(*kind).u64(*start).u64(*length).u32(*proc_id);
                s(&mut w, client);
                w
            }
            Request::Link { dfid, fid, name } => {
                let mut w = Writer::new(TLINK, tag);
                w.u32(*dfid).u32(*fid);
                s(&mut w, name);
                w
            }
            Request::Mkdir {
                dfid,
                name,
                mode,
                gid,
            } => {
                let mut w = Writer::new(TMKDIR, tag);
                w.u32(*dfid);
                s(&mut w, name);
                w.u32(*mode).u32(*gid);
                w
            }
            Request::Renameat {
                olddfid,
                oldname,
                newdfid,
                newname,
            } => {
                let mut w = Writer::new(TRENAMEAT, tag);
                w.u32(*olddfid);
                s(&mut w, oldname);
                w.u32(*newdfid);
                s(&mut w, newname);
                w
            }
            Request::Unlinkat { dfid, name, flags } => {
                let mut w = Writer::new(TUNLINKAT, tag);
                w.u32(*dfid);
                s(&mut w, name);
                w.u32(*flags);
                w
            }
        }
        .finish()
    }
}

/// An `Rlerror` reply.
pub fn error(tag: u16, e: Errno) -> Vec<u8> {
    let mut w = Writer::new(RLERROR, tag);
    w.u32(e.0);
    w.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip(r: Request, payload: &[u8]) {
        let msg = r.encode(7, payload);
        let (kind, tag) = header(&msg).unwrap();
        assert_eq!(tag, 7);
        let back = Request::decode(kind, &msg).unwrap();
        match (&r, &back) {
            (
                Request::Write { fid, offset, .. },
                Request::Write {
                    fid: f,
                    offset: o,
                    data,
                },
            ) => {
                assert_eq!((fid, offset), (f, o));
                assert_eq!(&msg[data.clone()], payload);
            }
            _ => assert_eq!(r, back),
        }
        // A message cut anywhere, or with a byte to spare, never decodes.
        for cut in HEADER..msg.len() {
            let mut short = msg[..cut].to_vec();
            short[..4].copy_from_slice(&(cut as u32).to_le_bytes());
            assert_eq!(
                Request::decode(kind, &short),
                Err(Errno::EINVAL),
                "{r:?} cut at {cut}"
            );
        }
        let mut long = msg.clone();
        long.push(0);
        assert_eq!(Request::decode(kind, &long), Err(Errno::EINVAL));
    }

    #[test]
    fn every_request_round_trips() {
        let n = || "name".to_string();
        let all = vec![
            Request::Version {
                msize: 65536,
                version: VERSION.into(),
            },
            Request::Attach {
                fid: 1,
                afid: NOFID,
                uname: "root".into(),
                aname: ".".into(),
                n_uname: 0,
            },
            Request::Flush { oldtag: 9 },
            Request::Walk {
                fid: 1,
                newfid: 2,
                names: vec![],
            },
            Request::Walk {
                fid: 1,
                newfid: 2,
                names: vec![n(), "b".into()],
            },
            Request::Lopen {
                fid: 3,
                flags: O_RDWR,
            },
            Request::Lcreate {
                fid: 3,
                name: n(),
                flags: O_RDWR,
                mode: 0o644,
                gid: 0,
            },
            Request::Read {
                fid: 3,
                offset: 1 << 40,
                count: 4096,
            },
            Request::Clunk { fid: 3 },
            Request::Remove { fid: 3 },
            Request::Statfs { fid: 1 },
            Request::Symlink {
                dfid: 1,
                name: n(),
                target: "../x".into(),
                gid: 0,
            },
            Request::Mknod {
                dfid: 1,
                name: n(),
                mode: 0o10644,
                major: 0,
                minor: 0,
                gid: 0,
            },
            Request::Rename {
                fid: 3,
                dfid: 1,
                name: n(),
            },
            Request::Readlink { fid: 3 },
            Request::Getattr {
                fid: 3,
                mask: GETATTR_BASIC,
            },
            Request::Setattr {
                fid: 3,
                valid: SETATTR_SIZE,
                mode: 0,
                uid: 0,
                gid: 0,
                size: 10,
                atime: (1, 2),
                mtime: (3, 4),
            },
            Request::Xattrwalk {
                fid: 3,
                newfid: 4,
                name: "user.x".into(),
            },
            Request::Xattrcreate {
                fid: 3,
                name: "user.x".into(),
                size: 4,
                flags: 0,
            },
            Request::Readdir {
                fid: 3,
                offset: 0,
                count: 4096,
            },
            Request::Fsync {
                fid: 3,
                datasync: 1,
            },
            Request::Lock {
                fid: 3,
                kind: 1,
                flags: 0,
                start: 0,
                length: 0,
                proc_id: 5,
                client: "c".into(),
            },
            Request::Getlock {
                fid: 3,
                kind: 1,
                start: 0,
                length: 0,
                proc_id: 5,
                client: "c".into(),
            },
            Request::Link {
                dfid: 1,
                fid: 3,
                name: n(),
            },
            Request::Mkdir {
                dfid: 1,
                name: n(),
                mode: 0o755,
                gid: 0,
            },
            Request::Renameat {
                olddfid: 1,
                oldname: n(),
                newdfid: 2,
                newname: "m".into(),
            },
            Request::Unlinkat {
                dfid: 1,
                name: n(),
                flags: AT_REMOVEDIR,
            },
        ];
        for r in all {
            round_trip(r, b"");
        }
        round_trip(
            Request::Write {
                fid: 3,
                offset: 5,
                data: 0..0,
            },
            b"payload",
        );
    }

    #[test]
    fn refuses_what_it_cannot_trust() {
        // A size field that disagrees with the bytes present.
        let mut msg = Request::Clunk { fid: 1 }.encode(1, b"");
        msg[0] += 1;
        assert_eq!(header(&msg), Err(Errno::EINVAL));
        // A write whose count runs past the message.
        let mut msg = Request::Write {
            fid: 1,
            offset: 0,
            data: 0..0,
        }
        .encode(1, b"abc");
        msg[HEADER + 12] = 200;
        assert_eq!(Request::decode(TWRITE, &msg), Err(Errno::EINVAL));
        // More names than a walk may carry.
        let names = vec!["a".to_string(); MAX_WALK + 1];
        let msg = Request::Walk {
            fid: 1,
            newfid: 2,
            names,
        }
        .encode(1, b"");
        assert_eq!(Request::decode(TWALK, &msg), Err(Errno::EINVAL));
        // A name that is not UTF-8.
        let mut msg = Request::Mkdir {
            dfid: 1,
            name: "ab".into(),
            mode: 0,
            gid: 0,
        }
        .encode(1, b"");
        msg[HEADER + 6] = 0xff;
        assert_eq!(Request::decode(TMKDIR, &msg), Err(Errno::EINVAL));
        // A type nobody defined.
        assert_eq!(
            Request::decode(200, &[11, 0, 0, 0, 200, 0, 0, 0, 0, 0, 0]),
            Err(Errno::EOPNOTSUPP)
        );
    }
}
