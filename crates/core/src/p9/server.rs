// SPDX-License-Identifier: Apache-2.0
//! The 9P2000.L file server of one shared folder.
//!
//! A fid is a path below the shared root plus, once opened, either a host
//! file or a directory listing. Paths rather than host descriptors: a guest
//! may hold hundreds of thousands of fids (a kernel keeps one per file it
//! has ever looked up), and none of them costs the host anything but
//! memory. Open files do hold a host descriptor, so they are bounded: past
//! [`Limits::open_files`] the least recently used one is closed and
//! reopened by path when the guest touches it again. No number of fids or
//! opens can therefore exhaust the host's descriptors.
//!
//! The server holds one lock for the duration of a request: requests of one
//! share are served in order, by the device's worker.

use super::wire::{self, Qid, Reader, Request, Writer};
use super::{
    Attr, DirEntry, Errno, FileKind, HostFile, HostFs, OpenMode, Result, SetAttr, SetTime, Time,
};
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

/// Largest message the server agrees to.
pub const MAX_MSIZE: u32 = 1 << 20;
/// Smallest one: below this not every reply fits.
pub const MIN_MSIZE: u32 = 4096;
/// Entries of one directory listing kept for a guest.
pub const MAX_DIR_ENTRIES: usize = 1 << 20;

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Fids a guest may hold at once.
    pub fids: usize,
    /// Host files kept open at once.
    pub open_files: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            fids: 1 << 18,
            open_files: 256,
        }
    }
}

struct OpenFile {
    read: bool,
    /// Why writes fail, if they do: the share is read-only, or the host
    /// refused write access and the file was opened for reading alone.
    write: std::result::Result<(), Errno>,
    append: bool,
    handle: Option<Arc<dyn HostFile>>,
    /// Position in the least-recently-used order, while `handle` is open.
    stamp: u64,
}

enum Open {
    No,
    File(OpenFile),
    /// The listing is taken when the guest reads from offset zero.
    Dir(Option<Arc<Vec<DirEntry>>>),
}

struct Fid {
    path: Vec<String>,
    open: Open,
}

struct Session {
    msize: u32,
    fids: HashMap<u32, Fid>,
    /// Open host files by age: stamp to fid.
    lru: BTreeMap<u64, u32>,
    clock: u64,
}

pub struct Server {
    fs: Arc<dyn HostFs>,
    read_only: bool,
    limits: Limits,
    session: Mutex<Session>,
}

fn check_name(name: &str) -> Result<()> {
    if name.is_empty() || name == "." || name == ".." || name.contains(['/', '\0']) {
        return Err(Errno::EINVAL);
    }
    if name.len() > wire::NAME_MAX {
        return Err(Errno::ENAMETOOLONG);
    }
    Ok(())
}

fn qid(attr: &Attr) -> Qid {
    Qid {
        kind: attr.kind.qid_type(),
        // Changes whenever the file does, which is all a client's cache asks.
        version: (attr.mtime.sec ^ attr.mtime.nsec ^ attr.size) as u32,
        path: attr.ino,
    }
}

fn child(path: &[String], name: &str) -> Vec<String> {
    let mut p = path.to_vec();
    p.push(name.to_string());
    p
}

impl Session {
    fn fid(&self, fid: u32) -> Result<&Fid> {
        self.fids.get(&fid).ok_or(Errno::EBADF)
    }
    fn path(&self, fid: u32) -> Result<Vec<String>> {
        Ok(self.fid(fid)?.path.clone())
    }
    fn remove(&mut self, fid: u32) -> Result<Fid> {
        let f = self.fids.remove(&fid).ok_or(Errno::EBADF)?;
        if let Open::File(o) = &f.open
            && o.handle.is_some()
        {
            self.lru.remove(&o.stamp);
        }
        Ok(f)
    }
    fn insert(&mut self, limits: &Limits, fid: u32, path: Vec<String>) -> Result<()> {
        if fid == wire::NOFID || self.fids.contains_key(&fid) {
            return Err(Errno::EBADF);
        }
        if self.fids.len() >= limits.fids {
            return Err(Errno::EMFILE);
        }
        self.fids.insert(
            fid,
            Fid {
                path,
                open: Open::No,
            },
        );
        Ok(())
    }
    /// Closes the oldest host files until one more fits.
    fn make_room(&mut self, limits: &Limits) {
        while self.lru.len() >= limits.open_files.max(1) {
            let Some((_, fid)) = self.lru.pop_first() else {
                break;
            };
            if let Some(Fid {
                open: Open::File(o),
                ..
            }) = self.fids.get_mut(&fid)
            {
                o.handle = None;
            }
        }
    }
    fn stamp(&mut self) -> u64 {
        self.clock += 1;
        self.clock
    }
    /// The host file of an open fid, reopened if it had been closed to
    /// bound the host's descriptors.
    fn file(&mut self, fs: &dyn HostFs, limits: &Limits, fid: u32) -> Result<Arc<dyn HostFile>> {
        let (path, mode, old) = match &self.fid(fid)?.open {
            Open::File(o) => match &o.handle {
                Some(h) => (None, OpenMode::default(), Some((h.clone(), o.stamp))),
                None => {
                    let mode = OpenMode {
                        read: o.read || o.write.is_err(),
                        write: o.write.is_ok(),
                        append: o.append,
                        truncate: false,
                    };
                    (Some(self.fid(fid)?.path.clone()), mode, None)
                }
            },
            Open::Dir(_) => return Err(Errno::EISDIR),
            Open::No => return Err(Errno::EBADF),
        };
        let stamp = self.stamp();
        let handle = match (old, path) {
            (Some((handle, old_stamp)), _) => {
                self.lru.remove(&old_stamp);
                handle
            }
            (None, Some(path)) => {
                self.make_room(limits);
                // The name may be gone or belong to another file by now.
                fs.open(&path, mode)
                    .map_err(|e| if e == Errno::ENOENT { Errno::ESTALE } else { e })?
            }
            (None, None) => unreachable!(),
        };
        self.lru.insert(stamp, fid);
        if let Some(Fid {
            open: Open::File(o),
            ..
        }) = self.fids.get_mut(&fid)
        {
            o.handle = Some(handle.clone());
            o.stamp = stamp;
        }
        Ok(handle)
    }
    fn set_open(&mut self, fid: u32, mut file: OpenFile) {
        file.stamp = self.stamp();
        self.lru.insert(file.stamp, fid);
        if let Some(f) = self.fids.get_mut(&fid) {
            f.open = Open::File(file);
        }
    }
    /// After a rename, fids below the old name follow the file.
    fn renamed(&mut self, from: &[String], to: &[String]) {
        for f in self.fids.values_mut() {
            if f.path.starts_with(from) {
                let mut p = to.to_vec();
                p.extend_from_slice(&f.path[from.len()..]);
                f.path = p;
            }
        }
    }
}

impl Server {
    pub fn new(fs: Arc<dyn HostFs>, read_only: bool, limits: Limits) -> Self {
        Self {
            fs,
            read_only,
            limits,
            session: Mutex::new(Session {
                msize: MAX_MSIZE,
                fids: HashMap::new(),
                lru: BTreeMap::new(),
                clock: 0,
            }),
        }
    }

    /// Forgets every fid, as a device reset does.
    pub fn reset(&self) {
        let mut s = self.session.lock().unwrap();
        s.fids.clear();
        s.lru.clear();
        s.msize = MAX_MSIZE;
    }

    /// Fids held and host files open, for tests and statistics.
    pub fn usage(&self) -> (usize, usize) {
        let s = self.session.lock().unwrap();
        (s.fids.len(), s.lru.len())
    }

    /// Serves one request and returns its reply, which is never longer
    /// than `reply_max` bytes (at least 11, the size of an error).
    pub fn handle(&self, msg: &[u8], reply_max: usize) -> Vec<u8> {
        let tag = match msg.get(5..7) {
            Some(t) => u16::from_le_bytes([t[0], t[1]]),
            None => wire::NOTAG,
        };
        let mut session = self.session.lock().unwrap();
        let reply_max = reply_max.min(session.msize as usize);
        let result = wire::header(msg).and_then(|(kind, _)| {
            let request = Request::decode(kind, msg)?;
            let mut w = Writer::new(kind + 1, tag);
            self.serve(&mut session, request, msg, reply_max, &mut w)?;
            Ok(w)
        });
        match result {
            Ok(w) if w.len() <= reply_max => w.finish(),
            // The client left no room for the answer it asked for.
            Ok(_) => wire::error(tag, Errno::EIO),
            Err(e) => wire::error(tag, e),
        }
    }

    fn writable(&self) -> Result<()> {
        if self.read_only {
            Err(Errno::EROFS)
        } else {
            Ok(())
        }
    }

    fn serve(
        &self,
        s: &mut Session,
        request: Request,
        msg: &[u8],
        reply_max: usize,
        w: &mut Writer,
    ) -> Result<()> {
        let fs = &*self.fs;
        match request {
            Request::Version { msize, version } => {
                // A new session: everything from the previous one is gone.
                s.fids.clear();
                s.lru.clear();
                if msize < MIN_MSIZE {
                    return Err(Errno::EINVAL);
                }
                s.msize = msize.min(MAX_MSIZE);
                let ours = if version.starts_with(wire::VERSION) {
                    wire::VERSION
                } else {
                    "unknown"
                };
                w.u32(s.msize).string(ours.as_bytes());
            }
            Request::Auth => return Err(Errno::EOPNOTSUPP),
            Request::Attach { fid, .. } => {
                let attr = fs.stat(&[])?;
                s.insert(&self.limits, fid, Vec::new())?;
                w.qid(qid(&attr));
            }
            // Requests are served one at a time, so the one being flushed
            // has already been answered.
            Request::Flush { .. } => {}
            Request::Walk { fid, newfid, names } => {
                let mut path = s.path(fid)?;
                if newfid != fid && (newfid == wire::NOFID || s.fids.contains_key(&newfid)) {
                    return Err(Errno::EBADF);
                }
                let mut qids = Vec::with_capacity(names.len());
                for (i, name) in names.iter().enumerate() {
                    let step = (|| {
                        if name == ".." {
                            // The parent of the root is the root: there is
                            // nothing above it to name.
                            path.pop();
                        } else {
                            check_name(name)?;
                            path.push(name.clone());
                        }
                        fs.stat(&path)
                    })();
                    match step {
                        Ok(attr) => qids.push(qid(&attr)),
                        Err(e) if i == 0 => return Err(e),
                        Err(_) => break,
                    }
                }
                if qids.len() == names.len() {
                    if newfid == fid {
                        if !matches!(s.fid(fid)?.open, Open::No) {
                            return Err(Errno::EBADF);
                        }
                        s.fids.get_mut(&fid).unwrap().path = path;
                    } else {
                        s.insert(&self.limits, newfid, path)?;
                    }
                }
                w.u16(qids.len() as u16);
                for q in qids {
                    w.qid(q);
                }
            }
            Request::Lopen { fid, flags } => {
                let f = s.fid(fid)?;
                if !matches!(f.open, Open::No) {
                    return Err(Errno::EINVAL);
                }
                let path = f.path.clone();
                let attr = fs.stat(&path)?;
                match attr.kind {
                    FileKind::Dir => s.fids.get_mut(&fid).unwrap().open = Open::Dir(None),
                    FileKind::File => {
                        let file = self.open(s, &path, flags)?;
                        s.set_open(fid, file);
                    }
                    FileKind::Symlink => return Err(Errno::ELOOP),
                    _ => return Err(Errno::EOPNOTSUPP),
                }
                // An iounit of zero lets the client use all of msize.
                w.qid(qid(&attr)).u32(0);
            }
            Request::Lcreate {
                fid,
                name,
                flags,
                mode,
                ..
            } => {
                self.writable()?;
                check_name(&name)?;
                let f = s.fid(fid)?;
                if !matches!(f.open, Open::No) {
                    return Err(Errno::EINVAL);
                }
                let dir = f.path.clone();
                let access = flags & wire::O_ACCMODE;
                let open_mode = OpenMode {
                    read: access != wire::O_WRONLY,
                    write: access != 0,
                    append: flags & wire::O_APPEND != 0,
                    truncate: flags & wire::O_TRUNC != 0,
                };
                s.make_room(&self.limits);
                let handle = fs.create(
                    &dir,
                    &name,
                    open_mode,
                    mode & 0o777,
                    flags & wire::O_EXCL != 0,
                )?;
                let path = child(&dir, &name);
                let attr = fs.stat(&path)?;
                s.fids.get_mut(&fid).unwrap().path = path;
                s.set_open(
                    fid,
                    OpenFile {
                        read: open_mode.read,
                        write: if open_mode.write {
                            Ok(())
                        } else {
                            Err(Errno::EBADF)
                        },
                        append: open_mode.append,
                        handle: Some(handle),
                        stamp: 0,
                    },
                );
                w.qid(qid(&attr)).u32(0);
            }
            Request::Read { fid, offset, count } => {
                if let Open::File(o) = &s.fid(fid)?.open
                    && !o.read
                {
                    return Err(Errno::EBADF);
                }
                let handle = s.file(fs, &self.limits, fid)?;
                let room = reply_max.saturating_sub(wire::HEADER + 4);
                let count = (count as usize).min(room);
                w.u32(0);
                let start = w.len();
                let buf = w.reserve(count);
                let mut done = 0;
                while done < count {
                    match handle.read_at(&mut buf[done..], offset + done as u64)? {
                        0 => break,
                        n => done += n.min(count - done),
                    }
                }
                w.truncate(start + done);
                w.patch_u32(start - 4, done as u32);
            }
            Request::Write { fid, offset, data } => {
                self.writable()?;
                match &s.fid(fid)?.open {
                    Open::File(o) => o.write?,
                    Open::Dir(_) => return Err(Errno::EISDIR),
                    Open::No => return Err(Errno::EBADF),
                }
                let handle = s.file(fs, &self.limits, fid)?;
                let data = &msg[data];
                let mut done = 0;
                while done < data.len() {
                    match handle.write_at(&data[done..], offset + done as u64)? {
                        0 => return Err(Errno::EIO),
                        n => done += n.min(data.len() - done),
                    }
                }
                w.u32(done as u32);
            }
            Request::Clunk { fid } => {
                s.remove(fid)?;
            }
            Request::Remove { fid } => {
                // The fid is clunked whether or not the removal succeeds.
                let f = s.remove(fid)?;
                self.writable()?;
                let Some((name, parent)) = f.path.split_last() else {
                    return Err(Errno::EBUSY);
                };
                let dir = fs.stat(&f.path)?.kind == FileKind::Dir;
                fs.unlink(parent, name, dir)?;
            }
            Request::Statfs { fid } => {
                s.fid(fid)?;
                let st = fs.stat_fs()?;
                // The type is V9FS_MAGIC, as Linux reports it.
                w.u32(0x0102_1997)
                    .u32(st.bsize)
                    .u64(st.blocks)
                    .u64(st.bfree)
                    .u64(st.bavail);
                w.u64(st.files).u64(st.ffree).u64(0).u32(st.namelen);
            }
            Request::Symlink {
                dfid, name, target, ..
            } => {
                self.writable()?;
                check_name(&name)?;
                let dir = s.path(dfid)?;
                if target.is_empty() || target.contains('\0') {
                    return Err(Errno::EINVAL);
                }
                fs.symlink(&dir, &name, target.as_bytes())?;
                w.qid(qid(&fs.stat(&child(&dir, &name))?));
            }
            // Device nodes, FIFOs and sockets are objects of the guest's
            // kernel; the host has no business creating them for it.
            Request::Mknod { dfid, .. } => {
                s.fid(dfid)?;
                return Err(Errno::EPERM);
            }
            Request::Rename { fid, dfid, name } => {
                self.writable()?;
                check_name(&name)?;
                let from = s.path(fid)?;
                let to_dir = s.path(dfid)?;
                let Some((from_name, from_dir)) = from.split_last() else {
                    return Err(Errno::EBUSY);
                };
                fs.rename(from_dir, from_name, &to_dir, &name)?;
                s.renamed(&from, &child(&to_dir, &name));
            }
            Request::Readlink { fid } => {
                let target = fs.read_link(&s.path(fid)?)?;
                w.string(&target);
            }
            Request::Getattr { fid, .. } => {
                let attr = fs.stat(&s.path(fid)?)?;
                w.u64(wire::GETATTR_BASIC).qid(qid(&attr));
                // Everything belongs to the guest's root: its users do not
                // exist on the host, and the host's do not exist in it.
                w.u32(attr.kind.mode_bits() | (attr.perm & 0o7777))
                    .u32(0)
                    .u32(0);
                w.u64(attr.nlink)
                    .u64(0)
                    .u64(attr.size)
                    .u64(u64::from(attr.blksize));
                w.u64(attr.blocks);
                for t in [attr.atime, attr.mtime, attr.ctime, Time::default()] {
                    w.u64(t.sec).u64(t.nsec);
                }
                w.u64(0).u64(0);
            }
            Request::Setattr {
                fid,
                valid,
                mode,
                size,
                atime,
                mtime,
                ..
            } => {
                self.writable()?;
                let path = s.path(fid)?;
                let time = |on: u32, set: u32, (sec, nsec): (u64, u64)| {
                    (valid & on != 0).then_some(if valid & set != 0 {
                        SetTime::At(Time { sec, nsec })
                    } else {
                        SetTime::Now
                    })
                };
                let set = SetAttr {
                    perm: (valid & wire::SETATTR_MODE != 0).then_some(mode & 0o7777),
                    size: (valid & wire::SETATTR_SIZE != 0).then_some(size),
                    atime: time(wire::SETATTR_ATIME, wire::SETATTR_ATIME_SET, atime),
                    mtime: time(wire::SETATTR_MTIME, wire::SETATTR_MTIME_SET, mtime),
                };
                if set != SetAttr::default() {
                    fs.set_attr(&path, &set)?;
                }
            }
            // No extended attributes: the client falls back to none.
            Request::Xattrwalk { fid, .. } | Request::Xattrcreate { fid, .. } => {
                s.fid(fid)?;
                return Err(Errno::EOPNOTSUPP);
            }
            Request::Readdir { fid, offset, count } => {
                let path = s.path(fid)?;
                let f = s.fids.get_mut(&fid).unwrap();
                let Open::Dir(listing) = &mut f.open else {
                    return Err(Errno::EBADF);
                };
                if offset == 0 || listing.is_none() {
                    *listing = Some(Arc::new(self.list(&path)?));
                }
                let entries = listing.clone().unwrap();
                let room = (count as usize).min(reply_max.saturating_sub(wire::HEADER + 4));
                w.u32(0);
                let start = w.len();
                let first = usize::try_from(offset).unwrap_or(usize::MAX);
                for (i, e) in entries.iter().enumerate().skip(first) {
                    if w.len() - start + 24 + e.name.len() > room {
                        if w.len() == start {
                            return Err(Errno::EINVAL);
                        }
                        break;
                    }
                    w.qid(Qid {
                        kind: e.kind.qid_type(),
                        version: 0,
                        path: e.ino,
                    });
                    w.u64(i as u64 + 1)
                        .u8(e.kind.dirent_type())
                        .string(e.name.as_bytes());
                }
                let len = (w.len() - start) as u32;
                w.patch_u32(start - 4, len);
            }
            Request::Fsync { fid, .. } => match &s.fid(fid)?.open {
                Open::File(_) => s.file(fs, &self.limits, fid)?.sync()?,
                Open::Dir(_) => {}
                Open::No => return Err(Errno::EBADF),
            },
            // One guest, one client: its own kernel arbitrates locks between
            // its processes, and nothing on the host competes through here.
            Request::Lock { fid, .. } => {
                s.fid(fid)?;
                w.u8(wire::LOCK_SUCCESS);
            }
            Request::Getlock {
                fid,
                start,
                length,
                proc_id,
                client,
                ..
            } => {
                s.fid(fid)?;
                w.u8(wire::LOCK_TYPE_UNLCK)
                    .u64(start)
                    .u64(length)
                    .u32(proc_id);
                w.string(client.as_bytes());
            }
            Request::Link { dfid, fid, name } => {
                self.writable()?;
                check_name(&name)?;
                fs.link(&s.path(fid)?, &s.path(dfid)?, &name)?;
            }
            Request::Mkdir {
                dfid, name, mode, ..
            } => {
                self.writable()?;
                check_name(&name)?;
                let dir = s.path(dfid)?;
                fs.mkdir(&dir, &name, mode & 0o777)?;
                w.qid(qid(&fs.stat(&child(&dir, &name))?));
            }
            Request::Renameat {
                olddfid,
                oldname,
                newdfid,
                newname,
            } => {
                self.writable()?;
                check_name(&oldname)?;
                check_name(&newname)?;
                let (from, to) = (s.path(olddfid)?, s.path(newdfid)?);
                fs.rename(&from, &oldname, &to, &newname)?;
                s.renamed(&child(&from, &oldname), &child(&to, &newname));
            }
            Request::Unlinkat { dfid, name, flags } => {
                self.writable()?;
                check_name(&name)?;
                fs.unlink(&s.path(dfid)?, &name, flags & wire::AT_REMOVEDIR != 0)?;
            }
        }
        Ok(())
    }

    fn open(&self, s: &mut Session, path: &[String], flags: u32) -> Result<OpenFile> {
        let access = flags & wire::O_ACCMODE;
        let wants_write = access != 0;
        let truncate = flags & wire::O_TRUNC != 0;
        if self.read_only && (truncate || access == wire::O_WRONLY) {
            return Err(Errno::EROFS);
        }
        let mut mode = OpenMode {
            read: access != wire::O_WRONLY,
            write: wants_write && !self.read_only,
            append: flags & wire::O_APPEND != 0,
            truncate,
        };
        s.make_room(&self.limits);
        // A kernel that opens every file read-write and only later learns
        // whether the application writes must still be able to read a file
        // it may not modify: such an open succeeds, and its writes fail.
        let mut write = match (wants_write, self.read_only) {
            (false, _) => Err(Errno::EBADF),
            (true, true) => Err(Errno::EROFS),
            (true, false) => Ok(()),
        };
        let handle = match self.fs.open(path, mode) {
            Err(Errno::EACCES) if access == wire::O_RDWR && !truncate && mode.write => {
                mode.write = false;
                write = Err(Errno::EACCES);
                self.fs.open(path, mode)?
            }
            other => other?,
        };
        Ok(OpenFile {
            read: mode.read,
            write,
            append: mode.append,
            handle: Some(handle),
            stamp: 0,
        })
    }

    /// A directory's entries in a stable order, with `.` and `..` first.
    fn list(&self, path: &[String]) -> Result<Vec<DirEntry>> {
        let mut entries = self.fs.read_dir(path)?;
        if entries.len() > MAX_DIR_ENTRIES {
            return Err(Errno::ENOMEM);
        }
        entries.retain(|e| check_name(&e.name).is_ok());
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        let this = self.fs.stat(path)?.ino;
        let parent = match path.split_last() {
            Some((_, parent)) => self.fs.stat(parent)?.ino,
            None => this,
        };
        let dot = |name: &str, ino| DirEntry {
            name: name.into(),
            kind: FileKind::Dir,
            ino,
        };
        let mut all = vec![dot(".", this), dot("..", parent)];
        all.append(&mut entries);
        Ok(all)
    }
}

/// Reads the fields of a reply in tests and in the device's own checks.
pub fn reply_reader(reply: &[u8]) -> Result<(u8, u16, Reader<'_>)> {
    let (kind, tag) = wire::header(reply)?;
    Ok((kind, tag, Reader::new(&reply[wire::HEADER..])))
}

#[cfg(test)]
mod tests {
    use super::super::memfs::MemFs;
    use super::*;

    struct Client {
        server: Server,
        fs: Arc<MemFs>,
    }

    impl Client {
        fn new(read_only: bool, limits: Limits) -> Self {
            let fs = Arc::new(MemFs::new());
            let server = Server::new(fs.clone(), read_only, limits);
            let c = Self { server, fs };
            c.ok(Request::Version {
                msize: 65536,
                version: wire::VERSION.into(),
            });
            c.ok(Request::Attach {
                fid: 0,
                afid: wire::NOFID,
                uname: "root".into(),
                aname: ".".into(),
                n_uname: 0,
            });
            c
        }
        fn call(&self, r: Request, payload: &[u8]) -> std::result::Result<Vec<u8>, Errno> {
            let msg = r.encode(1, payload);
            let reply = self.server.handle(&msg, 65536);
            let (kind, tag, mut body) = reply_reader(&reply).unwrap();
            assert_eq!(tag, 1);
            if kind == wire::RLERROR {
                return Err(Errno(body.u32().unwrap()));
            }
            assert_eq!(kind, msg[4] + 1);
            Ok(reply[wire::HEADER..].to_vec())
        }
        fn ok(&self, r: Request) -> Vec<u8> {
            self.call(r.clone(), b"")
                .unwrap_or_else(|e| panic!("{r:?}: {e}"))
        }
        fn err(&self, r: Request) -> Errno {
            self.call(r.clone(), b"").expect_err(&format!("{r:?}"))
        }
        fn walk(&self, fid: u32, newfid: u32, names: &[&str]) -> std::result::Result<usize, Errno> {
            let names = names.iter().map(|s| s.to_string()).collect();
            let body = self.call(Request::Walk { fid, newfid, names }, b"")?;
            Ok(usize::from(u16::from_le_bytes([body[0], body[1]])))
        }
        fn read(&self, fid: u32, offset: u64, count: u32) -> Vec<u8> {
            self.ok(Request::Read { fid, offset, count })[4..].to_vec()
        }
        fn write(&self, fid: u32, offset: u64, data: &[u8]) -> std::result::Result<Vec<u8>, Errno> {
            self.call(
                Request::Write {
                    fid,
                    offset,
                    data: 0..0,
                },
                data,
            )
        }
        fn names(&self, fid: u32) -> Vec<String> {
            let mut names = Vec::new();
            let mut offset = 0;
            loop {
                let body = self.ok(Request::Readdir {
                    fid,
                    offset,
                    count: 64,
                });
                let mut r = Reader::new(&body);
                let count = r.u32().unwrap() as usize;
                if count == 0 {
                    return names;
                }
                assert_eq!(count, r.remaining());
                while r.remaining() > 0 {
                    r.u8().unwrap();
                    r.u32().unwrap();
                    r.u64().unwrap();
                    offset = r.u64().unwrap();
                    r.u8().unwrap();
                    names.push(r.string().unwrap());
                }
            }
        }
    }

    #[test]
    fn creates_writes_reads_and_lists() {
        let c = Client::new(false, Limits::default());
        c.ok(Request::Mkdir {
            dfid: 0,
            name: "d".into(),
            mode: 0o755,
            gid: 0,
        });
        assert_eq!(c.walk(0, 1, &["d"]), Ok(1));
        assert_eq!(c.walk(1, 2, &[]), Ok(0));
        c.ok(Request::Lcreate {
            fid: 2,
            name: "f".into(),
            flags: wire::O_RDWR,
            mode: 0o644,
            gid: 0,
        });
        c.write(2, 0, b"hello world").unwrap();
        assert_eq!(c.read(2, 6, 100), b"world");
        assert_eq!(c.read(2, 11, 100), b"");
        c.ok(Request::Fsync {
            fid: 2,
            datasync: 0,
        });
        // The same file through a second fid, as the C kernel does: getattr,
        // then an open that may already have happened.
        assert_eq!(c.walk(1, 3, &["f"]), Ok(1));
        let attr = c.ok(Request::Getattr {
            fid: 3,
            mask: wire::GETATTR_BASIC,
        });
        let mut r = Reader::new(&attr);
        assert_eq!(r.u64().unwrap(), wire::GETATTR_BASIC);
        let (kind, _, path) = (r.u8().unwrap(), r.u32().unwrap(), r.u64().unwrap());
        assert_eq!(kind, wire::QID_FILE);
        assert_eq!(r.u32().unwrap(), 0o100644);
        assert_eq!((r.u32().unwrap(), r.u32().unwrap()), (0, 0));
        assert_eq!(
            (r.u64().unwrap(), r.u64().unwrap(), r.u64().unwrap()),
            (1, 0, 11)
        );
        c.ok(Request::Lopen {
            fid: 3,
            flags: wire::O_RDWR,
        });
        assert_eq!(
            c.err(Request::Lopen {
                fid: 3,
                flags: wire::O_RDWR
            }),
            Errno::EINVAL
        );
        // Listing: the qid path of an entry is the one a walk returns.
        c.ok(Request::Symlink {
            dfid: 1,
            name: "l".into(),
            target: "f".into(),
            gid: 0,
        });
        c.ok(Request::Lopen { fid: 1, flags: 0 });
        assert_eq!(c.names(1), [".", "..", "f", "l"]);
        let body = c.ok(Request::Readdir {
            fid: 1,
            offset: 2,
            count: 4096,
        });
        let mut r = Reader::new(&body[4..]);
        r.u8().unwrap();
        r.u32().unwrap();
        assert_eq!(r.u64().unwrap(), path);
        // Walking from an open directory is allowed; the C kernel does it.
        assert_eq!(c.walk(1, 4, &["l"]), Ok(1));
        assert_eq!(c.ok(Request::Readlink { fid: 4 }), b"\x01\x00f");
        assert_eq!(c.err(Request::Lopen { fid: 4, flags: 0 }), Errno::ELOOP);
        // Truncate, as the C kernel does it.
        c.ok(Request::Setattr {
            fid: 3,
            valid: wire::SETATTR_SIZE,
            mode: 0,
            uid: 0,
            gid: 0,
            size: 5,
            atime: (0, 0),
            mtime: (0, 0),
        });
        assert_eq!(c.read(3, 0, 100), b"hello");
        c.ok(Request::Statfs { fid: 0 });
    }

    #[test]
    fn walks_never_leave_the_root() {
        let c = Client::new(false, Limits::default());
        c.ok(Request::Mkdir {
            dfid: 0,
            name: "d".into(),
            mode: 0o755,
            gid: 0,
        });
        // `..` from the root is the root.
        assert_eq!(c.walk(0, 1, &["..", "..", "d"]), Ok(3));
        assert_eq!(c.walk(1, 2, &["..", ".."]), Ok(2));
        c.ok(Request::Lopen { fid: 2, flags: 0 });
        assert_eq!(c.names(2), [".", "..", "d"]);
        for bad in ["", ".", "a/b", "/etc", "a\0b"] {
            assert_eq!(c.walk(0, 9, &[bad]), Err(Errno::EINVAL), "{bad:?}");
            let name = bad.to_string();
            assert_eq!(
                c.err(Request::Mkdir {
                    dfid: 0,
                    name: name.clone(),
                    mode: 0,
                    gid: 0
                }),
                Errno::EINVAL
            );
            assert_eq!(
                c.err(Request::Unlinkat {
                    dfid: 0,
                    name: name.clone(),
                    flags: 0
                }),
                Errno::EINVAL
            );
            assert_eq!(
                c.err(Request::Renameat {
                    olddfid: 0,
                    oldname: "d".into(),
                    newdfid: 0,
                    newname: name.clone()
                }),
                Errno::EINVAL
            );
            assert_eq!(
                c.err(Request::Lcreate {
                    fid: 0,
                    name,
                    flags: 0,
                    mode: 0,
                    gid: 0
                }),
                Errno::EINVAL
            );
        }
        assert_eq!(
            c.err(Request::Mkdir {
                dfid: 0,
                name: "..".into(),
                mode: 0,
                gid: 0
            }),
            Errno::EINVAL
        );
        assert_eq!(c.walk(0, 9, &[&"x".repeat(256)]), Err(Errno::ENAMETOOLONG));
        // A walk that fails part-way reports how far it got and makes no fid.
        assert_eq!(c.walk(0, 9, &["d", "missing", "x"]), Ok(1));
        assert_eq!(c.err(Request::Clunk { fid: 9 }), Errno::EBADF);
        assert_eq!(c.walk(0, 9, &["missing"]), Err(Errno::ENOENT));
        // Every memfs access used a path of plain names.
        assert!(c.fs.only_plain_names());
    }

    #[test]
    fn rename_carries_fids_along() {
        let c = Client::new(false, Limits::default());
        c.ok(Request::Mkdir {
            dfid: 0,
            name: "a".into(),
            mode: 0o755,
            gid: 0,
        });
        c.walk(0, 1, &["a"]).unwrap();
        c.walk(1, 2, &[]).unwrap();
        c.ok(Request::Lcreate {
            fid: 2,
            name: "f".into(),
            flags: wire::O_RDWR,
            mode: 0o600,
            gid: 0,
        });
        c.write(2, 0, b"x").unwrap();
        c.walk(1, 3, &["f"]).unwrap();
        c.ok(Request::Renameat {
            olddfid: 0,
            oldname: "a".into(),
            newdfid: 0,
            newname: "b".into(),
        });
        c.ok(Request::Getattr { fid: 3, mask: 0 });
        c.ok(Request::Getattr { fid: 1, mask: 0 });
        assert_eq!(c.walk(0, 4, &["b", "f"]), Ok(2));
        c.ok(Request::Rename {
            fid: 3,
            dfid: 0,
            name: "g".into(),
        });
        c.ok(Request::Lopen { fid: 3, flags: 0 });
        assert_eq!(c.read(3, 0, 10), b"x");
        c.ok(Request::Link {
            dfid: 0,
            fid: 3,
            name: "h".into(),
        });
        c.ok(Request::Unlinkat {
            dfid: 0,
            name: "g".into(),
            flags: 0,
        });
        assert_eq!(
            c.err(Request::Unlinkat {
                dfid: 0,
                name: "b".into(),
                flags: 0
            }),
            Errno::EISDIR
        );
        c.ok(Request::Unlinkat {
            dfid: 0,
            name: "b".into(),
            flags: wire::AT_REMOVEDIR,
        });
        c.walk(0, 5, &["h"]).unwrap();
        c.ok(Request::Remove { fid: 5 });
        assert_eq!(c.err(Request::Clunk { fid: 5 }), Errno::EBADF);
        assert_eq!(c.err(Request::Remove { fid: 0 }), Errno::EBUSY);
    }

    #[test]
    fn read_only_share_refuses_every_change() {
        let c = Client::new(true, Limits::default());
        c.fs.add_file(&["f"], b"data", 0o644);
        c.fs.add_dir(&["d"]);
        c.walk(0, 1, &["f"]).unwrap();
        let name = || "n".to_string();
        let set = Request::Setattr {
            fid: 1,
            valid: wire::SETATTR_MODE,
            mode: 0,
            uid: 0,
            gid: 0,
            size: 0,
            atime: (0, 0),
            mtime: (0, 0),
        };
        for r in [
            Request::Mkdir {
                dfid: 0,
                name: name(),
                mode: 0,
                gid: 0,
            },
            Request::Lcreate {
                fid: 0,
                name: name(),
                flags: wire::O_RDWR,
                mode: 0,
                gid: 0,
            },
            Request::Symlink {
                dfid: 0,
                name: name(),
                target: "f".into(),
                gid: 0,
            },
            Request::Link {
                dfid: 0,
                fid: 1,
                name: name(),
            },
            Request::Renameat {
                olddfid: 0,
                oldname: "f".into(),
                newdfid: 0,
                newname: name(),
            },
            Request::Rename {
                fid: 1,
                dfid: 0,
                name: name(),
            },
            Request::Unlinkat {
                dfid: 0,
                name: "f".into(),
                flags: 0,
            },
            Request::Unlinkat {
                dfid: 0,
                name: "d".into(),
                flags: wire::AT_REMOVEDIR,
            },
            set,
            Request::Lopen {
                fid: 1,
                flags: wire::O_WRONLY,
            },
            Request::Lopen {
                fid: 1,
                flags: wire::O_RDWR | wire::O_TRUNC,
            },
            Request::Lopen {
                fid: 1,
                flags: wire::O_TRUNC,
            },
        ] {
            assert_eq!(c.err(r), Errno::EROFS);
        }
        // Read-write opens succeed for reading, and their writes fail.
        c.ok(Request::Lopen {
            fid: 1,
            flags: wire::O_RDWR,
        });
        assert_eq!(c.read(1, 0, 10), b"data");
        assert_eq!(c.write(1, 0, b"x"), Err(Errno::EROFS));
        c.walk(0, 2, &["f"]).unwrap();
        assert_eq!(c.err(Request::Remove { fid: 2 }), Errno::EROFS);
        assert_eq!(c.fs.mutations(), 0);
        assert_eq!(c.fs.read(&["f"]), b"data");
    }

    #[test]
    fn unwritable_file_opens_for_reading() {
        let c = Client::new(false, Limits::default());
        c.fs.add_file(&["f"], b"data", 0o444);
        c.walk(0, 1, &["f"]).unwrap();
        c.ok(Request::Lopen {
            fid: 1,
            flags: wire::O_RDWR,
        });
        assert_eq!(c.read(1, 0, 10), b"data");
        assert_eq!(c.write(1, 0, b"x"), Err(Errno::EACCES));
        c.walk(0, 2, &["f"]).unwrap();
        assert_eq!(
            c.err(Request::Lopen {
                fid: 2,
                flags: wire::O_WRONLY
            }),
            Errno::EACCES
        );
    }

    #[test]
    fn fids_and_open_files_are_bounded() {
        let c = Client::new(
            false,
            Limits {
                fids: 8,
                open_files: 2,
            },
        );
        for i in 0..4u8 {
            c.fs.add_file(&[&format!("f{i}")], &[b'0' + i], 0o644);
        }
        for i in 1..8u32 {
            c.walk(0, i, &[&format!("f{}", i % 4)]).unwrap();
        }
        assert_eq!(c.walk(0, 100, &[]), Err(Errno::EMFILE));
        // Four files open for the guest, never more than two on the host,
        // and every one still reads its own contents.
        for i in 1..5u32 {
            c.ok(Request::Lopen { fid: i, flags: 0 });
            assert!(c.fs.open_handles() <= 2);
        }
        for round in 0..3 {
            for i in 1..5u32 {
                assert_eq!(c.read(i, 0, 10), [b'0' + (i % 4) as u8], "round {round}");
                assert!(c.fs.open_handles() <= 2);
            }
        }
        assert_eq!(c.server.usage(), (8, 2));
        // A file removed while its handle was closed is stale, not wrong.
        c.ok(Request::Unlinkat {
            dfid: 0,
            name: "f1".into(),
            flags: 0,
        });
        assert_eq!(c.read(2, 0, 10), b"2");
        assert_eq!(c.read(3, 0, 10), b"3");
        assert_eq!(
            c.err(Request::Read {
                fid: 1,
                offset: 0,
                count: 1
            }),
            Errno::ESTALE
        );
        for i in 1..8u32 {
            c.ok(Request::Clunk { fid: i });
        }
        assert_eq!(c.server.usage(), (1, 0));
        assert_eq!(c.fs.open_handles(), 0);
        // A new version starts over.
        c.ok(Request::Version {
            msize: 8192,
            version: wire::VERSION.into(),
        });
        assert_eq!(c.server.usage(), (0, 0));
        assert_eq!(c.err(Request::Getattr { fid: 0, mask: 0 }), Errno::EBADF);
    }

    #[test]
    fn replies_fit_what_the_client_offered() {
        let c = Client::new(false, Limits::default());
        c.fs.add_file(&["f"], &[7u8; 10000], 0o644);
        c.walk(0, 1, &["f"]).unwrap();
        c.ok(Request::Lopen { fid: 1, flags: 0 });
        let msg = Request::Read {
            fid: 1,
            offset: 0,
            count: 10000,
        }
        .encode(1, b"");
        let reply = c.server.handle(&msg, 1000);
        assert_eq!(reply.len(), 1000);
        assert_eq!(&reply[7..11], &989u32.to_le_bytes());
        // An answer that cannot be cut is an error that fits.
        let msg = Request::Getattr { fid: 1, mask: 0 }.encode(1, b"");
        assert_eq!(c.server.handle(&msg, 20), wire::error(1, Errno::EIO));
        // The negotiated size bounds replies whatever the buffer.
        c.ok(Request::Version {
            msize: 4096,
            version: wire::VERSION.into(),
        });
        c.ok(Request::Attach {
            fid: 0,
            afid: wire::NOFID,
            uname: "".into(),
            aname: "".into(),
            n_uname: 0,
        });
        c.walk(0, 1, &["f"]).unwrap();
        c.ok(Request::Lopen { fid: 1, flags: 0 });
        assert_eq!(c.read(1, 0, 10000).len(), 4096 - 11);
        assert_eq!(
            c.err(Request::Version {
                msize: 100,
                version: wire::VERSION.into()
            }),
            Errno::EINVAL
        );
        let v = c.ok(Request::Version {
            msize: u32::MAX,
            version: "9P2000.u".into(),
        });
        assert_eq!(&v[..4], &MAX_MSIZE.to_le_bytes());
        assert_eq!(&v[6..], b"unknown");
    }

    #[test]
    fn unsupported_requests_fail_cleanly() {
        let c = Client::new(false, Limits::default());
        assert_eq!(c.err(Request::Auth), Errno::EOPNOTSUPP);
        assert_eq!(
            c.err(Request::Mknod {
                dfid: 0,
                name: "n".into(),
                mode: 0o10644,
                major: 0,
                minor: 0,
                gid: 0
            }),
            Errno::EPERM
        );
        assert_eq!(
            c.err(Request::Xattrwalk {
                fid: 0,
                newfid: 1,
                name: "user.a".into()
            }),
            Errno::EOPNOTSUPP
        );
        assert_eq!(
            c.ok(Request::Lock {
                fid: 0,
                kind: 1,
                flags: 0,
                start: 0,
                length: 0,
                proc_id: 1,
                client: "c".into()
            }),
            [wire::LOCK_SUCCESS]
        );
        assert_eq!(
            c.ok(Request::Getlock {
                fid: 0,
                kind: 1,
                start: 0,
                length: 0,
                proc_id: 1,
                client: "c".into()
            })[0],
            wire::LOCK_TYPE_UNLCK
        );
        c.ok(Request::Flush { oldtag: 3 });
        assert_eq!(
            c.err(Request::Read {
                fid: 0,
                offset: 0,
                count: 1
            }),
            Errno::EBADF
        );
        assert_eq!(
            c.server.handle(&[1, 2, 3], 100),
            wire::error(wire::NOTAG, Errno::EINVAL)
        );
        // Garbage of every length gets an error, never a panic.
        let mut junk = Vec::new();
        for i in 0..600u32 {
            junk.push((i.wrapping_mul(2654435761) >> 13) as u8);
            let mut msg = junk.clone();
            if msg.len() >= 4 {
                let n = msg.len() as u32;
                msg[..4].copy_from_slice(&n.to_le_bytes());
            }
            let reply = c.server.handle(&msg, 4096);
            assert!(wire::header(&reply).is_ok());
        }
    }
}
