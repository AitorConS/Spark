// SPDX-License-Identifier: Apache-2.0
//! An in-memory [`HostFs`] for the tests of the server and of the device.
//!
//! It also checks the server's side of the bargain: every path it is given
//! must consist of plain names.

use super::*;
use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

/// Largest file the file system holds: a request driven by a fuzzer asks
/// for any size, and this one lives in memory.
const MAX_FILE: usize = 16 << 20;
const EFBIG: Errno = Errno(27);

enum Data {
    Dir(BTreeMap<String, u64>),
    File(Arc<Mutex<Vec<u8>>>),
    Symlink(Vec<u8>),
}

struct Node {
    data: Data,
    perm: u32,
    nlink: u64,
}

struct Inner {
    nodes: HashMap<u64, Node>,
    next: u64,
}

pub struct MemFs {
    inner: Mutex<Inner>,
    plain: AtomicBool,
    mutations: AtomicUsize,
    handles: Arc<AtomicUsize>,
}

struct MemFile {
    data: Arc<Mutex<Vec<u8>>>,
    mode: OpenMode,
    handles: Arc<AtomicUsize>,
}

impl Drop for MemFile {
    fn drop(&mut self) {
        self.handles.fetch_sub(1, Ordering::SeqCst);
    }
}

impl HostFile for MemFile {
    fn read_at(&self, buf: &mut [u8], offset: u64) -> Result<usize> {
        assert!(self.mode.read);
        let data = self.data.lock().unwrap();
        let start = (offset as usize).min(data.len());
        // Short reads, so callers are seen to loop.
        let n = buf.len().min(data.len() - start).min(4000);
        buf[..n].copy_from_slice(&data[start..start + n]);
        Ok(n)
    }
    fn write_at(&self, buf: &[u8], offset: u64) -> Result<usize> {
        assert!(self.mode.write);
        let mut data = self.data.lock().unwrap();
        let n = buf.len().min(4000);
        let start = if self.mode.append {
            data.len()
        } else {
            offset as usize
        };
        if start > MAX_FILE {
            return Err(EFBIG);
        }
        if data.len() < start + n {
            data.resize(start + n, 0);
        }
        data[start..start + n].copy_from_slice(&buf[..n]);
        Ok(n)
    }
    fn sync(&self) -> Result<()> {
        Ok(())
    }
}

const ROOT: u64 = 1;

impl Inner {
    fn lookup(&self, path: &[String]) -> Result<u64> {
        let mut at = ROOT;
        for name in path {
            match &self.nodes[&at].data {
                Data::Dir(children) => at = *children.get(name).ok_or(Errno::ENOENT)?,
                _ => return Err(Errno::ENOTDIR),
            }
        }
        Ok(at)
    }
    fn dir(&mut self, path: &[String]) -> Result<&mut BTreeMap<String, u64>> {
        let id = self.lookup(path)?;
        match &mut self.nodes.get_mut(&id).unwrap().data {
            Data::Dir(children) => Ok(children),
            _ => Err(Errno::ENOTDIR),
        }
    }
    fn add(&mut self, dir: &[String], name: &str, data: Data, perm: u32) -> Result<u64> {
        if self.dir(dir)?.contains_key(name) {
            return Err(Errno::EEXIST);
        }
        self.next += 1;
        let id = self.next;
        self.nodes.insert(
            id,
            Node {
                data,
                perm,
                nlink: 1,
            },
        );
        self.dir(dir)?.insert(name.to_string(), id);
        Ok(id)
    }
    fn kind(&self, id: u64) -> FileKind {
        match self.nodes[&id].data {
            Data::Dir(_) => FileKind::Dir,
            Data::File(_) => FileKind::File,
            Data::Symlink(_) => FileKind::Symlink,
        }
    }
}

fn owned(path: &[&str]) -> Vec<String> {
    path.iter().map(|s| s.to_string()).collect()
}

impl Default for MemFs {
    fn default() -> Self {
        Self::new()
    }
}

impl MemFs {
    pub fn new() -> Self {
        let mut nodes = HashMap::new();
        nodes.insert(
            ROOT,
            Node {
                data: Data::Dir(BTreeMap::new()),
                perm: 0o755,
                nlink: 2,
            },
        );
        Self {
            inner: Mutex::new(Inner { nodes, next: ROOT }),
            plain: AtomicBool::new(true),
            mutations: AtomicUsize::new(0),
            handles: Arc::new(AtomicUsize::new(0)),
        }
    }
    pub fn add_file(&self, path: &[&str], contents: &[u8], perm: u32) {
        let (name, dir) = path.split_last().unwrap();
        let data = Data::File(Arc::new(Mutex::new(contents.to_vec())));
        self.inner
            .lock()
            .unwrap()
            .add(&owned(dir), name, data, perm)
            .unwrap();
    }
    pub fn add_dir(&self, path: &[&str]) {
        let (name, dir) = path.split_last().unwrap();
        let data = Data::Dir(BTreeMap::new());
        self.inner
            .lock()
            .unwrap()
            .add(&owned(dir), name, data, 0o755)
            .unwrap();
    }
    pub fn read(&self, path: &[&str]) -> Vec<u8> {
        let inner = self.inner.lock().unwrap();
        let id = inner.lookup(&owned(path)).unwrap();
        match &inner.nodes[&id].data {
            Data::File(d) => d.lock().unwrap().clone(),
            _ => panic!("not a file"),
        }
    }
    /// Whether every path the server passed consisted of plain names.
    pub fn only_plain_names(&self) -> bool {
        self.plain.load(Ordering::SeqCst)
    }
    pub fn mutations(&self) -> usize {
        self.mutations.load(Ordering::SeqCst)
    }
    pub fn open_handles(&self) -> usize {
        self.handles.load(Ordering::SeqCst)
    }

    fn check(&self, path: &[String], name: Option<&str>) {
        for n in path.iter().map(String::as_str).chain(name) {
            if n.is_empty() || n == "." || n == ".." || n.contains(['/', '\0']) || n.len() > 255 {
                self.plain.store(false, Ordering::SeqCst);
            }
        }
    }
    fn changed(&self) {
        self.mutations.fetch_add(1, Ordering::SeqCst);
    }
    fn file(&self, data: &Arc<Mutex<Vec<u8>>>, mode: OpenMode) -> Arc<dyn HostFile> {
        self.handles.fetch_add(1, Ordering::SeqCst);
        if mode.truncate {
            data.lock().unwrap().clear();
        }
        Arc::new(MemFile {
            data: data.clone(),
            mode,
            handles: self.handles.clone(),
        })
    }
}

impl HostFs for MemFs {
    fn stat(&self, path: &[String]) -> Result<Attr> {
        self.check(path, None);
        let inner = self.inner.lock().unwrap();
        let id = inner.lookup(path)?;
        let node = &inner.nodes[&id];
        let size = match &node.data {
            Data::File(d) => d.lock().unwrap().len() as u64,
            Data::Symlink(t) => t.len() as u64,
            Data::Dir(_) => 0,
        };
        Ok(Attr {
            kind: inner.kind(id),
            perm: node.perm,
            nlink: node.nlink,
            size,
            blocks: size.div_ceil(512),
            blksize: 4096,
            atime: Time::default(),
            mtime: Time::default(),
            ctime: Time::default(),
            ino: id,
        })
    }
    fn open(&self, path: &[String], mode: OpenMode) -> Result<Arc<dyn HostFile>> {
        self.check(path, None);
        let inner = self.inner.lock().unwrap();
        let node = &inner.nodes[&inner.lookup(path)?];
        let Data::File(data) = &node.data else {
            return Err(Errno::EISDIR);
        };
        if mode.write && node.perm & 0o200 == 0 {
            return Err(Errno::EACCES);
        }
        if mode.write {
            self.changed();
        }
        Ok(self.file(data, mode))
    }
    fn create(
        &self,
        dir: &[String],
        name: &str,
        mode: OpenMode,
        perm: u32,
        excl: bool,
    ) -> Result<Arc<dyn HostFile>> {
        self.check(dir, Some(name));
        self.changed();
        let mut inner = self.inner.lock().unwrap();
        let data = Arc::new(Mutex::new(Vec::new()));
        match inner.add(dir, name, Data::File(data.clone()), perm) {
            Ok(_) => Ok(self.file(&data, mode)),
            Err(Errno::EEXIST) if !excl => {
                let id = inner.dir(dir)?[name];
                match &inner.nodes[&id].data {
                    Data::File(d) => Ok(self.file(d, mode)),
                    _ => Err(Errno::EISDIR),
                }
            }
            Err(e) => Err(e),
        }
    }
    fn mkdir(&self, dir: &[String], name: &str, perm: u32) -> Result<()> {
        self.check(dir, Some(name));
        self.changed();
        self.inner
            .lock()
            .unwrap()
            .add(dir, name, Data::Dir(BTreeMap::new()), perm)
            .map(|_| ())
    }
    fn symlink(&self, dir: &[String], name: &str, target: &[u8]) -> Result<()> {
        self.check(dir, Some(name));
        self.changed();
        self.inner
            .lock()
            .unwrap()
            .add(dir, name, Data::Symlink(target.to_vec()), 0o777)
            .map(|_| ())
    }
    fn read_link(&self, path: &[String]) -> Result<Vec<u8>> {
        self.check(path, None);
        let inner = self.inner.lock().unwrap();
        match &inner.nodes[&inner.lookup(path)?].data {
            Data::Symlink(t) => Ok(t.clone()),
            _ => Err(Errno::EINVAL),
        }
    }
    fn link(&self, target: &[String], dir: &[String], name: &str) -> Result<()> {
        self.check(target, None);
        self.check(dir, Some(name));
        self.changed();
        let mut inner = self.inner.lock().unwrap();
        let id = inner.lookup(target)?;
        if inner.kind(id) == FileKind::Dir {
            return Err(Errno::EPERM);
        }
        let children = inner.dir(dir)?;
        if children.contains_key(name) {
            return Err(Errno::EEXIST);
        }
        children.insert(name.to_string(), id);
        inner.nodes.get_mut(&id).unwrap().nlink += 1;
        Ok(())
    }
    fn rename(&self, from: &[String], from_name: &str, to: &[String], to_name: &str) -> Result<()> {
        self.check(from, Some(from_name));
        self.check(to, Some(to_name));
        self.changed();
        let mut inner = self.inner.lock().unwrap();
        inner.dir(to)?;
        let id = inner.dir(from)?.remove(from_name).ok_or(Errno::ENOENT)?;
        inner.dir(to)?.insert(to_name.to_string(), id);
        Ok(())
    }
    fn unlink(&self, parent: &[String], name: &str, dir: bool) -> Result<()> {
        self.check(parent, Some(name));
        self.changed();
        let mut inner = self.inner.lock().unwrap();
        let id = *inner.dir(parent)?.get(name).ok_or(Errno::ENOENT)?;
        match (&inner.nodes[&id].data, dir) {
            (Data::Dir(c), true) if !c.is_empty() => return Err(Errno::ENOTEMPTY),
            (Data::Dir(_), false) => return Err(Errno::EISDIR),
            (Data::Dir(_), true) => {}
            (_, true) => return Err(Errno::ENOTDIR),
            (_, false) => {}
        }
        inner.dir(parent)?.remove(name);
        Ok(())
    }
    fn set_attr(&self, path: &[String], set: &SetAttr) -> Result<()> {
        self.check(path, None);
        self.changed();
        let mut inner = self.inner.lock().unwrap();
        let id = inner.lookup(path)?;
        let node = inner.nodes.get_mut(&id).unwrap();
        if let Some(perm) = set.perm {
            node.perm = perm;
        }
        if let (Some(size), Data::File(d)) = (set.size, &node.data) {
            if size > MAX_FILE as u64 {
                return Err(EFBIG);
            }
            d.lock().unwrap().resize(size as usize, 0);
        }
        Ok(())
    }
    fn stat_fs(&self) -> Result<StatFs> {
        Ok(StatFs {
            bsize: 4096,
            blocks: 1000,
            bfree: 500,
            bavail: 500,
            files: 100,
            ffree: 50,
            namelen: 255,
        })
    }
    fn read_dir(&self, path: &[String]) -> Result<Vec<DirEntry>> {
        self.check(path, None);
        let mut inner = self.inner.lock().unwrap();
        let children = inner.dir(path)?.clone();
        Ok(children
            .into_iter()
            .map(|(name, id)| DirEntry {
                name,
                kind: inner.kind(id),
                ino: id,
            })
            .collect())
    }
}
