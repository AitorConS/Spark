// SPDX-License-Identifier: Apache-2.0
//! The shared-folder server against a real directory: what a guest can and,
//! above all, cannot reach.
//!
//! Every test builds this tree and shares only `share/`:
//!
//! ```text
//! outside/secret            "top secret"
//! share/inside/file         "hello"
//! share/escape   -> ../outside
//! share/abs      -> /etc
//! share/filelink -> ../outside/secret
//! share/dangling -> ../outside/new
//! share/inner    -> inside
//! ```

use super::ShareFs;
use spark_core::p9::Errno;
use spark_core::p9::server::{Limits, Server, reply_reader};
use spark_core::p9::wire::{self, Reader, Request};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

struct Tree {
    base: PathBuf,
    server: Server,
}

static NEXT: AtomicU32 = AtomicU32::new(0);

impl Tree {
    fn new(read_only: bool, limits: Limits) -> Self {
        let base = std::env::temp_dir().join(format!(
            "spark-9p-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("share/inside")).unwrap();
        std::fs::create_dir_all(base.join("outside")).unwrap();
        std::fs::write(base.join("outside/secret"), "top secret").unwrap();
        std::fs::write(base.join("share/inside/file"), "hello").unwrap();
        symlink("../outside", base.join("share/escape")).unwrap();
        symlink("/etc", base.join("share/abs")).unwrap();
        symlink("../outside/secret", base.join("share/filelink")).unwrap();
        symlink("../outside/new", base.join("share/dangling")).unwrap();
        symlink("inside", base.join("share/inner")).unwrap();
        let fs = ShareFs::open(&base.join("share"), read_only).unwrap();
        let server = Server::new(Arc::new(fs), false, limits);
        let t = Self { base, server };
        t.ok(Request::Version {
            msize: 65536,
            version: wire::VERSION.into(),
        });
        t.ok(Request::Attach {
            fid: 0,
            afid: wire::NOFID,
            uname: "root".into(),
            aname: "".into(),
            n_uname: 0,
        });
        t
    }
    fn call(&self, r: Request, payload: &[u8]) -> Result<Vec<u8>, Errno> {
        let msg = r.encode(1, payload);
        let reply = self.server.handle(&msg, 65536);
        let (kind, _, mut body) = reply_reader(&reply).unwrap();
        if kind == wire::RLERROR {
            return Err(Errno(body.u32().unwrap()));
        }
        Ok(reply[wire::HEADER..].to_vec())
    }
    fn ok(&self, r: Request) -> Vec<u8> {
        self.call(r.clone(), b"")
            .unwrap_or_else(|e| panic!("{r:?}: {e}"))
    }
    fn err(&self, r: Request) -> Errno {
        self.call(r.clone(), b"").expect_err(&format!("{r:?}"))
    }
    /// Walks and returns the qids reached: (type, path).
    fn walk(&self, fid: u32, newfid: u32, names: &[&str]) -> Result<Vec<(u8, u64)>, Errno> {
        let names = names.iter().map(|s| s.to_string()).collect();
        let body = self.call(Request::Walk { fid, newfid, names }, b"")?;
        let mut r = Reader::new(&body);
        let n = r.u16().unwrap();
        Ok((0..n)
            .map(|_| {
                let kind = r.u8().unwrap();
                r.u32().unwrap();
                (kind, r.u64().unwrap())
            })
            .collect())
    }
    fn read(&self, fid: u32) -> Result<Vec<u8>, Errno> {
        Ok(self.call(
            Request::Read {
                fid,
                offset: 0,
                count: 4096,
            },
            b"",
        )?[4..]
            .to_vec())
    }
    fn write(&self, fid: u32, data: &[u8]) -> Result<Vec<u8>, Errno> {
        self.call(
            Request::Write {
                fid,
                offset: 0,
                data: 0..0,
            },
            data,
        )
    }
    fn secret(&self) -> String {
        std::fs::read_to_string(self.base.join("outside/secret")).unwrap()
    }
    fn outside_untouched(&self) {
        assert_eq!(self.secret(), "top secret");
        let names: Vec<_> = std::fs::read_dir(self.base.join("outside"))
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, ["secret"], "something appeared outside the share");
    }
    fn names(&self, fid: u32) -> Vec<String> {
        let mut names = Vec::new();
        let mut offset = 0;
        loop {
            let body = self.ok(Request::Readdir {
                fid,
                offset,
                count: 4096,
            });
            let mut r = Reader::new(&body[4..]);
            if r.remaining() == 0 {
                return names;
            }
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

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.base);
    }
}

fn setattr(fid: u32, valid: u32, mode: u32, size: u64) -> Request {
    Request::Setattr {
        fid,
        valid,
        mode,
        uid: 0,
        gid: 0,
        size,
        atime: (5, 0),
        mtime: (5, 0),
    }
}

#[test]
fn serves_files_of_the_share() {
    let t = Tree::new(false, Limits::default());
    assert_eq!(t.walk(0, 1, &["inside", "file"]).unwrap().len(), 2);
    t.ok(Request::Lopen {
        fid: 1,
        flags: wire::O_RDWR,
    });
    assert_eq!(t.read(1).unwrap(), b"hello");
    t.write(1, b"HELLO").unwrap();
    t.ok(Request::Fsync {
        fid: 1,
        datasync: 0,
    });
    assert_eq!(
        std::fs::read(t.base.join("share/inside/file")).unwrap(),
        b"HELLO"
    );

    // Created files belong to the host user and stay accessible to it,
    // whatever mode the guest asked for; the guest sees root as the owner.
    t.walk(0, 2, &["inside"]).unwrap();
    t.walk(2, 3, &[]).unwrap();
    t.ok(Request::Lcreate {
        fid: 3,
        name: "new file ñ".into(),
        flags: wire::O_RDWR | wire::O_EXCL,
        mode: 0o040,
        gid: 0,
    });
    t.write(3, b"data").unwrap();
    let meta = std::fs::metadata(t.base.join("share/inside/new file ñ")).unwrap();
    assert_eq!(meta.permissions().mode() & 0o777, 0o640);
    // SAFETY: no arguments.
    assert_eq!(meta.uid(), unsafe { libc::getuid() });
    let attr = t.ok(Request::Getattr {
        fid: 3,
        mask: wire::GETATTR_BASIC,
    });
    let mut r = Reader::new(&attr[8 + 13..]);
    assert_eq!(r.u32().unwrap(), 0o100640);
    assert_eq!((r.u32().unwrap(), r.u32().unwrap()), (0, 0));
    assert_eq!(
        t.err(Request::Lcreate {
            fid: 2,
            name: "file".into(),
            flags: wire::O_EXCL,
            mode: 0o644,
            gid: 0
        }),
        Errno::EEXIST
    );

    t.ok(Request::Mkdir {
        dfid: 2,
        name: "sub".into(),
        mode: 0o755,
        gid: 0,
    });
    t.ok(Request::Symlink {
        dfid: 2,
        name: "ln".into(),
        target: "file".into(),
        gid: 0,
    });
    t.ok(Request::Lopen { fid: 2, flags: 0 });
    assert_eq!(t.names(2), [".", "..", "file", "ln", "new file ñ", "sub"]);
    // The identity in a listing is the identity a walk returns.
    let body = t.ok(Request::Readdir {
        fid: 2,
        offset: 2,
        count: 4096,
    });
    let listed = u64::from_le_bytes(body[9..17].try_into().unwrap());
    assert_eq!(t.walk(0, 4, &["inside", "file"]).unwrap()[1].1, listed);

    // Truncate, chmod and times through setattr.
    t.ok(setattr(4, wire::SETATTR_SIZE, 0, 2));
    t.ok(setattr(4, wire::SETATTR_MODE, 0o444, 0));
    t.ok(setattr(
        4,
        wire::SETATTR_MTIME | wire::SETATTR_MTIME_SET,
        0,
        0,
    ));
    let meta = std::fs::metadata(t.base.join("share/inside/file")).unwrap();
    assert_eq!(
        (meta.len(), meta.permissions().mode() & 0o777, meta.mtime()),
        (2, 0o644, 5)
    );

    // Errors arrive as Linux numbers whatever the host calls them.
    assert_eq!(
        t.err(Request::Unlinkat {
            dfid: 0,
            name: "inside".into(),
            flags: wire::AT_REMOVEDIR
        }),
        Errno::ENOTEMPTY
    );
    assert_eq!(
        t.err(Request::Unlinkat {
            dfid: 0,
            name: "inside".into(),
            flags: 0
        }),
        Errno::EISDIR
    );
    assert_eq!(t.walk(0, 9, &[&"x".repeat(255)]), Err(Errno::ENOENT));
    t.ok(Request::Renameat {
        olddfid: 2,
        oldname: "ln".into(),
        newdfid: 0,
        newname: "ln2".into(),
    });
    t.walk(0, 5, &["ln2"]).unwrap();
    assert_eq!(&t.ok(Request::Readlink { fid: 5 })[2..], b"file");
    t.ok(Request::Unlinkat {
        dfid: 2,
        name: "sub".into(),
        flags: wire::AT_REMOVEDIR,
    });
    let statfs = t.ok(Request::Statfs { fid: 0 });
    assert!(u32::from_le_bytes(statfs[4..8].try_into().unwrap()) >= 512);
    t.outside_untouched();
}

#[test]
fn symbolic_links_are_never_followed() {
    let t = Tree::new(false, Limits::default());
    let root = t.walk(0, 1, &[]).unwrap();
    assert!(root.is_empty());
    // The links are visible as links, with their targets...
    for (name, target) in [
        ("escape", "../outside"),
        ("abs", "/etc"),
        ("inner", "inside"),
    ] {
        let q = t.walk(0, 2, &[name]).unwrap();
        assert_eq!(q[0].0, wire::QID_SYMLINK, "{name}");
        assert_eq!(&t.ok(Request::Readlink { fid: 2 })[2..], target.as_bytes());
        // ...and cannot be opened, listed or walked through, even when
        // they point inside the share: resolving them is the guest's job.
        assert_eq!(t.err(Request::Lopen { fid: 2, flags: 0 }), Errno::ELOOP);
        assert_eq!(
            t.err(Request::Mkdir {
                dfid: 2,
                name: "x".into(),
                mode: 0o755,
                gid: 0
            })
            .0 % 20,
            0,
            "ENOTDIR or ELOOP"
        );
        t.ok(Request::Clunk { fid: 2 });
        for below in ["secret", "passwd", "file", "new"] {
            assert_eq!(
                t.walk(0, 3, &[name, below]).unwrap().len(),
                1,
                "{name}/{below}"
            );
            assert_eq!(t.err(Request::Clunk { fid: 3 }), Errno::EBADF);
        }
    }
    // A link to a file outside: no open, no truncate, no chmod, no times
    // reach the file it points to.
    let before = std::fs::metadata(t.base.join("outside/secret")).unwrap();
    t.walk(0, 2, &["filelink"]).unwrap();
    for flags in [0, wire::O_RDWR, wire::O_WRONLY | wire::O_TRUNC] {
        assert_eq!(t.err(Request::Lopen { fid: 2, flags }), Errno::ELOOP);
    }
    assert!(t.call(setattr(2, wire::SETATTR_SIZE, 0, 0), b"").is_err());
    let _ = t.call(setattr(2, wire::SETATTR_MODE, 0o777, 0), b"");
    let _ = t.call(
        setattr(2, wire::SETATTR_MTIME | wire::SETATTR_MTIME_SET, 0, 0),
        b"",
    );
    let after = std::fs::metadata(t.base.join("outside/secret")).unwrap();
    assert_eq!(before.permissions(), after.permissions());
    assert_eq!((before.mtime(), before.len()), (after.mtime(), after.len()));

    // Creating "through" a dangling link creates nothing outside.
    t.walk(0, 4, &[]).unwrap();
    for flags in [
        wire::O_RDWR,
        wire::O_RDWR | wire::O_EXCL,
        wire::O_WRONLY | wire::O_TRUNC,
    ] {
        let e = t.err(Request::Lcreate {
            fid: 4,
            name: "dangling".into(),
            flags,
            mode: 0o644,
            gid: 0,
        });
        assert!(e == Errno::ELOOP || e == Errno::EEXIST, "{e}");
    }
    assert_eq!(
        t.err(Request::Mkdir {
            dfid: 0,
            name: "dangling".into(),
            mode: 0o755,
            gid: 0
        }),
        Errno::EEXIST
    );
    t.outside_untouched();

    // A hard link to a link is at most another link, never the secret.
    if t.call(
        Request::Link {
            dfid: 0,
            fid: 2,
            name: "hard".into(),
        },
        b"",
    )
    .is_ok()
    {
        assert!(
            std::fs::symlink_metadata(t.base.join("share/hard"))
                .unwrap()
                .is_symlink()
        );
    }
    // Renaming over a link, and removing one, affect the link alone.
    t.walk(0, 5, &["inside", "file"]).unwrap();
    t.ok(Request::Rename {
        fid: 5,
        dfid: 0,
        name: "filelink".into(),
    });
    assert!(
        std::fs::symlink_metadata(t.base.join("share/filelink"))
            .unwrap()
            .is_file()
    );
    t.ok(Request::Unlinkat {
        dfid: 0,
        name: "escape".into(),
        flags: 0,
    });
    assert!(t.base.join("outside").is_dir());
    t.outside_untouched();
}

#[test]
fn names_cannot_leave_the_root() {
    let t = Tree::new(false, Limits::default());
    let root = t.ok(Request::Getattr { fid: 0, mask: 0 });
    let root_path = u64::from_le_bytes(root[13..21].try_into().unwrap());
    // `..` at the root is the root.
    for names in [
        &[".."][..],
        &["..", ".."],
        &["inside", "..", ".."],
        &["..", "inside", "..", ".."],
    ] {
        let q = t.walk(0, 1, names).unwrap();
        assert_eq!(q.last().unwrap().1, root_path, "{names:?}");
        t.ok(Request::Clunk { fid: 1 });
    }
    assert_eq!(
        t.walk(0, 1, &["..", "outside"]),
        Ok(vec![(wire::QID_DIR, root_path)])
    );
    for bad in [
        "../outside",
        "/etc/passwd",
        "inside/file",
        "inside/../../outside",
        ".",
        "",
    ] {
        assert_eq!(t.walk(0, 1, &[bad]), Err(Errno::EINVAL), "{bad:?}");
        let n = bad.to_string();
        for r in [
            Request::Mkdir {
                dfid: 0,
                name: n.clone(),
                mode: 0o755,
                gid: 0,
            },
            Request::Lcreate {
                fid: 0,
                name: n.clone(),
                flags: wire::O_RDWR,
                mode: 0o644,
                gid: 0,
            },
            Request::Symlink {
                dfid: 0,
                name: n.clone(),
                target: "x".into(),
                gid: 0,
            },
            Request::Unlinkat {
                dfid: 0,
                name: n.clone(),
                flags: 0,
            },
            Request::Renameat {
                olddfid: 0,
                oldname: "inner".into(),
                newdfid: 0,
                newname: n.clone(),
            },
            Request::Renameat {
                olddfid: 0,
                oldname: n.clone(),
                newdfid: 0,
                newname: "x".into(),
            },
            Request::Link {
                dfid: 0,
                fid: 0,
                name: n.clone(),
            },
        ] {
            assert_eq!(t.err(r), Errno::EINVAL, "{bad:?}");
        }
    }
    for dots in ["..", "."] {
        assert_eq!(
            t.err(Request::Unlinkat {
                dfid: 0,
                name: dots.into(),
                flags: wire::AT_REMOVEDIR
            }),
            Errno::EINVAL
        );
        assert_eq!(
            t.err(Request::Renameat {
                olddfid: 0,
                oldname: "inside".into(),
                newdfid: 0,
                newname: dots.into()
            }),
            Errno::EINVAL
        );
    }
    // Moving a directory cannot carry it out either: there is no name for
    // a destination outside.
    assert_eq!(
        t.err(Request::Rename {
            fid: 0,
            dfid: 0,
            name: "x".into()
        }),
        Errno::EBUSY
    );
    t.outside_untouched();
    assert!(t.base.join("share/inside/file").exists());
}

#[test]
fn a_directory_swapped_for_a_link_does_not_leak() {
    // The host (or the guest through another path) replaces a directory
    // with a link to the outside while requests walk through it.
    let t = Tree::new(false, Limits::default());
    std::fs::create_dir(t.base.join("share/swap")).unwrap();
    std::fs::write(t.base.join("share/swap/secret"), "decoy").unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let swapper = {
        let (stop, share) = (stop.clone(), t.base.join("share"));
        std::thread::spawn(move || {
            while !stop.load(Ordering::SeqCst) {
                let _ = std::fs::rename(share.join("swap"), share.join("swap.dir"));
                let _ = symlink("../outside", share.join("swap"));
                let _ = std::fs::remove_file(share.join("swap"));
                let _ = std::fs::rename(share.join("swap.dir"), share.join("swap"));
            }
        })
    };
    let mut served = 0;
    for _ in 0..3000 {
        if t.walk(0, 1, &["swap", "secret"])
            .is_ok_and(|q| q.len() == 2)
        {
            if t.call(
                Request::Lopen {
                    fid: 1,
                    flags: wire::O_RDWR,
                },
                b"",
            )
            .is_ok()
            {
                if let Ok(data) = t.read(1) {
                    assert_eq!(data, b"decoy");
                    served += 1;
                }
                let _ = t.write(1, b"decoy");
            }
            t.ok(Request::Clunk { fid: 1 });
        }
        if t.walk(0, 2, &["swap"]).is_ok() {
            let _ = t.call(
                Request::Lcreate {
                    fid: 2,
                    name: "new".into(),
                    flags: wire::O_RDWR,
                    mode: 0o644,
                    gid: 0,
                },
                b"",
            );
            let _ = t.call(Request::Clunk { fid: 2 }, b"");
        }
    }
    stop.store(true, Ordering::SeqCst);
    swapper.join().unwrap();
    assert!(served > 0, "the race never let a request through");
    t.outside_untouched();
}

#[test]
fn a_read_only_share_is_enforced_at_the_host_too() {
    // The server is told the share is writable; the host layer alone must
    // still refuse every change.
    let t = Tree::new(true, Limits::default());
    t.walk(0, 1, &["inside", "file"]).unwrap();
    t.walk(0, 2, &["inside"]).unwrap();
    for r in [
        Request::Lopen {
            fid: 1,
            flags: wire::O_WRONLY,
        },
        Request::Lopen {
            fid: 1,
            flags: wire::O_TRUNC,
        },
        Request::Lcreate {
            fid: 2,
            name: "n".into(),
            flags: wire::O_RDWR,
            mode: 0o644,
            gid: 0,
        },
        Request::Mkdir {
            dfid: 0,
            name: "n".into(),
            mode: 0o755,
            gid: 0,
        },
        Request::Symlink {
            dfid: 0,
            name: "n".into(),
            target: "x".into(),
            gid: 0,
        },
        Request::Link {
            dfid: 0,
            fid: 1,
            name: "n".into(),
        },
        Request::Renameat {
            olddfid: 0,
            oldname: "inside".into(),
            newdfid: 0,
            newname: "n".into(),
        },
        Request::Unlinkat {
            dfid: 0,
            name: "inner".into(),
            flags: 0,
        },
        setattr(1, wire::SETATTR_SIZE, 0, 0),
        setattr(1, wire::SETATTR_MODE, 0o600, 0),
        setattr(1, wire::SETATTR_MTIME, 0, 0),
    ] {
        assert_eq!(t.err(r), Errno::EROFS);
    }
    t.ok(Request::Lopen { fid: 1, flags: 0 });
    assert_eq!(t.read(1).unwrap(), b"hello");
    let mut names: Vec<_> = std::fs::read_dir(t.base.join("share"))
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    names.sort();
    assert_eq!(
        names,
        ["abs", "dangling", "escape", "filelink", "inner", "inside"]
    );
}

#[test]
fn a_guest_cannot_exhaust_host_descriptors() {
    /// Descriptors of this process open on something below `base`. Other
    /// tests run in this process at the same time, so the total says nothing.
    fn open_fds_below(base: &std::path::Path) -> usize {
        let base = base.canonicalize().unwrap();
        let listing = if cfg!(target_os = "linux") {
            "/proc/self/fd"
        } else {
            "/dev/fd"
        };
        std::fs::read_dir(listing)
            .unwrap()
            .filter_map(|e| e.ok()?.file_name().to_str()?.parse::<i32>().ok())
            .filter(|&fd| {
                #[cfg(target_os = "linux")]
                let path = std::fs::read_link(format!("/proc/self/fd/{fd}")).ok();
                #[cfg(not(target_os = "linux"))]
                let path = {
                    let mut buffer = [0u8; libc::PATH_MAX as usize];
                    // SAFETY: F_GETPATH writes at most PATH_MAX bytes, NUL
                    // included, into the buffer; a closed descriptor fails.
                    let r = unsafe { libc::fcntl(fd, libc::F_GETPATH, buffer.as_mut_ptr()) };
                    (r == 0).then(|| {
                        let end = buffer.iter().position(|&b| b == 0).unwrap_or(0);
                        std::path::PathBuf::from(
                            String::from_utf8_lossy(&buffer[..end]).into_owned(),
                        )
                    })
                };
                path.is_some_and(|p| p.starts_with(&base))
            })
            .count()
    }
    let t = Tree::new(
        false,
        Limits {
            fids: 64,
            open_files: 4,
        },
    );
    for i in 0..40 {
        std::fs::write(t.base.join(format!("share/f{i}")), format!("{i}")).unwrap();
    }
    let open_fds = || open_fds_below(&t.base);
    let before = open_fds();
    for i in 0..40u32 {
        t.walk(0, 10 + i, &[&format!("f{i}")]).unwrap();
        t.ok(Request::Lopen {
            fid: 10 + i,
            flags: wire::O_RDWR,
        });
        assert!(open_fds() <= before + 4 + 2, "descriptors grow with opens");
    }
    // Every one of the forty still works.
    for i in (0..40u32).rev() {
        assert_eq!(t.read(10 + i).unwrap(), format!("{i}").as_bytes());
    }
    assert_eq!(t.server.usage(), (41, 4));
    // Fids are bounded as well, and listings hold no descriptor.
    for i in 0..23u32 {
        t.walk(0, 100 + i, &[]).unwrap();
        t.ok(Request::Lopen {
            fid: 100 + i,
            flags: 0,
        });
        t.names(100 + i);
    }
    assert_eq!(t.walk(0, 999, &[]), Err(Errno::EMFILE));
    assert!(open_fds() <= before + 4 + 2);
    // FIFOs and other host objects are not opened for the guest.
    let fifo = std::ffi::CString::new(t.base.join("share/fifo").to_str().unwrap()).unwrap();
    // SAFETY: a valid C string.
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o644) }, 0);
    t.ok(Request::Clunk { fid: 100 });
    t.walk(0, 100, &["fifo"]).unwrap();
    assert_eq!(
        t.err(Request::Lopen {
            fid: 100,
            flags: wire::O_RDWR
        }),
        Errno::EOPNOTSUPP
    );
}
