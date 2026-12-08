// SPDX-License-Identifier: Apache-2.0
//! Linux: Landlock for the file system, seccomp for system calls, and a
//! private network namespace where the process needs no network.
//!
//! [`prepare`] runs while the process is single-threaded and does what
//! only binds the calling thread and its descendants: `no_new_privs`, the
//! namespaces and the Landlock domain. Paths the process opens by name
//! afterwards (kernel, disks, `/dev/kvm`) are therefore part of the rules.
//! [`enter`] installs the system-call filter on every thread at once.
//!
//! The filter is an allowlist. A call outside it fails with `ENOSYS`
//! instead of killing the process: C libraries probe for newer calls and
//! fall back when the kernel "lacks" them, so a library update that starts
//! using one degrades to the older path rather than taking the VM down.
//! The few calls that would undo the confinement are argument-checked.
//!
//! Landlock is used when the kernel has it (5.13+) and at the version it
//! offers; without it the file system is confined only by the filter's
//! lack of `execve` and by ordinary permissions, and `prepare` says so on
//! standard error. Nothing here needs privileges.

use super::{Profile, Role, resolved};
use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};

// ---- Landlock ---------------------------------------------------------

const FS_EXECUTE: u64 = 1 << 0;
const FS_WRITE_FILE: u64 = 1 << 1;
const FS_READ_FILE: u64 = 1 << 2;
const FS_READ_DIR: u64 = 1 << 3;
const FS_REMOVE_DIR: u64 = 1 << 4;
const FS_REMOVE_FILE: u64 = 1 << 5;
const FS_MAKE_CHAR: u64 = 1 << 6;
const FS_MAKE_DIR: u64 = 1 << 7;
const FS_MAKE_REG: u64 = 1 << 8;
const FS_MAKE_SOCK: u64 = 1 << 9;
const FS_MAKE_FIFO: u64 = 1 << 10;
const FS_MAKE_BLOCK: u64 = 1 << 11;
const FS_MAKE_SYM: u64 = 1 << 12;
/// ABI 2.
const FS_REFER: u64 = 1 << 13;
/// ABI 3.
const FS_TRUNCATE: u64 = 1 << 14;
/// ABI 5.
const FS_IOCTL_DEV: u64 = 1 << 15;
/// ABI 4.
const NET_BIND_TCP: u64 = 1 << 0;
const NET_CONNECT_TCP: u64 = 1 << 1;
/// ABI 6.
const SCOPE_ABSTRACT_UNIX_SOCKET: u64 = 1 << 0;

const CREATE_RULESET_VERSION: u32 = 1;
const RULE_PATH_BENEATH: u32 = 1;

#[repr(C)]
struct RulesetAttr {
    handled_access_fs: u64,
    handled_access_net: u64,
    scoped: u64,
}

#[repr(C, packed)]
struct PathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

/// Every file-system right the kernel's Landlock version knows.
fn handled_fs(abi: i64) -> u64 {
    let mut rights = FS_EXECUTE
        | FS_WRITE_FILE
        | FS_READ_FILE
        | FS_READ_DIR
        | FS_REMOVE_DIR
        | FS_REMOVE_FILE
        | FS_MAKE_CHAR
        | FS_MAKE_DIR
        | FS_MAKE_REG
        | FS_MAKE_SOCK
        | FS_MAKE_FIFO
        | FS_MAKE_BLOCK
        | FS_MAKE_SYM;
    if abi >= 2 {
        rights |= FS_REFER;
    }
    if abi >= 3 {
        rights |= FS_TRUNCATE;
    }
    if abi >= 5 {
        rights |= FS_IOCTL_DEV;
    }
    rights
}

/// Rights that make sense on something that is not a directory.
const FILE_RIGHTS: u64 = FS_EXECUTE | FS_WRITE_FILE | FS_READ_FILE | FS_TRUNCATE | FS_IOCTL_DEV;
const READ: u64 = FS_READ_FILE | FS_READ_DIR;
/// Everything but executing and making device nodes.
const WRITE: u64 = FS_WRITE_FILE
    | FS_REMOVE_DIR
    | FS_REMOVE_FILE
    | FS_MAKE_DIR
    | FS_MAKE_REG
    | FS_MAKE_SYM
    | FS_REFER
    | FS_TRUNCATE;

fn os_error(what: &str) -> String {
    format!("{what}: {}", io::Error::last_os_error())
}

struct Ruleset {
    fd: i32,
    handled: u64,
}

impl Ruleset {
    /// A ruleset that handles everything this kernel can, or `None` when
    /// the kernel has no Landlock.
    fn new(role: Role, starts_helper: bool) -> Result<Option<Self>, String> {
        let abi = landlock_abi();
        if abi < 1 {
            return Ok(None);
        }
        let handled = handled_fs(abi);
        let attr = RulesetAttr {
            handled_access_fs: handled,
            // The VMM never speaks TCP; the helper's whole purpose is to,
            // and a helper this VMM starts inherits this domain, so then
            // the VMM's own sockets are left to its system-call filter.
            handled_access_net: if abi >= 4 && role == Role::Vmm && !starts_helper {
                NET_BIND_TCP | NET_CONNECT_TCP
            } else {
                0
            },
            scoped: if abi >= 6 {
                SCOPE_ABSTRACT_UNIX_SOCKET
            } else {
                0
            },
        };
        // Older kernels reject a structure longer than the one they know.
        let size = match abi {
            1..=3 => 8usize,
            4..=5 => 16,
            _ => 24,
        };
        // SAFETY: `attr` is valid for `size` bytes.
        let fd = unsafe { libc::syscall(libc::SYS_landlock_create_ruleset, &attr, size, 0u32) };
        if fd < 0 {
            return Err(os_error("landlock_create_ruleset"));
        }
        Ok(Some(Self {
            fd: fd as i32,
            handled,
        }))
    }

    /// Grants `rights` on `path` and, for a directory, below it. A path
    /// that does not exist grants nothing and is not an error: the process
    /// will simply not find it either.
    fn allow(&self, path: &Path, rights: u64) -> Result<(), String> {
        let Ok(name) = CString::new(path.as_os_str().as_bytes()) else {
            return Err(format!("{}: NUL in path", path.display()));
        };
        // SAFETY: `name` is a C string; O_PATH opens nothing readable.
        let fd = unsafe { libc::open(name.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
        if fd < 0 {
            return if io::Error::last_os_error().kind() == io::ErrorKind::NotFound {
                Ok(())
            } else {
                Err(os_error(&path.display().to_string()))
            };
        }
        // SAFETY: fstat writes only the buffer given.
        let is_dir = unsafe {
            let mut stat: libc::stat = std::mem::zeroed();
            libc::fstat(fd, &mut stat) == 0 && stat.st_mode & libc::S_IFMT == libc::S_IFDIR
        };
        let mut allowed = rights & self.handled;
        if !is_dir {
            allowed &= FILE_RIGHTS;
        }
        let attr = PathBeneathAttr {
            allowed_access: allowed,
            parent_fd: fd,
        };
        // SAFETY: the ruleset descriptor and the attribute are valid.
        let result = unsafe {
            libc::syscall(
                libc::SYS_landlock_add_rule,
                self.fd,
                RULE_PATH_BENEATH,
                &attr,
                0u32,
            )
        };
        let failed = result != 0 && allowed != 0;
        let message = failed.then(|| os_error(&format!("landlock rule for {}", path.display())));
        // SAFETY: `fd` was opened above and is closed once.
        unsafe { libc::close(fd) };
        message.map_or(Ok(()), Err)
    }

    fn restrict_self(self) -> Result<(), String> {
        // SAFETY: a valid ruleset descriptor; `no_new_privs` is already set.
        let result = unsafe { libc::syscall(libc::SYS_landlock_restrict_self, self.fd, 0u32) };
        let message = (result != 0).then(|| os_error("landlock_restrict_self"));
        // SAFETY: closed once; the domain outlives the descriptor.
        unsafe { libc::close(self.fd) };
        message.map_or(Ok(()), Err)
    }
}

fn landlock(profile: &Profile) -> Result<(), String> {
    // A jailed VMM starts its helper before the jail: nothing is inherited.
    let starts_helper = profile.starts_helper && !JAILED.load(Ordering::Acquire);
    let Some(rules) = Ruleset::new(profile.role, starts_helper)? else {
        eprintln!(
            "spark: sandbox: this kernel has no Landlock; the file system is not confined beyond ordinary permissions"
        );
        return Ok(());
    };
    for dir in &profile.read_write {
        rules.allow(&resolved(dir)?, READ | WRITE)?;
    }
    for dir in &profile.read_only {
        rules.allow(&resolved(dir)?, READ)?;
    }
    for (file, writable) in &profile.opened_early {
        let rights = if *writable { READ | WRITE } else { READ };
        if profile.role == Role::Network {
            // The statistics file is replaced by rename: the right belongs
            // to its directory entry, which only the parent can grant.
            if let Some(parent) = file.parent() {
                rules.allow(&resolved(parent)?, rights)?;
            }
        } else {
            rules.allow(&resolved(file)?, rights)?;
        }
    }
    if profile.role == Role::Vmm {
        rules.allow(
            Path::new("/dev/kvm"),
            FS_READ_FILE | FS_WRITE_FILE | FS_IOCTL_DEV,
        )?;
        rules.allow(Path::new("/dev/null"), FS_READ_FILE | FS_WRITE_FILE)?;
        if starts_helper {
            // The helper is this executable again; the domain is inherited,
            // so it must be able to load itself and read what it reads at
            // start. It then closes the file system for itself entirely.
            if let Ok(exe) = std::env::current_exe() {
                rules.allow(&exe, FS_READ_FILE | FS_EXECUTE)?;
            }
            for lib in ["/lib", "/lib64", "/usr/lib", "/usr/lib64"] {
                rules.allow(Path::new(lib), READ | FS_EXECUTE)?;
            }
            rules.allow(Path::new("/etc/resolv.conf"), FS_READ_FILE)?;
        }
    }
    if profile.role == Role::Network {
        // What the resolver configuration is read from, at start and by
        // the host's own name lookup where that is used.
        for file in [
            "/etc/resolv.conf",
            "/etc/hosts",
            "/etc/nsswitch.conf",
            "/etc/gai.conf",
        ] {
            rules.allow(Path::new(file), FS_READ_FILE)?;
        }
    }
    rules.restrict_self()
}

// ---- The jail ----------------------------------------------------------
//
// What Firecracker's jailer does from the outside, done by the process to
// itself: namespaces of its own (user where unprivileged, PID, mount,
// network, IPC, UTS), a root that holds only what the profile names, no
// capabilities, and optionally another identity and a cgroup.
//
// A PID namespace starts with a child, so the process forks: the child
// becomes the VMM (process 1 of its namespace) and the parent stays as a
// relay that forwards signals, reports the child's end as its own, and
// opens the switch's Unix socket for the child, which has no file system
// to find it in.

/// The jail is being built or stands: set in the child by [`detach`].
static JAILED: AtomicBool = AtomicBool::new(false);
/// This process has another one outside that connects its sockets: it
/// makes none itself.
static SOCKETLESS: AtomicBool = AtomicBool::new(false);
/// The child's end of the socket to the relay, when it has a switch.
static BROKER: Mutex<Option<OwnedFd>> = Mutex::new(None);
/// The sockets the relay opens on request, by index.
static SWITCHES: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

fn write_file(path: &str, text: &str) -> Result<(), String> {
    std::fs::write(path, text).map_err(|e| format!("{path}: {e}"))
}

fn is_root() -> bool {
    // SAFETY: a plain query.
    unsafe { libc::geteuid() == 0 }
}

/// Writes `text` to the file at `path` with system calls alone, for use
/// between `fork` and `_exit`.
fn raw_write(path: &std::ffi::CStr, text: &[u8]) -> bool {
    // SAFETY: a C string and a readable buffer of the length given.
    unsafe {
        let fd = libc::open(path.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC);
        if fd < 0 {
            return false;
        }
        let n = libc::write(fd, text.as_ptr().cast(), text.len());
        libc::close(fd);
        n == text.len() as isize
    }
}

/// Maps this process's identity onto itself in the user namespace it has
/// just created: files, peers of Unix sockets and `/dev/kvm` are all
/// judged by it. Allocates nothing.
fn map_identity_raw(uid: u32, gid: u32) -> bool {
    /// "`id` `id` 1" in decimal.
    fn line(id: u32, out: &mut [u8; 32]) -> &[u8] {
        let mut digits = [0u8; 10];
        let (mut n, mut value) = (0, id);
        loop {
            digits[n] = b'0' + (value % 10) as u8;
            n += 1;
            value /= 10;
            if value == 0 {
                break;
            }
        }
        let mut at = 0;
        for _ in 0..2 {
            for i in (0..n).rev() {
                out[at] = digits[i];
                at += 1;
            }
            out[at] = b' ';
            at += 1;
        }
        out[at] = b'1';
        &out[..=at]
    }
    let mut buffer = [0u8; 32];
    raw_write(c"/proc/self/setgroups", b"deny")
        && raw_write(c"/proc/self/uid_map", line(uid, &mut buffer))
        && raw_write(c"/proc/self/gid_map", line(gid, &mut buffer))
}

fn map_identity(uid: u32, gid: u32) -> Result<(), String> {
    if map_identity_raw(uid, gid) {
        Ok(())
    } else {
        Err(os_error("user namespace identity"))
    }
}

/// Whether an unprivileged process can build the jail here: user
/// namespaces may be compiled out, switched off by a sysctl, or granted
/// without their capabilities by a security module. Tried in a throwaway
/// child, since an attempt cannot be taken back.
fn user_namespace_works() -> bool {
    // SAFETY: plain queries.
    let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
    // SAFETY: the child only makes system calls and `_exit`s.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return false;
    }
    if pid == 0 {
        // SAFETY: as above; nothing of the parent's state is touched and
        // nothing is allocated (the parent may have other threads).
        unsafe {
            let ok = libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNS | libc::CLONE_NEWPID)
                == 0
                && map_identity_raw(uid, gid)
                && libc::mount(
                    c"none".as_ptr(),
                    c"/".as_ptr(),
                    std::ptr::null(),
                    libc::MS_REC | libc::MS_PRIVATE,
                    std::ptr::null(),
                ) == 0
                && libc::mount(
                    c"probe".as_ptr(),
                    c"/proc".as_ptr(),
                    c"tmpfs".as_ptr(),
                    0,
                    std::ptr::null(),
                ) == 0;
            libc::_exit(i32::from(!ok));
        }
    }
    let mut status = 0;
    // SAFETY: waits for the child started above.
    while unsafe { libc::waitpid(pid, &mut status, 0) } < 0 {
        if io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            return false;
        }
    }
    libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0
}

/// Whether this process is the jailed side of [`detach`].
pub fn jailed() -> bool {
    JAILED.load(Ordering::Acquire)
}

/// Which layers this host gives a confined VMM.
pub fn mechanism() -> &'static str {
    static FOUND: OnceLock<&'static str> = OnceLock::new();
    FOUND.get_or_init(|| {
        let jail = is_root() || user_namespace_works();
        match (jail, landlock_abi() >= 1) {
            (true, true) => "jail+seccomp+landlock",
            (true, false) => "jail+seccomp",
            (false, true) => "seccomp+landlock",
            (false, false) => "seccomp",
        }
    })
}

/// The Landlock ABI this kernel has, or 0 when it has none (a kernel built
/// without `CONFIG_SECURITY_LANDLOCK`, or with Landlock left out of `lsm=`).
fn landlock_abi() -> i64 {
    // SAFETY: the version query takes no attribute.
    unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<RulesetAttr>(),
            0usize,
            CREATE_RULESET_VERSION,
        )
    }
    .max(0)
}

// ---- cgroup ------------------------------------------------------------

const CGROUP_ROOT: &str = "/sys/fs/cgroup";
/// Threads and processes of one VM: vCPUs, device workers and the helper.
const PIDS_MAX: u64 = 512;
/// How old an empty cgroup of a VM must be to be taken for abandoned.
const STALE_CGROUP: std::time::Duration = std::time::Duration::from_secs(10);

/// Creates a cgroup (version 2) for this VM with the profile's memory
/// ceiling and a ceiling on tasks, and returns its directory. As root it
/// lives under `spark/` at the top of the hierarchy, as the jailer's does
/// under `firecracker/`; otherwise under the process's own cgroup, which
/// works where that was delegated to it.
/// Where the cgroups of this process's VMs are made.
fn cgroup_parent() -> Result<PathBuf, String> {
    let root = Path::new(CGROUP_ROOT);
    if !root.join("cgroup.controllers").exists() {
        return Err("no cgroup v2 hierarchy at /sys/fs/cgroup".into());
    }
    if is_root() {
        return Ok(root.join("spark"));
    }
    let own = std::fs::read_to_string("/proc/self/cgroup")
        .map_err(|e| format!("/proc/self/cgroup: {e}"))?;
    let own = own
        .lines()
        .find_map(|l| l.strip_prefix("0::"))
        .ok_or("this process is in no cgroup v2")?;
    Ok(root.join(own.trim_start_matches('/')))
}

/// Removes the cgroup of the VM whose process outside the jail was `pid`,
/// once that VM is gone: a VM that was killed outright could not do it.
/// The kernel refuses while anything is left inside.
pub fn forget_vm(pid: u32) {
    let Ok(parent) = cgroup_parent() else { return };
    let prefix = format!("spark-{pid}-");
    for entry in std::fs::read_dir(&parent).into_iter().flatten().flatten() {
        if entry.file_name().to_string_lossy().starts_with(&prefix) {
            // The last processes of the group may still be on their way
            // out.
            for _ in 0..50 {
                if std::fs::remove_dir(entry.path()).is_ok() {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        }
    }
}

fn make_cgroup(memory: Option<u64>, cpu: Option<u64>) -> Result<PathBuf, String> {
    let root = Path::new(CGROUP_ROOT);
    let parent = cgroup_parent()?;
    let fail = |path: &Path, e: io::Error| format!("{}: {e}", path.display());
    if is_root() {
        match std::fs::create_dir(&parent) {
            Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(fail(&parent, e)),
            _ => {}
        }
        // A controller may be missing from the kernel; the limit's own
        // file then does not exist and says so below.
        let _ = std::fs::write(root.join("cgroup.subtree_control"), "+memory +pids +cpu");
    }
    // One at a time: a controller the kernel lacks must not keep the
    // others from being enabled.
    for controller in ["+memory", "+pids", "+cpu"] {
        let _ = std::fs::write(parent.join("cgroup.subtree_control"), controller);
    }
    // A VM that was killed with its relay leaves its cgroup behind, empty.
    // Removing fails on one that is in use; the age spares one whose VM
    // is still on its way in.
    for entry in std::fs::read_dir(&parent).into_iter().flatten().flatten() {
        let old = entry
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.elapsed().ok())
            .is_some_and(|age| age > STALE_CGROUP);
        if old && entry.file_name().to_string_lossy().starts_with("spark-") {
            let _ = std::fs::remove_dir(entry.path());
        }
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    let dir = parent.join(format!("spark-{}-{nanos:08x}", std::process::id()));
    std::fs::create_dir(&dir).map_err(|e| fail(&dir, e))?;
    let mut limits = vec![("pids.max", PIDS_MAX.to_string())];
    if let Some(memory) = memory {
        limits.push(("memory.max", memory.to_string()));
        // Swap would let the guest's memory outlive the ceiling.
        limits.push(("memory.swap.max", "0".to_string()));
    }
    if let Some(percent) = cpu {
        // Hundredths of a processor, as microseconds in each 100 ms.
        limits.push(("cpu.max", format!("{} 100000", percent * 1000)));
    }
    for (file, value) in limits {
        let path = dir.join(file);
        if let Err(e) = std::fs::write(&path, value) {
            // Swap accounting is optional in the kernel; the others are
            // the point.
            if file != "memory.swap.max" {
                let _ = std::fs::remove_dir(&dir);
                return Err(fail(&path, e));
            }
        }
    }
    Ok(dir)
}

// ---- The relay ---------------------------------------------------------

/// Signals the relay passes on to the VMM.
const FORWARDED: &[libc::c_int] = &[
    libc::SIGTERM,
    libc::SIGINT,
    libc::SIGHUP,
    libc::SIGQUIT,
    libc::SIGUSR1,
    libc::SIGUSR2,
];

extern "C" fn die_of(signal: libc::c_int) {
    // SAFETY: `_exit` is async-signal-safe.
    unsafe { libc::_exit(128 + signal) };
}

/// Sends `stream` over `socket` after a status word: 0 with the
/// descriptor, or an error number without.
fn send_reply(socket: i32, reply: &io::Result<UnixStream>) {
    let status: i32 = match reply {
        Ok(_) => 0,
        Err(e) => e.raw_os_error().unwrap_or(libc::EACCES),
    };
    let mut iov = libc::iovec {
        iov_base: (&raw const status).cast_mut().cast(),
        iov_len: size_of::<i32>(),
    };
    // Room for one descriptor, aligned as a control message must be.
    let mut control = [0u64; 4];
    // SAFETY: an all-zero `msghdr` is valid; the fields used are set below.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    if let Ok(stream) = reply {
        // SAFETY: `control` is large enough for one descriptor's message,
        // as CMSG_SPACE computes it.
        unsafe {
            msg.msg_control = control.as_mut_ptr().cast();
            msg.msg_controllen = libc::CMSG_SPACE(size_of::<i32>() as u32) as _;
            let header = libc::CMSG_FIRSTHDR(&msg);
            (*header).cmsg_level = libc::SOL_SOCKET;
            (*header).cmsg_type = libc::SCM_RIGHTS;
            (*header).cmsg_len = libc::CMSG_LEN(size_of::<i32>() as u32) as _;
            std::ptr::write_unaligned(libc::CMSG_DATA(header).cast::<i32>(), stream.as_raw_fd());
        }
    }
    // SAFETY: `msg` points at live buffers for the duration of the call.
    unsafe { libc::sendmsg(socket, &msg, libc::MSG_NOSIGNAL) };
}

/// Asks the relay for a connection to switch number `index`.
fn request_switch(broker: &OwnedFd, index: u8) -> io::Result<UnixStream> {
    let fd = broker.as_raw_fd();
    // SAFETY: one readable byte.
    if unsafe { libc::send(fd, (&raw const index).cast(), 1, libc::MSG_NOSIGNAL) } != 1 {
        return Err(io::Error::last_os_error());
    }
    let mut status: i32 = 0;
    let mut iov = libc::iovec {
        iov_base: (&raw mut status).cast(),
        iov_len: size_of::<i32>(),
    };
    let mut control = [0u64; 4];
    // SAFETY: an all-zero `msghdr` is valid; the fields used are set below.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = size_of_val(&control) as _;
    // SAFETY: `msg` points at live, writable buffers.
    let n = unsafe { libc::recvmsg(fd, &mut msg, libc::MSG_CMSG_CLOEXEC) };
    if n != size_of::<i32>() as isize {
        return Err(if n < 0 {
            io::Error::last_os_error()
        } else {
            io::Error::new(io::ErrorKind::BrokenPipe, "the relay is gone")
        });
    }
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status));
    }
    // SAFETY: the kernel filled `control`; the header is checked before
    // its data is read, and the descriptor in it is new and ours.
    unsafe {
        let header = libc::CMSG_FIRSTHDR(&msg);
        if header.is_null()
            || (*header).cmsg_level != libc::SOL_SOCKET
            || (*header).cmsg_type != libc::SCM_RIGHTS
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "no descriptor from the relay",
            ));
        }
        let fd = std::ptr::read_unaligned(libc::CMSG_DATA(header).cast::<i32>());
        Ok(UnixStream::from_raw_fd(fd))
    }
}

/// Connects to the Unix socket at `path`, one the profile names: through
/// the relay when the process is jailed (the path does not exist in the
/// jail), with `direct` otherwise.
pub fn connect_unix(
    path: &Path,
    direct: impl FnOnce(&Path) -> io::Result<UnixStream>,
) -> io::Result<UnixStream> {
    let broker = BROKER.lock().unwrap();
    let Some(socket) = broker.as_ref() else {
        return direct(path);
    };
    let index = SWITCHES.lock().unwrap().iter().position(|p| p == path);
    match index {
        Some(index) => request_switch(socket, index as u8),
        None => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "not a socket of this VM's profile",
        )),
    }
}

/// The parent's life after the fork. Never returns.
fn relay(
    child: libc::pid_t,
    broker: Option<OwnedFd>,
    profile: &Profile,
    cgroup: Option<&Path>,
) -> ! {
    let keep = broker.as_ref().map_or(-1, AsRawFd::as_raw_fd);
    // Everything else belongs to the VMM now: the guest's disks, the
    // supervisor's channel beyond the standard three.
    // SAFETY: closes descriptors this process no longer uses; `keep` is
    // skipped by closing around it.
    unsafe {
        if keep > 3 {
            libc::syscall(libc::SYS_close_range, 3u32, (keep - 1) as u32, 0u32);
        }
        libc::syscall(
            libc::SYS_close_range,
            (keep.max(2) + 1) as u32,
            u32::MAX,
            0u32,
        );
    }
    // Root keeps only what it takes to signal a VMM of another identity
    // and to clean up after it.
    let _ = keep_capabilities(if is_root() { RELAY_CAPABILITIES } else { 0 });
    // SAFETY: an all-zero set is a valid argument to the calls that fill it.
    let mut set: libc::sigset_t = unsafe { std::mem::zeroed() };
    // SAFETY: `set` is valid; blocking signals to read them from a
    // descriptor instead has no other effect on this process.
    let signals = unsafe {
        libc::sigemptyset(&mut set);
        for signal in FORWARDED.iter().chain(&[libc::SIGCHLD]) {
            libc::sigaddset(&mut set, *signal);
        }
        libc::sigprocmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
        libc::signalfd(-1, &set, libc::SFD_CLOEXEC)
    };
    // From here on the relay waits, forwards, connects and cleans up, and
    // can do nothing else.
    if let Err(e) = install(&relay_program(), 0) {
        eprintln!("spark: sandbox: the relay has no system-call filter ({e})");
    }
    // The switch is judged against who the VMM is, not who the relay is.
    // SAFETY: a plain query.
    let identity = profile
        .run_as
        .map_or_else(|| unsafe { libc::geteuid() }, |(uid, _)| uid);
    let status = loop {
        let mut status = 0;
        // SAFETY: a valid out-pointer.
        let done = unsafe { libc::waitpid(child, &mut status, libc::WNOHANG) };
        if done == child
            || (done < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::ECHILD))
        {
            break status;
        }
        let mut fds = [
            libc::pollfd {
                fd: signals,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: keep,
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        // SAFETY: two valid entries; a negative descriptor is ignored.
        if unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) } <= 0 {
            continue;
        }
        if fds[0].revents != 0 {
            // SAFETY: the structure signalfd writes, of the size it writes.
            let mut info: libc::signalfd_siginfo = unsafe { std::mem::zeroed() };
            // SAFETY: a writable buffer of the size given.
            let n = unsafe { libc::read(signals, (&raw mut info).cast(), size_of_val(&info)) };
            let signal = info.ssi_signo as libc::c_int;
            if n == size_of_val(&info) as isize && signal != libc::SIGCHLD {
                // SAFETY: the child has not been reaped, so the id is its.
                unsafe { libc::kill(child, signal) };
            }
        }
        if fds[1].revents & libc::POLLIN != 0 {
            let mut index = 0u8;
            // SAFETY: one writable byte.
            if unsafe { libc::recv(keep, (&raw mut index).cast(), 1, 0) } == 1 {
                let reply = match profile.unix_sockets.get(usize::from(index)) {
                    Some(path) => crate::machine::net::open_switch(path, identity),
                    None => Err(io::Error::from_raw_os_error(libc::EACCES)),
                };
                send_reply(keep, &reply);
            }
        }
    };
    for path in &profile.remove_on_exit {
        let _ = std::fs::remove_dir_all(path);
    }
    if let Some(cgroup) = cgroup {
        // Empty once the VMM and its helper are gone; the helper is ended
        // by the kernel with its PID namespace, a moment after the VMM.
        for _ in 0..100 {
            if std::fs::remove_dir(cgroup).is_ok() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }
    if libc::WIFSIGNALED(status) {
        let signal = libc::WTERMSIG(status);
        // End the way the VMM did, so whoever waits sees what happened
        // (a filter's SIGSYS, a kill). Core dumps are off.
        // SAFETY: restores the default action and delivers the signal.
        unsafe {
            libc::signal(signal, libc::SIG_DFL);
            libc::sigemptyset(&mut set);
            libc::sigaddset(&mut set, signal);
            libc::sigprocmask(libc::SIG_UNBLOCK, &set, std::ptr::null_mut());
            libc::raise(signal);
            libc::_exit(128 + signal);
        }
    }
    // SAFETY: ends this process without running the VMM's destructors,
    // which are the child's to run.
    unsafe { libc::_exit(libc::WEXITSTATUS(status)) }
}

fn die_with_parent() {
    // SAFETY: prctl with integer arguments.
    unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) };
}

/// First step of the jail: a PID namespace (and, unprivileged, the user
/// namespace everything else needs), which takes a fork. Returns in the
/// child; the parent becomes the relay. Call while single-threaded and
/// before starting a helper, which then lives in the same PID namespace
/// (the VMM can end it) but outside the jail (it needs the network).
pub fn detach(profile: &Profile) -> Result<(), String> {
    if profile.role != Role::Vmm {
        return Ok(());
    }
    // SAFETY: prctl with integer arguments. Nothing this process or its
    // helper executes may gain privileges.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(os_error("PR_SET_NO_NEW_PRIVS"));
    }
    let none = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: a valid structure. No core dump: it would hold guest memory.
    unsafe { libc::setrlimit(libc::RLIMIT_CORE, &none) };

    let root = is_root();
    let jail = root || user_namespace_works();
    if !jail {
        eprintln!(
            "spark: sandbox: this host does not let an unprivileged process create user namespaces: no jail (private root, PID and network namespaces); confined by Landlock and the system-call filter only"
        );
        // A process outside is still needed when there is a switch (it
        // connects the socket on the VMM's behalf, so that the VMM needs
        // no `connect` of its own: Landlock cannot hold a path socket to
        // one name) or a directory to remove at the end (Landlock lets
        // the VMM change what is in its work directory, not remove the
        // directory itself). Otherwise there is nothing for it to do.
        if profile.unix_sockets.is_empty() && profile.remove_on_exit.is_empty() {
            return Ok(());
        }
    }
    let wanted = profile.memory_limit.is_some() || profile.cpu_limit.is_some();
    let cgroup = wanted
        .then(|| make_cgroup(profile.memory_limit, profile.cpu_limit))
        .and_then(|made| match made {
            Ok(dir) => Some(dir),
            // A ceiling on processor time has nothing else behind it.
            Err(e) if profile.cpu_limit.is_some() => {
                eprintln!("spark: sandbox: no cgroup for this VM ({e}); its processor time is NOT limited and its memory is bounded only by the supervisor's sampling");
                None
            }
            Err(e) => {
                eprintln!("spark: sandbox: no cgroup for this VM ({e}); its memory is bounded only by the supervisor's sampling");
                None
            }
        });
    let mut broker = None;
    if !profile.unix_sockets.is_empty() {
        let mut pair = [0i32; 2];
        // SAFETY: a valid out-array of two descriptors.
        if unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
                0,
                pair.as_mut_ptr(),
            )
        } != 0
        {
            return Err(os_error("socketpair"));
        }
        // SAFETY: both descriptors are new and owned here.
        broker = Some(unsafe { (OwnedFd::from_raw_fd(pair[0]), OwnedFd::from_raw_fd(pair[1])) });
    }
    // SAFETY: plain queries.
    let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
    if jail {
        let flags = if root {
            libc::CLONE_NEWPID
        } else {
            libc::CLONE_NEWUSER | libc::CLONE_NEWPID
        };
        // SAFETY: the process is single-threaded, as documented.
        if unsafe { libc::unshare(flags) } != 0 {
            return Err(os_error("unshare(PID namespace)"));
        }
        if !root {
            map_identity(uid, gid)?;
        }
    }
    let _ = io::Write::flush(&mut io::stdout());
    // SAFETY: single-threaded, so the child is a whole copy.
    let child = unsafe { libc::fork() };
    if child < 0 {
        return Err(os_error("fork"));
    }
    if child > 0 {
        relay(
            child,
            broker.map(|(ours, _)| ours),
            profile,
            cgroup.as_deref(),
        );
    }
    die_with_parent();
    // Process 1 of a namespace ignores signals it has no handler for.
    // Until the VM installs its own, die as any other process would.
    for signal in FORWARDED {
        // SAFETY: the handler only calls `_exit`.
        unsafe { libc::signal(*signal, die_of as extern "C" fn(libc::c_int) as usize) };
    }
    if let Some(cgroup) = &cgroup {
        // "0" is the writer itself, whatever its number out there.
        if let Err(e) = write_file(&cgroup.join("cgroup.procs").to_string_lossy(), "0") {
            eprintln!("spark: sandbox: the VM is not in its cgroup ({e})");
        }
    }
    crate::procstat::hold_own();
    if let Some((_, theirs)) = broker {
        *BROKER.lock().unwrap() = Some(theirs);
        *SWITCHES.lock().unwrap() = profile.unix_sockets.clone();
    }
    SOCKETLESS.store(true, Ordering::Release);
    JAILED.store(jail, Ordering::Release);
    Ok(())
}

// ---- The private root --------------------------------------------------

const OPEN_TREE_CLONE: u32 = 1;
const MOVE_MOUNT_F_EMPTY_PATH: u32 = 4;
const MOUNT_ATTR_RDONLY: u64 = 0x1;
const MOUNT_ATTR_NOSUID: u64 = 0x2;
const MOUNT_ATTR_NODEV: u64 = 0x4;
const MOUNT_ATTR_NOEXEC: u64 = 0x8;

#[repr(C)]
struct MountAttr {
    attr_set: u64,
    attr_clr: u64,
    propagation: u64,
    userns_fd: u64,
}

fn c_path(path: &Path) -> Result<CString, String> {
    CString::new(path.as_os_str().as_bytes())
        .map_err(|_| format!("{}: NUL in path", path.display()))
}

/// One thing the jail holds, at the path it has outside.
struct Kept {
    path: PathBuf,
    writable: bool,
    device: bool,
}

/// What the profile names, by real path, parents before what they hold.
fn kept(profile: &Profile) -> Result<Vec<Kept>, String> {
    let mut all: Vec<Kept> = Vec::new();
    let mut add = |path: &Path, writable: bool, device: bool| -> Result<(), String> {
        let path = resolved(path)?;
        match all.iter_mut().find(|k| k.path == path) {
            Some(k) => k.writable |= writable,
            None => all.push(Kept {
                path,
                writable,
                device,
            }),
        }
        Ok(())
    };
    for dir in &profile.read_write {
        add(dir, true, false)?;
    }
    for dir in &profile.read_only {
        add(dir, false, false)?;
    }
    for (file, writable) in &profile.opened_early {
        add(file, *writable, false)?;
    }
    if profile.role == Role::Vmm {
        add(Path::new("/dev/kvm"), true, true)?;
    }
    add(Path::new("/dev/null"), true, true)?;
    add(Path::new("/dev/urandom"), false, true)?;
    all.sort_by_key(|k| k.path.components().count());
    Ok(all)
}

/// A detached copy of the mount tree at `path` with the jail's flags, or
/// `None` when there is nothing at `path`.
fn clone_tree(kept: &Kept) -> Result<Option<OwnedFd>, String> {
    let name = c_path(&kept.path)?;
    // SAFETY: a C string; the call opens a descriptor.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_open_tree,
            libc::AT_FDCWD,
            name.as_ptr(),
            OPEN_TREE_CLONE | libc::O_CLOEXEC as u32 | libc::AT_RECURSIVE as u32,
        )
    };
    if fd < 0 {
        let e = io::Error::last_os_error();
        return if e.kind() == io::ErrorKind::NotFound {
            Ok(None)
        } else {
            Err(format!("jail: {}: {e}", kept.path.display()))
        };
    }
    // SAFETY: a new descriptor, owned here.
    let fd = unsafe { OwnedFd::from_raw_fd(fd as i32) };
    let mut attr = MountAttr {
        attr_set: MOUNT_ATTR_NOSUID | MOUNT_ATTR_NOEXEC,
        attr_clr: 0,
        propagation: 0,
        userns_fd: 0,
    };
    if !kept.device {
        attr.attr_set |= MOUNT_ATTR_NODEV;
    }
    if !kept.writable {
        attr.attr_set |= MOUNT_ATTR_RDONLY;
    }
    // SAFETY: `attr` is valid for its size; the descriptor is a mount.
    let set = unsafe {
        libc::syscall(
            libc::SYS_mount_setattr,
            fd.as_raw_fd(),
            c"".as_ptr(),
            (libc::AT_EMPTY_PATH | libc::AT_RECURSIVE) as u32,
            &attr,
            size_of::<MountAttr>(),
        )
    };
    if set != 0 {
        return Err(format!(
            "jail: mount flags for {}: {} (Linux 5.12 or newer is required)",
            kept.path.display(),
            io::Error::last_os_error()
        ));
    }
    Ok(Some(fd))
}

fn mount_error(what: &str) -> String {
    format!("jail: {what}: {}", io::Error::last_os_error())
}

/// Second step of the jail: namespaces for mounts, network, IPC and host
/// name, and a root that holds what the profile names and nothing else.
/// Everything keeps the path it has outside, so nothing else in the
/// monitor needs to know.
fn build_root(profile: &Profile) -> Result<(), String> {
    // The network helper opens nothing by a relative name: it starts in
    // the new root's top, and no directory of the host is made for it.
    let cwd = std::env::current_dir()
        .ok()
        .filter(|_| profile.role != Role::Network);
    let kept = kept(profile)?;
    // The paths as the configuration spells them, where that differs from
    // the real path (a symbolic link on the way, a relative name).
    let mut aliases = Vec::new();
    let named = profile
        .read_write
        .iter()
        .chain(&profile.read_only)
        .chain(profile.opened_early.iter().map(|(p, _)| p));
    for path in named {
        let spelled = match (&cwd, path.is_absolute()) {
            (_, true) => path.clone(),
            (Some(cwd), false) => cwd.join(path),
            (None, false) => continue,
        };
        if let Ok(real) = resolved(path)
            && real != spelled
            && !spelled
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            aliases.push((spelled, real));
        }
    }

    // The network helper keeps the host's network: reaching it is its job.
    let network = if profile.role == Role::Network {
        0
    } else {
        libc::CLONE_NEWNET
    };
    // SAFETY: the process is single-threaded; these only change which
    // resources of the kernel it sees.
    if unsafe {
        libc::unshare(libc::CLONE_NEWNS | network | libc::CLONE_NEWIPC | libc::CLONE_NEWUTS)
    } != 0
    {
        return Err(os_error("unshare(mount, network, IPC and UTS namespaces)"));
    }
    // SAFETY: C strings and null pointers where the call takes none.
    unsafe {
        libc::sethostname(c"spark".as_ptr(), 5);
        // Nothing done here may reach the host's mounts.
        if libc::mount(
            c"none".as_ptr(),
            c"/".as_ptr(),
            std::ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            std::ptr::null(),
        ) != 0
        {
            return Err(mount_error("private mounts"));
        }
    }
    // Taken before the new root hides anything.
    let mut trees = Vec::new();
    for k in &kept {
        if let Some(tree) = clone_tree(k)? {
            // SAFETY: fstat writes only the buffer given.
            let is_dir = unsafe {
                let mut stat: libc::stat = std::mem::zeroed();
                libc::fstat(tree.as_raw_fd(), &mut stat) == 0
                    && stat.st_mode & libc::S_IFMT == libc::S_IFDIR
            };
            trees.push((k, tree, is_dir));
        }
    }
    // Any directory will do to build on: the pivot makes it the root.
    let stage = ["/proc", "/sys", "/tmp", "/mnt", "/var", "/usr"]
        .into_iter()
        .map(Path::new)
        .find(|p| p.is_dir())
        .ok_or("jail: no directory to build the root on")?;
    let stage_c = c_path(stage)?;
    // SAFETY: C strings; a memory file system of a few empty entries.
    if unsafe {
        libc::mount(
            c"spark-jail".as_ptr(),
            stage_c.as_ptr(),
            c"tmpfs".as_ptr(),
            libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
            c"size=256k,nr_inodes=1024,mode=755".as_ptr().cast(),
        )
    } != 0
    {
        return Err(mount_error("root"));
    }
    let inside = |path: &Path| stage.join(path.strip_prefix("/").unwrap_or(path));
    for (k, tree, is_dir) in &trees {
        let at = inside(&k.path);
        let made = if *is_dir {
            std::fs::create_dir_all(&at)
        } else {
            at.parent()
                .map_or(Ok(()), std::fs::create_dir_all)
                .and_then(|()| {
                    match std::fs::OpenOptions::new()
                        .write(true)
                        .create(true)
                        .truncate(false)
                        .open(&at)
                    {
                        Ok(_) => Ok(()),
                        // Inside a tree already placed, where it exists.
                        Err(_) if at.exists() => Ok(()),
                        Err(e) => Err(e),
                    }
                })
        };
        made.map_err(|e| format!("jail: {}: {e}", k.path.display()))?;
        let at_c = c_path(&at)?;
        // SAFETY: a mount descriptor and a C string.
        if unsafe {
            libc::syscall(
                libc::SYS_move_mount,
                tree.as_raw_fd(),
                c"".as_ptr(),
                libc::AT_FDCWD,
                at_c.as_ptr(),
                MOVE_MOUNT_F_EMPTY_PATH,
            )
        } != 0
        {
            return Err(mount_error(&k.path.display().to_string()));
        }
    }
    drop(trees);
    for (spelled, real) in aliases {
        let at = inside(&spelled);
        if std::fs::symlink_metadata(&at).is_err() {
            let _ = at.parent().map_or(Ok(()), std::fs::create_dir_all);
            let _ = std::os::unix::fs::symlink(&real, &at);
        }
    }
    if let Some(cwd) = &cwd {
        let _ = std::fs::create_dir_all(inside(cwd));
    }
    // SAFETY: C strings. The new root is entered by its own name, the old
    // one is stacked on it and taken away.
    unsafe {
        if libc::chdir(stage_c.as_ptr()) != 0 {
            return Err(mount_error("entering the root"));
        }
        if libc::syscall(libc::SYS_pivot_root, c".".as_ptr(), c".".as_ptr()) == 0 {
            if libc::umount2(c".".as_ptr(), libc::MNT_DETACH) != 0 {
                return Err(mount_error("leaving the old root"));
            }
        } else {
            // The host runs from its initial RAM file system, which cannot
            // be pivoted away from: cover it instead, as `switch_root`
            // does. Without capabilities there is no way back under it.
            if libc::mount(
                c".".as_ptr(),
                c"/".as_ptr(),
                std::ptr::null(),
                libc::MS_MOVE,
                std::ptr::null(),
            ) != 0
                || libc::chroot(c".".as_ptr()) != 0
            {
                return Err(mount_error("changing the root"));
            }
        }
        if libc::chdir(c"/".as_ptr()) != 0 {
            return Err(mount_error("entering the root"));
        }
        if libc::mount(
            c"none".as_ptr(),
            c"/".as_ptr(),
            std::ptr::null(),
            libc::MS_REMOUNT
                | libc::MS_BIND
                | libc::MS_RDONLY
                | libc::MS_NOSUID
                | libc::MS_NODEV
                | libc::MS_NOEXEC,
            std::ptr::null(),
        ) != 0
        {
            return Err(mount_error("read-only root"));
        }
    }
    if let Some(cwd) = &cwd {
        let _ = std::env::set_current_dir(cwd);
    }
    Ok(())
}

/// Gives up the identity of root for `uid:gid`, with no other group.
fn change_identity(uid: u32, gid: u32) -> Result<(), String> {
    // SAFETY: plain system calls with integer arguments; the raw calls
    // are used because the process is single-threaded and the C library's
    // wrappers may not be (musl signals threads it does not have).
    unsafe {
        if libc::setgroups(0, std::ptr::null()) != 0 {
            return Err(os_error("setgroups"));
        }
        if libc::setresgid(gid, gid, gid) != 0 {
            return Err(os_error("setresgid"));
        }
        if libc::setresuid(uid, uid, uid) != 0 {
            return Err(os_error("setresuid"));
        }
    }
    Ok(())
}

/// A new user namespace grants every capability inside it, and root has
/// them all. None is needed.
fn drop_capabilities() -> Result<(), String> {
    keep_capabilities(0)
}

/// `CAP_DAC_OVERRIDE` and `CAP_KILL`: what a root relay needs to clean up
/// after and to signal a VMM of another identity.
const RELAY_CAPABILITIES: u32 = (1 << 1) | (1 << 5);

/// Gives up every capability outside `keep` (a mask of the first 32),
/// from the bounding set too.
fn keep_capabilities(keep: u32) -> Result<(), String> {
    #[repr(C)]
    struct Header {
        version: u32,
        pid: i32,
    }
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Data {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
    // Highest capability number any kernel defines today is 40; unknown
    // ones fail with EINVAL, which ends the loop.
    for capability in 0..64 {
        if capability < 32 && keep & (1 << capability) != 0 {
            continue;
        }
        // SAFETY: prctl with integer arguments.
        if unsafe { libc::prctl(libc::PR_CAPBSET_DROP, capability, 0, 0, 0) } != 0 {
            break;
        }
    }
    let header = Header {
        version: LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let data = [
        Data {
            effective: keep,
            permitted: keep,
            inheritable: 0,
        },
        Data {
            effective: 0,
            permitted: 0,
            inheritable: 0,
        },
    ];
    // SAFETY: version 3 takes a header and two data structures.
    if unsafe { libc::syscall(libc::SYS_capset, &header, data.as_ptr()) } != 0 {
        return Err(os_error("capset"));
    }
    Ok(())
}

/// What the network helper's name lookups read (the C library's
/// resolver), kept read-only in its root where the host has them.
const RESOLVER_FILES: [&str; 4] = [
    "/etc/resolv.conf",
    "/etc/hosts",
    "/etc/nsswitch.conf",
    "/etc/gai.conf",
];

/// The network helper's own jail: the VMM's jail keeps no network, and
/// the helper's purpose is the host's, so it is jailed apart. It keeps
/// the host's network namespace and nothing else: a root of its own that
/// holds the resolver's files and its statistics directory, IPC and UTS
/// namespaces of its own, no capabilities. The PID namespace is the
/// VMM's, which started it. Started as an ordinary user (always, since a
/// root VMM gives the helper the VM's identity) it takes a user
/// namespace of its own first; where the host allows none it is
/// confined by Landlock and the filter only, as the VMM then is.
///
/// "Allows none" is judged by a whole attempt in a throwaway child, not by
/// `unshare` alone: Ubuntu's AppArmor (24.04 and later, by default) lets
/// the namespace be created and then refuses its identity map, which
/// would leave the helper with no identity and no network.
fn jail_helper(profile: &Profile) -> Result<(), String> {
    if !is_root() && !user_namespace_works() {
        eprintln!(
            "spark: sandbox: network helper: this host gives no usable user namespace: no private root; confined by Landlock and the system-call filter only"
        );
        return Ok(());
    }
    if !is_root() {
        // SAFETY: plain queries.
        let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        // SAFETY: the helper is single-threaded until it runs.
        if unsafe { libc::unshare(libc::CLONE_NEWUSER) } != 0 {
            eprintln!(
                "spark: sandbox: network helper: no user namespace ({}): no private root; confined by Landlock and the system-call filter only",
                io::Error::last_os_error()
            );
            return Ok(());
        }
        map_identity(uid, gid)?;
    }
    let mut jail = profile.clone();
    jail.read_only = RESOLVER_FILES
        .iter()
        .map(PathBuf::from)
        .filter(|file| file.exists())
        .collect();
    // The statistics file is replaced by rename: its directory is kept.
    jail.opened_early = Vec::new();
    jail.read_write = profile
        .opened_early
        .iter()
        .filter_map(|(file, _)| file.parent().map(Path::to_path_buf))
        .collect();
    build_root(&jail)?;
    drop_capabilities()
}

pub fn prepare(profile: &Profile) -> Result<(), String> {
    // SAFETY: prctl with integer arguments. Required by Landlock and
    // seccomp without privileges, and wanted regardless: nothing this
    // process executes may gain privileges.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(os_error("PR_SET_NO_NEW_PRIVS"));
    }
    if profile.role == Role::Network {
        jail_helper(profile)?;
    }
    if profile.role == Role::Vmm && JAILED.load(Ordering::Acquire) {
        build_root(profile)?;
        if is_root() {
            match profile.run_as {
                // The bounding set first: it takes a capability to drop.
                Some((uid, gid)) => {
                    for capability in 0..64 {
                        // SAFETY: prctl with integer arguments.
                        if unsafe { libc::prctl(libc::PR_CAPBSET_DROP, capability, 0, 0, 0) } != 0 {
                            break;
                        }
                    }
                    change_identity(uid, gid)?;
                }
                // As Firecracker's jailer: a confined VMM is never root.
                // Root's files would still be its own inside the jail,
                // and the kernel treats uid 0 specially in places no
                // capability covers.
                None => {
                    return Err(
                        "a confined VMM started as root needs an identity of its own: \
                         --sandbox-id <uid>:<gid> or security.run_as (or security.mode \
                         \"development\" to run unconfined)"
                            .into(),
                    );
                }
            }
        }
        drop_capabilities()?;
        // A change of credentials clears it.
        die_with_parent();
    }
    landlock(profile)
}

// ---- seccomp ----------------------------------------------------------

const BPF_LD_W_ABS: u16 = 0x20;
const BPF_JEQ_K: u16 = 0x15;
#[cfg(target_arch = "x86_64")]
const BPF_JGE_K: u16 = 0x35;
const BPF_AND_K: u16 = 0x54;
const BPF_RET_K: u16 = 0x06;

const RET_ALLOW: u32 = 0x7fff_0000;
const RET_KILL_PROCESS: u32 = 0x8000_0000;
const RET_ERRNO: u32 = 0x0005_0000;
/// Allowed, and written to the audit log.
#[cfg(feature = "seccomp-audit")]
const RET_LOG: u32 = 0x7ffc_0000;

const SECCOMP_SET_MODE_FILTER: u32 = 1;
const SECCOMP_FILTER_FLAG_TSYNC: u32 = 1;

#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH: u32 = 0xc000_003e;
#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH: u32 = 0xc000_00b7;

/// Offsets into `struct seccomp_data` (little-endian hosts only: the low
/// half of each 64-bit argument comes first).
const DATA_NR: u32 = 0;
const DATA_ARCH: u32 = 4;
const fn data_arg(n: u32) -> u32 {
    16 + 8 * n
}

fn stmt(code: u16, k: u32) -> libc::sock_filter {
    libc::sock_filter {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}

fn jump(code: u16, k: u32, jt: u8, jf: u8) -> libc::sock_filter {
    libc::sock_filter { code, jt, jf, k }
}

fn errno(code: i32) -> u32 {
    RET_ERRNO | (code as u32 & 0xffff)
}

/// What a system call with an argument worth looking at is checked for.
enum Check {
    /// Argument `arg` must equal one of the values.
    OneOf(u32, &'static [u32]),
    /// Argument `arg`, masked, must equal the value; or equal one of the
    /// exact extras.
    Masked {
        arg: u32,
        mask: u32,
        value: u32,
        extras: &'static [u32],
    },
}

/// Appends: if the call is `nr`, decide by `check` (failing with
/// `refusal`); otherwise fall through with the call number reloaded.
fn checked(program: &mut Vec<libc::sock_filter>, nr: i64, check: &Check, refusal: i32) {
    let mut block = Vec::new();
    match check {
        Check::OneOf(arg, values) => {
            block.push(stmt(BPF_LD_W_ABS, data_arg(*arg)));
            for value in *values {
                block.push(jump(BPF_JEQ_K, *value, 0, 1));
                block.push(stmt(BPF_RET_K, RET_ALLOW));
            }
        }
        Check::Masked {
            arg,
            mask,
            value,
            extras,
        } => {
            block.push(stmt(BPF_LD_W_ABS, data_arg(*arg)));
            for extra in *extras {
                block.push(jump(BPF_JEQ_K, *extra, 0, 1));
                block.push(stmt(BPF_RET_K, RET_ALLOW));
            }
            block.push(stmt(BPF_AND_K, *mask));
            block.push(jump(BPF_JEQ_K, *value, 0, 1));
            block.push(stmt(BPF_RET_K, RET_ALLOW));
        }
    }
    block.push(stmt(BPF_RET_K, errno(refusal)));
    // Every path through the block returns, so skipping it is the only
    // way past, and the accumulator still holds the call number there.
    program.push(jump(BPF_JEQ_K, nr as u32, 0, block.len() as u8));
    program.extend(block);
}

/// Calls every role needs: memory, threads, time, descriptors it already
/// holds, and waiting on them.
fn common_calls() -> Vec<i64> {
    #[cfg_attr(not(target_arch = "x86_64"), allow(unused_mut))]
    let mut calls = vec![
        // Reading and writing descriptors it already holds.
        libc::SYS_read,
        libc::SYS_write,
        libc::SYS_readv,
        libc::SYS_writev,
        libc::SYS_pread64,
        libc::SYS_pwrite64,
        libc::SYS_preadv,
        libc::SYS_pwritev,
        libc::SYS_close,
        libc::SYS_fstat,
        libc::SYS_lseek,
        libc::SYS_dup,
        libc::SYS_dup3,
        libc::SYS_fcntl,
        libc::SYS_pipe2,
        libc::SYS_eventfd2,
        // Memory.
        libc::SYS_mmap,
        libc::SYS_munmap,
        libc::SYS_mprotect,
        libc::SYS_madvise,
        libc::SYS_mremap,
        libc::SYS_brk,
        // Threads and their synchronisation. `clone` is argument-checked.
        libc::SYS_futex,
        libc::SYS_set_robust_list,
        libc::SYS_set_tid_address,
        libc::SYS_rseq,
        libc::SYS_sched_yield,
        libc::SYS_sched_getaffinity,
        libc::SYS_gettid,
        libc::SYS_getpid,
        libc::SYS_exit,
        libc::SYS_exit_group,
        // Signals of its own.
        libc::SYS_rt_sigaction,
        libc::SYS_rt_sigprocmask,
        libc::SYS_rt_sigreturn,
        libc::SYS_rt_sigtimedwait,
        libc::SYS_sigaltstack,
        libc::SYS_tgkill,
        libc::SYS_restart_syscall,
        // Time and waiting.
        libc::SYS_clock_gettime,
        libc::SYS_clock_nanosleep,
        libc::SYS_nanosleep,
        libc::SYS_gettimeofday,
        libc::SYS_ppoll,
        libc::SYS_epoll_create1,
        libc::SYS_epoll_ctl,
        libc::SYS_epoll_pwait,
        // Identity (read-only), entropy and accounting.
        libc::SYS_getuid,
        libc::SYS_geteuid,
        libc::SYS_getgid,
        libc::SYS_getegid,
        libc::SYS_getrandom,
        libc::SYS_getrusage,
        // Sockets it already holds.
        libc::SYS_sendto,
        libc::SYS_recvfrom,
        libc::SYS_sendmsg,
        libc::SYS_recvmsg,
        libc::SYS_shutdown,
        libc::SYS_getsockopt,
        libc::SYS_setsockopt,
        libc::SYS_getsockname,
        libc::SYS_getpeername,
    ];
    #[cfg(target_arch = "x86_64")]
    calls.extend([
        libc::SYS_poll,
        libc::SYS_epoll_wait,
        libc::SYS_pipe,
        libc::SYS_dup2,
        libc::SYS_arch_prctl,
        libc::SYS_time,
    ]);
    calls
}

/// The VMM adds: the file system below what Landlock left it, durable
/// writes, and its helper's process.
fn vmm_calls() -> Vec<i64> {
    #[cfg_attr(not(target_arch = "x86_64"), allow(unused_mut))]
    let mut calls = vec![
        // Shared folders: every path is relative to a directory it holds,
        // and Landlock decides what the name may reach.
        libc::SYS_openat,
        libc::SYS_newfstatat,
        libc::SYS_statx,
        libc::SYS_readlinkat,
        libc::SYS_getdents64,
        libc::SYS_mkdirat,
        libc::SYS_unlinkat,
        libc::SYS_renameat,
        libc::SYS_renameat2,
        libc::SYS_linkat,
        libc::SYS_symlinkat,
        libc::SYS_fchmod,
        libc::SYS_fchmodat,
        libc::SYS_faccessat,
        libc::SYS_utimensat,
        libc::SYS_ftruncate,
        libc::SYS_fstatfs,
        libc::SYS_statfs,
        // Disks: durability and holes.
        libc::SYS_fsync,
        libc::SYS_fdatasync,
        libc::SYS_sync_file_range,
        libc::SYS_fallocate,
        libc::SYS_preadv2,
        libc::SYS_pwritev2,
        libc::SYS_flock,
        // The network helper it started: ending it and reaping it.
        libc::SYS_kill,
        libc::SYS_wait4,
        libc::SYS_waitid,
        // Thread names.
        libc::SYS_prctl,
        // A vCPU thread adds a filter of its own, which can only take
        // away.
        libc::SYS_seccomp,
    ];
    #[cfg(target_arch = "x86_64")]
    calls.extend([
        libc::SYS_open,
        libc::SYS_stat,
        libc::SYS_lstat,
        libc::SYS_readlink,
        libc::SYS_unlink,
        libc::SYS_rename,
        libc::SYS_mkdir,
        libc::SYS_rmdir,
        libc::SYS_access,
        libc::SYS_chmod,
    ]);
    calls
}

/// The helper adds: making and accepting Internet sockets.
fn network_calls() -> Vec<i64> {
    #[cfg_attr(not(target_arch = "x86_64"), allow(unused_mut))]
    let mut calls = vec![
        libc::SYS_connect,
        libc::SYS_bind,
        libc::SYS_listen,
        libc::SYS_accept4,
        libc::SYS_accept,
        libc::SYS_prctl,
        // Its statistics file, where Landlock left one.
        libc::SYS_openat,
        libc::SYS_renameat,
        libc::SYS_renameat2,
        libc::SYS_newfstatat,
        libc::SYS_statx,
    ];
    #[cfg(target_arch = "x86_64")]
    calls.extend([libc::SYS_open, libc::SYS_rename, libc::SYS_stat]);
    calls
}

/// Terminal and descriptor requests the standard library makes on
/// descriptors it holds: FIONBIO, FIOCLEX, FIONREAD, TCGETS.
const PLAIN_IOCTLS: &[u32] = &[0x5421, 0x5451, 0x541b, 0x5401];
/// `CLONE_THREAD`: a new thread, as opposed to a new process.
const CLONE_THREAD: u32 = 0x0001_0000;

/// What happens to a call outside the list: the process dies, as
/// Firecracker's does, and the kernel's audit log names the call. (The
/// `seccomp-audit` build lets the call through and logs it, to find out
/// what a new code path needs; it confines nothing.)
fn otherwise() -> u32 {
    #[cfg(feature = "seccomp-audit")]
    return RET_LOG;
    #[cfg(not(feature = "seccomp-audit"))]
    RET_KILL_PROCESS
}

/// Calls a C library tries first and does without when the kernel "lacks"
/// them. They fail with `ENOSYS` instead of killing:
/// - `clone3` hides its flags behind a pointer, where a filter cannot
///   check them; both C libraries fall back to `clone`, which is checked;
/// - `faccessat2` is glibc's first choice for `faccessat` with flags;
/// - `openat2`, `close_range`, `epoll_pwait2`, `futex_waitv` and
///   `pidfd_open` are probed by the Rust standard library or its
///   dependencies and all have the older call they fall back to here;
/// - `membarrier` and `getcpu`-style registrations are optional in glibc.
const PROBES: &[i64] = &[
    libc::SYS_clone3,
    libc::SYS_faccessat2,
    libc::SYS_openat2,
    libc::SYS_close_range,
    libc::SYS_epoll_pwait2,
    libc::SYS_futex_waitv,
    libc::SYS_pidfd_open,
    libc::SYS_membarrier,
];

/// Common head of every filter: the architecture check and the call
/// number in the accumulator.
fn head() -> Vec<libc::sock_filter> {
    #[cfg_attr(not(target_arch = "x86_64"), allow(unused_mut))]
    let mut program = vec![
        // A call made through another architecture's table (32-bit
        // compatibility) has different numbers: never interpret it.
        stmt(BPF_LD_W_ABS, DATA_ARCH),
        jump(BPF_JEQ_K, AUDIT_ARCH, 1, 0),
        stmt(BPF_RET_K, RET_KILL_PROCESS),
        stmt(BPF_LD_W_ABS, DATA_NR),
    ];
    // x32 shares the x86_64 audit architecture and sets this bit.
    #[cfg(target_arch = "x86_64")]
    program.extend([
        jump(BPF_JGE_K, 0x4000_0000, 0, 1),
        stmt(BPF_RET_K, RET_KILL_PROCESS),
    ]);
    program
}

/// Appends the plain decisions: `allowed` pass, `PROBES` fail with
/// `ENOSYS`, anything else is `otherwise()`.
fn tail(program: &mut Vec<libc::sock_filter>, mut allowed: Vec<i64>) {
    allowed.sort_unstable();
    allowed.dedup();
    for nr in &allowed {
        program.push(jump(BPF_JEQ_K, *nr as u32, 0, 1));
        program.push(stmt(BPF_RET_K, RET_ALLOW));
    }
    for nr in PROBES.iter().filter(|nr| !allowed.contains(nr)) {
        program.push(jump(BPF_JEQ_K, *nr as u32, 0, 1));
        program.push(stmt(BPF_RET_K, errno(libc::ENOSYS)));
    }
    program.push(stmt(BPF_RET_K, otherwise()));
}

/// `ioctl` is let through for the listed requests and nothing else. A
/// request outside the list is `otherwise()`: fatal, like any call the
/// process has no business making.
fn exact_ioctls(program: &mut Vec<libc::sock_filter>, requests: &[u32]) {
    let mut block = vec![stmt(BPF_LD_W_ABS, data_arg(1))];
    for request in requests {
        block.push(jump(BPF_JEQ_K, *request, 0, 1));
        block.push(stmt(BPF_RET_K, RET_ALLOW));
    }
    block.push(stmt(BPF_RET_K, otherwise()));
    program.push(jump(
        BPF_JEQ_K,
        libc::SYS_ioctl as u32,
        0,
        block.len() as u8,
    ));
    program.extend(block);
}

/// `PROT_EXEC`.
const PROT_EXEC: u32 = 4;
/// What `fcntl` is for here: descriptor and status flags, duplicates, and
/// the record locks of a shared folder (plain and open-file-description).
/// Not signals on I/O, leases, pipe sizes or seals.
const FCNTL: &[u32] = &[
    libc::F_DUPFD as u32,
    libc::F_GETFD as u32,
    libc::F_SETFD as u32,
    libc::F_GETFL as u32,
    libc::F_SETFL as u32,
    libc::F_GETLK as u32,
    libc::F_SETLK as u32,
    libc::F_SETLKW as u32,
    libc::F_OFD_GETLK as u32,
    libc::F_OFD_SETLK as u32,
    libc::F_OFD_SETLKW as u32,
    libc::F_DUPFD_CLOEXEC as u32,
];

/// Argument checks every filter starts with: no memory that is both
/// obtained here and executable (the program is all the code there is),
/// and `fcntl` held to its ordinary uses.
fn argument_checks(program: &mut Vec<libc::sock_filter>, fcntl: bool) {
    for nr in [libc::SYS_mmap, libc::SYS_mprotect] {
        checked(
            program,
            nr,
            &Check::Masked {
                arg: 2,
                mask: PROT_EXEC,
                value: 0,
                extras: &[],
            },
            libc::EACCES,
        );
    }
    if fcntl {
        checked(
            program,
            libc::SYS_fcntl,
            &Check::OneOf(1, FCNTL),
            libc::EINVAL,
        );
    }
}

/// The filter of a whole process in `role`.
fn program(profile: &Profile) -> Vec<libc::sock_filter> {
    let role = profile.role;
    let mut program = head();
    // New threads, never new processes: the helper is started before the
    // filter. (`clone3` is among the probes.)
    checked(
        &mut program,
        libc::SYS_clone,
        &Check::Masked {
            arg: 0,
            mask: CLONE_THREAD,
            value: CLONE_THREAD,
            extras: &[],
        },
        libc::EPERM,
    );
    argument_checks(&mut program, true);
    let mut allowed = common_calls();
    match role {
        Role::Vmm => {
            if SOCKETLESS.load(Ordering::Acquire) {
                // No sockets of its own making at all: the one it may
                // have comes from the relay, connected.
                program.push(jump(BPF_JEQ_K, libc::SYS_socket as u32, 0, 1));
                program.push(stmt(BPF_RET_K, errno(libc::EACCES)));
            } else {
                // Unix sockets only: the VMM has no business on the
                // network.
                checked(
                    &mut program,
                    libc::SYS_socket,
                    &Check::OneOf(0, &[libc::AF_UNIX as u32]),
                    libc::EAFNOSUPPORT,
                );
                allowed.push(libc::SYS_connect);
            }
            let mut requests = spark_hv::kvm_filter::vm_requests();
            requests.extend(spark_hv::kvm_filter::vcpu_requests());
            requests.extend(PLAIN_IOCTLS);
            if profile.debugger.is_some() {
                // Its socket was bound before the filter; connections to
                // it are accepted, nothing else is bound or listened on.
                requests.extend(spark_hv::kvm_filter::debug_requests());
                allowed.extend([libc::SYS_accept4, libc::SYS_accept]);
            }
            exact_ioctls(&mut program, &requests);
            allowed.extend(vmm_calls());
        }
        Role::Network => {
            // IPv4, IPv6, and the route socket the interface list is read
            // from.
            checked(
                &mut program,
                libc::SYS_socket,
                &Check::OneOf(
                    0,
                    &[
                        libc::AF_INET as u32,
                        libc::AF_INET6 as u32,
                        libc::AF_NETLINK as u32,
                    ],
                ),
                libc::EAFNOSUPPORT,
            );
            checked(
                &mut program,
                libc::SYS_ioctl,
                &Check::OneOf(1, PLAIN_IOCTLS),
                libc::ENOTTY,
            );
            allowed.extend(network_calls());
        }
    }
    tail(&mut program, allowed);
    program
}

/// What a vCPU thread does: run the guest, emulate a device access, wake
/// and wait for other threads. Found by running, not by guessing: see
/// `docs/security.md`.
fn vcpu_calls() -> Vec<i64> {
    vec![
        // Waking and waiting for other threads; the thread's own end.
        libc::SYS_futex,
        libc::SYS_sched_yield,
        libc::SYS_exit,
        libc::SYS_exit_group,
        libc::SYS_rt_sigreturn,
        libc::SYS_rt_sigprocmask,
        libc::SYS_sigaltstack,
        libc::SYS_restart_syscall,
        // The allocator, the stack given back at the end, and what
        // starting a thread takes besides `clone`.
        libc::SYS_set_robust_list,
        libc::SYS_set_tid_address,
        libc::SYS_rseq,
        libc::SYS_prctl,
        libc::SYS_sched_getaffinity,
        libc::SYS_mmap,
        libc::SYS_munmap,
        libc::SYS_mprotect,
        libc::SYS_madvise,
        libc::SYS_brk,
        // Devices emulated on this thread: descriptors already open.
        libc::SYS_read,
        libc::SYS_write,
        // The vCPU's own descriptor, given back when the thread ends.
        libc::SYS_close,
        libc::SYS_clock_gettime,
        libc::SYS_nanosleep,
        libc::SYS_clock_nanosleep,
        // Entropy for the guest (virtio-rng) and for hash tables.
        libc::SYS_getrandom,
        // Being parked and kicked out of the guest by a signal, and
        // kicking the other vCPUs (pause, the guest's exit).
        libc::SYS_rt_sigtimedwait,
        libc::SYS_gettid,
        libc::SYS_getpid,
        libc::SYS_tgkill,
    ]
}

/// The stricter filter a vCPU thread adds for itself.
fn vcpu_program() -> Vec<libc::sock_filter> {
    let mut program = head();
    // Threads, never processes: the guest's `EXIT` starts the one that
    // waits for it to power off. A thread started here inherits this
    // filter, so it gains nothing over its parent. No sockets.
    checked(
        &mut program,
        libc::SYS_clone,
        &Check::Masked {
            arg: 0,
            mask: CLONE_THREAD,
            value: CLONE_THREAD,
            extras: &[],
        },
        libc::EPERM,
    );
    program.push(jump(BPF_JEQ_K, libc::SYS_socket as u32, 0, 1));
    program.push(stmt(BPF_RET_K, errno(libc::EPERM)));
    argument_checks(&mut program, false);
    let mut requests = spark_hv::kvm_filter::vcpu_requests();
    if DEBUGGED.load(Ordering::Acquire) {
        requests.extend(spark_hv::kvm_filter::debug_requests());
    }
    exact_ioctls(&mut program, &requests);
    tail(&mut program, vcpu_calls());
    program
}

/// A filter is installed on the whole process: vCPU threads add theirs.
static FILTERED: AtomicBool = AtomicBool::new(false);
/// A debugger was asked for: vCPU threads keep its requests.
static DEBUGGED: AtomicBool = AtomicBool::new(false);

fn install(filter: &[libc::sock_filter], flags: u32) -> Result<(), String> {
    let prog = libc::sock_fprog {
        len: filter.len() as u16,
        filter: filter.as_ptr().cast_mut(),
    };
    // SAFETY: `prog` points at `filter`, which outlives the call; the
    // kernel copies the program.
    let result = unsafe { libc::syscall(libc::SYS_seccomp, SECCOMP_SET_MODE_FILTER, flags, &prog) };
    if result != 0 {
        return Err(os_error("seccomp"));
    }
    Ok(())
}

pub fn enter(profile: &Profile) -> Result<(), String> {
    // TSYNC applies it to every thread or fails.
    install(&program(profile), SECCOMP_FILTER_FLAG_TSYNC)?;
    if profile.role == Role::Vmm {
        DEBUGGED.store(profile.debugger.is_some(), Ordering::Release);
        FILTERED.store(true, Ordering::Release);
    }
    Ok(())
}

/// Called by a vCPU thread as it starts, in a confined VMM: from here on
/// the thread keeps only what running the guest takes.
pub fn enter_vcpu() -> Result<(), String> {
    if FILTERED.load(Ordering::Acquire) {
        install(&vcpu_program(), 0)?;
    }
    Ok(())
}

// ---- The supervisor ----------------------------------------------------

/// What the supervisor adds for itself: the API socket, the files of
/// configurations and snapshots, and starting, watching and ending the
/// VMM.
fn supervisor_calls() -> Vec<i64> {
    #[cfg_attr(not(target_arch = "x86_64"), allow(unused_mut))]
    let mut calls = vec![
        // The API socket.
        libc::SYS_socket,
        libc::SYS_socketpair,
        libc::SYS_bind,
        libc::SYS_listen,
        libc::SYS_accept4,
        libc::SYS_accept,
        libc::SYS_connect,
        // Starting the VMM and following it.
        libc::SYS_clone,
        libc::SYS_clone3,
        libc::SYS_execve,
        libc::SYS_execveat,
        libc::SYS_wait4,
        libc::SYS_waitid,
        libc::SYS_kill,
        libc::SYS_tkill,
        libc::SYS_pidfd_open,
        libc::SYS_pidfd_send_signal,
        // Its own termination signals, read as a descriptor.
        libc::SYS_signalfd4,
        libc::SYS_setsid,
        libc::SYS_setpgid,
        libc::SYS_getpgid,
        libc::SYS_getppid,
        libc::SYS_prctl,
        libc::SYS_prlimit64,
        libc::SYS_setpriority,
        libc::SYS_getpriority,
        libc::SYS_sched_setaffinity,
        libc::SYS_seccomp,
        libc::SYS_uname,
        libc::SYS_sysinfo,
        libc::SYS_umask,
        libc::SYS_chdir,
        libc::SYS_fchdir,
        libc::SYS_getcwd,
        libc::SYS_close_range,
        libc::SYS_faccessat2,
        libc::SYS_openat2,
        libc::SYS_membarrier,
        libc::SYS_ioctl,
        // Copies of disks and snapshots, and their publication.
        libc::SYS_copy_file_range,
        libc::SYS_sendfile,
        libc::SYS_fchown,
        libc::SYS_fchownat,
        libc::SYS_fadvise64,
        libc::SYS_sync,
        libc::SYS_syncfs,
        libc::SYS_mknodat,
    ];
    #[cfg(target_arch = "x86_64")]
    calls.extend([
        libc::SYS_fork,
        libc::SYS_vfork,
        libc::SYS_chown,
        libc::SYS_lchown,
        libc::SYS_getdents,
        libc::SYS_symlink,
        libc::SYS_link,
        libc::SYS_creat,
        libc::SYS_getrlimit,
        libc::SYS_setrlimit,
        libc::SYS_alarm,
        libc::SYS_pause,
        libc::SYS_select,
        libc::SYS_mknod,
    ]);
    calls
}

/// What a VMM started by the supervisor does before it installs its own
/// filter: building its jail. The filter is inherited across `execve`, so
/// the supervisor's has to hold it.
fn jail_calls() -> Vec<i64> {
    vec![
        libc::SYS_unshare,
        libc::SYS_mount,
        libc::SYS_umount2,
        libc::SYS_pivot_root,
        libc::SYS_chroot,
        libc::SYS_open_tree,
        libc::SYS_move_mount,
        libc::SYS_mount_setattr,
        libc::SYS_sethostname,
        libc::SYS_setdomainname,
        libc::SYS_setresuid,
        libc::SYS_setresgid,
        libc::SYS_setuid,
        libc::SYS_setgid,
        libc::SYS_setgroups,
        libc::SYS_getgroups,
        libc::SYS_getresuid,
        libc::SYS_getresgid,
        libc::SYS_capget,
        libc::SYS_capset,
        libc::SYS_landlock_create_ruleset,
        libc::SYS_landlock_add_rule,
        libc::SYS_landlock_restrict_self,
    ]
}

/// The supervisor's filter: an allowlist as wide as the union of what it
/// does, what its VMM does while it builds its jail and what the network
/// helper does, since both inherit it. What stays out is what none of
/// them has any use for and attacks on the kernel like best: `ptrace`,
/// `process_vm_*`, `bpf`, `perf_event_open`, `io_uring`, `userfaultfd`,
/// kernel modules, `kexec`, keys, swap, the clock, raw device I/O ports.
fn supervisor_program() -> Vec<libc::sock_filter> {
    // No check on executable mappings here: the filter is inherited
    // across `execve`, and a dynamically linked build maps its libraries.
    let mut program = head();
    // Sockets: the API's and the switch's (Unix), and the helper's.
    checked(
        &mut program,
        libc::SYS_socket,
        &Check::OneOf(
            0,
            &[
                libc::AF_UNIX as u32,
                libc::AF_INET as u32,
                libc::AF_INET6 as u32,
                libc::AF_NETLINK as u32,
            ],
        ),
        libc::EAFNOSUPPORT,
    );
    let mut allowed = common_calls();
    allowed.extend(vmm_calls());
    allowed.extend(network_calls());
    allowed.extend(supervisor_calls());
    allowed.extend(jail_calls());
    tail(&mut program, allowed);
    program
}

/// Confines the supervisor (the process behind `--api-sock`). It cannot
/// take a Landlock domain: one forbids every change of mount topology to
/// the processes that inherit it, and the VMM builds its jail with those.
pub fn supervisor() -> Result<(), String> {
    // SAFETY: plain process attributes.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(os_error("PR_SET_NO_NEW_PRIVS"));
    }
    install(&supervisor_program(), SECCOMP_FILTER_FLAG_TSYNC)
}

/// The process left outside the jail: waiting for the VMM, passing it
/// signals, connecting its switch and removing what it leaves behind.
fn relay_program() -> Vec<libc::sock_filter> {
    let mut program = head();
    checked(
        &mut program,
        libc::SYS_socket,
        &Check::OneOf(0, &[libc::AF_UNIX as u32]),
        libc::EAFNOSUPPORT,
    );
    #[cfg_attr(not(target_arch = "x86_64"), allow(unused_mut))]
    let mut allowed = vec![
        libc::SYS_wait4,
        libc::SYS_ppoll,
        libc::SYS_read,
        libc::SYS_write,
        libc::SYS_close,
        libc::SYS_kill,
        libc::SYS_tkill,
        libc::SYS_tgkill,
        libc::SYS_getpid,
        libc::SYS_gettid,
        libc::SYS_exit,
        libc::SYS_exit_group,
        libc::SYS_rt_sigaction,
        libc::SYS_rt_sigprocmask,
        libc::SYS_rt_sigreturn,
        libc::SYS_nanosleep,
        libc::SYS_clock_nanosleep,
        libc::SYS_clock_gettime,
        libc::SYS_futex,
        libc::SYS_mmap,
        libc::SYS_munmap,
        libc::SYS_mremap,
        libc::SYS_madvise,
        libc::SYS_brk,
        libc::SYS_getrandom,
        // The switch: connected here, handed over with its descriptor.
        libc::SYS_connect,
        libc::SYS_recvfrom,
        libc::SYS_sendmsg,
        libc::SYS_sendto,
        libc::SYS_getsockopt,
        libc::SYS_setsockopt,
        libc::SYS_fcntl,
        libc::SYS_geteuid,
        libc::SYS_getuid,
        // Whose socket it is, and removing the work directory and cgroup.
        libc::SYS_openat,
        libc::SYS_fstat,
        libc::SYS_newfstatat,
        libc::SYS_statx,
        libc::SYS_getdents64,
        libc::SYS_unlinkat,
        libc::SYS_readlinkat,
        libc::SYS_lseek,
    ];
    #[cfg(target_arch = "x86_64")]
    allowed.extend([
        libc::SYS_poll,
        libc::SYS_open,
        libc::SYS_stat,
        libc::SYS_lstat,
        libc::SYS_unlink,
        libc::SYS_rmdir,
        libc::SYS_readlink,
    ]);
    tail(&mut program, allowed);
    program
}
