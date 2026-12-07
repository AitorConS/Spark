// SPDX-License-Identifier: Apache-2.0
//! Confinement of Spark's own processes.
//!
//! The guest is hostile. Everything it can reach in the monitor (the
//! device model, the 9p server, the user-mode network) is code that may
//! have a flaw, so each process gives up what it does not need before the
//! guest runs its first instruction:
//!
//! - the **VMM** (the process that maps guest memory) keeps its open disks
//!   and may touch only its private work directory, the shared folders and
//!   the one Unix socket of an external switch. It has no network;
//! - the **network helper** (`spark usernet`) keeps the network and has no
//!   file system. It never had guest memory: frames reach it over pipes.
//!
//! A process calls [`prepare`] while it is still single-threaded and has
//! opened nothing on the guest's behalf, and [`enter`] once everything it
//! needs is open. Which of the two does the work depends on the host:
//! Seatbelt (macOS) applies to the whole process at any time, so `enter`
//! does everything; Landlock (Linux) only binds the calling thread and the
//! threads it creates later, so file-system rules go in `prepare` and the
//! system-call filter, which can be synchronised across threads, in
//! `enter`; a Windows job must hold the process before it starts helpers.
//!
//! Failing to confine is an error, never a silent fallback: a VM asked to
//! run confined does not run otherwise.

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(windows)]
mod windows;

#[cfg(target_os = "linux")]
use linux as imp;
#[cfg(target_os = "macos")]
use macos as imp;
#[cfg(windows)]
use windows as imp;

#[cfg(all(test, any(target_os = "macos", target_os = "linux")))]
mod tests;
#[cfg(all(test, windows))]
mod tests_windows;
#[cfg(windows)]
pub use windows::{
    HELPER as HELPER_HANDLES, HOST_INFO, NetHelper, grant_records, is_confined_child,
    revoke_grants, run_confined,
};

use std::path::{Path, PathBuf};

/// Which of Spark's processes is being confined.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// The process that holds guest memory and the device model.
    Vmm,
    /// The user-mode network helper.
    Network,
}

/// What a confined process keeps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile {
    pub role: Role,
    /// Directories it may read and change, with everything below them.
    pub read_write: Vec<PathBuf>,
    /// Directories or files it may only read.
    pub read_only: Vec<PathBuf>,
    /// Files it opens by name before [`enter`]: needed where the file
    /// system is closed early (Linux). Each is (path, writable).
    pub opened_early: Vec<(PathBuf, bool)>,
    /// Unix sockets it may connect to, at any time.
    pub unix_sockets: Vec<PathBuf>,
    /// Whether it starts the network helper (before [`enter`]).
    pub starts_helper: bool,
    /// Ceiling on the memory of the process and its helpers, where the
    /// host enforces one at this level (a Windows job, a Linux cgroup).
    pub memory_limit: Option<u64>,
    /// Ceiling on its processor time and its helpers', in hundredths of
    /// one processor, where the host enforces one (a Linux cgroup).
    pub cpu_limit: Option<u64>,
    /// Linux, started as root: the user and group the VMM runs as once
    /// it is jailed. What the profile names must be accessible to them.
    pub run_as: Option<(u32, u32)>,
    /// The debugger's listening address (`--gdb`): its socket is made
    /// before confinement, which then keeps accepting on it and the
    /// hypervisor requests a debugger makes.
    pub debugger: Option<std::net::SocketAddr>,
    /// Linux: directories the relay left outside the jail removes once
    /// the VMM has ended (the VMM cannot remove what it is mounted on).
    pub remove_on_exit: Vec<PathBuf>,
}

impl Profile {
    /// The network helper: the network, and nothing of the file system
    /// but `files` (its optional statistics file).
    pub fn network(files: &[PathBuf]) -> Self {
        Self {
            role: Role::Network,
            read_write: Vec::new(),
            read_only: Vec::new(),
            opened_early: files.iter().map(|f| (f.clone(), true)).collect(),
            unix_sockets: Vec::new(),
            starts_helper: false,
            memory_limit: None,
            cpu_limit: None,
            run_as: None,
            debugger: None,
            remove_on_exit: Vec::new(),
        }
    }

    /// The VMM of `spec`, whose private directory is `work`.
    pub fn vmm(spec: &crate::config::VmSpec, work: &Path) -> Self {
        use crate::config::NetBackend;
        let mut profile = Self {
            role: Role::Vmm,
            read_write: vec![work.to_path_buf()],
            read_only: Vec::new(),
            opened_early: vec![(spec.kernel.clone(), false)],
            unix_sockets: Vec::new(),
            starts_helper: false,
            memory_limit: None,
            cpu_limit: None,
            run_as: None,
            debugger: spec.gdb.map(|gdb| gdb.addr),
            remove_on_exit: Vec::new(),
        };
        profile
            .opened_early
            .extend(spec.initrd.iter().map(|p| (p.clone(), false)));
        for disk in &spec.disks {
            profile
                .opened_early
                .push((disk.path.clone(), !disk.read_only));
        }
        if let Some(log) = &spec.disk_log {
            profile.opened_early.push((log.clone(), true));
        }
        for share in &spec.shares {
            if share.read_only {
                profile.read_only.push(share.path.clone());
            } else {
                profile.read_write.push(share.path.clone());
            }
        }
        match spec.net.as_ref().map(|n| &n.backend) {
            Some(NetBackend::UnixStream { path }) => profile.unix_sockets.push(path.clone()),
            Some(NetBackend::User { .. }) => profile.starts_helper = true,
            None => {}
        }
        profile
    }
}

/// The name of this host's confinement, for `/capabilities`.
pub fn mechanism() -> &'static str {
    #[cfg(target_os = "linux")]
    return imp::mechanism();
    #[cfg(not(target_os = "linux"))]
    imp::MECHANISM
}

/// Before anything else, and before a helper is started: on Linux the
/// process moves into a PID namespace of its own, which takes a fork. It
/// returns in the process that goes on to be the VMM; the other stays
/// behind to forward signals and report how the VMM ended. Elsewhere it
/// does nothing. Call while single-threaded.
pub fn detach(profile: &Profile) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    return imp::detach(profile).map_err(|e| format!("sandbox: {e}"));
    #[cfg(not(target_os = "linux"))]
    {
        let _ = profile;
        Ok(())
    }
}

/// The VM whose outermost process was `pid` has ended and been reaped:
/// gives back what the host still holds for it (its cgroup, on Linux).
pub fn forget_vm(pid: u32) {
    #[cfg(target_os = "linux")]
    imp::forget_vm(pid);
    #[cfg(not(target_os = "linux"))]
    let _ = pid;
}

/// Hands the profile's private directory, with what was staged in it, to
/// the identity the VMM is about to take. Call as the process that still
/// may (root), before [`detach`].
pub fn give_work_directory(profile: &Profile) -> Result<(), String> {
    #[cfg(unix)]
    if let (Some((uid, gid)), Some(work)) = (profile.run_as, profile.read_write.first()) {
        fn give(path: &Path, uid: u32, gid: u32) -> std::io::Result<()> {
            std::os::unix::fs::lchown(path, Some(uid), Some(gid))?;
            if path.symlink_metadata()?.is_dir() {
                for entry in std::fs::read_dir(path)? {
                    give(&entry?.path(), uid, gid)?;
                }
            }
            Ok(())
        }
        give(work, uid, gid).map_err(|e| format!("sandbox: {}: {e}", work.display()))?;
    }
    #[cfg(not(unix))]
    let _ = profile;
    Ok(())
}

/// Confines the supervisor, the process that serves the API and starts
/// the VMM. On Linux: a system-call filter, inherited by what it starts
/// (which then tighten it). Elsewhere nothing yet: a Seatbelt profile
/// would be inherited by the VMM, which could then not apply its own.
pub fn supervisor() -> Result<(), String> {
    #[cfg(target_os = "linux")]
    return imp::supervisor().map_err(|e| format!("sandbox: {e}"));
    #[cfg(not(target_os = "linux"))]
    Ok(())
}

/// Whether [`detach`] put this process in a jail whose helper must be
/// started before [`prepare`] closes it.
pub fn starts_helper_early() -> bool {
    #[cfg(target_os = "linux")]
    return imp::jailed();
    #[cfg(not(target_os = "linux"))]
    false
}

/// A vCPU thread of a confined VMM calls this as it starts: where the
/// host can filter per thread (Linux), the thread keeps only what running
/// the guest takes.
pub fn enter_vcpu() -> Result<(), String> {
    #[cfg(target_os = "linux")]
    return imp::enter_vcpu().map_err(|e| format!("sandbox: {e}"));
    #[cfg(not(target_os = "linux"))]
    Ok(())
}

/// Connects to a Unix socket the profile names: with `direct`, or, where
/// the confined process has no file system to find the socket in (a Linux
/// jail), through the process left outside, which applies the same checks.
#[cfg(unix)]
pub fn connect_unix(
    path: &Path,
    direct: impl FnOnce(&Path) -> std::io::Result<std::os::unix::net::UnixStream>,
) -> std::io::Result<std::os::unix::net::UnixStream> {
    #[cfg(target_os = "linux")]
    return imp::connect_unix(path, direct);
    #[cfg(not(target_os = "linux"))]
    direct(path)
}

/// First half: call while single-threaded, before opening anything for
/// the guest.
pub fn prepare(profile: &Profile) -> Result<(), String> {
    imp::prepare(profile).map_err(|e| format!("sandbox: {e}"))
}

/// Second half: call once everything the process needs is open and before
/// the guest (or its frames) is given any attention.
pub fn enter(profile: &Profile) -> Result<(), String> {
    imp::enter(profile).map_err(|e| format!("sandbox: {e}"))
}

/// Points the process's temporary directory at `work`, so that what it
/// creates later (the helper's configuration) lands where it may write.
/// Call while single-threaded.
pub fn private_tmp(work: &Path) {
    for name in ["TMPDIR", "TMP", "TEMP"] {
        // SAFETY: the caller is single-threaded, as documented, so no
        // other thread reads the environment during the change.
        unsafe { std::env::set_var(name, work) };
    }
}

/// Closes every descriptor this process inherited and was not meant to
/// have: all but standard input, output and error. Call first thing in a
/// freshly started child, while single-threaded.
#[cfg(unix)]
pub fn close_inherited() -> Result<(), String> {
    // Enumerate what is really open, including descriptors above a limit
    // lowered since. The listing is complete before anything is closed, so
    // the directory's own descriptor is gone by then.
    #[cfg(target_os = "linux")]
    let dir = {
        // One call, and no file system needed: a minimal host has neither
        // `/dev/fd` nor, in a jail, `/proc`.
        // SAFETY: closes descriptors nothing in this freshly started,
        // single-threaded process owns yet.
        if unsafe { libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, 0u32) } == 0 {
            return Ok(());
        }
        "/proc/self/fd"
    };
    #[cfg(not(target_os = "linux"))]
    let dir = "/dev/fd";
    let listed: Vec<i32> = std::fs::read_dir(dir)
        .map_err(|e| format!("{dir}: {e}"))?
        .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse().ok())
        .collect();
    for fd in listed {
        if fd > 2 {
            // SAFETY: nothing in this freshly started, single-threaded
            // process owns these descriptors yet. EBADF is the listing's
            // own descriptor.
            unsafe { libc::close(fd) };
        }
    }
    Ok(())
}

#[cfg(not(unix))]
pub fn close_inherited() -> Result<(), String> {
    // Handles are inherited only when a parent marks them so, and Spark's
    // own parents mark none beyond the standard three.
    Ok(())
}

/// Resolves `path` the way the host's policy engine will see it. A path
/// that does not exist yet is resolved through its parent.
#[cfg_attr(not(any(target_os = "macos", target_os = "linux")), allow(dead_code))]
fn resolved(path: &Path) -> Result<PathBuf, String> {
    if let Ok(full) = std::fs::canonicalize(path) {
        return Ok(full);
    }
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
    let name = path.file_name();
    match (parent, name) {
        (Some(parent), Some(name)) => std::fs::canonicalize(parent)
            .map(|p| p.join(name))
            .map_err(|e| format!("{}: {e}", path.display())),
        _ => Err(format!("{}: not an absolute path", path.display())),
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
mod imp {
    use super::Profile;
    pub const MECHANISM: &str = "none";
    pub fn prepare(_: &Profile) -> Result<(), String> {
        Err("this host has no confinement".into())
    }
    pub fn enter(_: &Profile) -> Result<(), String> {
        Err("this host has no confinement".into())
    }
}
