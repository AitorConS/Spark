// SPDX-License-Identifier: Apache-2.0
//! Confinement cannot be undone, so each case runs in a process of its
//! own: the test binary starts itself again with `PROBE` set, and that
//! copy confines itself and reports what it could still do.

use super::*;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::net::{UnixListener, UnixStream};
use std::process::Command;

const PROBE: &str = "SPARK_SANDBOX_PROBE";
/// The identity a probe started as root runs as.
#[cfg(target_os = "linux")]
const NOBODY: u32 = 65534;

#[cfg(target_os = "linux")]
fn as_root() -> bool {
    // SAFETY: no arguments.
    unsafe { libc::geteuid() == 0 }
}

/// A listening Unix socket, held by this process or by another one.
#[cfg(target_os = "linux")]
enum Switch {
    #[allow(dead_code)]
    Own(UnixListener),
    Foreign(libc::pid_t),
}

#[cfg(target_os = "linux")]
impl Drop for Switch {
    fn drop(&mut self) {
        if let Switch::Foreign(pid) = *self {
            // SAFETY: ends and reaps the child started by `listen_as`.
            unsafe {
                libc::kill(pid, libc::SIGKILL);
                libc::waitpid(pid, std::ptr::null_mut(), 0);
            }
        }
    }
}

/// Listens on `path` from a child process running as `id`, which accepts
/// connections until it is killed. Only raw system calls after the fork:
/// the test harness has other threads.
#[cfg(target_os = "linux")]
fn listen_as(path: &Path, id: u32) -> libc::pid_t {
    use std::os::unix::ffi::OsStrExt;
    let bytes = path.as_os_str().as_bytes();
    // SAFETY: an all-zero address is valid; the path fits (asserted).
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    assert!(bytes.len() < addr.sun_path.len());
    addr.sun_family = libc::AF_UNIX as _;
    for (to, from) in addr.sun_path.iter_mut().zip(bytes) {
        *to = *from as _;
    }
    let (mut ready, mut done) = ([0i32; 2], [0u8; 1]);
    // SAFETY: a valid out-array.
    assert_eq!(unsafe { libc::pipe(ready.as_mut_ptr()) }, 0);
    // SAFETY: the child makes system calls only and ends with `_exit`.
    unsafe {
        let pid = libc::fork();
        assert!(pid >= 0);
        if pid == 0 {
            let fine = libc::setgroups(0, std::ptr::null()) == 0
                && libc::setresgid(id, id, id) == 0
                && libc::setresuid(id, id, id) == 0;
            let fd = libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0);
            let bound = fine
                && fd >= 0
                && libc::bind(
                    fd,
                    (&raw const addr).cast(),
                    size_of::<libc::sockaddr_un>() as _,
                ) == 0
                && libc::listen(fd, 8) == 0;
            libc::write(ready[1], [u8::from(bound)].as_ptr().cast(), 1);
            if !bound {
                libc::_exit(1);
            }
            loop {
                let conn = libc::accept(fd, std::ptr::null_mut(), std::ptr::null_mut());
                if conn < 0 {
                    libc::pause();
                }
            }
        }
        libc::close(ready[1]);
        libc::read(ready[0], done.as_mut_ptr().cast(), 1);
        libc::close(ready[0]);
        assert_eq!(done[0], 1, "the switch could not listen as {id}");
        pid
    }
}

#[cfg(target_os = "linux")]
fn chown_all(path: &Path, id: u32) {
    std::os::unix::fs::lchown(path, Some(id), Some(id)).unwrap();
    if path.is_dir() && !path.is_symlink() {
        for entry in std::fs::read_dir(path).unwrap() {
            chown_all(&entry.unwrap().path(), id);
        }
    }
}

struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("spark-sbx-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for sub in ["work", "shared-ro", "shared-rw", "outside", "socks"] {
            std::fs::create_dir_all(dir.join(sub)).unwrap();
        }
        std::fs::write(dir.join("shared-ro/file"), b"ro").unwrap();
        std::fs::write(dir.join("outside/secret"), b"secret").unwrap();
        std::fs::write(dir.join("outside/disk"), b"disk").unwrap();
        // Root's VMM must run as an identity of its own (`run_as`), which
        // then owns what the VM is given.
        #[cfg(target_os = "linux")]
        if as_root() {
            chown_all(&dir, NOBODY);
        }
        Self(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Runs this test binary's `probe` in a new process and returns its
/// report as `name=ok|denied` lines.
fn run_probe(role: &str, dir: &Path, port: u16) -> std::collections::BTreeMap<String, String> {
    let output = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "sandbox::tests::probe",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(
            PROBE,
            format!("{role}\n{}\n{port}\n{}", dir.display(), std::process::id()),
        )
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(
        text.contains("probe=done"),
        "the probe did not finish: {text}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    text.lines()
        .filter_map(|line| line.strip_prefix("probe:"))
        .filter_map(|line| line.split_once('='))
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

fn verdict<T, E>(result: Result<T, E>) -> &'static str {
    if result.is_ok() { "ok" } else { "denied" }
}

/// Not a test of its own: the body of the confined process.
#[test]
fn probe() {
    let Ok(request) = std::env::var(PROBE) else {
        return;
    };
    // The harness has printed the test's name without ending the line.
    println!();
    // The test harness runs this on a thread of its own, and the Linux
    // jail starts from a process with one thread: a fork has exactly that.
    #[cfg(target_os = "linux")]
    {
        let _ = std::io::stdout().flush();
        // SAFETY: the child runs the probe on the only thread it has and
        // leaves with `_exit`; the parent only waits for it.
        unsafe {
            let child = libc::fork();
            assert!(child >= 0);
            if child == 0 {
                probe_body(&request);
                let _ = std::io::stdout().flush();
                libc::_exit(0);
            }
            let mut status = 0;
            libc::waitpid(child, &mut status, 0);
            if libc::WIFSIGNALED(status) {
                println!("probe:killed-by={}", libc::WTERMSIG(status));
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    probe_body(&request);
    let _ = std::io::stdout().flush();
    println!("probe=done");
}

fn probe_body(request: &str) {
    let mut lines = request.lines();
    let (role, dir, port, outsider) = (
        lines.next().unwrap(),
        PathBuf::from(lines.next().unwrap()),
        lines.next().unwrap().parse::<u16>().unwrap(),
        lines.next().unwrap().parse::<i32>().unwrap(),
    );
    let report = |name: &str, result: &str| println!("probe:{name}={result}");

    // Held from before, as a disk is.
    let mut disk = std::fs::File::open(dir.join("outside/disk")).unwrap();
    let profile = if role != "network" {
        Profile {
            role: Role::Vmm,
            read_write: vec![dir.join("work"), dir.join("shared-rw")],
            read_only: vec![dir.join("shared-ro")],
            opened_early: vec![(dir.join("outside/disk"), false)],
            unix_sockets: vec![dir.join("socks/switch")],
            starts_helper: false,
            memory_limit: None,
            cpu_limit: None,
            #[cfg(target_os = "linux")]
            run_as: as_root().then_some((NOBODY, NOBODY)),
            #[cfg(not(target_os = "linux"))]
            run_as: None,
            debugger: None,
            remove_on_exit: Vec::new(),
        }
    } else {
        Profile::network(&[])
    };
    #[cfg(target_os = "linux")]
    if role == "vmm-root" {
        let mut profile = profile;
        profile.run_as = None;
        detach(&profile).unwrap();
        match prepare(&profile) {
            Err(e) if e.contains("identity of its own") => report("refused", "identity"),
            other => report("refused", &format!("{other:?}")),
        }
        return;
    }
    // Asked before the filter is in place: finding out takes a fork.
    let layers = mechanism();
    detach(&profile).unwrap();
    prepare(&profile).unwrap();
    enter(&profile).unwrap();
    report("mechanism", layers);
    // The Linux filters end a process for a call outside their list, so
    // each role is only asked for what its list lets through to the next
    // layer; what it does not let through has a test of its own.
    let vmm = role == "vmm" || cfg!(not(target_os = "linux"));
    #[cfg(target_os = "linux")]
    match role {
        // A call no list has: the process must not survive it.
        "vmm-kill" => {
            // SAFETY: a system call with a valid C string; it is refused.
            unsafe { libc::syscall(libc::SYS_chroot, c"/".as_ptr()) };
            report("survived", "ok");
            return;
        }
        // The same from a vCPU thread, for a call the process may make.
        "vcpu-kill" => {
            let path = dir.join("work/file");
            std::fs::write(&path, b"x").unwrap();
            let _ = std::thread::spawn(move || {
                enter_vcpu().unwrap();
                let _ = std::fs::read(path);
            })
            .join();
            report("survived", "ok");
            return;
        }
        _ => {}
    }

    let mut held = String::new();
    report("held-descriptor", verdict(disk.read_to_string(&mut held)));
    report(
        "read-outside",
        verdict(std::fs::read(dir.join("outside/secret"))),
    );
    report("read-system", verdict(std::fs::read("/etc/hosts")));
    report(
        "write-outside",
        verdict(std::fs::write(dir.join("outside/new"), b"x")),
    );
    report(
        "write-work",
        verdict(std::fs::write(dir.join("work/new"), b"x")),
    );
    if vmm {
        report(
            "remove-work",
            verdict(std::fs::remove_file(dir.join("work/new"))),
        );
    }
    report(
        "read-shared-ro",
        verdict(std::fs::read(dir.join("shared-ro/file"))),
    );
    report(
        "write-shared-ro",
        verdict(std::fs::write(dir.join("shared-ro/new"), b"x")),
    );
    report(
        "write-shared-rw",
        verdict(std::fs::write(dir.join("shared-rw/new"), b"x")),
    );
    report(
        "list-shared-rw",
        verdict(std::fs::read_dir(dir.join("shared-rw"))),
    );
    report(
        "tcp-connect",
        verdict(TcpStream::connect(("127.0.0.1", port))),
    );
    report("tcp-listen", verdict(TcpListener::bind("127.0.0.1:0")));
    report(
        "unix-allowed",
        verdict(connect_unix(&dir.join("socks/switch"), |p| {
            UnixStream::connect(p)
        })),
    );
    report(
        "unix-other",
        verdict(UnixStream::connect(dir.join("socks/other"))),
    );
    report("spawn", verdict(Command::new("/usr/bin/true").status()));
    report("threads", verdict(std::thread::spawn(|| 1).join()));
    // The helper's policy needs the host's interface list while it runs.
    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: a valid out-pointer; the list is freed when one is returned.
    let listed = unsafe { libc::getifaddrs(&mut list) } == 0 && !list.is_null();
    if listed {
        // SAFETY: `list` came from `getifaddrs`.
        unsafe { libc::freeifaddrs(list) };
    }
    report("interfaces", if listed { "ok" } else { "denied" });
    // Opening, not `stat`: every role's filter lets `open` through to the
    // other layers, and the network helper's has no `stat` to let through.
    report(
        "see-proc",
        verdict(std::fs::File::open("/proc/self/status")),
    );
    report("see-system", verdict(std::fs::File::open("/etc/hosts")));
    report(
        "see-outside",
        verdict(std::fs::File::open(dir.join("outside/secret"))),
    );
    if vmm {
        // SAFETY: signal 0 delivers nothing; it asks whether the process
        // can be signalled.
        let reached = unsafe { libc::kill(outsider, 0) } == 0;
        report("signal-outside", if reached { "ok" } else { "denied" });
    }
    if role == "vmm" {
        // What a thread that runs guest code keeps: no sockets, whatever
        // the process may still make. (A second filter answers EPERM.)
        let inner = std::thread::spawn(|| {
            enter_vcpu().unwrap();
            // SAFETY: a plain system call; a descriptor it returned would
            // be closed with the process.
            let made = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
            made < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
        })
        .join()
        .unwrap();
        report("vcpu-socket", if inner { "denied" } else { "ok" });
    }
}

/// Whether anything keeps the probe from the host's files: the jail (an
/// empty root) or Landlock. A host with neither (no user namespaces and a
/// kernel without Landlock, as Raspberry Pi OS ships) has only the
/// system-call filter and ordinary permissions, which Spark says.
fn confines_files(got: &std::collections::BTreeMap<String, String>) -> bool {
    got.get("mechanism")
        .is_none_or(|m| m.contains("jail") || m.contains("landlock"))
}

/// A probe of the file system, which only the jail or Landlock answers.
fn touches_files(name: &str) -> bool {
    ["read-", "write-", "list-", "remove-", "see-"]
        .iter()
        .any(|prefix| name.starts_with(prefix))
}

#[test]
fn the_vmm_keeps_its_directories_and_one_socket_and_nothing_else() {
    let scratch = Scratch::new("vmm");
    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    // Started as root, the VMM's switch must run as the VM's identity
    // (the relay checks the socket's owner and its peer).
    #[cfg(target_os = "linux")]
    let _switch = if as_root() {
        Switch::Foreign(listen_as(&scratch.0.join("socks/switch"), NOBODY))
    } else {
        Switch::Own(UnixListener::bind(scratch.0.join("socks/switch")).unwrap())
    };
    #[cfg(not(target_os = "linux"))]
    let _switch = UnixListener::bind(scratch.0.join("socks/switch")).unwrap();
    let _other = UnixListener::bind(scratch.0.join("socks/other")).unwrap();
    // A switch's socket is its user's alone, which the relay of a Linux
    // jail insists on.
    for name in ["socks/switch", "socks/other"] {
        std::fs::set_permissions(
            scratch.0.join(name),
            std::os::unix::fs::PermissionsExt::from_mode(0o600),
        )
        .unwrap();
        // ...and, started as root, the VM's identity's.
        #[cfg(target_os = "linux")]
        if as_root() {
            chown_all(&scratch.0.join(name), NOBODY);
        }
    }
    let got = run_probe("vmm", &scratch.0, tcp.local_addr().unwrap().port());
    let expect = [
        ("held-descriptor", "ok"),
        ("read-outside", "denied"),
        ("read-system", "denied"),
        ("write-outside", "denied"),
        ("write-work", "ok"),
        ("remove-work", "ok"),
        ("read-shared-ro", "ok"),
        ("write-shared-ro", "denied"),
        ("write-shared-rw", "ok"),
        ("list-shared-rw", "ok"),
        ("tcp-connect", "denied"),
        ("tcp-listen", "denied"),
        ("unix-allowed", "ok"),
        ("unix-other", "denied"),
        ("spawn", "denied"),
        ("threads", "ok"),
    ];
    for (name, verdict) in expect {
        if !confines_files(&got) && touches_files(name) {
            continue;
        }
        assert_eq!(
            got.get(name).map(String::as_str),
            Some(verdict),
            "{name}: {got:?}"
        );
    }
    assert!(!confines_files(&got) || !scratch.0.join("outside/new").exists());
    assert!(!confines_files(&got) || !scratch.0.join("shared-ro/new").exists());
    #[cfg(target_os = "linux")]
    {
        assert_eq!(got["vcpu-socket"], "denied", "{got:?}");
        assert_eq!(got.get("killed-by"), None, "{got:?}");
        // With the jail there is no host to look at; without it (a host
        // that forbids user namespaces) only contents are out of reach,
        // and one Unix socket cannot be told from another.
        if got["mechanism"].starts_with("jail") {
            for name in ["see-proc", "see-system", "signal-outside"] {
                assert_eq!(got[name], "denied", "{name}: {got:?}");
            }
        }
    }
}

/// A call outside the list ends the process, from any thread and from a
/// vCPU thread for what only other threads may do.
#[cfg(all(target_os = "linux", not(feature = "seccomp-audit")))]
#[test]
fn a_forbidden_system_call_kills_the_process() {
    for role in ["vmm-kill", "vcpu-kill"] {
        let scratch = Scratch::new(role);
        let got = run_probe(role, &scratch.0, 1);
        assert_eq!(got.get("survived"), None, "{role}: {got:?}");
        assert_eq!(
            got.get("killed-by").map(String::as_str),
            Some(libc::SIGSYS.to_string().as_str()),
            "{role}: {got:?}"
        );
    }
}

/// As Firecracker's jailer, a confined VMM is never root: started as root
/// without an identity of its own it refuses to run.
#[cfg(target_os = "linux")]
#[test]
fn root_without_an_identity_is_refused() {
    if !as_root() {
        return;
    }
    let scratch = Scratch::new("root");
    let got = run_probe("vmm-root", &scratch.0, 1);
    assert_eq!(
        got.get("refused").map(String::as_str),
        Some("identity"),
        "{got:?}"
    );
}

#[test]
fn the_network_helper_keeps_the_network_and_no_files() {
    let scratch = Scratch::new("net");
    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let _switch = UnixListener::bind(scratch.0.join("socks/switch")).unwrap();
    let got = run_probe("network", &scratch.0, tcp.local_addr().unwrap().port());
    let expect = [
        ("held-descriptor", "ok"),
        ("read-outside", "denied"),
        ("write-outside", "denied"),
        ("write-work", "denied"),
        ("read-shared-ro", "denied"),
        ("write-shared-rw", "denied"),
        ("list-shared-rw", "denied"),
        ("tcp-connect", "ok"),
        ("tcp-listen", "ok"),
        ("interfaces", "ok"),
        ("spawn", "denied"),
        ("threads", "ok"),
    ];
    for (name, verdict) in expect {
        if !confines_files(&got) && touches_files(name) {
            continue;
        }
        assert_eq!(
            got.get(name).map(String::as_str),
            Some(verdict),
            "{name}: {got:?}"
        );
    }
    assert!(!confines_files(&got) || !scratch.0.join("outside/new").exists());
    // Jailed apart from the VMM: the host's network, an empty root.
    #[cfg(target_os = "linux")]
    if got["mechanism"].starts_with("jail") {
        for name in ["see-proc", "see-outside"] {
            assert_eq!(got[name], "denied", "{name}: {got:?}");
        }
        assert_eq!(got.get("killed-by"), None, "{got:?}");
    }
}
