// SPDX-License-Identifier: Apache-2.0
//! Confinement cannot be undone, so each case runs in a process of its
//! own: the test binary starts itself again through the broker, as a
//! confined VM is started, with `PROBE` set, and that copy finishes
//! confining itself and reports what it could still do.

use super::*;
use std::io::Read;
use std::net::{TcpListener, TcpStream};
use std::process::Command;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_QUERY, TokenPrivileges};
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_EXECUTE_READWRITE, VirtualAlloc, VirtualFree,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_VM_WRITE,
};

const PROBE: &str = "SPARK_SANDBOX_PROBE";

struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("spark-sbx-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for sub in ["work", "outside", "share"] {
            std::fs::create_dir_all(dir.join(sub)).unwrap();
        }
        std::fs::write(dir.join("outside/secret"), b"secret").unwrap();
        std::fs::write(dir.join("outside/disk"), b"disk").unwrap();
        std::fs::write(dir.join("share/hello"), b"hello").unwrap();
        Self(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Runs this test binary's `probe` in a process born confined and
/// returns its report as `name=verdict` lines.
fn run_probe(role: &str, dir: &Path, port: u16) -> std::collections::BTreeMap<String, String> {
    use super::windows::broker::{self, Grant, Grants, Identity, Job, VmSid};
    use std::os::windows::io::AsRawHandle;
    let grants: Vec<Grant> = if role == "vmm" {
        vec![
            Grant {
                path: dir.join("work"),
                write: true,
            },
            Grant {
                path: dir.join("share"),
                write: true,
            },
            Grant {
                path: dir.join("outside/disk"),
                write: false,
            },
        ]
    } else {
        Vec::new()
    };
    let grants = Grants::apply(VmSid::new().unwrap(), &grants).unwrap();
    let job = Job::new().unwrap();
    let (mut output, stdout) = std::io::pipe().unwrap();
    let (mut errors, stderr) = std::io::pipe().unwrap();
    // What the broker tells the helper of the host, here made up so the
    // probe can tell it from anything it might have read itself.
    let (host_info, mut host_news) = std::io::pipe().unwrap();
    {
        use std::io::Write;
        writeln!(
            host_news,
            "198.51.100.53;127.0.0.0/255.0.0.0,198.51.100.0/255.255.255.0"
        )
        .unwrap();
    }
    let request = format!("{role}\n{}\n{port}\n{}", dir.display(), std::process::id());
    let process = broker::spawn(
        if role == "vmm" {
            Identity::Vmm
        } else {
            Identity::Network
        },
        grants.sid(),
        &job,
        &std::env::current_exe().unwrap(),
        &[],
        [
            std::ptr::null_mut(),
            stdout.as_raw_handle(),
            stderr.as_raw_handle(),
        ],
        &[host_info.as_raw_handle()],
        &[
            (PROBE, Some(request)),
            ("SPARK_CONFINED", Some("1".into())),
            (
                super::HOST_INFO,
                (role != "vmm").then(|| (host_info.as_raw_handle() as usize).to_string()),
            ),
        ],
    )
    .unwrap();
    drop((stdout, stderr, host_info));
    let (mut text, mut complaints) = (String::new(), String::new());
    let reading = std::thread::spawn(move || {
        let _ = errors.read_to_string(&mut complaints);
        complaints
    });
    let _ = output.read_to_string(&mut text);
    let complaints = reading.join().unwrap();
    process.wait();
    assert!(
        text.contains("probe=done"),
        "the probe did not finish: {text}\n{complaints}"
    );
    let report: std::collections::BTreeMap<String, String> = text
        .lines()
        .filter_map(|line| line.strip_prefix("probe:"))
        .filter_map(|line| line.split_once('='))
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    eprintln!("{role} probe: {report:?} {complaints}");
    report
}

fn verdict<T, E>(result: Result<T, E>) -> &'static str {
    if result.is_ok() { "ok" } else { "denied" }
}

/// How many privileges the process token still holds.
fn privileges() -> Option<u32> {
    let mut token: HANDLE = std::ptr::null_mut();
    let mut buffer = [0u32; 1024];
    let mut used = 0u32;
    // SAFETY: valid out-pointers; the buffer is writable for the size
    // given and its first field is the count.
    unsafe {
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return None;
        }
        let got = GetTokenInformation(
            token,
            TokenPrivileges,
            buffer.as_mut_ptr().cast(),
            size_of_val(&buffer) as u32,
            &mut used,
        );
        CloseHandle(token);
        (got != 0).then_some(buffer[0])
    }
}

/// The confined process must do its work on its first thread, the only
/// one that starts with the token a VMM opens its files with, and the
/// test harness runs every test on a thread of its own. So the probe is
/// not a test: the C runtime calls this before `main`, on the first
/// thread, and a process started as a probe never reaches the harness.
#[used]
#[unsafe(link_section = ".CRT$XCU")]
static PROBE_AT_START: unsafe extern "C" fn() = {
    unsafe extern "C" fn start() {
        if std::env::var_os(PROBE).is_some() {
            probe();
            std::process::exit(0);
        }
    }
    start
};

/// The body of the confined process.
fn probe() {
    let Ok(request) = std::env::var(PROBE) else {
        return;
    };
    let mut lines = request.lines();
    let role = lines.next().unwrap().to_string();
    let dir = PathBuf::from(lines.next().unwrap());
    let port = lines.next().unwrap().parse::<u16>().unwrap();
    let parent = lines.next().unwrap().parse::<u32>().unwrap();
    let report = |name: &str, result: &str| println!("probe:{name}={result}");

    // Opened with the token the process starts with, as a VMM opens its
    // disks, its work files and its shares before the guest runs.
    let mut disk = std::fs::File::open(dir.join("outside/disk")).unwrap();
    let vmm = role == "vmm";
    let mut work_file = vmm.then(|| std::fs::File::create(dir.join("work/held")).unwrap());
    let share = vmm.then(|| crate::machine::fs::ShareFs::open(&dir.join("share"), false).unwrap());
    let profile = if vmm {
        // The fields no test here is about are whatever the other
        // profile has: none of them means anything on Windows.
        Profile {
            role: Role::Vmm,
            // A writable share, as a VM that has one: the integrity
            // level then stays, or the share could not be written.
            read_write: vec![dir.join("work"), dir.join("share")],
            opened_early: vec![(dir.join("outside/disk"), false)],
            ..Profile::network(&[])
        }
    } else {
        Profile::network(&[])
    };
    // As the broker does for the helper: what the host's networks are
    // comes down a pipe, because the token may not ask.
    if let Some(handle) = std::env::var(super::HOST_INFO)
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
    {
        use std::os::windows::io::FromRawHandle;
        // SAFETY: the pipe the test made for this process.
        let source = unsafe { std::fs::File::from_raw_handle(handle as _) };
        spark_usernet::hostnet::follow(source).unwrap();
    }
    prepare(&profile).unwrap();
    enter(&profile).unwrap();
    let mut held = String::new();
    report("held-handle", verdict(disk.read_to_string(&mut held)));
    report(
        "write-outside",
        verdict(std::fs::write(dir.join("outside/new"), b"x")),
    );
    report(
        "overwrite-outside",
        verdict(std::fs::write(dir.join("outside/secret"), b"x")),
    );
    report(
        "remove-outside",
        verdict(std::fs::remove_file(dir.join("outside/secret"))),
    );
    report(
        "write-work-by-path",
        verdict(std::fs::write(dir.join("work/new"), b"x")),
    );
    if let Some(file) = work_file.as_mut() {
        use std::io::Write;
        report(
            "write-work-held",
            verdict(file.write_all(b"x").and_then(|()| file.flush())),
        );
    }
    if let Some(share) = &share {
        use spark_core::p9::{HostFs, OpenMode};
        let read = OpenMode {
            read: true,
            ..OpenMode::default()
        };
        let mut buffer = [0u8; 8];
        let opened = share.open(&["hello".to_string()], read);
        report(
            "share-read",
            verdict(opened.and_then(|file| file.read_at(&mut buffer, 0))),
        );
        report("share-list", verdict(share.read_dir(&[])));
        let write = OpenMode {
            write: true,
            ..OpenMode::default()
        };
        report(
            "share-create",
            verdict(
                share
                    .create(&[], "made", write, 0o644, true)
                    .and_then(|file| file.write_at(b"x", 0)),
            ),
        );
    }
    report(
        "read-granted-by-path",
        verdict(std::fs::read(dir.join("outside/disk"))),
    );
    report(
        "spawn",
        verdict(Command::new("cmd.exe").args(["/c", "exit 0"]).status()),
    );
    report("threads", verdict(std::thread::spawn(|| 1).join()));
    // SAFETY: asks for one page; a refusal is a null pointer, and a page
    // that was granted is released at once.
    let executable = unsafe {
        let page = VirtualAlloc(
            std::ptr::null(),
            4096,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_EXECUTE_READWRITE,
        );
        if !page.is_null() {
            VirtualFree(page, 0, MEM_RELEASE);
        }
        !page.is_null()
    };
    report("dynamic-code", if executable { "ok" } else { "denied" });
    // SAFETY: opening a process by id has no preconditions.
    let other = unsafe { OpenProcess(PROCESS_VM_WRITE, 0, parent) };
    report(
        "write-other-process",
        if other.is_null() { "denied" } else { "ok" },
    );
    report(
        "privileges",
        &privileges().map_or("unknown".into(), |n| n.to_string()),
    );
    report(
        "read-outside",
        verdict(std::fs::read(dir.join("outside/secret"))),
    );
    // Where even starting the socket library fails, `std` panics.
    let socket = |what: fn(u16) -> bool| match std::panic::catch_unwind(move || what(port)) {
        Ok(true) => "ok",
        _ => "denied",
    };
    report(
        "tcp-connect",
        socket(|port| TcpStream::connect(("127.0.0.1", port)).is_ok()),
    );
    report(
        "tcp-listen",
        socket(|_| TcpListener::bind("127.0.0.1:0").is_ok()),
    );
    if !vmm {
        // What the helper needs to know of the host while it runs.
        let mut local = spark_usernet::hostnet::LocalNetworks::default();
        let listed = local.contains(std::net::Ipv4Addr::new(127, 0, 0, 1))
            && local.contains(std::net::Ipv4Addr::new(198, 51, 100, 9))
            && !local.contains(std::net::Ipv4Addr::new(203, 0, 113, 77));
        report("interfaces", if listed { "ok" } else { "denied" });
        let resolver = spark_usernet::hostnet::system_resolver();
        report(
            "resolver",
            if resolver == Some(std::net::Ipv4Addr::new(198, 51, 100, 53)) {
                "ok"
            } else {
                "none"
            },
        );
    }
    println!("probe=done");
}

#[test]
fn the_vmm_keeps_what_it_holds_and_can_reach_nothing_else() {
    let scratch = Scratch::new("vmm");
    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let got = run_probe("vmm", &scratch.0, tcp.local_addr().unwrap().port());
    let expect = [
        ("held-handle", "ok"),
        ("write-work-held", "ok"),
        ("share-read", "ok"),
        ("share-list", "ok"),
        ("share-create", "ok"),
        // No path at all, not even a granted one: what it needs it holds.
        ("write-work-by-path", "denied"),
        ("read-granted-by-path", "denied"),
        ("read-outside", "denied"),
        ("write-outside", "denied"),
        ("overwrite-outside", "denied"),
        ("remove-outside", "denied"),
        ("tcp-connect", "denied"),
        ("tcp-listen", "denied"),
        ("spawn", "denied"),
        ("threads", "ok"),
        ("dynamic-code", "denied"),
        ("write-other-process", "denied"),
        ("privileges", "unknown"),
    ];
    for (name, verdict) in expect {
        assert_eq!(
            got.get(name).map(String::as_str),
            Some(verdict),
            "{name}: {got:?}"
        );
    }
    assert!(!scratch.0.join("outside/new").exists());
    assert_eq!(
        std::fs::read(scratch.0.join("outside/secret")).unwrap(),
        b"secret"
    );
}

#[test]
fn the_network_helper_keeps_the_network_and_can_reach_no_file() {
    let scratch = Scratch::new("net");
    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let got = run_probe("network", &scratch.0, tcp.local_addr().unwrap().port());
    let expect = [
        ("held-handle", "ok"),
        ("read-outside", "denied"),
        ("read-granted-by-path", "denied"),
        ("write-outside", "denied"),
        ("overwrite-outside", "denied"),
        ("remove-outside", "denied"),
        ("write-work-by-path", "denied"),
        ("tcp-connect", "ok"),
        ("tcp-listen", "ok"),
        // Told by the broker, not asked of the host.
        ("interfaces", "ok"),
        ("resolver", "ok"),
        ("spawn", "denied"),
        ("threads", "ok"),
        ("dynamic-code", "denied"),
        ("write-other-process", "denied"),
        // Its own token is out of its reach too.
        ("privileges", "unknown"),
    ];
    for (name, verdict) in expect {
        assert_eq!(
            got.get(name).map(String::as_str),
            Some(verdict),
            "{name}: {got:?}"
        );
    }
    assert!(!scratch.0.join("outside/new").exists());
}

/// A VMM that was not started by the broker is not confined, and says so
/// instead of running.
#[test]
fn a_vmm_without_a_broker_refuses_to_run() {
    if std::env::var_os(PROBE).is_some() || is_confined_child() {
        return;
    }
    let profile = Profile {
        role: Role::Vmm,
        ..Profile::network(&[])
    };
    assert!(enter(&profile).is_err());
}
