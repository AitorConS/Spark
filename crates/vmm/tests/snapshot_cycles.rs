// SPDX-License-Identifier: Apache-2.0
//! Snapshots of a VM of the Jerboa kernel with everything a daemon gives
//! one: the `v1` profile and its control channel, a user-mode network with
//! a forward, a root image and a data volume.
//!
//! The guest is `ticker serve` (tests/nested-kvm/ticker): it keeps a
//! journal on the volume, answers through the forward, counts SIGUSR1 and
//! SIGUSR2, and ends with status 7 on SIGTERM. Each cycle pauses the VM, captures it,
//! stops the VMM by force and its supervisor, starts a new supervisor,
//! loads the snapshot and resumes it, then checks that
//!
//! - the guest still serves, and never booted again (one kernel banner);
//! - its journal holds every record, once (checked in the guest, after an
//!   `fsync`, and on the host in the snapshot's copy of the volume);
//! - the control channel still carries signals: a SIGUSR1 sent through the
//!   API just before the pause, and a SIGUSR2 after the restore, each reach
//!   the program exactly once. (Two of one kind may arrive together, and
//!   two pending signals of one kind are one, so each has its own.)
//!
//! Then the volume is restored in place, as a daemon restores a named
//! volume (`drive_overrides` in `PUT /snapshot/load`): a last snapshot is
//! loaded with the volume's own file as its data drive. A load that names
//! a drive the snapshot does not have is refused (400); one whose file
//! changed since the snapshot fails, and says which drive; one whose file
//! holds what the snapshot holds runs on it, and what the guest writes
//! after the restore is in that file once the VM has ended.
//!
//! At the end a `Shutdown` through the API must reach the program as
//! SIGTERM, and the VM end with its status, 7.
//!
//! It needs a hypervisor and fixtures, so it runs only when told where they
//! are, and passes without doing anything otherwise:
//!
//! - `SPARK_CYCLES_KERNEL`: the Jerboa kernel (`jkernel`);
//! - `SPARK_CYCLES_PROGRAM`: `ticker`, built for the guest's architecture;
//! - `SPARK_CYCLES_BURROW`: the kernel's `burrow` tool, for this host;
//! - `SPARK_CYCLES` (default 5), `SPARK_CYCLES_PORT` (default 18091),
//!   `SPARK_CYCLES_RUN_AS` (`uid:gid`, for a supervisor started as root),
//!   `SPARK_CYCLES_DIR` (where to work; default a new temporary directory),
//!   `SPARK_BIN` (default the `spark` this test was built with; on macOS it
//!   must be signed with entitlements.plist first).
//!
//! The supervisors and Spark get `HOME` and the temporary directory in the
//! work directory. The last line it prints is `snapshot cycles: N passed`.
//! On Windows the API is the same, over an `AF_UNIX` socket.

use serde_json::{Value, json};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const MAC: &str = "52:54:00:12:34:56";
const GUEST_PORT: u16 = 7000;
const SIGUSR1: u8 = 10;
const SIGUSR2: u8 = 12;

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

fn run(cmd: &mut Command) -> String {
    let out = cmd.output().unwrap_or_else(|e| panic!("{cmd:?}: {e}"));
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(
        out.status.success(),
        "{cmd:?}: {}\n{text}{}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    text
}

/// Sends `request` over the Unix socket at `path` and reads the answer to
/// its end.
#[cfg(unix)]
fn exchange(path: &Path, request: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut s = std::os::unix::net::UnixStream::connect(path)?;
    s.set_read_timeout(Some(Duration::from_secs(30)))?;
    s.write_all(request)?;
    let mut out = Vec::new();
    s.read_to_end(&mut out)?;
    Ok(out)
}

/// The same with Winsock, which has `AF_UNIX` and the standard library does
/// not wrap.
#[cfg(windows)]
fn exchange(path: &Path, request: &[u8]) -> std::io::Result<Vec<u8>> {
    use std::io::Error;
    use windows_sys::Win32::Networking::WinSock::{
        AF_UNIX, INVALID_SOCKET, SOCK_STREAM, SOCKADDR, SOCKADDR_UN, WSADATA, WSAGetLastError,
        WSAStartup, closesocket, connect, recv, send, socket,
    };
    // SAFETY: reads this thread's last Winsock error.
    let last = || Error::from_raw_os_error(unsafe { WSAGetLastError() });
    // SAFETY: Winsock calls on a socket this function owns, with buffers
    // of the lengths given; the socket is closed on every path.
    unsafe {
        let mut data: WSADATA = std::mem::zeroed();
        if WSAStartup(0x0202, &mut data) != 0 {
            return Err(last());
        }
        let mut address: SOCKADDR_UN = std::mem::zeroed();
        address.sun_family = AF_UNIX;
        let text = path.to_str().expect("a Unicode socket path");
        assert!(text.len() < address.sun_path.len(), "socket path too long");
        for (to, from) in address.sun_path.iter_mut().zip(text.bytes()) {
            *to = from as _;
        }
        let fd = socket(i32::from(AF_UNIX), SOCK_STREAM, 0);
        if fd == INVALID_SOCKET {
            return Err(last());
        }
        let result = (|| {
            let size = size_of::<SOCKADDR_UN>() as i32;
            if connect(fd, (&raw const address).cast::<SOCKADDR>(), size) != 0 {
                return Err(last());
            }
            let mut sent = 0;
            while sent < request.len() {
                let n = send(
                    fd,
                    request[sent..].as_ptr(),
                    (request.len() - sent) as i32,
                    0,
                );
                if n <= 0 {
                    return Err(last());
                }
                sent += n as usize;
            }
            let mut out = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                match recv(fd, buf.as_mut_ptr(), buf.len() as i32, 0) {
                    0 => return Ok(out),
                    n if n < 0 => return Err(last()),
                    n => out.extend_from_slice(&buf[..n as usize]),
                }
            }
        })();
        closesocket(fd);
        result
    }
}

/// One request over the supervisor's socket: the status and the JSON body.
fn api(socket: &Path, method: &str, path: &str, body: &Value) -> (u16, Value) {
    let body = if body.is_null() {
        String::new()
    } else {
        body.to_string()
    };
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    // The socket's file is there a moment before the supervisor listens.
    let start = Instant::now();
    let out = loop {
        match exchange(socket, request.as_bytes()) {
            Ok(out) => break String::from_utf8_lossy(&out).into_owned(),
            Err(e) if start.elapsed() > Duration::from_secs(10) => panic!("{socket:?}: {e}"),
            Err(_) => std::thread::sleep(Duration::from_millis(20)),
        }
    };
    let status = out
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let body = out.split("\r\n\r\n").nth(1).unwrap_or("").trim();
    (status, serde_json::from_str(body).unwrap_or(Value::Null))
}

struct Supervisor {
    child: Child,
    socket: PathBuf,
}

impl Supervisor {
    fn start(t: &Test, config: Option<&Path>) -> Self {
        let socket = t.socket.clone();
        let _ = fs::remove_file(&socket);
        let log = |name: &str| {
            File::options()
                .create(true)
                .append(true)
                .open(t.work.join(name))
                .unwrap()
        };
        let mut cmd = Command::new(&t.spark);
        cmd.arg("--api-sock").arg(&socket);
        if let Some(config) = config {
            cmd.arg("--config-file").arg(config);
        }
        let child = cmd
            .env("HOME", t.work.join("home"))
            .env("TMPDIR", t.work.join("tmp"))
            .env("TMP", t.work.join("tmp"))
            .env("TEMP", t.work.join("tmp"))
            .stdin(Stdio::null())
            .stdout(log("console.log"))
            .stderr(log("supervisor.log"))
            .spawn()
            .unwrap_or_else(|e| panic!("{}: {e}", t.spark.display()));
        let s = Supervisor { child, socket };
        let start = Instant::now();
        while !s.socket.exists() {
            assert!(start.elapsed() < Duration::from_secs(10), "no API socket");
            std::thread::sleep(Duration::from_millis(20));
        }
        s
    }

    fn call(&self, method: &str, path: &str, body: Value) -> (u16, Value) {
        api(&self.socket, method, path, &body)
    }

    fn put(&self, path: &str, body: Value) {
        let (status, answer) = self.call("PUT", path, body);
        assert!(
            (200..300).contains(&status),
            "PUT {path}: {status} {answer}"
        );
    }

    fn action(&self, action: &str) {
        self.put("/actions", json!({ "action_type": action }));
    }

    /// A signal for the program, through the control channel.
    fn signal(&self, signal: u8) {
        self.put(
            "/actions",
            json!({"action_type": "SendSignal", "signal": signal}),
        );
    }

    fn state(&self) -> Value {
        self.call("GET", "/", Value::Null).1
    }

    /// Waits for `state`; panics with what the supervisor says otherwise.
    fn wait(&self, state: &str, within: Duration) -> Value {
        let start = Instant::now();
        loop {
            let now = self.state();
            if now["state"] == state {
                return now;
            }
            if start.elapsed() > within {
                let ops = self.call("GET", "/operations", Value::Null).1;
                panic!("waiting for {state}: {now}\noperations: {ops}");
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Ends the supervisor as a daemon does, with SIGTERM: a VM still
    /// running is stopped, and nothing is left behind.
    fn end(self) {}
}

impl Drop for Supervisor {
    fn drop(&mut self) {
        // SAFETY: a process this test started and has not reaped.
        #[cfg(unix)]
        unsafe {
            libc::kill(self.child.id() as i32, libc::SIGTERM)
        };
        // Windows has no signal to send it: the API has `Quit`.
        #[cfg(windows)]
        let _ = exchange(
            &self.socket,
            b"PUT /actions HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: 22\r\n\r\n{\"action_type\":\"Quit\"}",
        );
        let start = Instant::now();
        while let Ok(None) = self.child.try_wait() {
            if start.elapsed() > Duration::from_secs(20) {
                let _ = self.child.kill();
                let _ = self.child.wait();
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

struct Test {
    spark: PathBuf,
    /// Short: a Unix socket's path has a small limit.
    socket: PathBuf,
    burrow: PathBuf,
    work: PathBuf,
    port: u16,
    run_as: Option<(u32, u32)>,
}

impl Test {
    /// What the restoring supervisor must be told again: the network's
    /// attachment and the policy, which are the host's, not the snapshot's.
    fn host_settings(&self) -> (Value, Value) {
        let net = json!([{
            "iface_id": "eth0", "guest_mac": MAC, "backend": "slirp",
            "forwards": [{"protocol": "tcp", "host_addr": "127.0.0.1", "host_port": self.port,
                          "guest_addr": "10.0.2.15", "guest_port": GUEST_PORT}],
        }]);
        let mut security = json!({
            "version": 1,
            "listeners": [{"protocol": "tcp", "address": "127.0.0.1", "port": self.port}],
        });
        if let Some((uid, gid)) = self.run_as {
            security["run_as"] = json!({"uid": uid, "gid": gid});
        }
        (net, security)
    }

    /// Asks the guest to append record `n`; returns its answer.
    fn request(&self, n: u64, within: Duration) -> String {
        let start = Instant::now();
        let mut last = String::new();
        while start.elapsed() < within {
            let answer = TcpStream::connect(("127.0.0.1", self.port)).and_then(|mut s| {
                s.set_read_timeout(Some(Duration::from_secs(5)))?;
                writeln!(s, "{n}")?;
                let mut answer = String::new();
                s.read_to_string(&mut answer)?;
                Ok(answer)
            });
            match answer {
                Ok(a) if !a.is_empty() => return a.trim().to_string(),
                Ok(_) => last = "an empty answer".into(),
                Err(e) => last = e.to_string(),
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        panic!("request {n}: no answer within {within:?}: {last}");
    }

    fn console(&self) -> String {
        fs::read_to_string(self.work.join("console.log")).unwrap_or_default()
    }

    /// The journal in a snapshot's copy of the volume: the file system is
    /// whole and holds records 1 to `n`.
    fn check_volume(&self, image: &Path, n: u64) {
        run(Command::new(&self.burrow).arg("check").arg(image));
        let journal = run(Command::new(&self.burrow)
            .arg("cat")
            .arg(image)
            .arg("/journal"));
        let expected: String = (1..=n).map(|i| format!("record {i}\n")).collect();
        assert_eq!(journal, expected, "the journal in {}", image.display());
    }
}

/// The signals counted in the answer `ok N usr1=U usr2=V` to request `n`.
fn signal_counts(answer: &str, n: u64) -> Option<(u64, u64)> {
    let rest = answer.strip_prefix(&format!("ok {n} usr1="))?;
    let (usr1, usr2) = rest.split_once(" usr2=")?;
    Some((usr1.parse().ok()?, usr2.parse().ok()?))
}

#[test]
fn a_served_v1_guest_survives_snapshot_cycles() {
    let (Some(kernel), Some(program), Some(burrow)) = (
        env("SPARK_CYCLES_KERNEL"),
        env("SPARK_CYCLES_PROGRAM"),
        env("SPARK_CYCLES_BURROW"),
    ) else {
        eprintln!("snapshot cycles: skipped (SPARK_CYCLES_KERNEL, _PROGRAM and _BURROW are unset)");
        return;
    };
    let cycles: u64 = env("SPARK_CYCLES").map_or(5, |c| c.parse().unwrap());
    let work = match env("SPARK_CYCLES_DIR") {
        Some(dir) => PathBuf::from(dir),
        None => std::env::temp_dir().join(format!("spark-cycles-{}", std::process::id())),
    };
    let _ = fs::remove_dir_all(&work);
    for dir in ["home", "tmp", "tree/bin"] {
        fs::create_dir_all(work.join(dir)).unwrap();
    }
    let work = fs::canonicalize(&work).unwrap();
    let t = Test {
        spark: env("SPARK_BIN").map_or_else(|| env!("CARGO_BIN_EXE_spark").into(), PathBuf::from),
        burrow: burrow.into(),
        socket: if cfg!(windows) {
            std::env::temp_dir()
        } else {
            PathBuf::from("/tmp")
        }
        .join(format!("spark-cycles-{}.sock", std::process::id())),
        port: env("SPARK_CYCLES_PORT").map_or(18091, |p| p.parse().unwrap()),
        run_as: env("SPARK_CYCLES_RUN_AS").map(|v| {
            let (u, g) = v.split_once(':').expect("SPARK_CYCLES_RUN_AS is uid:gid");
            (u.parse().unwrap(), g.parse().unwrap())
        }),
        work: work.clone(),
    };
    // The image runs the service; the volume, labelled, holds the journal.
    fs::copy(&program, work.join("tree/bin/ticker")).unwrap();
    let port = GUEST_PORT.to_string();
    let (app, volume) = (work.join("app.img"), work.join("volume.img"));
    run(Command::new(&t.burrow)
        .arg("mkfs")
        .arg(&app)
        .arg("--from")
        .arg(work.join("tree"))
        .args(["--size", "8M", "--program", "/bin/ticker"])
        .args(["--arg", "serve", "--arg", &port, "--arg", "/data"]));
    run(Command::new(&t.burrow)
        .arg("mkfs")
        .arg(&volume)
        .args(["--size", "16M", "--label", "data"]));
    // The settings a daemon gives a `v1` guest, as it gives them.
    fs::write(work.join("network"), "10.0.2.15/24,10.0.2.2").unwrap();
    fs::write(work.join("mounts"), "data:/data\n").unwrap();
    fs::write(work.join("env"), "GREETING=cycles\n").unwrap();
    if let Some((uid, gid)) = t.run_as {
        for f in [&app, &volume] {
            #[cfg(unix)]
            std::os::unix::fs::chown(f, Some(uid), Some(gid)).unwrap();
            #[cfg(not(unix))]
            let _ = (f, uid, gid);
        }
    }
    let (net, security) = t.host_settings();
    let config = json!({
        "boot-source": {"kernel_image_path": kernel, "boot_protocol": "elf"},
        "machine-config": {"vcpu_count": 2, "mem_size_mib": 256},
        "profile": "v1",
        "drives": [
            {"drive_id": "root", "path_on_host": app, "is_root_device": true, "is_read_only": false},
            {"drive_id": "data", "path_on_host": volume, "is_root_device": false, "is_read_only": false},
        ],
        "firmware": {
            "opt/uni/network": work.join("network"),
            "opt/uni/mounts": work.join("mounts"),
            "opt/uni/env": work.join("env"),
        },
        "network-interfaces": net,
        "security": security,
        "limits": {"version": 1},
    });
    let config_path = work.join("config.json");
    fs::write(&config_path, config.to_string()).unwrap();

    let mut sup = Supervisor::start(&t, Some(&config_path));
    let caps = sup.call("GET", "/capabilities", Value::Null).1;
    eprintln!("snapshot cycles: capabilities {caps}");
    sup.wait("Running", Duration::from_secs(60));
    assert_eq!(t.request(1, Duration::from_secs(30)), "ok 1 usr1=0 usr2=0");
    let snapshots = caps["snapshots"] == true && caps["gic"] != "v2";
    if !snapshots {
        eprintln!("snapshot cycles: this host offers no snapshots; only the shutdown is checked");
    }
    let mut n = 1;
    for k in 1..=if snapshots { cycles } else { 0 } {
        let dir = work.join(format!("snap{}", k % 2));
        // A signal just before the pause: it may still be on its way, in
        // the device or in the guest, when the VM is captured.
        sup.signal(SIGUSR1);
        sup.action("Pause");
        sup.wait("Paused", Duration::from_secs(10));
        sup.put("/snapshot/create", json!({ "snapshot_path": dir }));
        sup.wait("Paused", Duration::from_secs(60));
        assert!(
            dir.join("manifest.json").exists(),
            "snapshot {k}: {}",
            sup.call("GET", "/operations", Value::Null).1
        );
        // The capture holds every record answered so far.
        t.check_volume(&dir.join("disk-1.bin"), n);
        sup.action("ForceStop");
        sup.wait("Exited", Duration::from_secs(10));
        sup.end();

        sup = Supervisor::start(&t, None);
        let (net, security) = t.host_settings();
        sup.put("/network-interfaces", net);
        sup.put("/security", security);
        sup.put("/snapshot/load", json!({ "snapshot_path": dir }));
        sup.wait("Paused", Duration::from_secs(60));
        sup.action("Resume");
        sup.wait("Running", Duration::from_secs(10));

        // The restored channel carries a new signal too. Each reaches the
        // program once: both counts end at one a cycle, and never pass it.
        sup.signal(SIGUSR2);
        let mut signals = (0, 0);
        for _ in 0..50 {
            n += 1;
            let answer = t.request(n, Duration::from_secs(30));
            signals = signal_counts(&answer, n)
                .unwrap_or_else(|| panic!("snapshot {k}: request {n}: {answer}"));
            let (usr1, usr2) = signals;
            assert!(
                (k - 1..=k).contains(&usr1) && (k - 1..=k).contains(&usr2),
                "snapshot {k}: the program had {usr1} SIGUSR1 and {usr2} SIGUSR2"
            );
            if signals == (k, k) {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        assert_eq!(
            signals,
            (k, k),
            "snapshot {k}: signals lost (SIGUSR1, SIGUSR2)"
        );
        let banners = t.console().matches("Jerboa kernel").count();
        assert_eq!(banners, 1, "snapshot {k}: the guest booted again");
        eprintln!("snapshot cycles: {k} restored: serving, {n} records, {k} signals of each kind");
    }

    let restored_in_place = snapshots;
    if restored_in_place {
        assert_eq!(
            caps["snapshot_drive_overrides"], true,
            "drive overrides are not announced: {caps}"
        );
        let dir = work.join("snapv");
        sup.action("Pause");
        sup.wait("Paused", Duration::from_secs(10));
        sup.put("/snapshot/create", json!({ "snapshot_path": dir }));
        sup.wait("Paused", Duration::from_secs(60));
        sup.action("ForceStop");
        sup.wait("Exited", Duration::from_secs(10));
        sup.end();
        // The volume's own file holds what the snapshot holds, as when the
        // VM ran on it. (Here it ran on the copies of the earlier loads.)
        fs::copy(dir.join("disk-1.bin"), &volume).unwrap();

        sup = Supervisor::start(&t, None);
        let (net, security) = t.host_settings();
        sup.put("/network-interfaces", net);
        sup.put("/security", security);
        let load = |drive: &str| {
            json!({
                "snapshot_path": dir,
                "drive_overrides": [{"drive_id": drive, "path_on_host": volume}],
            })
        };
        let (status, answer) = sup.call("PUT", "/snapshot/load", load("nope"));
        assert_eq!(status, 400, "a drive the snapshot does not have: {answer}");

        // Changed since the snapshot, its size intact: the load fails,
        // before the guest runs, and says which drive.
        let mut image = fs::read(&volume).unwrap();
        let last = image.len() - 1;
        image[last] ^= 0xff;
        fs::write(&volume, &image).unwrap();
        sup.put("/snapshot/load", load("data"));
        let failed = sup.wait("Failed", Duration::from_secs(60));
        let changed = "drive \"data\" changed since the snapshot";
        assert_eq!(
            failed["last_error"]["fault_message"], changed,
            "the load of a changed volume: {failed}"
        );
        let ops = sup.call("GET", "/operations", Value::Null).1;
        let op = ops
            .as_array()
            .and_then(|ops| ops.last())
            .cloned()
            .unwrap_or_default();
        assert!(
            op["action"] == "SnapshotLoad"
                && op["status"] == "failed"
                && op["result"]["fault_message"] == changed,
            "the failed load in the operations: {ops}"
        );
        image[last] ^= 0xff;
        fs::write(&volume, &image).unwrap();

        // Unchanged: the guest runs on the volume's file.
        sup.put("/snapshot/load", load("data"));
        sup.wait("Paused", Duration::from_secs(60));
        sup.action("Resume");
        sup.wait("Running", Duration::from_secs(10));
        for _ in 0..3 {
            n += 1;
            let answer = t.request(n, Duration::from_secs(30));
            assert!(
                answer.starts_with(&format!("ok {n} ")),
                "restored in place: request {n}: {answer}"
            );
        }
        eprintln!("snapshot cycles: the volume restored in place: {n} records");
    }

    // An orderly stop through the API: SIGTERM to the program, its status.
    sup.action("Shutdown");
    let end = sup.wait("Exited", Duration::from_secs(30));
    assert_eq!(end["exit_code"], 7, "the program's status: {end}");
    sup.end();
    if restored_in_place {
        // What the guest wrote after the restore is in the volume's file.
        t.check_volume(&volume, n);
    }
    let log = fs::read_to_string(work.join("supervisor.log")).unwrap_or_default();
    // A device the guest broke, or a channel it stopped reading.
    for bad in ["needs reset", "control channel"] {
        assert!(!log.contains(bad), "the supervisors said {bad:?}:\n{log}");
    }
    let console = t.console();
    assert!(
        console.contains("serve: SIGTERM after"),
        "the program never had SIGTERM:\n{console}"
    );
    let _ = fs::remove_dir_all(&work);
    println!(
        "snapshot cycles: {} passed",
        if snapshots { cycles } else { 0 }
    );
}
