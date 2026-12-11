// SPDX-License-Identifier: Apache-2.0
//! Spark's own user-mode network, run as a helper process.
//!
//! The helper is this same executable started as `spark usernet --config
//! <file>`. It has no access to guest memory: all it shares with the monitor
//! is a pair of pipes carrying framed Ethernet (its standard input and
//! output), so a flaw in its protocol stack stays outside the VM's process.
//! If it dies the guest loses its network, not its life.
//!
//! It must have started, though: before the guest runs, the monitor waits
//! for the helper's start report (`spark_usernet::frame`), and a network
//! that could not open what it was asked to, such as a published port
//! another process holds, fails the VM's start with the helper's reason.

use super::Stop;
use super::stream::Link;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

/// How long the helper may take to report that it started. It only reads
/// its configuration and opens its listeners; a helper that says nothing
/// for this long is stuck, and a VM waiting on it would be too.
const START_TIMEOUT: Duration = Duration::from_secs(30);

/// Removes the configuration file when the backend ends.
struct TempFile(PathBuf);

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Writes `config` to a new file only this user can read.
fn write_config(config: &str) -> io::Result<TempFile> {
    static SERIAL: AtomicU64 = AtomicU64::new(0);
    let name = format!(
        "spark-usernet-{}-{}.json",
        std::process::id(),
        SERIAL.fetch_add(1, Ordering::Relaxed)
    );
    let path = std::env::temp_dir().join(name);
    let mut options = std::fs::OpenOptions::new();
    // `create_new` refuses a name someone else planted.
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&path)?;
    let guard = TempFile(path);
    file.write_all(config.as_bytes())?;
    Ok(guard)
}

/// The helper's process: one this process started, or, where a broker
/// started it (a confined VMM on Windows), a handle that can end it and
/// wait for it.
enum Process {
    Child(Child),
    #[cfg(windows)]
    Adopted(std::os::windows::io::OwnedHandle),
}

impl Process {
    fn kill(&mut self) {
        match self {
            Self::Child(child) => {
                let _ = child.kill();
            }
            #[cfg(windows)]
            Self::Adopted(handle) => {
                use std::os::windows::io::AsRawHandle;
                // SAFETY: a process handle this value owns.
                unsafe {
                    windows_sys::Win32::System::Threading::TerminateProcess(
                        handle.as_raw_handle(),
                        1,
                    )
                };
            }
        }
    }

    fn wait(&mut self) {
        match self {
            Self::Child(child) => {
                let _ = child.wait();
            }
            #[cfg(windows)]
            Self::Adopted(handle) => {
                use std::os::windows::io::AsRawHandle;
                // SAFETY: a process handle this value owns.
                unsafe {
                    windows_sys::Win32::System::Threading::WaitForSingleObject(
                        handle.as_raw_handle(),
                        windows_sys::Win32::System::Threading::INFINITE,
                    )
                };
            }
        }
    }
}

/// A helper process that has been started and is not served yet.
pub struct Helper {
    process: Process,
    to_helper: Box<dyn Write + Send>,
    from_helper: Box<dyn io::Read + Send>,
    file: Option<TempFile>,
}

/// The helper a broker started for this process, whose pipes and process
/// handle it inherited (their values are in the environment). `None`
/// when this process has to start its own.
#[cfg(windows)]
fn adopt() -> Option<Helper> {
    use std::os::windows::io::{FromRawHandle, OwnedHandle, RawHandle};
    let value = std::env::var(crate::sandbox::HELPER_HANDLES).ok()?;
    let mut handles = value.split(',').map(|v| v.parse::<usize>().ok());
    let mut next = || handles.next().flatten().map(|v| v as RawHandle);
    let (to, from, process) = (next()?, next()?, next()?);
    // SAFETY: the broker made these three handles for this process and
    // names them once; nothing else here uses them.
    unsafe {
        Some(Helper {
            process: Process::Adopted(OwnedHandle::from_raw_handle(process)),
            to_helper: Box::new(std::fs::File::from_raw_handle(to)),
            from_helper: Box::new(std::fs::File::from_raw_handle(from)),
            file: None,
        })
    }
}

/// Starts the helper `program`; no thread yet. With `run_as`, a monitor
/// started as root gives the helper that user and group (and no other
/// group) instead of its own.
fn launch_program(program: &Path, config: &str, run_as: Option<(u32, u32)>) -> io::Result<Helper> {
    let file = write_config(config)?;
    let mut command = Command::new(program);
    #[cfg(unix)]
    if let Some((uid, gid)) = run_as {
        use std::os::unix::process::CommandExt;
        std::os::unix::fs::chown(&file.0, Some(uid), Some(gid))?;
        command.uid(uid).gid(gid);
    }
    #[cfg(not(unix))]
    let _ = run_as;
    let mut child = command
        .arg("usernet")
        .arg("--config")
        .arg(&file.0)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()?;
    let to_helper = Box::new(child.stdin.take().expect("piped stdin"));
    let from_helper = Box::new(child.stdout.take().expect("piped stdout"));
    Ok(Helper {
        process: Process::Child(child),
        to_helper,
        from_helper,
        file: Some(file),
    })
}

/// Starts the relay to the switch at `socket` (`relay.rs`), or adopts the
/// one a broker started.
#[cfg(windows)]
pub fn launch_relay(socket: &Path) -> io::Result<Helper> {
    if let Some(helper) = adopt() {
        return Ok(helper);
    }
    let mut child = Command::new(std::env::current_exe()?)
        .arg("netrelay")
        .arg("--socket")
        .arg(socket)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()?;
    let to_helper = Box::new(child.stdin.take().expect("piped stdin"));
    let from_helper = Box::new(child.stdout.take().expect("piped stdout"));
    Ok(Helper {
        process: Process::Child(child),
        to_helper,
        from_helper,
        file: None,
    })
}

/// Waits up to `timeout` for the start report of `helper`. A helper that
/// failed, died or said nothing is ended and waited for, so that none of
/// its listeners outlives the error returned.
fn started(helper: Helper, timeout: Duration) -> Result<Helper, String> {
    let Helper {
        mut process,
        to_helper,
        mut from_helper,
        file,
    } = helper;
    // A pipe cannot be read with a time limit everywhere: a thread reads
    // the report, and ending the helper is what ends a read that waits.
    let (sender, receiver) = std::sync::mpsc::channel();
    let reader = std::thread::Builder::new()
        .name("net-user-start".into())
        .spawn(move || {
            let report = spark_usernet::frame::read_start(&mut from_helper);
            let _ = sender.send((report, from_helper));
        });
    let failure = match reader.map(|_| receiver.recv_timeout(timeout)) {
        Ok(Ok((Ok(Ok(())), from_helper))) => {
            return Ok(Helper {
                process,
                to_helper,
                from_helper,
                file,
            });
        }
        Ok(Ok((Ok(Err(reason)), _))) => reason,
        Ok(Ok((Err(e), _))) if e.kind() == io::ErrorKind::UnexpectedEof => {
            "it ended before it started (its log says why)".to_string()
        }
        Ok(Ok((Err(e), _))) => format!("its start report: {e}"),
        Ok(Err(_)) => format!("it did not start within {} s", timeout.as_secs_f32()),
        Err(e) => format!("start report thread: {e}"),
    };
    process.kill();
    process.wait();
    Err(format!("the user-mode network did not start: {failure}"))
}

/// Starts the user-mode network's process with the JSON configuration
/// `config`, and returns once it has started.
pub fn launch(config: &str, run_as: Option<(u32, u32)>) -> Result<Helper, String> {
    #[cfg(windows)]
    if let Some(helper) = adopt() {
        return started(helper, START_TIMEOUT);
    }
    let program = std::env::current_exe().map_err(|e| format!("this executable: {e}"))?;
    let helper = launch_program(&program, config, run_as).map_err(|e| e.to_string())?;
    started(helper, START_TIMEOUT)
}

/// Starts the thread that serves the pipes of `helper`.
pub fn serve(helper: Helper, link: Arc<Link>, stop: Arc<Stop>) -> io::Result<JoinHandle<()>> {
    let Helper {
        process,
        to_helper,
        from_helper,
        file,
    } = helper;
    let child: Arc<Mutex<Process>> = Arc::new(Mutex::new(process));
    std::thread::Builder::new()
        .name("net-user".into())
        .spawn(move || {
            let _file = file;
            // Killing the helper closes its end of both pipes, which is
            // what makes a blocked read or write here return.
            let hangup = {
                let child = child.clone();
                move || {
                    child.lock().unwrap().kill();
                }
            };
            if stop.set_hangup(Some(Box::new(hangup.clone()))) {
                let error = link.serve(from_helper, to_helper, &hangup);
                stop.set_hangup(None);
                if !stop.stopped() {
                    eprintln!("spark: network: the user-mode network ended: {error}");
                }
            }
            hangup();
            child.lock().unwrap().wait();
        })
}

/// Starts the user-mode network with the JSON configuration `config`.
pub fn spawn(config: &str, link: Arc<Link>, stop: Arc<Stop>) -> Result<JoinHandle<()>, String> {
    serve(launch(config, None)?, link, stop).map_err(|e| e.to_string())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn spawn_program(
        program: &Path,
        config: &str,
        link: Arc<Link>,
        stop: Arc<Stop>,
    ) -> Result<JoinHandle<()>, String> {
        let helper = launch_program(program, config, None).map_err(|e| e.to_string())?;
        serve(started(helper, START_TIMEOUT)?, link, stop).map_err(|e| e.to_string())
    }
    use spark_core::virtio::net::{Net, NetBackend};
    use std::os::unix::fs::PermissionsExt;

    /// A stand-in helper: checks its arguments, then does what its
    /// configuration says: `marker` reports a start and echoes its input,
    /// `die` reports a start and exits, `refuse` reports a failure and
    /// `hang` says nothing. Anything else exits at once.
    fn fake_helper(dir: &Path) -> PathBuf {
        let path = dir.join("helper.sh");
        std::fs::write(
            &path,
            r#"#!/bin/sh
[ "$1" = usernet ] && [ "$2" = --config ] || exit 9
case "$(cat "$3")" in
*marker*) printf '\000\000\000\000'; exec cat ;;
*die*) printf '\000\000\000\000'; exit 0 ;;
*refuse*) printf '\377\377\377\377\000\000\000\017port 80: in use'; exit 2 ;;
*hang*) exec sleep 60 ;;
esac
exit 9
"#,
        )
        .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        path
    }

    #[test]
    fn the_helper_gets_its_config_carries_frames_and_is_killed() {
        let dir = std::env::temp_dir().join(format!("spark-user-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let helper = fake_helper(&dir);

        let net = Arc::new(Net::new([2, 0, 0, 0, 0, 1], 1500, 0, 0));
        let link = Link::new(net.clone());
        let stop = Arc::new(Stop::default());
        let thread =
            spawn_program(&helper, "{\"marker\":true}", link.clone(), stop.clone()).unwrap();
        for _ in 0..5000 {
            if link.connected() {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        // What the guest sends comes back through the echo, framed both
        // ways, and reaches the device (which has no driver: a counted drop).
        assert!(link.send(&[0x77; 60]));
        let dropped = || net.stats().rx_dropped_packets.load(Ordering::SeqCst);
        for _ in 0..5000 {
            if dropped() == 1 {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(dropped(), 1);
        assert_eq!(net.stats().rx_dropped_bytes.load(Ordering::SeqCst), 60);
        stop.stop();
        thread.join().unwrap();
        assert!(!link.connected());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_configuration_file_is_private_and_temporary() {
        let file = write_config("{\"secret\":1}").unwrap();
        let path = file.0.clone();
        let meta = std::fs::metadata(&path).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{\"secret\":1}");
        drop(file);
        assert!(!path.exists());
    }

    #[test]
    fn a_helper_that_dies_leaves_the_link_down() {
        let dir = std::env::temp_dir().join(format!("spark-user-dead-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let helper = fake_helper(&dir);
        let net = Arc::new(Net::new([2, 0, 0, 0, 0, 1], 1500, 0, 0));
        let link = Link::new(net);
        let stop = Arc::new(Stop::default());
        // It started, then exited.
        let thread = spawn_program(&helper, "{\"die\":1}", link.clone(), stop).unwrap();
        thread.join().unwrap();
        assert!(!link.connected());
        assert!(link.send(&[0; 60]), "discarded, the VM goes on");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_helper_that_does_not_start_fails_the_launch() {
        let dir = std::env::temp_dir().join(format!("spark-user-start-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let helper = fake_helper(&dir);
        let launch = |config: &str, timeout| {
            started(launch_program(&helper, config, None).unwrap(), timeout).map(|_| ())
        };
        // Its reason is the launch's error.
        let error = launch("{\"refuse\":1}", START_TIMEOUT).unwrap_err();
        assert_eq!(
            error,
            "the user-mode network did not start: port 80: in use"
        );
        // Exiting without a report is a failure too.
        let error = launch("{}", START_TIMEOUT).unwrap_err();
        assert!(error.contains("ended before it started"), "{error}");
        // So is saying nothing; the helper is ended, not waited for.
        let begun = std::time::Instant::now();
        let error = launch("{\"hang\":1}", Duration::from_millis(300)).unwrap_err();
        assert!(error.contains("did not start within 0.3 s"), "{error}");
        assert!(begun.elapsed() < Duration::from_secs(30));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
