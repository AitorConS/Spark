// SPDX-License-Identifier: Apache-2.0
//! Running one VM from a configuration file: the headless role
//! (`--no-api`) and the supervisor's VMM child.
//!
//! Both build the machine in this process and report how it ended with the
//! exit statuses the daemon knows:
//!
//! | status | meaning |
//! |---|---|
//! | 0 | the guest powered off |
//! | 1 | the VM could not be set up, or the guest kernel panicked |
//! | 2 | the monitor could not continue the VM |
//! | 3 | the guest asked for a reset |
//! | 124 | `hvf.max_runtime_ms` elapsed |
//! | 128 + n | signal n ended the VM (143: SIGTERM, also a lost supervisor) |

use crate::EXIT_PANIC;
use crate::jsonconfig::{Config, Limits};
use crate::machine::{Control, Machine};
use std::time::{Duration, Instant};

pub const STATUS_SETUP: u8 = 1;
pub const STATUS_TIMEOUT: u8 = 124;
/// 128 + SIGTERM.
pub const STATUS_TERMINATED: u8 = 143;

/// Windows: the variable through which the supervisor names the pipe
/// handle its VMM child inherits for events.
#[cfg(windows)]
pub const EVENTS_HANDLE: &str = "SPARK_EVENTS_HANDLE";

/// How often the VM's owner looks at signals, deadlines and its channel.
const POLL: Duration = Duration::from_millis(20);

/// The exit status the daemon expects for one of the machine's own.
fn daemon_status(code: u8) -> u8 {
    if code == EXIT_PANIC {
        STATUS_SETUP
    } else {
        code
    }
}

/// Lowers this process's ceilings to the configured ones. Called before the
/// guest runs, in the process that will run it.
#[cfg(unix)]
fn apply_limits(limits: &Limits) -> Result<(), String> {
    let last = || std::io::Error::last_os_error().to_string();
    #[cfg(target_os = "macos")]
    {
        // A finite RLIMIT_CPU stalls Hypervisor.framework. An inherited
        // limit is somebody's decision: refuse it rather than lift it.
        let mut cpu = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: a valid out-pointer.
        if unsafe { libc::getrlimit(libc::RLIMIT_CPU, &mut cpu) } != 0 {
            return Err(last());
        }
        if cpu.rlim_cur != libc::RLIM_INFINITY {
            return Err("HVF_UNSUPPORTED_INHERITED_CPU_LIMIT: finite RLIMIT_CPU is incompatible with this backend; use limits.cpu_seconds with the supervisor".into());
        }
    }
    // A write past RLIMIT_FSIZE must fail with EFBIG, which the disk device
    // reports to the guest as a storage error, instead of killing the VMM.
    // SAFETY: ignoring a signal has no preconditions.
    unsafe { libc::signal(libc::SIGXFSZ, libc::SIG_IGN) };
    for (resource, value) in [
        (libc::RLIMIT_NOFILE, limits.open_files),
        (libc::RLIMIT_FSIZE, limits.file_size_bytes),
        (libc::RLIMIT_CORE, 0),
    ] {
        let limit = libc::rlimit {
            rlim_cur: value as libc::rlim_t,
            rlim_max: value as libc::rlim_t,
        };
        // SAFETY: a valid structure; this only lowers this process's limits.
        if unsafe { libc::setrlimit(resource, &limit) } != 0 {
            return Err(format!("setrlimit: {}", last()));
        }
    }
    // SAFETY: changes only this process's priority. The `as _` covers the
    // differing integer types of the first argument across C libraries.
    if unsafe { libc::setpriority(libc::PRIO_PROCESS as _, 0, limits.nice) } != 0 {
        return Err(format!("setpriority: {}", last()));
    }
    Ok(())
}

/// Windows has no per-process ceilings of this kind; the device budgets
/// still apply.
#[cfg(not(unix))]
fn apply_limits(_limits: &Limits) -> Result<(), String> {
    Ok(())
}

/// Validates `config`, applies its limits and starts the VM with the
/// console on standard output: booted, or with `restore` as a snapshot
/// left it, paused.
fn boot(config: &Config, restore: Option<crate::machine::Restore>) -> Result<Machine, String> {
    config.validate()?;
    let spec = config.to_spec()?;
    if let Some(profile) = &spec.sandbox {
        crate::sandbox::give_work_directory(profile)?;
    }
    apply_limits(&config.limits)?;
    // Rate limiters and device timers count in milliseconds.
    spark_usernet::precise_timers();
    let out = Box::new(std::io::stdout());
    match restore {
        Some(restore) => Machine::restore(&spec, out, restore),
        None => Machine::start(&spec, out),
    }
}

/// Ends the VM when its time is up. Returns true once the VM has ended,
/// for whatever reason. (Termination signals are the machine's business:
/// it asks the guest to shut down first.)
fn supervise(control: &Control, deadline: Option<Instant>) -> bool {
    if deadline.is_some_and(|d| Instant::now() >= d) {
        control.finish(STATUS_TIMEOUT);
    }
    control.exit_code().is_some()
}

fn runtime_deadline(config: &Config) -> Option<Instant> {
    let ms = config.hvf.max_runtime_ms;
    (ms != 0).then(|| Instant::now() + Duration::from_millis(u64::from(ms)))
}

/// 128 + SIGKILL: what a supervisor's kill for a broken limit looks like.
const STATUS_KILLED: u8 = 137;

/// `limits.cpu_seconds` and the resident-memory ceiling where no
/// supervisor samples the process group: the headless role checks itself.
/// (Its network helper, a separate process with bounded buffers, is not
/// counted.)
struct Ceilings {
    rss_limit: u64,
    cpu_limit_ns: u64,
    next: Instant,
}

impl Ceilings {
    fn new(config: &Config) -> Self {
        Self {
            rss_limit: config.limits.rss_bytes(config.machine_config.mem_size_mib),
            cpu_limit_ns: config.limits.cpu_seconds.saturating_mul(1_000_000_000),
            next: Instant::now(),
        }
    }

    /// Ends the VM when a ceiling is broken, as the supervisor would.
    fn enforce(&mut self, control: &Control) {
        if Instant::now() < self.next {
            return;
        }
        self.next = Instant::now() + Duration::from_millis(100);
        let Some(usage) = crate::procstat::own() else {
            return;
        };
        let broken = if usage.resident_bytes > self.rss_limit {
            Some(format!(
                "RSS_LIMIT_EXCEEDED: {} MiB resident, limit {} MiB",
                usage.resident_bytes >> 20,
                self.rss_limit >> 20
            ))
        } else if usage.cpu_ns > self.cpu_limit_ns {
            Some(format!(
                "CPU_LIMIT_EXCEEDED: limit {} s",
                self.cpu_limit_ns / 1_000_000_000
            ))
        } else {
            None
        };
        if let Some(message) = broken
            && control.exit_code().is_none()
        {
            eprintln!("spark: RESOURCE_LIMIT: {message}");
            control.finish(STATUS_KILLED);
        }
    }
}

/// `--no-api`: runs the VM in this process and returns its exit status.
pub fn headless(config: Config) -> u8 {
    let staged = crate::staging::Workspace::new().and_then(|work| {
        let config = work.stage(config, &std::sync::atomic::AtomicBool::new(false))?;
        Ok((work, config))
    });
    let (_work, config) = match staged {
        Ok(staged) => {
            // What the VM creates later lands in its private directory,
            // the only place a confined monitor may write.
            crate::sandbox::private_tmp(staged.0.path());
            staged
        }
        Err(e) => {
            eprintln!("spark: {e}");
            return STATUS_SETUP;
        }
    };
    let machine = match boot(&config, None) {
        Ok(machine) => machine,
        Err(e) => {
            eprintln!("spark: {e}");
            return STATUS_SETUP;
        }
    };
    let control = machine.control();
    let deadline = runtime_deadline(&config);
    let mut ceilings = Ceilings::new(&config);
    while !supervise(&control, deadline) {
        ceilings.enforce(&control);
        std::thread::sleep(POLL);
    }
    daemon_status(machine.wait())
}

/// The counters the supervisor publishes under `GET /metrics`. The names
/// are the first Spark's, so dashboards keep working.
fn metrics(machine: &Machine, control: &Control) -> std::collections::BTreeMap<String, u64> {
    use std::sync::atomic::Ordering;
    let mut values = std::collections::BTreeMap::new();
    for (i, exits) in control.exits.iter().enumerate() {
        values.insert(
            format!("vcpu_{i}_exits_total"),
            exits.load(Ordering::Relaxed),
        );
    }
    let mut block = [0u64; 5];
    for disk in machine.blocks() {
        let stats = disk.stats();
        block[0] += stats.requests.load(Ordering::Relaxed);
        block[1] += stats.read_bytes.load(Ordering::Relaxed);
        block[2] += stats.write_bytes.load(Ordering::Relaxed);
        block[3] += stats.errors.load(Ordering::Relaxed);
        block[4] += disk.in_flight() as u64;
    }
    for (name, value) in [
        "block_requests_total",
        "block_read_bytes_total",
        "block_write_bytes_total",
        "block_errors_total",
        "block_pending_requests",
    ]
    .into_iter()
    .zip(block)
    {
        values.insert(name.to_string(), value);
    }
    if let Some(network) = machine.net() {
        let device = network.device();
        let stats = device.stats();
        for (name, counter) in [
            ("net_tx_packets_total", &stats.tx_packets),
            ("net_rx_packets_total", &stats.rx_packets),
            ("net_tx_bytes_total", &stats.tx_bytes),
            ("net_rx_bytes_total", &stats.rx_bytes),
            ("net_rx_dropped_packets_total", &stats.rx_dropped_packets),
            ("net_rx_dropped_bytes_total", &stats.rx_dropped_bytes),
            ("net_tx_dropped_packets_total", &stats.tx_dropped_packets),
            ("net_pending_tx_packets", &stats.pending_tx),
            ("net_available_rx_buffers", &stats.available_rx),
        ] {
            values.insert(name.to_string(), counter.load(Ordering::Relaxed));
        }
    }
    if let Some(balloon) = machine.balloon() {
        let stats = balloon.stats();
        for (name, counter) in [
            ("balloon_reported_bytes_total", &stats.reported_bytes),
            ("balloon_inflated_bytes_total", &stats.inflated_bytes),
            ("balloon_deflated_bytes_total", &stats.deflated_bytes),
            ("balloon_failed_bytes_total", &stats.failed_bytes),
            ("balloon_invalid_pages_total", &stats.invalid_pages),
        ] {
            values.insert(name.to_string(), counter.load(Ordering::Relaxed));
        }
        // The guest's own account of its memory, by the tags of the virtio
        // specification that are amounts of memory.
        for (tag, value) in balloon.guest_stats() {
            let name = match tag {
                4 => "guest_memory_free_bytes",
                5 => "guest_memory_total_bytes",
                6 => "guest_memory_available_bytes",
                7 => "guest_memory_cache_bytes",
                _ => continue,
            };
            values.insert(name.to_string(), value);
        }
        // What the guest answers is there for the next reading.
        balloon.request_stats();
    }
    values
}

/// The two ends of the supervisor's channel: commands to read, events to
/// write. On Unix both are standard input, one end of a socket pair.
#[cfg(unix)]
fn supervisor_channel() -> Result<
    (
        impl std::io::Read + Send + 'static,
        impl std::io::Write + Send + 'static,
    ),
    String,
> {
    use std::os::fd::{AsFd, FromRawFd};
    use std::os::unix::net::UnixStream;
    // SAFETY: fstat only writes to the buffer given.
    let is_socket = unsafe {
        let mut stat: libc::stat = std::mem::zeroed();
        libc::fstat(0, &mut stat) == 0 && stat.st_mode & libc::S_IFMT == libc::S_IFSOCK
    };
    if !is_socket {
        return Err("the internal child role requires the supervisor's channel".into());
    }
    // SAFETY: descriptor 0 is open, it is the socket the supervisor made
    // for this process, and nothing else in this program uses standard input.
    let channel = unsafe { UnixStream::from_raw_fd(0) };
    let reader = channel
        .as_fd()
        .try_clone_to_owned()
        .map(UnixStream::from)
        .map_err(|e| format!("control channel: {e}"))?;
    Ok((reader, channel))
}

/// On Windows the channel is two pipes: commands on standard input, and
/// events on a handle inherited from the supervisor and named in the
/// environment. That handle stops here: a helper started later does not
/// get it.
#[cfg(windows)]
fn supervisor_channel() -> Result<
    (
        impl std::io::Read + Send + 'static,
        impl std::io::Write + Send + 'static,
    ),
    String,
> {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, RawHandle};
    use windows_sys::Win32::Foundation::{HANDLE_FLAG_INHERIT, SetHandleInformation};
    use windows_sys::Win32::Storage::FileSystem::{FILE_TYPE_PIPE, GetFileType};

    const REQUIRED: &str = "the internal child role requires the supervisor's channel";
    // SAFETY: asking the type of a handle value has no preconditions; a
    // value that is not a handle is reported as an unknown type.
    let is_pipe = |handle: RawHandle| unsafe { GetFileType(handle) } == FILE_TYPE_PIPE;
    let events = std::env::var(EVENTS_HANDLE)
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .map(|value| value as RawHandle)
        .filter(|&handle| is_pipe(handle))
        .ok_or(REQUIRED)?;
    // SAFETY: single-threaded here (the first thing the role does), so no
    // other thread reads the environment during the change.
    unsafe { std::env::remove_var(EVENTS_HANDLE) };
    // SAFETY: a handle this process owns; only its inheritance changes.
    unsafe { SetHandleInformation(events, HANDLE_FLAG_INHERIT, 0) };
    let commands = std::io::stdin().as_raw_handle();
    if !is_pipe(commands) {
        return Err(REQUIRED.into());
    }
    // SAFETY: both handles were made by the supervisor for this process
    // and nothing else in this program uses them (standard input is never
    // read elsewhere), so each has exactly one owner from here on.
    Ok(unsafe {
        (
            std::fs::File::from_raw_handle(commands),
            std::fs::File::from_raw_handle(events),
        )
    })
}

/// The supervisor's VMM child. Standard input is the control channel
/// (`supervisor::protocol`); `restore` starts from a snapshot instead of
/// booting.
#[cfg(any(unix, windows))]
pub fn child(config: Config, restore: Option<&std::path::Path>, checked_drives: &[usize]) -> u8 {
    use crate::supervisor::protocol::{self, Command, Event};
    use std::io::{BufRead, BufReader};
    use std::sync::{Arc, Mutex, mpsc};

    let (reader, channel) = match supervisor_channel() {
        Ok(ends) => ends,
        Err(e) => {
            eprintln!("spark: {e}");
            return STATUS_SETUP;
        }
    };
    let channel = Arc::new(Mutex::new(channel));
    let emit = {
        let channel = channel.clone();
        // A failed write means the supervisor is gone, which the reader
        // thread notices and acts on.
        move |event: Event| {
            let _ = protocol::send(&mut *channel.lock().unwrap(), &event);
        }
    };
    let started = match restore {
        // The snapshot is opened before the machine confines the process.
        Some(source) => {
            crate::snapshot::open(source, checked_drives).and_then(|r| boot(&config, Some(r)))
        }
        None => boot(&config, None),
    };
    let machine = match started {
        Ok(machine) => machine,
        Err(message) => {
            eprintln!("spark: {message}");
            emit(Event::Failed { message });
            return STATUS_SETUP;
        }
    };
    let control = machine.control();
    emit(if restore.is_some() {
        Event::Restored
    } else {
        Event::Ready
    });

    // `None` is the end of the channel: the supervisor died or let go.
    let (commands, inbox) = mpsc::channel::<Option<Command>>();
    let reading = std::thread::Builder::new()
        .name("control".into())
        .spawn(move || {
            for line in BufReader::new(reader).lines() {
                let Ok(line) = line else { break };
                match serde_json::from_str(&line) {
                    Ok(command) => {
                        if commands.send(Some(command)).is_err() {
                            return;
                        }
                    }
                    Err(e) => eprintln!("spark: control channel: {e}"),
                }
            }
            let _ = commands.send(None);
        });
    if let Err(e) = reading {
        eprintln!("spark: control thread: {e}");
        control.finish(crate::EXIT_VMM);
    }

    let deadline = runtime_deadline(&config);
    let interval = Duration::from_millis(protocol::METRICS_INTERVAL_MS);
    let mut next_metrics = Instant::now();
    while !supervise(&control, deadline) {
        if Instant::now() >= next_metrics {
            emit(Event::Metrics {
                values: metrics(&machine, &control),
            });
            next_metrics = Instant::now() + interval;
        }
        match inbox.recv_timeout(POLL) {
            Ok(Some(Command::Shutdown { op })) => {
                if control.request_shutdown() {
                    emit(Event::ShutdownDelivered { op });
                }
            }
            Ok(Some(Command::Signal { signal })) => {
                if let Err(e) = control.send_signal(signal) {
                    eprintln!("spark: signal {signal} not passed on: {e}");
                }
            }
            Ok(Some(Command::Pause { op })) => {
                // False means the VM ended first; its exit says so.
                if control.pause() {
                    emit(Event::Paused { op });
                }
            }
            Ok(Some(Command::Resume { op })) => {
                control.resume();
                emit(Event::Resumed { op });
            }
            Ok(Some(Command::Snapshot { op, path })) => {
                emit(match crate::snapshot::create(&machine, &config, &path) {
                    Ok(components) => Event::Snapshotted { op, components },
                    Err(message) => Event::SnapshotFailed { op, message },
                });
            }
            // A VM nobody can reach any more must not keep running.
            Ok(None) | Err(mpsc::RecvTimeoutError::Disconnected) => {
                control.finish(STATUS_TERMINATED);
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
    }
    let values = metrics(&machine, &control);
    // The VMM's own status says how the VM ended; the program's code is
    // only in the control channel.
    if let Some(code) = machine.channel().and_then(|c| c.status().exit_code) {
        emit(Event::ProgramExited { code });
    }
    let code = daemon_status(machine.wait());
    emit(Event::Metrics { values });
    code
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_guest_panic_is_status_one() {
        assert_eq!(daemon_status(EXIT_PANIC), 1);
        for same in [0, 2, 3, 124, 143] {
            assert_eq!(daemon_status(same), same);
        }
    }
}
