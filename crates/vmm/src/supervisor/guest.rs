// SPDX-License-Identifier: Apache-2.0
//! The VMM child as the supervisor sees it: a process group, a control
//! channel and the tail of what it wrote to standard error.
//!
//! What a "group" and a "channel" are is the host's business ([`os`]): a
//! process group and a socket pair on Unix, a job object and two pipes on
//! Windows.

use super::Notice;
use super::protocol::{self, Command, Event};
use crate::jsonconfig::Config;
use crate::staging::Workspace;
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Child, ExitStatus};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, mpsc};
use std::time::{Duration, Instant};

/// Bytes of the child's standard error kept for fault messages.
const LOG_TAIL: usize = 64 * 1024;
/// How long a child told to terminate has before its group is killed.
const TERMINATE_GRACE: Duration = Duration::from_secs(2);
/// How long a reaped child's last events may take to be read.
const EVENTS_GRACE: Duration = Duration::from_secs(1);
/// The slowest reading of a drive a restore checks that is still waited
/// for, on top of the usual start.
const CHECK_BYTES_PER_SECOND: u64 = 32 << 20;

/// What the event thread learns that the reaper needs: the program's exit
/// code, and whether the channel has been read to its end. Shared directly
/// rather than through the notices, so the reaper does not depend on the
/// order the supervisor handles them in.
#[derive(Default)]
pub struct EventsEnd {
    program: Mutex<Option<i32>>,
    ended: Mutex<bool>,
    change: Condvar,
}

impl EventsEnd {
    fn program_exited(&self, code: i32) {
        *self.program.lock().unwrap() = Some(code);
    }

    fn end(&self) {
        *self.ended.lock().unwrap() = true;
        self.change.notify_all();
    }

    /// The program's exit code, once the channel has ended or `grace` is
    /// over.
    fn program(&self, grace: Duration) -> Option<i32> {
        let ended = self.ended.lock().unwrap();
        let _ = self
            .change
            .wait_timeout_while(ended, grace, |ended| !*ended);
        *self.program.lock().unwrap()
    }
}
const SAMPLE_INTERVAL: Duration = Duration::from_millis(100);

/// Enforces `limits.cpu_seconds` and the resident-memory ceiling on the
/// child's whole process group, by sampling it.
pub struct Watchdog {
    rss_limit: u64,
    cpu_limit_ns: u64,
    next: Instant,
    pub rss_bytes: u64,
    pub cpu_ns: u64,
    pub samples: u64,
}

impl Watchdog {
    fn new(config: &Config) -> Self {
        Self {
            rss_limit: config.limits.rss_bytes(config.machine_config.mem_size_mib),
            cpu_limit_ns: config.limits.cpu_seconds.saturating_mul(1_000_000_000),
            next: Instant::now(),
            rss_bytes: 0,
            cpu_ns: 0,
            samples: 0,
        }
    }

    /// Samples the group when due. Returns the limit it broke, if any.
    fn poll(&mut self, group: &os::Group) -> Option<String> {
        if Instant::now() < self.next {
            return None;
        }
        self.next = Instant::now() + SAMPLE_INTERVAL;
        let usage = group.usage()?;
        self.samples += 1;
        self.rss_bytes = usage.resident_bytes;
        // Members come and go; the total never runs backwards.
        self.cpu_ns = self.cpu_ns.max(usage.cpu_ns);
        if self.rss_bytes > self.rss_limit {
            return Some(format!(
                "RSS_LIMIT_EXCEEDED: {} MiB resident, limit {} MiB",
                self.rss_bytes >> 20,
                self.rss_limit >> 20
            ));
        }
        if self.cpu_ns > self.cpu_limit_ns {
            return Some(format!(
                "CPU_LIMIT_EXCEEDED: limit {} s",
                self.cpu_limit_ns / 1_000_000_000
            ));
        }
        None
    }
}

pub struct Guest {
    child: Child,
    group: os::Group,
    channel: os::Channel,
    log: Arc<Mutex<Vec<u8>>>,
    pub generation: u64,
    pub spawned: Instant,
    /// Set once the child reported `ready` or `restored`.
    pub ready: Option<Duration>,
    /// The child's own account of why it could not start.
    pub failure: Option<String>,
    /// Latest counters from the child, and when they arrived.
    pub native: Option<(BTreeMap<String, u64>, Instant)>,
    pub watchdog: Watchdog,
    /// Time the child takes beyond the usual start to check drives a
    /// restore puts on files of the host's: it reads them whole.
    pub check_allowance: Duration,
    events: Arc<EventsEnd>,
}

impl Guest {
    /// Starts the VMM child for `config`, staged in `work`. Its events
    /// arrive on `notices` tagged with `generation`.
    fn spawn(
        config: &Config,
        work: &Workspace,
        restore: Option<&crate::snapshot::Load>,
        generation: u64,
        notices: mpsc::Sender<Notice>,
    ) -> Result<Self, String> {
        let config_path = work.write_config(config)?;
        let exe = std::env::current_exe().map_err(|e| format!("own executable: {e}"))?;
        let mut command = std::process::Command::new(exe);
        command
            .arg("--vmm-child")
            .arg("--config-file")
            .arg(&config_path);
        let mut checked_bytes = 0;
        if let Some(load) = restore {
            command.arg("--restore").arg(&load.source);
            let drives = config.ordered_drives();
            for &place in &load.checked {
                command.arg("--check-drive").arg(place.to_string());
                // Only an estimate of the reading to come: the child
                // checks what it opens, not this.
                checked_bytes += drives
                    .get(place)
                    .and_then(|d| std::fs::metadata(&d.path_on_host).ok())
                    .map_or(0, |m| m.len());
            }
        }
        let (mut child, group, channel, reader) = os::spawn(command, work.path())?;

        let log = Arc::new(Mutex::new(Vec::new()));
        if let Some(stderr) = child.stderr.take() {
            let log = log.clone();
            let _ = std::thread::Builder::new()
                .name("vmm-log".into())
                .spawn(move || forward_log(stderr, &log));
        }
        let events = Arc::new(EventsEnd::default());
        let end = events.clone();
        std::thread::Builder::new()
            .name("vmm-events".into())
            .spawn(move || {
                read_events(reader, generation, &notices, &end);
                end.end();
            })
            .map_err(|e| format!("event thread: {e}"))?;
        Ok(Self {
            child,
            group,
            channel,
            log,
            generation,
            spawned: Instant::now(),
            ready: None,
            failure: None,
            native: None,
            watchdog: Watchdog::new(config),
            check_allowance: Duration::from_secs(checked_bytes / CHECK_BYTES_PER_SECOND),
            events,
        })
    }

    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    pub fn send(&mut self, command: &Command) -> Result<(), String> {
        protocol::send(&mut self.channel, command).map_err(|e| format!("control channel: {e}"))
    }

    /// Kills the VMM and everything it started.
    pub fn kill_group(&mut self) {
        self.group.kill(&self.child);
    }

    /// The exit status once the child has ended: its code, or 128 + the
    /// signal that killed it; and the guest program's exit code, when the
    /// guest reported one.
    pub fn try_reap(&mut self) -> Option<(bool, i32, Option<i32>)> {
        let status: ExitStatus = self.child.try_wait().ok()??;
        // Helpers must not outlive the VMM they served.
        self.kill_group();
        crate::sandbox::forget_vm(self.child.id());
        // The child sent the program's code before it exited; the event
        // thread may not have read it yet.
        let program = self.events.program(EVENTS_GRACE);
        Some((status.success(), os::code(status), program))
    }

    pub fn poll_limits(&mut self) -> Option<String> {
        self.watchdog.poll(&self.group)
    }

    /// Why the child failed, in its own words when it gave any.
    pub fn diagnostic(&self) -> String {
        if let Some(message) = &self.failure {
            return message.clone();
        }
        let log = self.log.lock().unwrap();
        let text = String::from_utf8_lossy(&log);
        let text = text.trim();
        if text.is_empty() {
            "the VMM exited without a diagnostic".into()
        } else {
            // The last lines say what went wrong; the rest is on stderr.
            let start = text.len().saturating_sub(2048);
            let start = (start..text.len())
                .find(|&i| text.is_char_boundary(i))
                .unwrap_or(0);
            text[start..].to_string()
        }
    }
}

impl Drop for Guest {
    /// A supervisor that goes away takes its VM with it: first asked to
    /// end in order, so disks are flushed, then the whole group.
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(Some(_))) {
            self.kill_group();
            crate::sandbox::forget_vm(self.child.id());
            return;
        }
        os::terminate(&self.child, &mut self.channel);
        let deadline = Instant::now() + TERMINATE_GRACE;
        while Instant::now() < deadline {
            if matches!(self.child.try_wait(), Ok(Some(_))) {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        self.kill_group();
        let _ = self.child.wait();
        crate::sandbox::forget_vm(self.child.id());
    }
}

#[cfg(unix)]
mod os {
    use crate::procstat::{self, Usage};
    use std::os::unix::net::UnixStream;
    use std::os::unix::process::{CommandExt, ExitStatusExt};
    use std::path::Path;
    use std::process::{Child, Command, ExitStatus, Stdio};

    /// The supervisor's end of the socket pair.
    pub type Channel = UnixStream;

    /// The child leads a process group of its own.
    pub struct Group(u32);

    impl Group {
        pub fn usage(&self) -> Option<Usage> {
            procstat::group(self.0)
        }

        pub fn kill(&self, _child: &Child) {
            // SAFETY: the child leads its own process group, and it is not
            // reaped until `try_reap` sees it exit, so the id is still ours.
            unsafe { libc::killpg(self.0 as libc::pid_t, libc::SIGKILL) };
        }
    }

    /// Starts `command` with the channel as its standard input. Returns
    /// the child, its group, the end to write commands to and the end to
    /// read events from.
    pub fn spawn(
        mut command: Command,
        work: &Path,
    ) -> Result<(Child, Group, Channel, impl std::io::Read + Send + 'static), String> {
        let (ours, theirs) = UnixStream::pair().map_err(|e| format!("control channel: {e}"))?;
        // Its own process group: one signal reaches the VMM and every
        // helper it starts, and nothing sent to our group reaches it.
        // Nothing of the supervisor's environment is the child's business,
        // and its temporary directory is its private work directory: the
        // one place a confined VMM may write.
        command.env_clear().env("TMPDIR", work);
        command
            .process_group(0)
            .stdin(Stdio::from(std::os::fd::OwnedFd::from(theirs)))
            .stdout(Stdio::inherit())
            .stderr(Stdio::piped());
        let child = command.spawn().map_err(|e| format!("VMM child: {e}"))?;
        let reader = ours
            .try_clone()
            .map_err(|e| format!("control channel: {e}"))?;
        let group = Group(child.id());
        Ok((child, group, ours, reader))
    }

    /// SIGTERM: the VMM asks its guest to shut down.
    pub fn terminate(child: &Child, _channel: &mut Channel) {
        // SAFETY: the child has not been reaped, so the id is still ours.
        unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) };
    }

    pub fn code(status: ExitStatus) -> i32 {
        status
            .code()
            .or_else(|| status.signal().map(|s| 128 + s))
            .unwrap_or(1)
    }
}

#[cfg(windows)]
mod os {
    use super::protocol::{self, Command as Message};
    use crate::procstat::{self, Usage};
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::os::windows::process::CommandExt;
    use std::path::Path;
    use std::process::{Child, Command, ExitStatus, Stdio};
    use windows_sys::Win32::Foundation::{HANDLE, HANDLE_FLAG_INHERIT, SetHandleInformation};
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
        SetInformationJobObject, TerminateJobObject,
    };
    use windows_sys::Win32::System::Threading::{
        CREATE_NEW_PROCESS_GROUP, CREATE_SUSPENDED, WaitForSingleObject,
    };

    #[link(name = "ntdll")]
    unsafe extern "system" {
        /// Resumes every thread of a process created suspended. The
        /// documented way needs the main thread's handle, which the
        /// standard library keeps to itself.
        fn NtResumeProcess(process: HANDLE) -> i32;
    }

    /// The pipe commands are written to.
    pub type Channel = std::io::PipeWriter;

    /// The child and everything it starts live in a job that ends with the
    /// supervisor: closing the last handle kills its processes, so not
    /// even a supervisor that crashes leaves a VM behind.
    pub struct Group(OwnedHandle);

    // SAFETY: a job handle is a kernel object usable from any thread.
    unsafe impl Send for Group {}

    impl Group {
        fn new() -> Result<Self, String> {
            let failed = |what: &str| format!("{what}: {}", std::io::Error::last_os_error());
            // SAFETY: no name and default security: a private job.
            let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
            if job.is_null() {
                return Err(failed("CreateJobObject"));
            }
            // SAFETY: a handle this process owns, from here on closed once.
            let job = unsafe { OwnedHandle::from_raw_handle(job) };
            // SAFETY: an all-zero limit structure is "no limits".
            let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
            limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            // SAFETY: the structure matches its information class and size.
            if unsafe {
                SetInformationJobObject(
                    job.as_raw_handle(),
                    JobObjectExtendedLimitInformation,
                    (&raw const limits).cast(),
                    size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                )
            } == 0
            {
                return Err(failed("SetInformationJobObject"));
            }
            Ok(Self(job))
        }

        pub fn usage(&self) -> Option<Usage> {
            procstat::job(self.0.as_raw_handle())
        }

        pub fn kill(&self, child: &Child) {
            // 137 is what a kill reports elsewhere (128 + SIGKILL).
            // SAFETY: a job and a process handle this process owns.
            unsafe {
                TerminateJobObject(self.0.as_raw_handle(), 137);
                WaitForSingleObject(child.as_raw_handle(), 2000);
            }
            // A child killed while it confined a VM had named the VM in
            // the access lists of its disks, and could not take it back.
            crate::sandbox::revoke_grants();
        }
    }

    /// Starts `command` with a pipe of commands as its standard input and
    /// a pipe for its events, whose handle it inherits and finds named in
    /// `SPARK_EVENTS_HANDLE`. The child is put in its job before it runs
    /// its first instruction, so nothing it starts can be outside.
    pub fn spawn(
        mut command: Command,
        work: &Path,
    ) -> Result<(Child, Group, Channel, impl std::io::Read + Send + 'static), String> {
        let channel = |e: std::io::Error| format!("control channel: {e}");
        let (commands_child, commands) = std::io::pipe().map_err(channel)?;
        let (events, events_child) = std::io::pipe().map_err(channel)?;
        // SAFETY: a handle this function owns; only its inheritance changes.
        if unsafe {
            SetHandleInformation(
                events_child.as_raw_handle(),
                HANDLE_FLAG_INHERIT,
                HANDLE_FLAG_INHERIT,
            )
        } == 0
        {
            return Err(channel(std::io::Error::last_os_error()));
        }
        let group = Group::new()?;
        // Nothing of the supervisor's environment is the child's business
        // but what Windows itself needs to load its libraries, and its
        // temporary directory is its private work directory.
        command.env_clear();
        for name in ["SystemRoot", "SystemDrive", "windir"] {
            if let Some(value) = std::env::var_os(name) {
                command.env(name, value);
            }
        }
        // A child that confines its VM writes down what it grants it
        // where this process can undo it after a kill.
        let (records, directory) = crate::sandbox::grant_records();
        command
            .env(records, directory)
            .env("TEMP", work)
            .env("TMP", work)
            .env(
                crate::vmmrole::EVENTS_HANDLE,
                (events_child.as_raw_handle() as usize).to_string(),
            )
            // A group of its own: Ctrl+C at the supervisor's console is
            // the supervisor's to act on.
            .creation_flags(CREATE_NEW_PROCESS_GROUP | CREATE_SUSPENDED)
            .stdin(Stdio::from(commands_child))
            .stdout(Stdio::inherit())
            .stderr(Stdio::piped());
        let mut child = command.spawn().map_err(|e| format!("VMM child: {e}"))?;
        // The child has its copy; ours would keep the pipe open after it.
        drop(events_child);
        // SAFETY: both handles are valid and owned here.
        let started = unsafe {
            if AssignProcessToJobObject(group.0.as_raw_handle(), child.as_raw_handle()) == 0 {
                Err(format!(
                    "AssignProcessToJobObject: {}",
                    std::io::Error::last_os_error()
                ))
            } else if NtResumeProcess(child.as_raw_handle()) < 0 {
                Err("the VMM child could not be resumed".to_string())
            } else {
                Ok(())
            }
        };
        if let Err(e) = started {
            let _ = child.kill();
            let _ = child.wait();
            return Err(e);
        }
        Ok((child, group, commands, events))
    }

    /// There is no signal to send: the child is asked over its channel,
    /// which is what the API's own shutdown does.
    pub fn terminate(_child: &Child, channel: &mut Channel) {
        let _ = protocol::send(channel, &Message::Shutdown { op: 0 });
    }

    pub fn code(status: ExitStatus) -> i32 {
        status.code().unwrap_or(1)
    }
}

/// The longest event line a VMM may send. A snapshot's component list is
/// the largest event and stays far below.
const MAX_EVENT_LINE: usize = 64 * 1024;
/// Counters per metrics event, and the length of a counter's name.
const MAX_METRICS: usize = 512;
const MAX_METRIC_NAME: usize = 96;
/// Bytes of a VMM's own failure message that are kept.
const MAX_MESSAGE: usize = 4096;
/// Events per second beyond which the VMM is flooding: its own rate is
/// ten metrics events a second plus one per operation.
const MAX_EVENTS_PER_SECOND: u32 = 1000;

/// Reads the child's events until its channel closes.
///
/// This is the one way a VMM taken over by its guest can talk to the
/// supervisor, so nothing is taken on trust: every line must be a
/// well-formed event of this build, within the limits above. The first
/// line that is not ends the VMM ([`Notice::Violation`]) instead of being
/// skipped: the child is the same executable, so a bad line means it no
/// longer runs Spark's code.
fn read_events(
    reader: impl Read,
    generation: u64,
    notices: &mpsc::Sender<Notice>,
    end: &EventsEnd,
) {
    let mut reader = BufReader::with_capacity(MAX_EVENT_LINE, reader);
    let mut window = (Instant::now(), 0u32);
    loop {
        let event = match next_event(&mut reader) {
            Ok(Some(event)) => event,
            Ok(None) => return,
            Err(reason) => {
                let _ = notices.send(Notice::Violation { generation, reason });
                return;
            }
        };
        if window.0.elapsed() >= Duration::from_secs(1) {
            window = (Instant::now(), 0);
        }
        window.1 += 1;
        if window.1 > MAX_EVENTS_PER_SECOND {
            let reason = format!("more than {MAX_EVENTS_PER_SECOND} events in one second");
            let _ = notices.send(Notice::Violation { generation, reason });
            return;
        }
        if let Event::ProgramExited { code } = event {
            end.program_exited(code);
        }
        if notices.send(Notice::Child { generation, event }).is_err() {
            return;
        }
    }
}

/// The next event, `None` at the end of the channel, or why the line is
/// not one.
fn next_event(reader: &mut impl BufRead) -> Result<Option<Event>, String> {
    let mut line = Vec::new();
    loop {
        let buf = match reader.fill_buf() {
            Ok(buf) => buf,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            // A broken channel is how a dead child looks.
            Err(_) => return Ok(None),
        };
        if buf.is_empty() {
            return if line.is_empty() {
                Ok(None)
            } else {
                Err("event line cut short".into())
            };
        }
        let (take, done) = match buf.iter().position(|&b| b == b'\n') {
            Some(i) => (i + 1, true),
            None => (buf.len(), false),
        };
        if line.len() + take > MAX_EVENT_LINE + 1 {
            return Err(format!("event line longer than {MAX_EVENT_LINE} bytes"));
        }
        line.extend_from_slice(&buf[..take]);
        reader.consume(take);
        if done {
            line.pop();
            return check_event(&line).map(Some);
        }
    }
}

/// Parses one line and applies the limits a parser cannot express.
fn check_event(line: &[u8]) -> Result<Event, String> {
    let mut event: Event =
        serde_json::from_slice(line).map_err(|e| format!("malformed event: {e}"))?;
    match &mut event {
        Event::Metrics { values } => {
            if values.len() > MAX_METRICS {
                return Err(format!("{} counters in one event", values.len()));
            }
            if let Some(name) = values.keys().find(|name| !metric_name(name)) {
                let shown: String = name.chars().take(MAX_METRIC_NAME).collect();
                return Err(format!("counter name {shown:?}"));
            }
        }
        Event::Failed { message } | Event::SnapshotFailed { message, .. } => {
            *message = bounded_message(message);
        }
        _ => {}
    }
    Ok(event)
}

/// A counter name the VMM may report: what Prometheus accepts, in lower
/// case, and none of the names the supervisor itself publishes.
fn metric_name(name: &str) -> bool {
    const OWN: [&str; 5] = ["startup_", "resource_", "native_", "operation", "api_"];
    !name.is_empty()
        && name.len() <= MAX_METRIC_NAME
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        && !name.as_bytes()[0].is_ascii_digit()
        && !OWN.iter().any(|prefix| name.starts_with(prefix))
}

/// A failure message with control characters replaced and its length
/// bounded.
fn bounded_message(message: &str) -> String {
    let mut out = String::with_capacity(message.len().min(MAX_MESSAGE));
    for c in message.chars() {
        if out.len() + c.len_utf8() > MAX_MESSAGE {
            out.push('…');
            break;
        }
        out.push(if c.is_control() && c != '\n' { '?' } else { c });
    }
    out
}

/// Copies the child's standard error to ours, keeping its tail.
fn forward_log(mut from: impl Read, tail: &Mutex<Vec<u8>>) {
    let mut buf = [0u8; 4096];
    loop {
        let n = match from.read(&mut buf) {
            Ok(0) | Err(_) => return,
            Ok(n) => n,
        };
        let _ = std::io::stderr().write_all(&buf[..n]);
        let mut tail = tail.lock().unwrap();
        tail.extend_from_slice(&buf[..n]);
        if tail.len() > LOG_TAIL {
            let excess = tail.len() - LOG_TAIL;
            tail.drain(..excess);
        }
    }
}

/// A start in progress: staging can copy whole disks, so it runs on its own
/// thread and reports with [`Notice::Started`].
pub struct StartTask {
    pub cancel: Arc<AtomicBool>,
}

pub fn start(
    config: Config,
    work: Arc<Workspace>,
    restore: Option<crate::snapshot::Load>,
    generation: u64,
    notices: mpsc::Sender<Notice>,
) -> Result<StartTask, String> {
    let cancel = Arc::new(AtomicBool::new(false));
    let task = StartTask {
        cancel: cancel.clone(),
    };
    std::thread::Builder::new()
        .name("start".into())
        .spawn(move || {
            work.clear();
            // A snapshot is checked whole before anything of it is used,
            // and the files of its configuration are kept: the VM may
            // outlive the snapshot and be captured again.
            let checked = match &restore {
                Some(load) => crate::snapshot::verify(&load.source, &cancel)
                    .and_then(|()| crate::snapshot::keep_static(&config, work.path())),
                None => Ok(()),
            };
            let staged = checked.and_then(|()| work.stage(config, &cancel));
            let result = staged.and_then(|staged| {
                if cancel.load(Ordering::Relaxed) {
                    return Err("start cancelled".into());
                }
                Guest::spawn(
                    &staged,
                    &work,
                    restore.as_ref(),
                    generation,
                    notices.clone(),
                )
            });
            let _ = notices.send(Notice::Started {
                generation,
                result: result.map(Box::new),
            });
        })
        .map_err(|e| format!("start thread: {e}"))?;
    Ok(task)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn events(wire: &[u8]) -> (Vec<Event>, Option<String>) {
        let (sender, inbox) = mpsc::channel();
        read_events(wire, 1, &sender, &EventsEnd::default());
        drop(sender);
        let mut seen = Vec::new();
        let mut violation = None;
        for notice in inbox {
            match notice {
                Notice::Child { event, .. } => seen.push(event),
                Notice::Violation { reason, .. } => violation = Some(reason),
                _ => unreachable!(),
            }
        }
        (seen, violation)
    }

    #[test]
    fn the_program_exit_code_reaches_the_reaper_without_the_notices() {
        let end = EventsEnd::default();
        let (sender, inbox) = mpsc::channel();
        let wire = b"{\"event\":\"ready\"}\n{\"event\":\"program_exited\",\"code\":7}\n";
        read_events(&wire[..], 1, &sender, &end);
        // Not yet at the end of the channel: the reaper waits, then reads it.
        assert_eq!(end.program(Duration::ZERO), Some(7));
        end.end();
        assert_eq!(end.program(Duration::from_secs(5)), Some(7));
        drop(sender);
        assert_eq!(inbox.iter().count(), 2);
        // A VM whose guest sent no EXIT has no program code.
        assert_eq!(EventsEnd::default().program(Duration::ZERO), None);
    }

    #[test]
    fn well_formed_events_pass() {
        let (seen, violation) = events(
            b"{\"event\":\"ready\"}\n{\"event\":\"metrics\",\"values\":{\"vcpu_0_exits_total\":3}}\n",
        );
        assert_eq!(seen.len(), 2);
        assert_eq!(violation, None);
    }

    #[test]
    fn a_malformed_line_ends_the_child() {
        let (seen, violation) = events(b"{\"event\":\"ready\"}\nnot json\n{\"event\":\"ready\"}\n");
        assert_eq!(seen, vec![Event::Ready]);
        assert!(violation.unwrap().starts_with("malformed event"));
    }

    #[test]
    fn an_endless_line_is_refused_without_being_kept() {
        let mut wire = b"{\"event\":\"failed\",\"message\":\"".to_vec();
        wire.resize(MAX_EVENT_LINE * 4, b'a');
        let (seen, violation) = events(&wire);
        assert!(seen.is_empty());
        assert!(violation.unwrap().contains("longer than"));
    }

    #[test]
    fn counter_names_cannot_inject_or_shadow() {
        for name in [
            "a b",
            "x\\nhvf_fake 1",
            "resource_group_resident_bytes",
            "Upper",
            "9x",
            "",
        ] {
            let line = format!("{{\"event\":\"metrics\",\"values\":{{\"{name}\":1}}}}\n");
            let (seen, violation) = events(line.as_bytes());
            assert!(seen.is_empty(), "{name:?} accepted");
            assert!(violation.is_some());
        }
        let many: Vec<String> = (0..=MAX_METRICS).map(|i| format!("\"c{i}\":1")).collect();
        let line = format!(
            "{{\"event\":\"metrics\",\"values\":{{{}}}}}\n",
            many.join(",")
        );
        assert!(events(line.as_bytes()).1.unwrap().contains("counters"));
    }

    #[test]
    fn failure_messages_are_bounded_and_printable() {
        let long = "é".repeat(MAX_MESSAGE);
        let line = format!("{{\"event\":\"failed\",\"message\":\"\\u001b[2J{long}\"}}\n");
        let (seen, violation) = events(line.as_bytes());
        assert_eq!(violation, None);
        let Event::Failed { message } = &seen[0] else {
            panic!()
        };
        assert!(message.len() <= MAX_MESSAGE + '…'.len_utf8());
        assert!(message.starts_with("?[2J"));
    }

    #[test]
    fn a_flood_ends_the_child() {
        let wire = b"{\"event\":\"ready\"}\n".repeat(MAX_EVENTS_PER_SECOND as usize + 10);
        let (seen, violation) = events(&wire);
        assert_eq!(seen.len(), MAX_EVENTS_PER_SECOND as usize);
        assert!(violation.unwrap().contains("events in one second"));
    }

    #[test]
    fn a_line_cut_by_the_child_dying_is_not_an_event() {
        let (seen, violation) = events(b"{\"event\":\"ready\"}\n{\"event\":\"rea");
        assert_eq!(seen, vec![Event::Ready]);
        assert_eq!(violation.unwrap(), "event line cut short");
    }
}
