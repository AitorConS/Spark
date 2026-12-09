// SPDX-License-Identifier: Apache-2.0
//! The supervisor: the HTTP API a daemon drives a VM through.
//!
//! `spark --api-sock SOCKET` does not run the guest itself. It serves the
//! API and runs the VM in a child process (the same executable in its
//! internal `--vmm-child` role), for three reasons:
//!
//! - the API outlives the VMM, so a crash is reported as `Failed` or
//!   `Exited` with an exit code instead of a dead socket;
//! - `limits` are enforced from outside the process the guest could
//!   compromise, on the VMM's whole process group;
//! - the VMM child can be confined to what one VM needs, while the
//!   supervisor keeps what staging and the API need.
//!
//! The API is the first Spark's (modelled on Firecracker's): the same
//! endpoints, JSON shapes, state names and fault codes. Everything happens
//! on one thread, in `Supervisor::run`: requests, the child's events and
//! timers are handled strictly one after another, so the state machine has
//! no interleavings to reason about. Other threads only do blocking I/O and
//! feed that loop.

pub mod protocol;

mod guest;
mod http;
mod operations;
pub(crate) mod transport;

pub use imp::serve;

use imp::Notice;

mod imp {
    use super::guest::{self, Guest, StartTask};
    use super::http::{self, HttpError, Request, Response};
    use super::operations::{self, Operations};
    use super::protocol::{Command, Event};
    use super::transport::{self, Listener};
    use crate::jsonconfig::{self, Config};
    use crate::staging::Workspace;
    use crate::{procstat, snapshot, termination};
    use serde_json::{Value, json};
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Arc, mpsc};
    use std::time::{Duration, Instant};

    /// A VMM child that has not reported `ready` by then has failed to boot.
    const START_TIMEOUT: Duration = Duration::from_secs(30);
    /// Where, in the work directory, the child leaves a capture.
    const CAPTURE_DIR: &str = "snapshot";
    /// How long the loop sleeps when nothing happens; the resolution of its
    /// timers.
    const TICK: Duration = Duration::from_millis(5);
    /// The loop always answers; this only bounds a connection thread's wait
    /// if the supervisor is exiting.
    const REPLY_TIMEOUT: Duration = Duration::from_secs(10);
    /// How long a `Quit` waits for answers being written to go out.
    const QUIT_ANSWER: Duration = Duration::from_secs(1);

    /// Everything the supervisor's loop reacts to.
    pub enum Notice {
        Request {
            request: Request,
            reply: mpsc::Sender<Response>,
        },
        Started {
            generation: u64,
            result: Result<Box<Guest>, String>,
        },
        Child {
            generation: u64,
            event: Event,
        },
        /// The child broke the channel's rules: it is ended.
        Violation {
            generation: u64,
            reason: String,
        },
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
    enum State {
        #[serde(rename = "Not started")]
        NotStarted,
        Starting,
        Running,
        Pausing,
        Paused,
        Resuming,
        Snapshotting,
        Restoring,
        Stopping,
        Exited,
        Failed,
    }

    impl State {
        fn metric_name(self) -> &'static str {
            match self {
                Self::NotStarted => "not_started",
                Self::Starting => "starting",
                Self::Running => "running",
                Self::Pausing => "pausing",
                Self::Paused => "paused",
                Self::Resuming => "resuming",
                Self::Snapshotting => "snapshotting",
                Self::Restoring => "restoring",
                Self::Stopping => "stopping",
                Self::Exited => "exited",
                Self::Failed => "failed",
            }
        }
    }

    fn fault(code: &str, message: impl Into<String>) -> Value {
        json!({"fault_code": code, "fault_message": message.into()})
    }

    fn conflict(code: &str, message: &str) -> Response {
        Response::json(409, &fault(code, message))
    }

    /// Time spent in each state, for `GET /metrics`.
    struct Residence {
        started: Instant,
        entered: Instant,
        state: State,
        totals: BTreeMap<&'static str, f64>,
        transitions: u64,
    }

    struct Supervisor {
        /// The configuration as JSON, so the API can replace it by section.
        config: Value,
        state: State,
        exit_code: Option<i32>,
        last_error: Option<Value>,
        operation_id: u64,
        operations: Operations,
        /// When the guest must have powered off, and whether to kill it then.
        shutdown_deadline: Option<(Instant, bool)>,
        shutdown_delivered: bool,
        /// The snapshot directory being written.
        capture_path: Option<PathBuf>,
        guest: Option<Box<Guest>>,
        /// A start (or restore) that has not produced a child yet.
        pending: Option<StartTask>,
        /// Distinguishes this child's events from a previous one's.
        generation: u64,
        work: Arc<Workspace>,
        notices: mpsc::Sender<Notice>,
        residence: Residence,
        requests: u64,
        connections: Arc<AtomicUsize>,
        rejected: Arc<AtomicU64>,
        staging: Duration,
        start_requested: Instant,
        /// Set by the `Quit` action: the loop ends as on SIGTERM.
        quit: bool,
    }

    /// Serves the API on `socket` until SIGTERM or SIGINT, starting the VM
    /// at once when a configuration is given.
    pub fn serve(socket: &Path, initial: Option<Config>) -> Result<u8, String> {
        let api = transport::bind(socket)?;
        termination::install();
        // Before the first request is read and the first VMM started.
        crate::sandbox::supervisor()?;
        let (notices, inbox) = mpsc::channel();
        let connections = Arc::new(AtomicUsize::new(0));
        let rejected = Arc::new(AtomicU64::new(0));
        accept_connections(
            api.acceptor().map_err(|e| format!("API socket: {e}"))?,
            notices.clone(),
            connections.clone(),
            rejected.clone(),
        )?;
        let config = match &initial {
            Some(config) => serde_json::to_value(config).map_err(|e| e.to_string())?,
            None => json!({
                "drives": [],
                "security": jsonconfig::Security::default(),
                "limits": jsonconfig::Limits::default(),
            }),
        };
        let mut supervisor = Supervisor {
            config,
            state: State::NotStarted,
            exit_code: None,
            last_error: None,
            operation_id: 0,
            operations: Operations::default(),
            shutdown_deadline: None,
            shutdown_delivered: false,
            capture_path: None,
            guest: None,
            pending: None,
            generation: 0,
            work: Arc::new(Workspace::new()?),
            notices,
            residence: Residence {
                started: Instant::now(),
                entered: Instant::now(),
                state: State::NotStarted,
                totals: BTreeMap::new(),
                transitions: 0,
            },
            requests: 0,
            connections,
            rejected,
            staging: Duration::ZERO,
            start_requested: Instant::now(),
            quit: false,
        };
        if initial.is_some() {
            supervisor.begin_start(None)?;
        }
        eprintln!("Spark API: {}", socket.display());
        supervisor.run(&inbox);
        // The answer to `Quit` is written by its connection's thread, which
        // the process must not end under.
        let quitting = Instant::now() + QUIT_ANSWER;
        while supervisor.connections.load(Ordering::SeqCst) > 0 && Instant::now() < quitting {
            std::thread::sleep(Duration::from_millis(5));
        }
        // Dropping the supervisor ends the VM and removes its workspace;
        // dropping `api` removes the socket.
        drop(supervisor);
        drop(api);
        Ok(0)
    }

    /// Accepts connections and turns each into one [`Notice::Request`].
    fn accept_connections<L: Listener>(
        listener: L,
        notices: mpsc::Sender<Notice>,
        connections: Arc<AtomicUsize>,
        rejected: Arc<AtomicU64>,
    ) -> Result<(), String> {
        std::thread::Builder::new()
            .name("api-accept".into())
            .spawn(move || {
                loop {
                    let mut stream = match listener.accept(http::DEADLINE) {
                        Ok(stream) => stream,
                        Err(_) => {
                            // Out of descriptors, most likely: let
                            // connections finish instead of spinning.
                            std::thread::sleep(Duration::from_millis(10));
                            continue;
                        }
                    };
                    // Beyond the limit a connection is closed unanswered: a
                    // client that floods the socket cannot hold threads.
                    if connections.fetch_add(1, Ordering::SeqCst) >= http::MAX_CONNECTIONS {
                        connections.fetch_sub(1, Ordering::SeqCst);
                        rejected.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    let (notices, open) = (notices.clone(), connections.clone());
                    let spawned = std::thread::Builder::new()
                        .name("api".into())
                        .spawn(move || {
                            let deadline = Instant::now() + http::DEADLINE;
                            let response = match http::read_request(&mut stream, deadline) {
                                Ok(request) => {
                                    let (reply, answer) = mpsc::channel();
                                    notices
                                        .send(Notice::Request { request, reply })
                                        .ok()
                                        .and_then(|()| answer.recv_timeout(REPLY_TIMEOUT).ok())
                                }
                                Err(HttpError::Bad(message)) => Some(Response::fault(400, message)),
                                Err(HttpError::Gone) => None,
                            };
                            if let Some(response) = response {
                                let _ = http::write_response(&mut stream, &response);
                            }
                            open.fetch_sub(1, Ordering::SeqCst);
                        });
                    if spawned.is_err() {
                        connections.fetch_sub(1, Ordering::SeqCst);
                        rejected.fetch_add(1, Ordering::Relaxed);
                    }
                }
            })
            .map(|_| ())
            .map_err(|e| format!("API thread: {e}"))
    }

    impl Supervisor {
        fn run(&mut self, inbox: &mpsc::Receiver<Notice>) {
            while termination::pending().is_none() && !self.quit {
                match inbox.recv_timeout(TICK) {
                    Ok(Notice::Request { request, reply }) => {
                        self.requests += 1;
                        let response = self
                            .handle(&request)
                            .unwrap_or_else(|message| Response::fault(400, &message));
                        let _ = reply.send(response);
                    }
                    Ok(Notice::Started { generation, result }) => self.started(generation, result),
                    Ok(Notice::Child { generation, event }) => self.child_event(generation, event),
                    Ok(Notice::Violation { generation, reason }) => {
                        self.violation(generation, reason)
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                    Err(mpsc::RecvTimeoutError::Disconnected) => return,
                }
                self.tick();
                if self.residence.state != self.state {
                    let r = &mut self.residence;
                    *r.totals.entry(r.state.metric_name()).or_default() +=
                        r.entered.elapsed().as_secs_f64();
                    r.state = self.state;
                    r.entered = Instant::now();
                    r.transitions += 1;
                }
            }
        }

        fn typed_config(&self) -> Result<Config, String> {
            serde_json::from_value(self.config.clone()).map_err(|e| e.to_string())
        }

        fn busy(&self) -> bool {
            self.guest.is_some() || self.pending.is_some()
        }

        fn accepted(&self) -> Response {
            Response::json(
                202,
                &json!({"operation_id": self.operation_id, "state": self.state}),
            )
        }

        /// Starts the VM, or restores it from the snapshot in `restore`.
        fn begin_start(&mut self, restore: Option<snapshot::Load>) -> Result<(), String> {
            let config = self.typed_config()?;
            self.generation += 1;
            let task = guest::start(
                config,
                self.work.clone(),
                restore.clone(),
                self.generation,
                self.notices.clone(),
            )?;
            self.pending = Some(task);
            self.operation_id = self.operations.begin(if restore.is_some() {
                "SnapshotLoad"
            } else {
                "InstanceStart"
            });
            self.state = if restore.is_some() {
                State::Restoring
            } else {
                State::Starting
            };
            self.last_error = None;
            self.exit_code = None;
            self.shutdown_delivered = false;
            self.start_requested = Instant::now();
            Ok(())
        }

        fn start_failed(&mut self, message: String) {
            let code = if self.state == State::Restoring {
                "SNAPSHOT_FAILED"
            } else {
                "BOOT_FAILED"
            };
            self.state = State::Failed;
            self.last_error = Some(fault(code, message));
            self.operations.finish("failed", self.last_error.clone());
        }

        /// The start thread finished: there is a child, or a reason.
        fn started(&mut self, generation: u64, result: Result<Box<Guest>, String>) {
            if generation != self.generation {
                return;
            }
            let Some(task) = self.pending.take() else {
                return;
            };
            let cancelled = task.cancel.load(Ordering::Relaxed);
            match result {
                Ok(mut guest) if cancelled => {
                    // ForceStop arrived while the child was being started:
                    // its exit completes that operation.
                    guest.kill_group();
                    self.guest = Some(guest);
                }
                Ok(guest) => {
                    self.staging = self.start_requested.elapsed();
                    self.guest = Some(guest);
                }
                Err(message) if cancelled => {
                    self.state = State::Exited;
                    self.last_error = Some(fault("START_CANCELLED", message));
                    self.operations
                        .finish("succeeded", Some(json!({"start_cancelled": true})));
                }
                Err(message) => self.start_failed(message),
            }
        }

        /// A VMM that broke the event channel's rules runs code that is
        /// not Spark's: it is killed, and its operation fails.
        fn violation(&mut self, generation: u64, reason: String) {
            let Some(guest) = self.guest.as_mut().filter(|g| g.generation == generation) else {
                return;
            };
            let message = format!("the VMM broke its control protocol: {reason}");
            eprintln!("spark: {message}");
            guest.failure = Some(message.clone());
            guest.kill_group();
            self.last_error = Some(fault("VMM_PROTOCOL_VIOLATION", message));
            self.operations.finish("failed", self.last_error.clone());
        }

        fn child_event(&mut self, generation: u64, event: Event) {
            let Some(guest) = self.guest.as_mut().filter(|g| g.generation == generation) else {
                return;
            };
            let current = self.operation_id;
            match event {
                Event::Metrics { values } => guest.native = Some((values, Instant::now())),
                Event::Failed { message } => guest.failure = Some(message),
                Event::Ready if self.state == State::Starting => {
                    guest.ready = Some(guest.spawned.elapsed());
                    self.state = State::Running;
                    self.operations.finish("succeeded", None);
                }
                Event::Restored if self.state == State::Restoring => {
                    guest.ready = Some(guest.spawned.elapsed());
                    self.state = State::Paused;
                    self.operations.finish(
                        "succeeded",
                        Some(json!({
                            "restored_state": "Paused",
                            "network_reset": true,
                            "format_version": snapshot::FORMAT_VERSION,
                        })),
                    );
                }
                Event::ShutdownDelivered { op }
                    if op == current && self.shutdown_deadline.is_some() =>
                {
                    self.shutdown_delivered = true;
                }
                Event::Paused { op } if op == current && self.state == State::Pausing => {
                    self.state = State::Paused;
                    self.operations.finish("succeeded", None);
                }
                Event::Resumed { op } if op == current && self.state == State::Resuming => {
                    self.state = State::Running;
                    self.operations.finish("succeeded", None);
                }
                Event::Snapshotted { op, components }
                    if op == current && self.state == State::Snapshotting =>
                {
                    self.state = State::Paused;
                    let path = self.capture_path.take();
                    let published = match (&path, self.typed_config()) {
                        (Some(path), Ok(config)) => snapshot::publish(
                            &self.work.path().join(CAPTURE_DIR),
                            path,
                            &config,
                            components,
                            self.work.path(),
                        ),
                        (None, _) => Err("the capture has no destination".into()),
                        (_, Err(e)) => Err(e),
                    };
                    match published {
                        Ok(()) => self.operations.finish(
                            "succeeded",
                            Some(json!({
                                "snapshot_path": path,
                                "format_version": snapshot::FORMAT_VERSION,
                            })),
                        ),
                        Err(message) => {
                            self.last_error = Some(fault("SNAPSHOT_FAILED", message));
                            self.operations.finish("failed", self.last_error.clone());
                        }
                    }
                }
                Event::SnapshotFailed { op, message }
                    if op == current && self.state == State::Snapshotting =>
                {
                    self.state = State::Paused;
                    self.capture_path = None;
                    self.last_error = Some(fault("SNAPSHOT_FAILED", message));
                    self.operations.finish("failed", self.last_error.clone());
                }
                // An answer to an operation that was superseded.
                _ => {}
            }
        }

        /// Timers and the child's fate, checked after every event.
        fn tick(&mut self) {
            let Some(guest) = self.guest.as_mut() else {
                return;
            };
            if let Some(message) = guest.poll_limits() {
                self.last_error = Some(fault("RESOURCE_LIMIT", message));
                self.operations.finish("failed", self.last_error.clone());
                guest.kill_group();
            }
            if guest.ready.is_none()
                && guest.spawned.elapsed() >= START_TIMEOUT + guest.check_allowance
                && guest.failure.is_none()
            {
                let within = (START_TIMEOUT + guest.check_allowance).as_secs();
                guest.failure = Some(format!("the VMM did not report ready within {within} s"));
                guest.kill_group();
            }
            if let Some((deadline, force)) = self.shutdown_deadline
                && Instant::now() >= deadline
            {
                self.shutdown_deadline = None;
                self.last_error = Some(json!({
                    "fault_code": "SHUTDOWN_TIMEOUT",
                    "fault_message": "guest did not power off before deadline",
                    "forced": force,
                }));
                self.operations.finish("failed", self.last_error.clone());
                if force {
                    guest.kill_group();
                } else {
                    self.state = State::Running;
                }
            }
            let Some((success, status, program)) = guest.try_reap() else {
                return;
            };
            // A VM that ended cleanly reports what its program exited with;
            // one that did not reports the VMM's own status.
            let code = match program {
                Some(program) if success => program,
                _ => status,
            };
            let never_ready = guest.ready.is_none();
            let diagnostic = guest.diagnostic();
            self.guest = None;
            self.exit_code = Some(code);
            self.shutdown_deadline = None;
            self.capture_path = None;
            let forced = self.operations.expects_forced_exit();
            if never_ready && !forced {
                self.start_failed(diagnostic);
                return;
            }
            if !success && self.last_error.is_none() && !forced {
                self.last_error = Some(json!({
                    "fault_code": "VMM_EXIT",
                    "fault_message": diagnostic,
                    "exit_code": code,
                }));
            }
            self.operations.exited(success, Some(code));
            self.state = State::Exited;
        }

        fn handle(&mut self, request: &Request) -> Result<Response, String> {
            match (request.method.as_str(), request.path.as_str()) {
                ("GET", "/") => Ok(Response::json(
                    200,
                    &json!({
                        "id": "anonymous-instance",
                        "state": self.state,
                        "vmm_version": concat!(env!("CARGO_PKG_VERSION"), "-spark"),
                        "app_name": "Spark",
                        "exit_code": self.exit_code,
                        "operation_id": self.operation_id,
                        "last_error": self.last_error,
                        "shutdown_delivered": self.shutdown_delivered,
                        "api_version": "1.0",
                    }),
                )),
                ("GET", "/capabilities") => Ok(Response::json(200, &self.capabilities())),
                ("GET", "/metrics") => {
                    let sample = self.metrics();
                    Ok(if request.wants_text {
                        Response::text(prometheus(&sample))
                    } else {
                        Response::json(200, &sample)
                    })
                }
                ("GET", "/operations") => Ok(Response::json(
                    200,
                    &serde_json::to_value(self.operations.list()).map_err(|e| e.to_string())?,
                )),
                ("GET", path) if path.starts_with("/operations/") => {
                    let id: u64 = path["/operations/".len()..]
                        .parse()
                        .map_err(|_| "invalid operation id")?;
                    Ok(match self.operations.get(id) {
                        Some(op) => Response::json(
                            200,
                            &serde_json::to_value(op).map_err(|e| e.to_string())?,
                        ),
                        None => Response::json(404, &json!({"fault_code": "OPERATION_NOT_FOUND"})),
                    })
                }
                ("GET", "/vm/config") => Ok(Response::json(200, &self.config)),
                ("PUT", "/snapshot/create" | "/snapshot/load") => self.snapshot(request),
                ("PUT", "/actions") => self.action(&request.body),
                ("PUT", path) if !self.busy() => self.configure(path, &request.body),
                ("PUT", _) => Ok(Response::fault(
                    409,
                    "configuration cannot change while running",
                )),
                _ => Ok(Response::fault(404, "unsupported endpoint")),
            }
        }

        fn snapshot(&mut self, request: &Request) -> Result<Response, String> {
            #[derive(serde::Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Body {
                snapshot_path: PathBuf,
                /// Load only: drives restored onto files of the host's.
                #[serde(default)]
                drive_overrides: Vec<snapshot::DriveOverride>,
            }
            let body: Body = serde_json::from_slice(&request.body).map_err(|e| e.to_string())?;
            if !body.snapshot_path.is_absolute() {
                return Err("snapshot_path must be absolute".into());
            }
            let create = request.path == "/snapshot/create";
            if create && !body.drive_overrides.is_empty() {
                return Err("drive_overrides applies to a load".into());
            }
            if self.pending.is_some()
                || (create && self.state != State::Paused)
                || (!create && self.guest.is_some())
            {
                return Ok(conflict(
                    "INVALID_STATE",
                    "create requires Paused; load requires no active VM",
                ));
            }
            if create {
                let op = self.operation_id + 1;
                let Some(guest) = self.guest.as_mut() else {
                    return Ok(conflict("INVALID_STATE", "no active VM"));
                };
                // The child is confined to the work directory: it captures
                // there, and the snapshot is published from it.
                // A confined Windows VMM cannot remove what a failed
                // capture left there (it opens nothing by path): it is
                // cleared here.
                #[cfg(windows)]
                let _ = std::fs::remove_dir_all(self.work.path().join(CAPTURE_DIR));
                guest.send(&Command::Snapshot {
                    op,
                    path: self.work.path().join(CAPTURE_DIR),
                })?;
                self.operation_id = self.operations.begin("SnapshotCreate");
                self.state = State::Snapshotting;
                self.capture_path = Some(body.snapshot_path);
                self.last_error = None;
            } else {
                // The machine is the snapshot's; what binds it to this host
                // is what the API was given before the load.
                let restored = snapshot::restored_config(&body.snapshot_path, &self.config);
                let mut config = match restored {
                    Ok(config) => config,
                    Err(message) => return Ok(conflict("SNAPSHOT_FAILED", &message)),
                };
                // A drive named here runs on the file given, which the VMM
                // checks against the snapshot before the machine runs.
                let checked = snapshot::override_drives(&mut config, &body.drive_overrides)?;
                self.config = serde_json::to_value(&config).map_err(|e| e.to_string())?;
                self.begin_start(Some(snapshot::Load {
                    source: body.snapshot_path,
                    checked,
                }))?;
            }
            Ok(self.accepted())
        }

        fn action(&mut self, body: &[u8]) -> Result<Response, String> {
            #[derive(serde::Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Action {
                action_type: String,
                timeout_ms: Option<u64>,
                #[serde(default)]
                force_on_timeout: bool,
                signal: Option<u8>,
            }
            let action: Action = serde_json::from_slice(body).map_err(|e| e.to_string())?;
            let next = self.operation_id + 1;
            if action.signal.is_some() && action.action_type != "SendSignal" {
                return Err("only SendSignal takes a signal".into());
            }
            match action.action_type.as_str() {
                // Not an operation: the program decides what a signal
                // means, and the VM stays Running whatever it does.
                "SendSignal" => {
                    let Some(signal) = action.signal.filter(|s| (1..=64).contains(s)) else {
                        return Err("SendSignal needs a signal 1..64".into());
                    };
                    if action.timeout_ms.is_some() || action.force_on_timeout {
                        return Err("SendSignal does not accept shutdown timeout options".into());
                    }
                    let Some(guest) = self.guest.as_mut().filter(|_| self.state == State::Running)
                    else {
                        return Ok(conflict("INVALID_STATE", "SendSignal requires Running"));
                    };
                    guest.send(&Command::Signal { signal })?;
                    return Ok(Response::empty(204));
                }
                "InstanceStart" => {
                    if self.busy() {
                        return Ok(conflict("INVALID_STATE", "VM is busy"));
                    }
                    self.begin_start(None)?;
                }
                "Pause" | "Resume" => {
                    let pause = action.action_type == "Pause";
                    let required = if pause { State::Running } else { State::Paused };
                    let Some(guest) = self.guest.as_mut().filter(|_| self.state == required) else {
                        return Ok(conflict(
                            "INVALID_STATE",
                            "Pause requires Running; Resume requires Paused",
                        ));
                    };
                    if action.timeout_ms.is_some() || action.force_on_timeout {
                        return Err("pause/resume do not accept shutdown timeout options".into());
                    }
                    guest.send(&if pause {
                        Command::Pause { op: next }
                    } else {
                        Command::Resume { op: next }
                    })?;
                    self.operation_id = self.operations.begin(&action.action_type);
                    self.state = if pause {
                        State::Pausing
                    } else {
                        State::Resuming
                    };
                    self.last_error = None;
                }
                "Shutdown" => {
                    let can_shut_down = self.typed_config().is_ok_and(|c| c.can_shut_down());
                    let Some(guest) = self.guest.as_mut().filter(|_| self.state == State::Running)
                    else {
                        return Ok(conflict("INVALID_STATE", "shutdown requires Running"));
                    };
                    if !can_shut_down {
                        return Ok(conflict(
                            "UNSUPPORTED_CAPABILITY",
                            "power_button is disabled for this VM",
                        ));
                    }
                    let timeout = action.timeout_ms.unwrap_or(5000);
                    if !(1..=300_000).contains(&timeout) {
                        return Err("timeout_ms must be 1..300000".into());
                    }
                    guest.send(&Command::Shutdown { op: next })?;
                    self.operation_id = self.operations.begin("Shutdown");
                    self.state = State::Stopping;
                    self.last_error = None;
                    self.shutdown_delivered = false;
                    self.shutdown_deadline = Some((
                        Instant::now() + Duration::from_millis(timeout),
                        action.force_on_timeout,
                    ));
                }
                // Ends the supervisor as SIGTERM does, for hosts that have
                // no signal to send it (Windows): a VM still running is
                // asked to shut down, then killed, and the workspace and
                // the socket are removed.
                "Quit" => {
                    if action.timeout_ms.is_some() || action.force_on_timeout {
                        return Err("Quit does not accept shutdown timeout options".into());
                    }
                    self.quit = true;
                    return Ok(Response::empty(204));
                }
                "Stop" | "ForceStop" => {
                    if !self.busy()
                        || (self.state == State::Stopping && self.shutdown_deadline.is_none())
                    {
                        return Ok(conflict("INVALID_STATE", "no cancellable VM operation"));
                    }
                    self.shutdown_deadline = None;
                    self.capture_path = None;
                    self.operation_id = self.operations.begin("ForceStop");
                    if let Some(task) = &self.pending {
                        task.cancel.store(true, Ordering::Relaxed);
                    }
                    if let Some(guest) = self.guest.as_mut() {
                        guest.kill_group();
                    }
                    self.state = State::Stopping;
                }
                _ => {
                    return Err(
                        "unsupported action; use InstanceStart, Shutdown, ForceStop, Pause, Resume, SendSignal or Quit"
                            .into(),
                    );
                }
            }
            Ok(self.accepted())
        }

        /// Replaces one section of the configuration of a VM that is not
        /// running. Each section is checked alone here and as a whole when
        /// the VM starts.
        fn configure(&mut self, path: &str, body: &[u8]) -> Result<Response, String> {
            fn check<T: serde::de::DeserializeOwned>(value: &Value) -> Result<T, String> {
                serde_json::from_value(value.clone()).map_err(|e| e.to_string())
            }
            let value: Value = serde_json::from_slice(body).map_err(|e| e.to_string())?;
            match path {
                "/limits" => {
                    let limits: jsonconfig::Limits = check(&value)?;
                    limits.validate()?;
                    self.config["limits"] =
                        serde_json::to_value(limits).map_err(|e| e.to_string())?;
                }
                "/security" => {
                    check::<jsonconfig::Security>(&value)?.validate()?;
                    self.config["security"] = value;
                }
                "/boot-source" => {
                    check::<jsonconfig::BootSource>(&value)?;
                    self.config["boot-source"] = value;
                }
                "/machine-config" => {
                    check::<jsonconfig::Machine>(&value)?;
                    self.config["machine-config"] = value;
                }
                "/firmware" => {
                    check::<BTreeMap<String, PathBuf>>(&value)?;
                    self.config["firmware"] = value;
                }
                "/network-interfaces" => {
                    check::<Vec<jsonconfig::Network>>(&value)?;
                    self.config["network-interfaces"] = value;
                }
                "/hvf" => {
                    check::<jsonconfig::Options>(&value)?;
                    self.config["hvf"] = value;
                }
                "/profile" => {
                    check::<jsonconfig::ProfileName>(&value)?;
                    self.config["profile"] = value;
                }
                path if path.starts_with("/drives/") => {
                    let drive: jsonconfig::Drive = check(&value)?;
                    if drive.drive_id != path["/drives/".len()..] {
                        return Err("drive_id does not match URL".into());
                    }
                    let drives = self.config["drives"]
                        .as_array_mut()
                        .ok_or("invalid drives state")?;
                    let existing = drives.iter().position(|d| d["drive_id"] == drive.drive_id);
                    match existing {
                        Some(i) => drives[i] = value,
                        None if drives.len() >= jsonconfig::MAX_DRIVES => {
                            return Err(format!(
                                "at most {} drives are supported",
                                jsonconfig::MAX_DRIVES
                            ));
                        }
                        None => drives.push(value),
                    }
                }
                _ => return Ok(Response::fault(404, "unsupported endpoint")),
            }
            Ok(Response::empty(204))
        }

        fn capabilities(&self) -> Value {
            let stream = self.config["network-interfaces"]
                .as_array()
                .is_some_and(|nets| nets.iter().any(|n| n["backend"] == "unix-stream"));
            let development = self.config["security"]["mode"] == "development";
            let mut value = jsonconfig::static_capabilities();
            let extra = json!({
                "unix_stream": {
                    "framing": "u32be-length-ethernet",
                    "max_frame_bytes": 65536,
                    "snapshots": snapshot::AVAILABLE,
                    "policy": "external-switch",
                },
                "snapshots": snapshot::AVAILABLE,
                "snapshot_format_version": snapshot::FORMAT_VERSION,
                "snapshot_restore_state": "Paused",
                // `drive_overrides` in `PUT /snapshot/load`.
                "snapshot_drive_overrides": snapshot::AVAILABLE,
                "pause": true,
                "guest_shutdown": true,
                "shutdown_transport": if self.config["profile"] == "v1" {
                    "control-channel"
                } else {
                    "virtio-input-key-power"
                },
                "operation_history": operations::HISTORY,
                "metrics_formats": ["json", "prometheus"],
                // What confines the VMM and the network helper on this
                // host; development mode leaves the VMM as a plain process.
                "isolation_available": crate::sandbox::mechanism(),
                "isolation": if self.guest.is_none() {
                    "not-running"
                } else if development {
                    "process"
                } else {
                    crate::sandbox::mechanism()
                },
                "network_policy": if stream {
                    "external-switch-unix-capability"
                } else if development {
                    "unrestricted-development"
                } else {
                    "deny-by-default-ipv4"
                },
                "development_mode": true,
                "limits": {
                    "hard_per_process": ["open_files", "file_size_bytes"],
                    "cpu_enforcement": "reactive-group",
                    "rss_scope": "vmm-process-group",
                    "rss_enforcement": "reactive",
                    "rss_sample_interval_ms": 100,
                    "cpu_priority": "nice",
                    "io_scope": "aggregate-virtio-devices",
                },
            });
            if let (Some(all), Value::Object(extra)) = (value.as_object_mut(), extra) {
                all.extend(extra);
            }
            value
        }

        fn metrics(&self) -> Value {
            let r = &self.residence;
            let elapsed = r.entered.elapsed().as_secs_f64();
            let mut value = json!({
                "uptime_seconds": r.started.elapsed().as_secs_f64(),
                "http_requests_total": self.requests,
                "state_transitions_total": r.transitions,
                "http_connections": self.connections.load(Ordering::Relaxed),
                "http_rejected_connections_total": self.rejected.load(Ordering::Relaxed),
                "state_duration_seconds": elapsed,
            });
            for (state, total) in &r.totals {
                value[format!("state_{state}_seconds_total")] = json!(total);
            }
            let name = r.state.metric_name();
            value[format!("state_{name}_seconds_total")] =
                json!(r.totals.get(name).copied().unwrap_or(0.0) + elapsed);
            let processes = [
                ("supervisor", Some(std::process::id())),
                ("vmm", self.guest.as_ref().map(|g| g.pid())),
            ];
            for (name, pid) in processes {
                if let Some(usage) = pid.and_then(procstat::process) {
                    value[format!("{name}_resident_bytes")] = json!(usage.resident_bytes);
                    value[format!("{name}_cpu_nanoseconds_total")] = json!(usage.cpu_ns);
                }
            }
            self.operations.metrics(&mut value);
            if let Some(guest) = &self.guest {
                value["startup_staging_microseconds"] = json!(self.staging.as_micros() as u64);
                if let Some(ready) = guest.ready {
                    value["startup_vmm_microseconds"] = json!(ready.as_micros() as u64);
                }
                if let Some((native, at)) = &guest.native {
                    for (name, count) in native {
                        value[name.as_str()] = json!(count);
                    }
                    value["native_sample_age_seconds"] = json!(at.elapsed().as_secs_f64());
                }
                value["resource_group_resident_bytes"] = json!(guest.watchdog.rss_bytes);
                value["resource_group_cpu_nanoseconds_total"] = json!(guest.watchdog.cpu_ns);
                value["resource_monitor_samples_total"] = json!(guest.watchdog.samples);
            }
            value
        }
    }

    /// The metrics as Prometheus text. The `hvf_` prefix is the first
    /// Spark's and is what existing scrapers match.
    fn prometheus(sample: &Value) -> String {
        let mut text = String::new();
        for (name, value) in sample.as_object().into_iter().flatten() {
            if value.is_number() {
                text.push_str(&format!("hvf_{name} {value}\n"));
            }
        }
        text
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn states_serialize_as_the_daemon_expects() {
            assert_eq!(json!(State::NotStarted), "Not started");
            assert_eq!(json!(State::Running), "Running");
            assert_eq!(json!(State::Exited), "Exited");
        }

        #[test]
        fn prometheus_text_has_one_prefixed_line_per_number() {
            let text = prometheus(&json!({"a_total": 3, "b_seconds": 0.5, "name": "x"}));
            assert_eq!(text, "hvf_a_total 3\nhvf_b_seconds 0.5\n");
        }
    }
}
