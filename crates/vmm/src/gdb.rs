// SPDX-License-Identifier: Apache-2.0
//! A GDB remote stub: `spark run --gdb 127.0.0.1:1234`.
//!
//! Each vCPU is a thread of one process, in all-stop mode: when one vCPU
//! stops, all of them are stopped before the debugger hears about it.
//!
//! A hypervisor only lets the thread that owns a vCPU touch its registers,
//! so the work is split in two. The [`Hub`] is where vCPU threads park
//! while the debugger has the machine stopped; a parked thread runs the
//! register jobs the server hands it. The server thread speaks the protocol
//! and reads guest memory itself, translating virtual addresses by walking
//! the guest's page tables.
//!
//! The debugger is an unauthenticated control channel over the whole guest:
//! it listens only where the user asks, loopback by default.

use crate::machine::Control;
use spark_core::mem::GuestMemory;
use spark_hv::{DebugConfig, DebugStop, Vcpu, WatchKind};
use std::collections::BTreeMap;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

/// Where the stub listens and whether the guest waits for a debugger.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GdbSpec {
    pub addr: SocketAddr,
    /// vCPUs stay parked before their first instruction until a debugger
    /// resumes them.
    pub wait: bool,
}

/// Parses `[host:]port`; without a host the stub listens on loopback.
pub fn parse_addr(text: &str) -> Result<SocketAddr, String> {
    let full = if text.contains(':') {
        text.to_string()
    } else {
        format!("127.0.0.1:{text}")
    };
    full.parse()
        .map_err(|_| format!("--gdb: {text} is not an address:port"))
}

/// Largest packet accepted and announced.
const PACKET_SIZE: usize = 0x4000;
/// How long a parked vCPU or the server sleeps between looks at whether the
/// VM ended.
const TICK: Duration = Duration::from_millis(50);

enum Job {
    ReadRegisters,
    WriteRegisters(Vec<u8>),
    TranslationRegisters,
    Capacity,
}

enum Answer {
    Registers(Result<Vec<u8>, String>),
    Done(Result<(), String>),
    Translation(Result<[u64; 4], String>),
    Capacity((usize, usize)),
}

#[derive(Default)]
struct Cpu {
    /// The vCPU has reached its first instruction.
    started: bool,
    exited: bool,
    /// The debugger wants this vCPU stopped.
    hold: bool,
    parked: bool,
    /// Run one instruction when released.
    step: bool,
    /// Keep interrupts out of that instruction.
    step_masked: bool,
    /// The vCPU's debug registers are set up for a step.
    stepping: bool,
    /// Version of the breakpoint set the vCPU has applied.
    applied: u64,
    job: Option<Job>,
    answer: Option<Answer>,
}

struct State {
    cpus: Vec<Cpu>,
    /// The first stop since the vCPUs were last released.
    event: Option<(usize, DebugStop)>,
    /// Breakpoints and watchpoints; `single_step` is per vCPU.
    config: DebugConfig,
    version: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Action {
    Stay,
    Continue,
    Step,
}

/// Where vCPU threads and the debugger meet.
pub struct Hub {
    control: Arc<Control>,
    state: Mutex<State>,
    change: Condvar,
}

impl Hub {
    pub fn new(control: Arc<Control>, cpus: u32, wait: bool) -> Self {
        let cpus = (0..cpus)
            .map(|_| Cpu {
                hold: wait,
                ..Cpu::default()
            })
            .collect();
        Self {
            control,
            state: Mutex::new(State {
                cpus,
                event: None,
                config: DebugConfig::default(),
                version: 0,
            }),
            change: Condvar::new(),
        }
    }

    /// Called by a vCPU thread before its first instruction and after every
    /// exit. Parks while the debugger holds the vCPU and runs its jobs.
    /// `advanced` says the exit emulated an instruction, which completes a
    /// pending single step the hypervisor will not report.
    pub fn enter(
        &self,
        index: usize,
        vcpu: &mut dyn Vcpu,
        stop: Option<DebugStop>,
        advanced: bool,
    ) -> Result<(), String> {
        let mut state = self.state.lock().unwrap();
        state.cpus[index].started = true;
        let stop = stop.or((advanced && state.cpus[index].step).then_some(DebugStop::Step));
        if let Some(stop) = stop {
            state.cpus[index].step = false;
            if state.event.is_none() {
                state.event = Some((index, stop));
            }
            for cpu in &mut state.cpus {
                cpu.hold = true;
            }
            self.change.notify_all();
            self.control.kick_all();
        }
        loop {
            if !state.cpus[index].hold || self.control.exit_code().is_some() {
                break;
            }
            if !state.cpus[index].parked {
                state.cpus[index].parked = true;
                self.change.notify_all();
            }
            if let Some(job) = state.cpus[index].job.take() {
                drop(state);
                let answer = match job {
                    Job::ReadRegisters => {
                        Answer::Registers(vcpu.debug_read_registers().map_err(|e| e.to_string()))
                    }
                    Job::WriteRegisters(data) => {
                        Answer::Done(vcpu.debug_write_registers(&data).map_err(|e| e.to_string()))
                    }
                    Job::TranslationRegisters => Answer::Translation(
                        vcpu.debug_translation_registers()
                            .map_err(|e| e.to_string()),
                    ),
                    Job::Capacity => Answer::Capacity(vcpu.debug_capacity()),
                };
                state = self.state.lock().unwrap();
                state.cpus[index].answer = Some(answer);
                self.change.notify_all();
                continue;
            }
            state = self.change.wait_timeout(state, TICK).unwrap().0;
        }
        let version = state.version;
        let cpu = &mut state.cpus[index];
        cpu.parked = false;
        let step = cpu.step;
        if cpu.applied != version || step || cpu.stepping {
            cpu.applied = version;
            cpu.stepping = step;
            let mut config = state.config.clone();
            config.single_step = step;
            config.step_masks_interrupts = step && state.cpus[index].step_masked;
            drop(state);
            vcpu.set_debug(&config).map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    /// Called by a vCPU thread when it ends.
    pub fn exited(&self, index: usize) {
        let mut state = self.state.lock().unwrap();
        state.cpus[index].exited = true;
        state.cpus[index].parked = false;
        self.change.notify_all();
    }

    fn ended(&self) -> bool {
        self.control.exit_code().is_some()
    }

    /// Stops every vCPU and waits until each one that runs has parked.
    /// Returns false when the VM ended instead.
    fn stop_all(&self) -> bool {
        let mut state = self.state.lock().unwrap();
        for cpu in &mut state.cpus {
            cpu.hold = true;
        }
        loop {
            if self.ended() {
                return false;
            }
            let live = |c: &Cpu| c.started && !c.exited;
            // The boot vCPU first: a secondary's thread can reach the hub
            // before it, and one waiting to be started (x86 INIT/SIPI)
            // would never finish a step the debugger asked of it.
            let boot_ready = state.cpus.first().is_none_or(|c| c.started || c.exited);
            if boot_ready
                && state.cpus.iter().any(live)
                && state.cpus.iter().all(|c| !live(c) || c.parked)
            {
                return true;
            }
            // A vCPU may be on its way into the guest: kick until it parks.
            self.control.kick_all();
            state = self
                .change
                .wait_timeout(state, Duration::from_millis(2))
                .unwrap()
                .0;
        }
    }

    /// Releases vCPUs. `masked` lists the stepping ones whose instruction
    /// can run with interrupts masked.
    fn release(&self, actions: &[Action], masked: &[usize]) {
        let mut state = self.state.lock().unwrap();
        state.event = None;
        for (index, (cpu, action)) in state.cpus.iter_mut().zip(actions).enumerate() {
            match action {
                Action::Stay => {}
                Action::Continue | Action::Step => {
                    cpu.hold = false;
                    cpu.step = *action == Action::Step;
                    cpu.step_masked = cpu.step && masked.contains(&index);
                }
            }
        }
        self.change.notify_all();
    }

    /// The stop that ended the last release, once every vCPU has parked.
    fn stopped(&self) -> Option<(usize, DebugStop)> {
        let state = self.state.lock().unwrap();
        let event = state.event?;
        state
            .cpus
            .iter()
            .all(|c| !c.started || c.exited || c.parked)
            .then_some(event)
    }

    fn job(&self, index: usize, job: Job) -> Result<Answer, String> {
        let mut state = self.state.lock().unwrap();
        match state.cpus.get(index) {
            Some(cpu) if cpu.parked => {}
            _ => return Err("the thread is not stopped".into()),
        }
        state.cpus[index].answer = None;
        state.cpus[index].job = Some(job);
        self.change.notify_all();
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(answer) = state.cpus[index].answer.take() {
                return Ok(answer);
            }
            if self.ended() || Instant::now() > deadline {
                state.cpus[index].job = None;
                return Err("the vCPU did not answer".into());
            }
            state = self.change.wait_timeout(state, TICK).unwrap().0;
        }
    }

    fn set_config(&self, config: DebugConfig) {
        let mut state = self.state.lock().unwrap();
        state.config = config;
        state.version += 1;
    }

    /// Indexes of the vCPUs the debugger can see.
    fn threads(&self) -> Vec<usize> {
        let state = self.state.lock().unwrap();
        (0..state.cpus.len())
            .filter(|&i| state.cpus[i].started && !state.cpus[i].exited)
            .collect()
    }
}

/// The stub's listening socket. Made before the VMM is confined: in a
/// Linux jail it then stays in the host's network namespace, where the
/// debugger is, and nothing after confinement needs to bind.
pub fn listen(addr: SocketAddr) -> Result<TcpListener, String> {
    let listener = TcpListener::bind(addr).map_err(|e| format!("--gdb {addr}: {e}"))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("--gdb: {e}"))?;
    Ok(listener)
}

/// Starts the stub's listener thread on `listener` (from [`listen`]). It
/// ends with the VM, after telling a connected debugger how the VM ended:
/// join it before the process exits.
pub fn serve(
    listener: TcpListener,
    hub: Arc<Hub>,
    mem: GuestMemory,
) -> Result<std::thread::JoinHandle<()>, String> {
    let addr = listener.local_addr().map_err(|e| format!("--gdb: {e}"))?;
    eprintln!("spark: waiting for a debugger on {addr}");
    std::thread::Builder::new()
        .name("gdb".into())
        .spawn(move || {
            while !hub.ended() {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let mut session = Session::new(stream, hub.clone(), mem.clone());
                        if let Err(e) = session.run() {
                            eprintln!("spark: debugger session ended: {e}");
                        }
                        session.detach();
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => std::thread::sleep(TICK),
                    Err(e) => {
                        eprintln!("spark: debugger listener: {e}");
                        return;
                    }
                }
            }
        })
        .map_err(|e| format!("debugger thread: {e}"))
}

struct SoftBreak {
    phys: u64,
    original: Vec<u8>,
}

struct Session {
    stream: TcpStream,
    hub: Arc<Hub>,
    mem: GuestMemory,
    /// Bytes received and not yet consumed.
    input: Vec<u8>,
    no_ack: bool,
    pending_no_ack: bool,
    /// Thread (vCPU index) of register and memory packets.
    current: usize,
    /// Thread of `c` and `s`; `None` is all of them.
    resume_thread: Option<usize>,
    last_stop: (usize, DebugStop),
    software: BTreeMap<u64, SoftBreak>,
    breakpoints: Vec<u64>,
    /// Software breakpoints that became hardware ones because their
    /// address was not mapped when they were set.
    promoted: Vec<u64>,
    watchpoints: Vec<(u64, u64, WatchKind)>,
    /// Memory packets address physical memory (`Qqemu.PhyMemMode`).
    physical: bool,
    /// The client understands `swbreak` and `hwbreak` stop reasons.
    reasons: bool,
    /// `SPARK_GDB_TRACE` is set: log every packet and its reply.
    trace: bool,
}

/// What handling a packet leads to.
enum Next {
    Reply(String),
    /// The vCPUs were released; wait for a stop.
    Running,
    /// The session is over.
    Close,
}

fn hex(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len() * 2);
    for b in data {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(text.get(i..i + 2)?, 16).ok())
        .collect()
}

fn num(text: &str) -> Option<u64> {
    u64::from_str_radix(text, 16).ok()
}

impl Session {
    fn new(stream: TcpStream, hub: Arc<Hub>, mem: GuestMemory) -> Self {
        Self {
            stream,
            hub,
            mem,
            input: Vec::new(),
            no_ack: false,
            pending_no_ack: false,
            current: 0,
            resume_thread: None,
            last_stop: (0, DebugStop::Step),
            software: BTreeMap::new(),
            breakpoints: Vec::new(),
            promoted: Vec::new(),
            watchpoints: Vec::new(),
            physical: false,
            reasons: false,
            trace: std::env::var_os("SPARK_GDB_TRACE").is_some(),
        }
    }

    fn run(&mut self) -> Result<(), String> {
        self.stream
            .set_nonblocking(false)
            .and_then(|()| self.stream.set_nodelay(true))
            .and_then(|()| self.stream.set_read_timeout(Some(TICK)))
            .map_err(|e| e.to_string())?;
        if !self.hub.stop_all() {
            return Ok(());
        }
        self.current = self.hub.threads().first().copied().unwrap_or(0);
        self.last_stop = (self.current, DebugStop::Step);
        loop {
            let Some(packet) = self.read_packet(false)? else {
                return Ok(());
            };
            let next = self.handle(&packet);
            if self.trace {
                match &next {
                    Next::Reply(reply) => eprintln!("gdb: {packet:?} -> {reply:?}"),
                    Next::Running => eprintln!("gdb: {packet:?} -> (running)"),
                    Next::Close => eprintln!("gdb: {packet:?} -> (close)"),
                }
            }
            match next {
                Next::Reply(reply) => self.send(&reply)?,
                Next::Close => return Ok(()),
                Next::Running => {
                    let reply = self.wait_for_stop()?;
                    if self.trace {
                        eprintln!("gdb: stop -> {reply:?}");
                    }
                    self.send(&reply)?;
                    if reply.starts_with('W') {
                        return Ok(());
                    }
                }
            }
        }
    }

    /// Leaves the guest as if no debugger had been there, and running.
    fn detach(&mut self) {
        if self.hub.ended() {
            return;
        }
        if self.hub.stop_all() {
            for (_, saved) in std::mem::take(&mut self.software) {
                let _ = self.mem.write(saved.phys, &saved.original);
            }
            self.breakpoints.clear();
            self.promoted.clear();
            self.watchpoints.clear();
            self.publish();
        }
        let count = self.hub.state.lock().unwrap().cpus.len();
        self.hub.release(&vec![Action::Continue; count], &[]);
    }

    /// Releases vCPUs, deciding for each one that steps whether its
    /// instruction can run with interrupts masked.
    fn resume(&mut self, actions: &[Action]) {
        let selected = self.current;
        let mut masked = Vec::new();
        for (index, action) in actions.iter().enumerate() {
            if *action != Action::Step {
                continue;
            }
            self.current = index;
            let pc = self.registers().ok().and_then(|r| {
                let (offset, size) = arch::register(arch::PC)?;
                Some(u64::from_le_bytes(
                    r.get(offset..offset + size)?.try_into().ok()?,
                ))
            });
            let code = pc.and_then(|pc| self.read_memory(pc, arch::INSTRUCTION_MAX));
            if code.is_some_and(|code| arch::step_can_mask_interrupts(&code)) {
                masked.push(index);
            }
        }
        self.current = selected;
        self.hub.release(actions, &masked);
    }

    fn publish(&self) {
        self.hub.set_config(DebugConfig {
            single_step: false,
            step_masks_interrupts: false,
            software_breakpoints: !self.software.is_empty(),
            breakpoints: self.breakpoints.clone(),
            watchpoints: self.watchpoints.clone(),
        });
    }

    /// Reads more bytes. `Ok(false)` is a timeout.
    fn fill(&mut self) -> Result<bool, String> {
        let mut buf = [0u8; 4096];
        match self.stream.read(&mut buf) {
            Ok(0) => Err("the debugger closed the connection".into()),
            Ok(n) => {
                self.input.extend_from_slice(&buf[..n]);
                Ok(true)
            }
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => Ok(false),
            Err(e) if e.kind() == ErrorKind::Interrupted => Ok(false),
            Err(e) => Err(e.to_string()),
        }
    }

    /// The next packet's payload. With `poll`, returns `None` when nothing
    /// complete has arrived; otherwise `None` means the VM ended. An
    /// interrupt byte is returned as the packet `"\x03"`.
    fn read_packet(&mut self, poll: bool) -> Result<Option<String>, String> {
        loop {
            // Acknowledgements and noise before a packet start.
            while let Some(&b) = self.input.first() {
                if b == b'$' {
                    break;
                }
                self.input.remove(0);
                if b == 3 {
                    return Ok(Some("\x03".into()));
                }
            }
            if let Some(end) = self.input.iter().position(|&b| b == b'#')
                && self.input.len() >= end + 3
            {
                let body: Vec<u8> = self.input[1..end].to_vec();
                let given = std::str::from_utf8(&self.input[end + 1..end + 3])
                    .ok()
                    .and_then(|s| u8::from_str_radix(s, 16).ok());
                self.input.drain(..end + 3);
                let sum = body.iter().fold(0u8, |a, &b| a.wrapping_add(b));
                if given != Some(sum) {
                    if !self.no_ack {
                        self.stream.write_all(b"-").map_err(|e| e.to_string())?;
                    }
                    continue;
                }
                if !self.no_ack {
                    self.stream.write_all(b"+").map_err(|e| e.to_string())?;
                }
                // Binary payloads (`X`) are not used: packets are text.
                return Ok(Some(String::from_utf8_lossy(&body).into_owned()));
            }
            if self.input.len() > PACKET_SIZE + 16 {
                return Err("oversized packet".into());
            }
            if !self.fill()? {
                if poll {
                    return Ok(None);
                }
                if self.hub.ended() {
                    return Ok(None);
                }
            }
        }
    }

    fn send(&mut self, payload: &str) -> Result<(), String> {
        let sum = payload.bytes().fold(0u8, |a, b| a.wrapping_add(b));
        let packet = format!("${payload}#{sum:02x}");
        self.stream
            .write_all(packet.as_bytes())
            .map_err(|e| e.to_string())?;
        if self.pending_no_ack {
            self.pending_no_ack = false;
            self.no_ack = true;
        }
        Ok(())
    }

    /// Waits for the released vCPUs to stop, the VM to end or the debugger
    /// to interrupt, and builds the stop reply.
    fn wait_for_stop(&mut self) -> Result<String, String> {
        loop {
            if let Some(code) = self.hub.control.exit_code() {
                return Ok(format!("W{code:02x}"));
            }
            if let Some((index, stop)) = self.hub.stopped() {
                self.last_stop = (index, stop);
                self.current = index;
                return Ok(self.stop_reply());
            }
            if let Some(packet) = self.read_packet(true)?
                && packet == "\x03"
            {
                if !self.hub.stop_all() {
                    continue;
                }
                // A vCPU may have hit something at the same moment.
                let threads = self.hub.threads();
                let index = match self.hub.stopped() {
                    Some((index, stop)) => {
                        self.last_stop = (index, stop);
                        index
                    }
                    None => {
                        let index = if threads.contains(&self.current) {
                            self.current
                        } else {
                            threads.first().copied().unwrap_or(0)
                        };
                        self.last_stop = (index, DebugStop::Step);
                        self.current = index;
                        return Ok(format!("T02thread:{:x};", index + 1));
                    }
                };
                self.current = index;
                return Ok(self.stop_reply());
            }
        }
    }

    fn stop_reply(&self) -> String {
        let (index, stop) = self.last_stop;
        let reason = match stop {
            DebugStop::Watchpoint(addr) => format!("watch:{addr:x};"),
            DebugStop::Breakpoint if self.reasons => "hwbreak:;".into(),
            DebugStop::SoftwareBreakpoint if self.reasons => "swbreak:;".into(),
            _ => String::new(),
        };
        format!("T05thread:{:x};{reason}", index + 1)
    }

    /// A thread id of the protocol as a vCPU index. `None` is "all" or
    /// "any".
    fn thread(text: &str) -> Result<Option<usize>, ()> {
        match text {
            "-1" | "0" | "" => Ok(None),
            t => match num(t) {
                Some(n) if n >= 1 => Ok(Some(n as usize - 1)),
                _ => Err(()),
            },
        }
    }

    fn registers(&self) -> Result<Vec<u8>, String> {
        match self.hub.job(self.current, Job::ReadRegisters)? {
            Answer::Registers(r) => r,
            _ => Err("unexpected answer".into()),
        }
    }

    fn write_registers(&self, data: Vec<u8>) -> Result<(), String> {
        match self.hub.job(self.current, Job::WriteRegisters(data))? {
            Answer::Done(r) => r,
            _ => Err("unexpected answer".into()),
        }
    }

    /// The physical address behind a debugger address.
    fn translate(&self, addr: u64) -> Option<u64> {
        if self.physical {
            return Some(addr);
        }
        match self.hub.job(self.current, Job::TranslationRegisters) {
            Ok(Answer::Translation(Ok(regs))) => arch::translate(regs, &self.mem, addr),
            _ => None,
        }
    }

    fn read_memory(&self, addr: u64, len: usize) -> Option<Vec<u8>> {
        let mut out = vec![0u8; len];
        let mut done = 0;
        while done < len {
            let at = addr.wrapping_add(done as u64);
            // Translate page by page: 4 KiB is the smallest granule.
            let chunk = (0x1000 - (at & 0xfff) as usize).min(len - done);
            let phys = self.translate(at)?;
            if self.mem.read(phys, &mut out[done..done + chunk]).is_err() {
                break;
            }
            // The debugger sees the program, not the breakpoints in it.
            for saved in self.software.values() {
                for (i, &b) in saved.original.iter().enumerate() {
                    let p = saved.phys + i as u64;
                    if p >= phys && p < phys + chunk as u64 {
                        out[done + (p - phys) as usize] = b;
                    }
                }
            }
            done += chunk;
        }
        // A read that runs off mapped memory returns what there was.
        (done > 0 || len == 0).then(|| {
            out.truncate(done);
            out
        })
    }

    fn write_memory(&self, addr: u64, data: &[u8]) -> bool {
        let mut done = 0;
        while done < data.len() {
            let at = addr.wrapping_add(done as u64);
            let chunk = (0x1000 - (at & 0xfff) as usize).min(data.len() - done);
            let Some(phys) = self.translate(at) else {
                return false;
            };
            if self.mem.write(phys, &data[done..done + chunk]).is_err() {
                return false;
            }
            done += chunk;
        }
        true
    }

    fn handle(&mut self, packet: &str) -> Next {
        let ok = || Next::Reply("OK".into());
        let error = |n: u8| Next::Reply(format!("E{n:02x}"));
        let empty = || Next::Reply(String::new());
        let Some(kind) = packet.chars().next() else {
            return empty();
        };
        let rest = &packet[kind.len_utf8()..];
        match kind {
            '\x03' => Next::Reply(self.stop_reply()),
            '?' => Next::Reply(self.stop_reply()),
            'q' | 'Q' => self.query(packet),
            'H' => {
                let Some(op) = rest.chars().next() else {
                    return error(1);
                };
                let Ok(thread) = Self::thread(&rest[1..]) else {
                    return error(1);
                };
                match op {
                    'g' => {
                        if let Some(t) = thread {
                            if !self.hub.threads().contains(&t) {
                                return error(1);
                            }
                            self.current = t;
                        }
                    }
                    'c' => self.resume_thread = thread,
                    _ => return error(1),
                }
                ok()
            }
            'T' => match Self::thread(rest) {
                Ok(Some(t)) if self.hub.threads().contains(&t) => ok(),
                _ => error(1),
            },
            'g' => match self.registers() {
                Ok(data) => Next::Reply(hex(&data)),
                Err(_) => error(1),
            },
            'G' => match unhex(rest) {
                Some(data) => match self.write_registers(data) {
                    Ok(()) => ok(),
                    Err(_) => error(1),
                },
                None => error(1),
            },
            'p' => {
                let Some((offset, size)) = num(rest).and_then(|n| arch::register(n as usize))
                else {
                    return error(1);
                };
                match self.registers() {
                    Ok(data) if data.len() >= offset + size => {
                        Next::Reply(hex(&data[offset..offset + size]))
                    }
                    _ => error(1),
                }
            }
            'P' => {
                let Some((n, value)) = rest.split_once('=') else {
                    return error(1);
                };
                let Some((offset, size)) = num(n).and_then(|n| arch::register(n as usize)) else {
                    return error(1);
                };
                let (Some(value), Ok(mut data)) = (unhex(value), self.registers()) else {
                    return error(1);
                };
                if value.len() != size || data.len() < offset + size {
                    return error(1);
                }
                data[offset..offset + size].copy_from_slice(&value);
                match self.write_registers(data) {
                    Ok(()) => ok(),
                    Err(_) => error(1),
                }
            }
            'm' => {
                let parsed = rest
                    .split_once(',')
                    .and_then(|(a, l)| Some((num(a)?, num(l)? as usize)));
                let Some((addr, len)) = parsed else {
                    return error(1);
                };
                match self.read_memory(addr, len.min(PACKET_SIZE / 2 - 8)) {
                    Some(data) => Next::Reply(hex(&data)),
                    None => error(14),
                }
            }
            'M' => {
                let parsed = rest.split_once(':').and_then(|(head, data)| {
                    let (a, l) = head.split_once(',')?;
                    Some((num(a)?, num(l)? as usize, unhex(data)?))
                });
                match parsed {
                    Some((addr, len, data)) if data.len() == len => {
                        if self.write_memory(addr, &data) {
                            ok()
                        } else {
                            error(14)
                        }
                    }
                    _ => error(1),
                }
            }
            'c' | 's' => {
                // An address to resume at is not supported; debuggers set
                // the program counter instead.
                if !rest.is_empty() {
                    return error(1);
                }
                let threads = self.hub.threads();
                let count = self.hub.state.lock().unwrap().cpus.len();
                let mut actions = vec![Action::Stay; count];
                if kind == 'c' {
                    actions.fill(Action::Continue);
                } else {
                    let t = self
                        .resume_thread
                        .filter(|t| threads.contains(t))
                        .unwrap_or(self.current);
                    actions[t] = Action::Step;
                }
                self.resume(&actions);
                Next::Running
            }
            'v' => self.v_packet(packet),
            'Z' | 'z' => self.breakpoint(kind == 'Z', rest),
            'D' => {
                let _ = self.send("OK");
                Next::Close
            }
            'k' => {
                // Killed by the debugger, as by SIGKILL.
                self.hub.control.finish(137);
                Next::Close
            }
            // `X` (binary write) is answered as unsupported so that the
            // debugger uses `M`.
            _ => empty(),
        }
    }

    fn query(&mut self, packet: &str) -> Next {
        let reply = |s: &str| Next::Reply(s.to_string());
        if let Some(features) = packet.strip_prefix("qSupported") {
            self.reasons = features.contains("swbreak+") || features.contains("hwbreak+");
            return Next::Reply(format!(
                "PacketSize={PACKET_SIZE:x};qXfer:features:read+;vContSupported+;QStartNoAckMode+;swbreak+;hwbreak+"
            ));
        }
        if packet == "QStartNoAckMode" {
            // Acknowledgements stop after the reply to this packet.
            self.pending_no_ack = true;
            return reply("OK");
        }
        if packet == "qfThreadInfo" {
            let ids: Vec<String> = self
                .hub
                .threads()
                .iter()
                .map(|t| format!("{:x}", t + 1))
                .collect();
            return Next::Reply(format!("m{}", ids.join(",")));
        }
        if packet == "qsThreadInfo" {
            return reply("l");
        }
        if packet == "qC" {
            return Next::Reply(format!("QC{:x}", self.current + 1));
        }
        if packet == "qAttached" {
            return reply("1");
        }
        if let Some(rest) = packet.strip_prefix("qThreadExtraInfo,") {
            return match Self::thread(rest) {
                Ok(Some(t)) => Next::Reply(hex(format!("vCPU {t}").as_bytes())),
                _ => reply("E01"),
            };
        }
        if let Some(rest) = packet.strip_prefix("qXfer:features:read:") {
            let parsed = rest.split_once(':').and_then(|(annex, range)| {
                let (offset, len) = range.split_once(',')?;
                Some((annex, num(offset)? as usize, num(len)? as usize))
            });
            return match parsed {
                Some(("target.xml", offset, len)) => {
                    let xml = arch::target_xml();
                    let xml = xml.as_bytes();
                    let start = offset.min(xml.len());
                    let end = (start + len.min(PACKET_SIZE - 16)).min(xml.len());
                    let more = if end < xml.len() { 'm' } else { 'l' };
                    Next::Reply(format!(
                        "{more}{}",
                        String::from_utf8_lossy(&xml[start..end])
                    ))
                }
                _ => reply("E00"),
            };
        }
        // QEMU's switch between virtual and physical memory addressing.
        if packet == "qqemu.PhyMemMode" {
            return reply(if self.physical { "1" } else { "0" });
        }
        if let Some(mode) = packet.strip_prefix("Qqemu.PhyMemMode:") {
            self.physical = mode == "1";
            return reply("OK");
        }
        reply("")
    }

    fn v_packet(&mut self, packet: &str) -> Next {
        if packet == "vCont?" {
            return Next::Reply("vCont;c;C;s;S".into());
        }
        if let Some(rest) = packet.strip_prefix("vCont;") {
            let count = self.hub.state.lock().unwrap().cpus.len();
            let mut actions: Vec<Option<Action>> = vec![None; count];
            for part in rest.split(';') {
                let (what, who) = match part.split_once(':') {
                    Some((what, who)) => (what, Some(who)),
                    None => (part, None),
                };
                let action = match what.chars().next() {
                    Some('c' | 'C') => Action::Continue,
                    Some('s' | 'S') => Action::Step,
                    _ => return Next::Reply("E01".into()),
                };
                // The leftmost action that names a thread is its action.
                match who.map(Self::thread) {
                    Some(Ok(Some(t))) if t < count => {
                        actions[t].get_or_insert(action);
                    }
                    Some(Err(())) | Some(Ok(Some(_))) => return Next::Reply("E01".into()),
                    None | Some(Ok(None)) => {
                        for slot in &mut actions {
                            slot.get_or_insert(action);
                        }
                    }
                }
            }
            let actions: Vec<Action> = actions
                .into_iter()
                .map(|a| a.unwrap_or(Action::Stay))
                .collect();
            if actions.iter().all(|a| *a == Action::Stay) {
                return Next::Reply("E01".into());
            }
            self.resume(&actions);
            return Next::Running;
        }
        if packet.starts_with("vKill") {
            let _ = self.send("OK");
            self.hub.control.finish(137);
            return Next::Close;
        }
        Next::Reply(String::new())
    }

    fn breakpoint(&mut self, insert: bool, rest: &str) -> Next {
        let ok = || Next::Reply("OK".into());
        let error = |n: u8| Next::Reply(format!("E{n:02x}"));
        let mut parts = rest.split(',');
        let (Some(kind), Some(addr), Some(len)) = (
            parts.next(),
            parts.next().and_then(num),
            // Conditions after `;` are evaluated by the debugger.
            parts
                .next()
                .and_then(|l| num(l.split(';').next().unwrap_or(l))),
        ) else {
            return error(1);
        };
        let capacity = match self.hub.job(self.current, Job::Capacity) {
            Ok(Answer::Capacity(c)) => c,
            _ => (0, 0),
        };
        match kind {
            "0" => {
                if insert {
                    if self.software.contains_key(&addr) {
                        return ok();
                    }
                    let size = arch::BREAK_INSTRUCTION.len() as u64;
                    let mapped = self
                        .translate(addr)
                        .filter(|&phys| self.mem.check(phys, size).is_ok());
                    let Some(phys) = mapped else {
                        // Not mapped yet (a kernel address before the
                        // kernel turns the MMU on): a hardware breakpoint
                        // needs no memory and serves the same purpose.
                        if self.breakpoints.len() >= capacity.0 {
                            return error(14);
                        }
                        if !self.breakpoints.contains(&addr) {
                            self.breakpoints.push(addr);
                            self.promoted.push(addr);
                        }
                        self.publish();
                        return ok();
                    };
                    let mut original = vec![0u8; arch::BREAK_INSTRUCTION.len()];
                    if self.mem.read(phys, &mut original).is_err()
                        || self.mem.write(phys, arch::BREAK_INSTRUCTION).is_err()
                    {
                        return error(14);
                    }
                    self.software.insert(addr, SoftBreak { phys, original });
                } else if let Some(saved) = self.software.remove(&addr) {
                    let _ = self.mem.write(saved.phys, &saved.original);
                } else if let Some(at) = self.promoted.iter().position(|&a| a == addr) {
                    self.promoted.remove(at);
                    self.breakpoints.retain(|&a| a != addr);
                }
            }
            "1" => {
                self.breakpoints.retain(|&a| a != addr);
                if insert {
                    if self.breakpoints.len() >= capacity.0 {
                        return error(28);
                    }
                    self.breakpoints.push(addr);
                }
            }
            "2" | "3" | "4" => {
                let watch = match kind {
                    "2" => WatchKind::Write,
                    "3" => WatchKind::Read,
                    _ => WatchKind::Access,
                };
                self.watchpoints
                    .retain(|w| !(w.0 == addr && w.1 == len && w.2 == watch));
                if insert {
                    // One register pair watches up to 8 bytes that do not
                    // cross a doubleword.
                    if len == 0 || len > 8 || (addr & 7) + len > 8 {
                        return error(22);
                    }
                    if self.watchpoints.len() >= capacity.1 {
                        return error(28);
                    }
                    self.watchpoints.push((addr, len, watch));
                }
            }
            _ => return Next::Reply(String::new()),
        }
        self.publish();
        ok()
    }
}

#[cfg(target_arch = "aarch64")]
pub mod arch {
    use spark_core::mem::GuestMemory;

    /// `brk #0`.
    pub const BREAK_INSTRUCTION: &[u8] = &[0x00, 0x00, 0x20, 0xd4];
    /// Number of the program counter in the register block.
    pub const PC: usize = 32;
    pub const INSTRUCTION_MAX: usize = 4;

    /// Whether the instruction at the program counter can be stepped with
    /// interrupts masked without the mask showing: not a system instruction
    /// (which may read or write `DAIF`), not an exception call and not an
    /// exception return.
    pub fn step_can_mask_interrupts(code: &[u8]) -> bool {
        let Some(word) = code.get(..4) else {
            return false;
        };
        let word = u32::from_le_bytes(word.try_into().unwrap());
        word >> 24 != 0xd5 && word >> 24 != 0xd4 && word != 0xd69f_03e0
    }

    /// Offset and size of register `n` in the register block: `x0`–`x30`,
    /// `sp`, `pc`, `cpsr`, `v0`–`v31`, `fpsr`, `fpcr`.
    pub fn register(n: usize) -> Option<(usize, usize)> {
        match n {
            0..=32 => Some((n * 8, 8)),
            33 => Some((264, 4)),
            34..=65 => Some((268 + (n - 34) * 16, 16)),
            66 | 67 => Some((780 + (n - 66) * 4, 4)),
            _ => None,
        }
    }

    pub fn target_xml() -> String {
        let mut xml = String::from(
            "<?xml version=\"1.0\"?><!DOCTYPE target SYSTEM \"gdb-target.dtd\"><target>\
             <architecture>aarch64</architecture>\
             <feature name=\"org.gnu.gdb.aarch64.core\">",
        );
        for n in 0..31 {
            xml.push_str(&format!("<reg name=\"x{n}\" bitsize=\"64\"/>"));
        }
        xml.push_str(
            "<reg name=\"sp\" bitsize=\"64\" type=\"data_ptr\"/>\
             <reg name=\"pc\" bitsize=\"64\" type=\"code_ptr\"/>\
             <reg name=\"cpsr\" bitsize=\"32\"/></feature>\
             <feature name=\"org.gnu.gdb.aarch64.fpu\">",
        );
        for n in 0..32 {
            xml.push_str(&format!(
                "<reg name=\"v{n}\" bitsize=\"128\" type=\"uint128\"/>"
            ));
        }
        xml.push_str(
            "<reg name=\"fpsr\" bitsize=\"32\"/><reg name=\"fpcr\" bitsize=\"32\"/>\
             </feature></target>",
        );
        xml
    }

    /// Walks the stage-1 tables of EL1. `regs` are `SCTLR_EL1`, `TCR_EL1`,
    /// `TTBR0_EL1` and `TTBR1_EL1`. With the MMU off addresses are physical.
    pub fn translate(regs: [u64; 4], mem: &GuestMemory, va: u64) -> Option<u64> {
        let [sctlr, tcr, ttbr0, ttbr1] = regs;
        if sctlr & 1 == 0 {
            return Some(va);
        }
        let high = (va >> 55) & 1 == 1;
        let (size, granule, table) = if high {
            let granule = match (tcr >> 30) & 3 {
                1 => 14,
                2 => 12,
                3 => 16,
                _ => return None,
            };
            ((tcr >> 16) & 0x3f, granule, ttbr1)
        } else {
            let granule = match (tcr >> 14) & 3 {
                0 => 12,
                1 => 16,
                2 => 14,
                _ => return None,
            };
            (tcr & 0x3f, granule, ttbr0)
        };
        if !(16..=39).contains(&size) {
            return None;
        }
        let bits = 64 - size;
        // The address must be the sign extension of its low `bits` bits.
        let top = va >> bits;
        if top != if high { (1u64 << size) - 1 } else { 0 } {
            return None;
        }
        let stride = granule - 3;
        let levels = (bits - granule).div_ceil(stride);
        let address = (1u64 << 48) - (1u64 << granule);
        let mut table = table & address;
        let va_low = va & ((1u64 << bits) - 1);
        for i in 0..levels {
            let level = 4 - levels + i;
            let shift = granule + stride * (3 - level);
            let index = (va_low >> shift) & ((1 << stride) - 1);
            let entry = mem.read_u64(table + index * 8).ok()?;
            if entry & 1 == 0 {
                return None;
            }
            let out = entry & address;
            if level == 3 {
                return (entry & 2 != 0).then_some(out | (va & ((1 << granule) - 1)));
            }
            if entry & 2 == 0 {
                // A block: the rest of the address is the offset in it.
                let mask = (1u64 << shift) - 1;
                return Some((out & !mask) | (va & mask));
            }
            table = out;
        }
        None
    }
}

#[cfg(target_arch = "x86_64")]
pub mod arch {
    use spark_core::mem::GuestMemory;

    /// `int3`.
    pub const BREAK_INSTRUCTION: &[u8] = &[0xcc];
    /// Number of the program counter in the register block.
    pub const PC: usize = 16;
    pub const INSTRUCTION_MAX: usize = 1;

    /// The hypervisor holds interrupts back during a step without touching
    /// the guest's flags, so any instruction qualifies.
    pub fn step_can_mask_interrupts(_code: &[u8]) -> bool {
        true
    }

    const CORE: [&str; 17] = [
        "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12",
        "r13", "r14", "r15", "rip",
    ];
    const SEGMENTS: [&str; 6] = ["cs", "ss", "ds", "es", "fs", "gs"];
    const X87: [&str; 8] = [
        "fctrl", "fstat", "ftag", "fiseg", "fioff", "foseg", "fooff", "fop",
    ];

    /// Offset and size of register `n` in the register block: the 17 core
    /// registers, `eflags`, 6 segments, `st0`–`st7`, 8 x87 control
    /// registers, `xmm0`–`xmm15`, `mxcsr`.
    pub fn register(n: usize) -> Option<(usize, usize)> {
        match n {
            0..=16 => Some((n * 8, 8)),
            17..=23 => Some((136 + (n - 17) * 4, 4)),
            24..=31 => Some((164 + (n - 24) * 10, 10)),
            32..=39 => Some((244 + (n - 32) * 4, 4)),
            40..=55 => Some((276 + (n - 40) * 16, 16)),
            56 => Some((532, 4)),
            _ => None,
        }
    }

    pub fn target_xml() -> String {
        let mut xml = String::from(
            "<?xml version=\"1.0\"?><!DOCTYPE target SYSTEM \"gdb-target.dtd\"><target>\
             <architecture>i386:x86-64</architecture>\
             <feature name=\"org.gnu.gdb.i386.core\">",
        );
        for name in CORE {
            let kind = match name {
                "rip" => " type=\"code_ptr\"",
                "rsp" | "rbp" => " type=\"data_ptr\"",
                _ => "",
            };
            xml.push_str(&format!("<reg name=\"{name}\" bitsize=\"64\"{kind}/>"));
        }
        xml.push_str("<reg name=\"eflags\" bitsize=\"32\"/>");
        for name in SEGMENTS {
            xml.push_str(&format!("<reg name=\"{name}\" bitsize=\"32\"/>"));
        }
        for n in 0..8 {
            xml.push_str(&format!(
                "<reg name=\"st{n}\" bitsize=\"80\" type=\"i387_ext\"/>"
            ));
        }
        for name in X87 {
            xml.push_str(&format!(
                "<reg name=\"{name}\" bitsize=\"32\" group=\"float\"/>"
            ));
        }
        xml.push_str("</feature><feature name=\"org.gnu.gdb.i386.sse\">");
        for n in 0..16 {
            xml.push_str(&format!(
                "<reg name=\"xmm{n}\" bitsize=\"128\" type=\"uint128\"/>"
            ));
        }
        xml.push_str("<reg name=\"mxcsr\" bitsize=\"32\" group=\"vector\"/></feature></target>");
        xml
    }

    /// Walks the 4-level tables. `regs` are `CR0`, `CR3`, `CR4` and `EFER`.
    /// With paging off addresses are physical.
    pub fn translate(regs: [u64; 4], mem: &GuestMemory, va: u64) -> Option<u64> {
        let [cr0, cr3, _cr4, _efer] = regs;
        if cr0 & (1 << 31) == 0 {
            return Some(va);
        }
        let address = 0x000f_ffff_ffff_f000u64;
        let mut table = cr3 & address;
        for shift in [39u32, 30, 21, 12] {
            let index = (va >> shift) & 0x1ff;
            let entry = mem.read_u64(table + index * 8).ok()?;
            if entry & 1 == 0 {
                return None;
            }
            // A 1 GiB or 2 MiB page ends the walk early.
            if shift == 12 || (shift != 39 && entry & (1 << 7) != 0) {
                let mask = (1u64 << shift) - 1;
                return Some((entry & address & !mask) | (va & mask));
            }
            table = entry & address;
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_round_trips_and_rejects_garbage() {
        assert_eq!(hex(&[0x00, 0xab, 0x7f]), "00ab7f");
        assert_eq!(unhex("00ab7f"), Some(vec![0x00, 0xab, 0x7f]));
        assert_eq!(unhex("0"), None);
        assert_eq!(unhex("zz"), None);
    }

    #[test]
    fn listen_addresses_default_to_loopback() {
        assert_eq!(
            parse_addr("1234").unwrap(),
            "127.0.0.1:1234".parse().unwrap()
        );
        assert_eq!(
            parse_addr("0.0.0.0:9").unwrap(),
            "0.0.0.0:9".parse().unwrap()
        );
        assert!(parse_addr("nonsense").is_err());
    }

    #[test]
    fn register_offsets_are_contiguous() {
        let mut expected = 0;
        let mut n = 0;
        while let Some((offset, size)) = arch::register(n) {
            assert_eq!(offset, expected, "register {n}");
            expected += size;
            n += 1;
        }
        #[cfg(target_arch = "aarch64")]
        assert_eq!((n, expected), (68, 788));
        #[cfg(target_arch = "x86_64")]
        assert_eq!((n, expected), (57, 536));
    }

    #[cfg(target_arch = "aarch64")]
    #[test]
    fn walks_a_four_level_table_with_blocks_and_pages() {
        let base = 0x4000_0000;
        let mem = GuestMemory::for_test(base, 1 << 20);
        // 4 KiB granule, 48-bit addresses in both halves.
        let tcr = 16 | (16 << 16) | (2 << 30);
        let (l0, l1, l2, l3) = (base, base + 0x1000, base + 0x2000, base + 0x3000);
        let va = 0xffff_8000_0020_3000u64;
        mem.write_u64(l0 + ((va >> 39) & 0x1ff) * 8, l1 | 3)
            .unwrap();
        mem.write_u64(l1 + ((va >> 30) & 0x1ff) * 8, l2 | 3)
            .unwrap();
        mem.write_u64(l2 + ((va >> 21) & 0x1ff) * 8, l3 | 3)
            .unwrap();
        mem.write_u64(l3 + ((va >> 12) & 0x1ff) * 8, 0x4567_8000 | 3)
            .unwrap();
        // A 2 MiB block next to it.
        mem.write_u64(l2 + (((va >> 21) & 0x1ff) + 1) * 8, 0x8020_0000 | 1)
            .unwrap();
        let regs = [1, tcr, 0, l0];
        assert_eq!(arch::translate(regs, &mem, va + 0x123), Some(0x4567_8123));
        assert_eq!(
            arch::translate(regs, &mem, (va & !0x1f_ffff) + 0x20_0000 + 0x4_5678),
            Some(0x8024_5678)
        );
        // Unmapped, non-canonical, and the MMU off.
        assert_eq!(arch::translate(regs, &mem, va + 0x1000), None);
        assert_eq!(arch::translate(regs, &mem, 0x00ff_0000_0000_0000), None);
        assert_eq!(arch::translate([0, tcr, 0, l0], &mem, 0x1234), Some(0x1234));
    }
}
