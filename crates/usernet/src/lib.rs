// SPDX-License-Identifier: Apache-2.0
//! Spark's user-mode network.
//!
//! A guest's network card can end here instead of at a switch: this process
//! is the other side of the wire. It is the router, the resolver and the NAT
//! of a small private network, built only from ordinary sockets of the
//! host, so it needs no privileges and runs the same on macOS, Linux and
//! Windows. It never sees guest memory: Ethernet frames arrive on standard
//! input and leave on standard output, each prefixed by its length.
//!
//! What the guest may reach is decided by the policy of [`config`], checked
//! before any host socket is opened.

pub mod config;
pub mod engine;
pub mod frame;
#[cfg(feature = "stress")]
pub mod fuzzing;
pub mod hostnet;
pub mod packet;

use config::Config;
use engine::{Engine, Stats};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{TryRecvError, sync_channel};
use std::time::{Duration, Instant};

const USAGE: &str = "usage: spark usernet --config <file> [--stats <file>]";

/// Frames from the guest that may wait for the network thread.
const INPUT_QUEUE: usize = 1024;
/// Bytes read from the guest's pipe at a time.
const INPUT_BUFFER: usize = 256 * 1024;
/// Batches of output that may wait for the guest to read.
const OUTPUT_QUEUE: usize = 8;

/// Runs the network between `input` (frames from the guest) and `output`
/// (frames to the guest) until `input` ends. Returns the final counters.
pub fn run(
    config: Config,
    input: impl Read + Send + 'static,
    output: impl Write + Send + 'static,
    stats_file: Option<PathBuf>,
) -> Result<Stats, String> {
    run_confined(config, input, output, stats_file, || Ok(()))
}

/// [`run`], calling `confine` once the network has opened everything it
/// opens at start (listeners, the host's resolver settings) and before any
/// frame of the guest is looked at. This is where the process gives up
/// what it does not need.
pub fn run_confined(
    config: Config,
    input: impl Read + Send + 'static,
    mut output: impl Write + Send + 'static,
    stats_file: Option<PathBuf>,
    confine: impl FnOnce() -> Result<(), String>,
) -> Result<Stats, String> {
    precise_timers();
    let mut engine = Engine::new(config)?;
    confine()?;
    let waker = engine.waker();

    // Standard input cannot be waited on together with sockets on every
    // host, so a thread of its own reads it.
    let (frames_tx, frames) = sync_channel::<Result<Vec<u8>, String>>(INPUT_QUEUE);
    // Set by the reader when it queues a frame and cleared by the loop
    // before it empties the queue: a burst of frames costs one wake-up,
    // not one each (a system call apiece, and on Windows a completion
    // packet to post and collect).
    let announced = Arc::new(AtomicBool::new(false));
    let reader_announced = announced.clone();
    let reader = std::thread::Builder::new()
        .name("guest-in".into())
        .spawn(move || {
            let announced = reader_announced;
            // One read takes every frame the pipe holds, instead of two
            // reads for each.
            let mut input = std::io::BufReader::with_capacity(INPUT_BUFFER, input);
            loop {
                let message = match frame::read_frame(&mut input) {
                    Ok(Some(frame)) => Ok(frame),
                    Ok(None) => break,
                    Err(e) => Err(format!("reading frames: {e}")),
                };
                let failed = message.is_err();
                if frames_tx.send(message).is_err() || failed {
                    break;
                }
                if !announced.swap(true, Ordering::AcqRel) {
                    let _ = waker.wake();
                }
            }
            // Dropping the sender is what tells the network thread to end.
            drop(frames_tx);
            let _ = waker.wake();
        })
        .map_err(|e| format!("input thread: {e}"))?;

    // A guest that stops reading must not stall host sockets mid-call, so
    // writes happen on their own thread; the bounded queue is what slows
    // the network down to the guest's pace.
    let (output_tx, output_rx) = sync_channel::<Vec<u8>>(OUTPUT_QUEUE);
    let writer = std::thread::Builder::new()
        .name("guest-out".into())
        .spawn(move || {
            while let Ok(bytes) = output_rx.recv() {
                if output
                    .write_all(&bytes)
                    .and_then(|()| output.flush())
                    .is_err()
                {
                    break;
                }
            }
        })
        .map_err(|e| format!("output thread: {e}"))?;

    let mut events = mio::Events::with_capacity(1024);
    let mut written = Instant::now();
    let mut last = Stats::default();
    let result = loop {
        let mut taken = 0;
        // Before the queue is looked at: a frame queued after this is
        // either seen below or announced again.
        announced.store(false, Ordering::Release);
        let ended = loop {
            if taken == 256 {
                break None;
            }
            match frames.try_recv() {
                Ok(Ok(frame)) => {
                    engine.guest_frame(frame);
                    taken += 1;
                }
                Ok(Err(e)) => break Some(Err(e)),
                Err(TryRecvError::Empty) => break None,
                Err(TryRecvError::Disconnected) => break Some(Ok(())),
            }
        };
        engine.process();
        if let Some(bytes) = engine.take_output()
            && output_tx.send(bytes).is_err()
        {
            break Err("the guest side of the output closed".to_string());
        }
        if let Some(ended) = ended {
            break ended;
        }
        if let Some(path) = &stats_file
            && written.elapsed() >= Duration::from_secs(1)
        {
            written = Instant::now();
            if engine.stats != last {
                last = engine.stats.clone();
                write_stats(path, &last);
            }
        }
        if let Err(e) = engine.wait(&mut events, taken == 256) {
            break Err(format!("waiting for events: {e}"));
        }
    };
    let stats = engine.stats.clone();
    if let Some(path) = &stats_file {
        write_stats(path, &stats);
    }
    drop(engine);
    drop(output_tx);
    let _ = writer.join();
    // The reader may be blocked in a read that only the peer can end; it
    // holds nothing that needs an orderly release.
    if reader.is_finished() {
        let _ = reader.join();
    }
    result.map(|()| stats)
}

/// Replaces the statistics file in one step, so a reader never sees half
/// of it.
fn write_stats(path: &Path, stats: &Stats) {
    let Ok(text) = serde_json::to_string(stats) else {
        return;
    };
    let mut partial = path.as_os_str().to_owned();
    partial.push(".tmp");
    if std::fs::write(&partial, text).is_ok() {
        let _ = std::fs::rename(&partial, path);
    }
}

/// The `spark usernet` command.
pub fn main(args: &[String]) -> ExitCode {
    main_confined(args, |_| Ok(()), |_| Ok(()))
}

/// [`main`] for a host program that confines the process. `prepare` runs
/// after the configuration is read, while the process is single-threaded;
/// `enter` runs when the network is set up and no frame has been handled.
/// Both receive the statistics file, the one path written afterwards.
///
/// Standard output begins with a start report ([`frame::write_started`]
/// or [`frame::write_failed`]): the monitor waits for it before it runs the
/// guest, so that a network that cannot open what it was asked to (a
/// published port already taken) stops the VM from starting instead of
/// leaving it without that port.
pub fn main_confined(
    args: &[String],
    prepare: impl FnOnce(Option<&Path>) -> Result<(), String>,
    enter: impl FnOnce(Option<&Path>) -> Result<(), String>,
) -> ExitCode {
    let mut config_path = None;
    let mut stats_file = None;
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        match (flag.as_str(), it.next()) {
            ("--config", Some(value)) => config_path = Some(value.clone()),
            ("--stats", Some(value)) => stats_file = Some(PathBuf::from(value)),
            _ => {
                eprintln!("{USAGE}");
                return ExitCode::from(64);
            }
        }
    }
    let Some(config_path) = config_path else {
        eprintln!("{USAGE}");
        return ExitCode::from(64);
    };
    // Whatever stops the network before it is up is said on both streams:
    // standard error for the log, the start report for the monitor.
    let refuse = |message: String, code: u8| {
        eprintln!("usernet: {message}");
        let _ = frame::write_failed(&mut std::io::stdout().lock(), &message);
        ExitCode::from(code)
    };
    let config = match std::fs::read_to_string(&config_path)
        .map_err(|e| e.to_string())
        .and_then(|text| Config::parse(&text))
    {
        Ok(config) => config,
        Err(e) => return refuse(format!("{config_path}: {e}"), 1),
    };
    if let Err(e) = prepare(stats_file.as_deref()) {
        return refuse(e, 1);
    }
    let stats_path = stats_file.clone();
    let started = std::cell::Cell::new(false);
    // Reported once confined: a confinement that fails is a failure to
    // start too. No frame can precede the report, because the thread that
    // writes them does not exist yet.
    let confine = || {
        enter(stats_path.as_deref())?;
        frame::write_started(&mut std::io::stdout().lock())
            .map_err(|e| format!("reporting the start: {e}"))?;
        started.set(true);
        Ok(())
    };
    match run_confined(
        config,
        std::io::stdin(),
        std::io::stdout(),
        stats_file,
        confine,
    ) {
        Ok(stats) => {
            if let Ok(text) = serde_json::to_string(&stats) {
                eprintln!("usernet: stats {text}");
            }
            ExitCode::SUCCESS
        }
        Err(e) if !started.get() => refuse(e, 2),
        Err(e) => {
            eprintln!("usernet: {e}");
            ExitCode::from(2)
        }
    }
}

/// Asks the host for timers as fine as the network's own (retransmission,
/// delayed acknowledgement). Windows otherwise rounds every wait up to its
/// 15.6 ms tick, which caps a TCP flow at a few hundred kB/s.
///
/// This is what `timeBeginPeriod(1)` does underneath; calling the system
/// directly keeps `winmm.dll`, and with it the window system's libraries,
/// out of the process, which a confined process is better without.
#[cfg(windows)]
pub fn precise_timers() {
    #[link(name = "ntdll")]
    unsafe extern "system" {
        fn NtSetTimerResolution(desired: u32, set: u8, current: *mut u32) -> i32;
    }
    let mut current = 0u32;
    // SAFETY: a plain request to the system timer, in units of 100 ns; it
    // lasts as long as the process and has no other effect on it.
    unsafe { NtSetTimerResolution(10_000, 1, &mut current) };
}

/// Other hosts already wait with the precision asked for.
#[cfg(not(windows))]
pub fn precise_timers() {}
