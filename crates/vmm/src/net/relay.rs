// SPDX-License-Identifier: Apache-2.0
//! `spark netrelay --socket PATH`: carries a VM's frames between its
//! monitor and a switch that listens on a Unix stream socket.
//!
//! On Windows a confined monitor can open no socket at all, so it cannot
//! be the switch's client itself (as it is on macOS, and on Linux through
//! the process its jail leaves outside). The broker that starts it, which
//! is not confined, starts this process too, with its own token, and the
//! monitor gets the two pipes of its standard input and output as it gets
//! those of the user-mode network.
//!
//! Both sides carry the switch's framing (a `u32` big-endian length, then
//! the frame), so the relay only checks lengths and copies whole frames;
//! it reads nothing inside them. A switch that goes away is reconnected
//! once a second; the monitor's frames are dropped meanwhile, as on an
//! unplugged cable. The relay ends with its standard input: the monitor
//! is gone.

use spark_usernet::frame::{push_frame, read_frame};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const RECONNECT: Duration = Duration::from_secs(1);
/// A switch that takes nothing for this long has stalled: the connection
/// is dropped and made again rather than holding the guest's frames.
#[cfg_attr(not(unix), allow(dead_code))]
const WRITE_STALL: Duration = Duration::from_secs(5);

type HangUp = Box<dyn Fn() + Send + Sync>;

/// One connection to the switch: read on one thread, written on another.
pub trait Connection: Read + Send {
    /// A second handle, for writing.
    fn writer(&self) -> io::Result<Box<dyn Write + Send>>;
    /// What ends the connection from another thread, so that a read
    /// blocked on it returns.
    fn hang_up(&self) -> io::Result<HangUp>;
}

fn write_frame(out: &mut (impl Write + ?Sized), frame: &[u8]) -> io::Result<()> {
    let mut bytes = Vec::with_capacity(frame.len() + 4);
    push_frame(&mut bytes, frame);
    out.write_all(&bytes)?;
    out.flush()
}

/// The connection in use: what the monitor's frames are written to, what
/// ends it, and which connection it is, so that each side only ever acts
/// on the connection it was using.
struct Current {
    serial: u64,
    writer: Box<dyn Write + Send>,
    hang_up: Arc<HangUp>,
}

/// Relays between the monitor and the switch at `path` until the
/// monitor's side ends, and returns why it did.
pub fn relay<C: Connection>(
    path: &Path,
    connect: impl Fn(&Path) -> io::Result<C> + Sync,
    mut from_monitor: impl Read,
    mut to_monitor: impl Write + Send,
    reconnect: Duration,
) -> io::Error {
    let current: Mutex<Option<Current>> = Mutex::new(None);
    // What ends the connection in use, kept apart from the writer: a
    // write blocked on a stalled switch holds `current`, and the end of
    // the relay must still be able to hang up.
    let hang_up: Mutex<Option<Arc<HangUp>>> = Mutex::new(None);
    let done = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let (current, hang_up, done, connect) = (&current, &hang_up, &done, &connect);
        // The switch's side: connects, copies its frames to the monitor,
        // and connects again when the connection ends.
        scope.spawn(move || {
            let mut last = String::new();
            let mut report = |text: String| {
                if text != last {
                    eprintln!("spark: network: {}: {text}", path.display());
                    last = text;
                }
            };
            let mut serial = 0u64;
            while !done.load(Ordering::SeqCst) {
                let connected = connect(path).and_then(|c| Ok((c.writer()?, c.hang_up()?, c)));
                match connected {
                    Ok((writer, end, mut connection)) => {
                        serial += 1;
                        let end = Arc::new(end);
                        *hang_up.lock().unwrap() = Some(end.clone());
                        // The monitor may have gone while this connected.
                        if done.load(Ordering::SeqCst) {
                            end();
                            break;
                        }
                        *current.lock().unwrap() = Some(Current {
                            serial,
                            writer,
                            hang_up: end,
                        });
                        report("connected".into());
                        let why = loop {
                            match read_frame(&mut connection) {
                                Ok(Some(frame)) => {
                                    if write_frame(&mut to_monitor, &frame).is_err() {
                                        done.store(true, Ordering::SeqCst);
                                        break "the monitor is gone".to_string();
                                    }
                                }
                                Ok(None) => break "closed by the switch".to_string(),
                                Err(e) => break e.to_string(),
                            }
                        };
                        {
                            let mut slot = current.lock().unwrap();
                            if slot.as_ref().is_some_and(|c| c.serial == serial) {
                                *slot = None;
                            }
                        }
                        *hang_up.lock().unwrap() = None;
                        report(format!("link down: {why}"));
                    }
                    Err(e) => report(format!("cannot connect: {e}")),
                }
                let until = Instant::now() + reconnect;
                while !done.load(Ordering::SeqCst) && Instant::now() < until {
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
        });

        // The monitor's side: its frames go to the switch, if connected.
        let error = loop {
            match read_frame(&mut from_monitor) {
                Ok(Some(frame)) => {
                    let mut slot = current.lock().unwrap();
                    if let Some(c) = slot.as_mut()
                        && write_frame(&mut c.writer, &frame).is_err()
                    {
                        // Ends this connection, and only this one: the
                        // reader sees the end and connects again.
                        (c.hang_up)();
                        *slot = None;
                    }
                }
                Ok(None) => {
                    break io::Error::new(io::ErrorKind::UnexpectedEof, "the monitor closed");
                }
                Err(e) => break e,
            }
        };
        done.store(true, Ordering::SeqCst);
        if let Some(end) = hang_up.lock().unwrap().as_ref() {
            end();
        }
        error
    })
}

#[cfg(unix)]
impl Connection for std::os::unix::net::UnixStream {
    fn writer(&self) -> io::Result<Box<dyn Write + Send>> {
        Ok(Box::new(self.try_clone()?))
    }

    fn hang_up(&self) -> io::Result<HangUp> {
        let stream = self.try_clone()?;
        Ok(Box::new(move || {
            let _ = stream.shutdown(std::net::Shutdown::Both);
        }))
    }
}

/// The switch's socket, with the checks of each host.
#[cfg(unix)]
fn connect(path: &Path) -> io::Result<std::os::unix::net::UnixStream> {
    // SAFETY: no arguments, cannot fail.
    let stream = super::unix::open_switch(path, unsafe { libc::geteuid() })?;
    stream.set_write_timeout(Some(WRITE_STALL))?;
    Ok(stream)
}

#[cfg(windows)]
fn connect(path: &Path) -> io::Result<crate::supervisor::transport::Client> {
    crate::supervisor::transport::connect(path)
}

/// Standard input and output as plain files: the frames are bytes, and
/// the standard library's handles buffer by line and are not `Send`.
fn standard_pipes() -> io::Result<(std::fs::File, std::fs::File)> {
    #[cfg(unix)]
    use std::os::fd::AsFd as AsOwned;
    #[cfg(windows)]
    use std::os::windows::io::AsHandle as AsOwned;
    #[cfg(unix)]
    let own = |s: &dyn AsOwned| s.as_fd().try_clone_to_owned();
    #[cfg(windows)]
    let own = |s: &dyn AsOwned| s.as_handle().try_clone_to_owned();
    Ok((
        std::fs::File::from(own(&io::stdin())?),
        std::fs::File::from(own(&io::stdout())?),
    ))
}

/// `spark netrelay --socket PATH`.
pub fn main(args: &[String]) -> std::process::ExitCode {
    let path = match args {
        [flag, path] if flag == "--socket" => PathBuf::from(path),
        _ => {
            eprintln!("usage: spark netrelay --socket PATH");
            return std::process::ExitCode::from(64);
        }
    };
    if let Err(e) = crate::sandbox::close_inherited() {
        eprintln!("netrelay: {e}");
        return std::process::ExitCode::FAILURE;
    }
    let (input, output) = match standard_pipes() {
        Ok(pipes) => pipes,
        Err(e) => {
            eprintln!("netrelay: standard input and output: {e}");
            return std::process::ExitCode::FAILURE;
        }
    };
    let error = relay(
        &path,
        connect,
        io::BufReader::with_capacity(256 * 1024, input),
        output,
        RECONNECT,
    );
    if error.kind() == io::ErrorKind::UnexpectedEof {
        std::process::ExitCode::SUCCESS
    } else {
        eprintln!("netrelay: {error}");
        std::process::ExitCode::FAILURE
    }
}

/// The scenario both hosts run: frames both ways, a switch that stops
/// reading while the monitor keeps sending, then goes away and comes back.
/// `accept` takes the switch's next connection; `pipes` are the monitor's
/// ends and the relay's. Runs under a watchdog: a step that hangs fails
/// the test, naming the step.
#[cfg(test)]
fn scenario<S: Read + Write + Send + 'static>(
    accept: impl Fn() -> S + Send + 'static,
    pipes: (
        impl Write + Send + 'static,
        impl Read + Send + 'static,
        impl Read + Send + 'static,
        impl Write + Send + 'static,
    ),
    run_relay: impl FnOnce(Box<dyn Read + Send>, Box<dyn Write + Send>) -> io::Error + Send + 'static,
) {
    use std::sync::atomic::AtomicUsize;
    let step = Arc::new(AtomicUsize::new(0));
    const STEPS: [&str; 8] = [
        "the first connection",
        "the monitor's first frame at the switch",
        "the switch's frame at the monitor",
        "a stalled switch",
        "the second connection",
        "the second switch's frame at the monitor",
        "the monitor's frame at the second switch",
        "the end of the relay",
    ];
    let (finished, outcome) = std::sync::mpsc::channel();
    let at = step.clone();
    std::thread::spawn(move || {
        let (mut to_relay, mut from_relay, relay_in, relay_out) = pipes;
        let relay = std::thread::spawn(move || run_relay(Box::new(relay_in), Box::new(relay_out)));
        let mut first = accept();
        at.store(1, Ordering::SeqCst);
        // Frames sent before the relay is connected are dropped; sending
        // stops as soon as one arrives.
        let arrived = Arc::new(AtomicBool::new(false));
        let sender = std::thread::spawn({
            let arrived = arrived.clone();
            move || {
                while !arrived.load(Ordering::SeqCst) {
                    if write_frame(&mut to_relay, &[0x5a; 64]).is_err() {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                to_relay
            }
        });
        assert_eq!(read_frame(&mut first).unwrap(), Some(vec![0x5a; 64]));
        arrived.store(true, Ordering::SeqCst);
        let mut to_relay = sender.join().unwrap();
        at.store(2, Ordering::SeqCst);
        write_frame(&mut first, &[0x11; 1514]).unwrap();
        assert_eq!(read_frame(&mut from_relay).unwrap(), Some(vec![0x11; 1514]));
        at.store(3, Ordering::SeqCst);
        // The switch stops reading and the monitor goes on sending, more
        // than any socket buffer holds: the relay's write blocks, and the
        // relay keeps taking the monitor's frames only once it fails.
        // The flood stops once that switch is gone: what it left queued
        // must not stall the next switch, which reads nothing until its
        // own frame is through. Where the relay is slower to see the end
        // (Windows reads in slices), the rest would otherwise fill the
        // second connection, which the relay then drops as stalled.
        let stop = Arc::new(AtomicBool::new(false));
        let flood = std::thread::spawn({
            let stop = stop.clone();
            move || {
                for _ in 0..2000 {
                    if stop.load(Ordering::SeqCst)
                        || write_frame(&mut to_relay, &[0x33; 1514]).is_err()
                    {
                        break;
                    }
                }
                to_relay
            }
        });
        std::thread::sleep(Duration::from_millis(300));
        drop(first);
        stop.store(true, Ordering::SeqCst);
        let mut to_relay = flood.join().unwrap();
        at.store(4, Ordering::SeqCst);
        let mut second = accept();
        at.store(5, Ordering::SeqCst);
        write_frame(&mut second, &[0x22; 60]).unwrap();
        assert_eq!(read_frame(&mut from_relay).unwrap(), Some(vec![0x22; 60]));
        at.store(6, Ordering::SeqCst);
        write_frame(&mut to_relay, &[0x44; 100]).unwrap();
        // Ahead of it may come what the flood left queued while the relay
        // was connecting again.
        let next = loop {
            match read_frame(&mut second).unwrap() {
                Some(frame) if frame == [0x33; 1514] => continue,
                other => break other,
            }
        };
        assert_eq!(next, Some(vec![0x44; 100]));
        at.store(7, Ordering::SeqCst);
        drop(to_relay);
        assert_eq!(relay.join().unwrap().kind(), io::ErrorKind::UnexpectedEof);
        let _ = finished.send(());
    });
    match outcome.recv_timeout(Duration::from_secs(60)) {
        Ok(()) => {}
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            panic!("failed at {}", STEPS[step.load(Ordering::SeqCst)])
        }
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            panic!("hung at {}", STEPS[step.load(Ordering::SeqCst)])
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::net::{UnixListener, UnixStream};

    #[test]
    fn frames_cross_both_ways_and_the_switch_is_reconnected() {
        let dir = std::env::temp_dir().join(format!("spark-relay-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("switch.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let (relay_in, to_relay) = std::io::pipe().unwrap();
        let (from_relay, relay_out) = std::io::pipe().unwrap();
        let pipes = (to_relay, from_relay, relay_in, relay_out);
        scenario(
            move || listener.accept().unwrap().0,
            pipes,
            move |input, output| {
                relay(
                    &path,
                    |p| UnixStream::connect(p),
                    input,
                    output,
                    Duration::from_millis(50),
                )
            },
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_monitor_that_leaves_before_any_switch_ends_the_relay() {
        let path = std::env::temp_dir().join(format!("spark-relay-none-{}", std::process::id()));
        let (monitor, relay_end) = UnixStream::pair().unwrap();
        let (relay_in, relay_out) = (relay_end.try_clone().unwrap(), relay_end);
        let started = Instant::now();
        let relay = std::thread::spawn(move || {
            relay(
                &path,
                |p| UnixStream::connect(p),
                relay_in,
                relay_out,
                Duration::from_secs(1),
            )
        });
        drop(monitor);
        assert_eq!(relay.join().unwrap().kind(), io::ErrorKind::UnexpectedEof);
        assert!(started.elapsed() < Duration::from_secs(2));
    }
}

#[cfg(all(test, windows))]
mod tests_windows {
    use super::*;
    use crate::supervisor::transport::{Listener, bind};

    /// Through a real Windows `AF_UNIX` socket, with anonymous pipes on
    /// the monitor's side, as the broker sets it up.
    #[test]
    fn frames_cross_a_windows_unix_socket_and_the_switch_is_reconnected() {
        let dir = std::env::temp_dir().join(format!("spark-relay-w-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("switch.sock");
        let api = bind(&path).unwrap();
        let acceptor = api.acceptor().unwrap();
        let (relay_in, to_relay) = std::io::pipe().unwrap();
        let (from_relay, relay_out) = std::io::pipe().unwrap();
        scenario(
            move || acceptor.accept(Duration::from_secs(30)).unwrap(),
            (to_relay, from_relay, relay_in, relay_out),
            {
                let path = path.clone();
                move |input, output| relay(&path, connect, input, output, Duration::from_millis(50))
            },
        );
        drop(api);
        let _ = std::fs::remove_dir_all(dir);
    }
}
