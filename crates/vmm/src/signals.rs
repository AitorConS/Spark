// SPDX-License-Identifier: Apache-2.0
//! Termination signals.
//!
//! Whoever stops the monitor wants the guest stopped in order: the first
//! SIGTERM or SIGINT (Ctrl+C, Ctrl+Break or a closing console on Windows)
//! asks the guest to shut down; a second one, or the guest not being done
//! within the grace period, ends the VM with status 128 + signal, as a
//! process killed by that signal would report.
//!
//! SIGHUP, SIGUSR1 and SIGUSR2 are not for the monitor: they are passed on
//! to the guest's program over the control channel (`SIGNAL`), the way a
//! container runtime passes them to its process. A guest that cannot take
//! them gets a warning on standard error and nothing else.
//!
//! A process runs one VM at a time, and signal dispositions are process
//! wide, so this is the one place in the monitor with global state: the
//! descriptor the handler writes to and the VM the watcher acts on.

use crate::machine::Control;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

/// The VM signals currently apply to, and how long it gets to shut down.
static TARGET: Mutex<Option<(Weak<Control>, Duration)>> = Mutex::new(None);

fn target() -> Option<(Arc<Control>, Duration)> {
    let guard = TARGET.lock().unwrap();
    let (control, grace) = guard.as_ref()?;
    Some((control.upgrade()?, *grace))
}

/// Routes termination signals to `control`, replacing any earlier VM.
pub fn install(control: &Arc<Control>, grace: Duration) -> std::io::Result<()> {
    *TARGET.lock().unwrap() = Some((Arc::downgrade(control), grace));
    imp::install()
}

/// The first request: ask the guest, or end the VM when it cannot be asked.
/// Returns whether the guest is now shutting down.
fn first(control: &Control, status: u8) -> bool {
    if control.request_shutdown() {
        eprintln!("spark: asking the guest to shut down");
        true
    } else {
        control.finish(status);
        false
    }
}

/// Passes the host's `signal` on to the guest's program, under its Linux
/// number (the host's differ on macOS: SIGUSR1 is 30 there).
#[cfg(unix)]
fn forward(signal: u8) {
    let Some((control, _)) = target() else {
        return;
    };
    let signal = match libc::c_int::from(signal) {
        libc::SIGHUP => 1,
        libc::SIGUSR1 => 10,
        libc::SIGUSR2 => 12,
        _ => return,
    };
    match control.send_signal(signal) {
        Ok(()) => eprintln!("spark: passed signal {signal} on to the guest"),
        Err(e) => eprintln!("spark: signal {signal} not passed on: {e}"),
    }
}

#[cfg(unix)]
mod imp {
    use super::{first, forward, target};
    use std::io;
    use std::sync::atomic::{AtomicI32, Ordering};
    use std::time::Instant;

    /// Write end of the pipe the handler reports signals through; -1 until
    /// installed.
    static PIPE: AtomicI32 = AtomicI32::new(-1);

    extern "C" fn on_signal(signal: libc::c_int) {
        let fd = PIPE.load(Ordering::Relaxed);
        let byte = signal as u8;
        // SAFETY: `write` is async-signal-safe; the descriptor is a pipe
        // that is never closed. A full pipe loses the byte, which only
        // happens when signals are already queued for the watcher.
        unsafe { libc::write(fd, (&raw const byte).cast(), 1) };
    }

    pub fn install() -> io::Result<()> {
        if PIPE.load(Ordering::Acquire) >= 0 {
            return Ok(());
        }
        let mut fds = [0 as libc::c_int; 2];
        // SAFETY: `fds` has room for the two descriptors.
        if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        for fd in fds {
            // SAFETY: descriptors this function just created. The write end
            // must not block inside a signal handler; neither end is for
            // child processes.
            unsafe {
                libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
                if fd == fds[1] {
                    libc::fcntl(fd, libc::F_SETFL, libc::O_NONBLOCK);
                }
            }
        }
        if PIPE
            .compare_exchange(-1, fds[1], Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            // Another thread installed first.
            // SAFETY: descriptors nobody else has seen.
            unsafe {
                libc::close(fds[0]);
                libc::close(fds[1]);
            }
            return Ok(());
        }
        let read_end = fds[0];
        std::thread::Builder::new()
            .name("signals".into())
            .spawn(move || watch(read_end))?;
        for signal in [libc::SIGTERM, libc::SIGINT]
            .into_iter()
            .chain(FORWARDED.iter().copied())
        {
            // SAFETY: the handler only calls `write`; `action` is fully
            // initialised before use.
            unsafe {
                let mut action: libc::sigaction = std::mem::zeroed();
                action.sa_sigaction = on_signal as extern "C" fn(libc::c_int) as usize;
                action.sa_flags = libc::SA_RESTART;
                libc::sigemptyset(&mut action.sa_mask);
                if libc::sigaction(signal, &action, std::ptr::null_mut()) != 0 {
                    return Err(io::Error::last_os_error());
                }
            }
        }
        Ok(())
    }

    /// Signals for the guest's program rather than for the monitor.
    const FORWARDED: &[libc::c_int] = &[libc::SIGHUP, libc::SIGUSR1, libc::SIGUSR2];

    fn forwarded(signal: u8) -> bool {
        FORWARDED.contains(&libc::c_int::from(signal))
    }

    /// Waits for a termination signal for at most `timeout` (forever when
    /// `None`), passing the others on to the guest meanwhile.
    fn next(fd: libc::c_int, timeout: Option<std::time::Duration>) -> Option<u8> {
        let deadline = timeout.map(|t| Instant::now() + t);
        loop {
            let left = deadline.map(|d| d.saturating_duration_since(Instant::now()));
            if left.is_some_and(|l| l.is_zero()) {
                return None;
            }
            let signal = next_any(fd, left)?;
            if !forwarded(signal) {
                return Some(signal);
            }
            forward(signal);
        }
    }

    /// Waits for any signal for at most `timeout` (forever when `None`).
    fn next_any(fd: libc::c_int, timeout: Option<std::time::Duration>) -> Option<u8> {
        let deadline = timeout.map(|t| Instant::now() + t);
        loop {
            let wait_ms = match deadline {
                None => -1,
                Some(d) => {
                    let left = d.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        return None;
                    }
                    left.as_millis().clamp(1, i32::MAX as u128) as libc::c_int
                }
            };
            let mut poll = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: one valid `pollfd`.
            let ready = unsafe { libc::poll(&mut poll, 1, wait_ms) };
            if ready <= 0 {
                // A timeout is decided by the deadline above; EINTR retries.
                continue;
            }
            let mut byte = 0u8;
            // SAFETY: one writable byte.
            if unsafe { libc::read(fd, (&raw mut byte).cast(), 1) } == 1 {
                return Some(byte);
            }
        }
    }

    fn watch(fd: libc::c_int) {
        loop {
            let Some(signal) = next(fd, None) else {
                continue;
            };
            let Some((control, grace)) = target() else {
                // No VM to stop in order: behave as the default action would.
                std::process::exit(128 + i32::from(signal));
            };
            let status = 128u8.wrapping_add(signal);
            if !first(&control, status) {
                continue;
            }
            // The guest is shutting down: a second signal or the end of the
            // grace period cuts it short.
            let deadline = Instant::now() + grace;
            while control.exit_code().is_none() {
                let left = deadline.saturating_duration_since(Instant::now());
                // Wake up regularly to notice the VM ending by itself.
                let step = left.min(std::time::Duration::from_millis(100));
                if left.is_zero() || next(fd, Some(step)).is_some() {
                    eprintln!("spark: the guest did not shut down in time");
                    control.finish(status);
                    break;
                }
            }
        }
    }
}

#[cfg(windows)]
mod imp {
    use super::{first, target};
    use std::io;
    use std::sync::atomic::{AtomicBool, Ordering};

    const CTRL_C_EVENT: u32 = 0;
    /// What SIGINT would report.
    const STATUS: u8 = 130;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn SetConsoleCtrlHandler(
            handler: Option<unsafe extern "system" fn(u32) -> i32>,
            add: i32,
        ) -> i32;
    }

    static INSTALLED: AtomicBool = AtomicBool::new(false);
    /// A shutdown is in progress: the next event ends the VM.
    static STOPPING: AtomicBool = AtomicBool::new(false);

    /// Windows calls this on a thread of its own, so it may block and lock.
    unsafe extern "system" fn on_event(event: u32) -> i32 {
        let Some((control, grace)) = target() else {
            // Not handled: the default handler ends the process.
            return 0;
        };
        if STOPPING.swap(true, Ordering::AcqRel) {
            control.finish(STATUS);
            return 1;
        }
        if !first(&control, STATUS) {
            return 1;
        }
        let wait = move || {
            let deadline = std::time::Instant::now() + grace;
            while control.exit_code().is_none() {
                if std::time::Instant::now() >= deadline {
                    eprintln!("spark: the guest did not shut down in time");
                    control.finish(STATUS);
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            STOPPING.store(false, Ordering::Release);
        };
        if event == CTRL_C_EVENT {
            // Ctrl+C may come again, so the wait must not hold this thread.
            if std::thread::Builder::new()
                .name("signals".into())
                .spawn(wait)
                .is_err()
            {
                // Nobody would enforce the grace period.
                if let Some((control, _)) = target() {
                    control.finish(STATUS);
                }
            }
        } else {
            // Close, logoff and shutdown end the process when this returns.
            wait();
        }
        1
    }

    pub fn install() -> io::Result<()> {
        if INSTALLED.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        // SAFETY: registers a handler that lives as long as the process.
        if unsafe { SetConsoleCtrlHandler(Some(on_event), 1) } == 0 {
            INSTALLED.store(false, Ordering::Release);
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

#[cfg(not(any(unix, windows)))]
mod imp {
    pub fn install() -> std::io::Result<()> {
        Ok(())
    }
}
