// SPDX-License-Identifier: Apache-2.0
//! SIGTERM and SIGINT, recorded for the main loop to act on.
//!
//! This is the supervisor's handling: it runs no VM itself, so a signal
//! only has to end its loop, which then stops the VMM child in order. (A
//! process that runs a VM routes signals to the guest instead; see
//! `signals.rs`.) A handler can only set a flag, and signal dispositions
//! are process-wide, hence the static.

use std::sync::atomic::{AtomicI32, Ordering};

static SIGNAL: AtomicI32 = AtomicI32::new(0);

#[cfg(unix)]
extern "C" fn record(signal: libc::c_int) {
    SIGNAL.store(signal, Ordering::Relaxed);
}

/// Starts recording termination signals instead of dying from them.
#[cfg(unix)]
pub fn install() {
    for signal in [libc::SIGTERM, libc::SIGINT] {
        // SAFETY: `record` only stores to an atomic, which is
        // async-signal-safe, and has the signature of a signal handler.
        unsafe { libc::signal(signal, record as *const () as libc::sighandler_t) };
    }
}

/// Ctrl+C, Ctrl+Break, the console closing, logoff and shutdown all end
/// the loop in order. Windows gives a closing process a few seconds after
/// the handler returns for the last three, so the handler holds on until
/// the main thread has had the time to stop the VM.
#[cfg(windows)]
pub fn install() {
    const CTRL_C_EVENT: u32 = 0;
    const CTRL_BREAK_EVENT: u32 = 1;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn SetConsoleCtrlHandler(
            handler: Option<unsafe extern "system" fn(u32) -> i32>,
            add: i32,
        ) -> i32;
    }
    unsafe extern "system" fn record(event: u32) -> i32 {
        // 2 is what SIGINT is everywhere; 15, SIGTERM.
        let interrupt = event == CTRL_C_EVENT || event == CTRL_BREAK_EVENT;
        SIGNAL.store(if interrupt { 2 } else { 15 }, Ordering::Relaxed);
        if !interrupt {
            // The process is ended when this returns.
            std::thread::sleep(std::time::Duration::from_secs(4));
        }
        1
    }
    // SAFETY: registers a handler that lives as long as the process and
    // only stores to an atomic. Without a console there is nothing to
    // register for, and the failure changes nothing.
    unsafe { SetConsoleCtrlHandler(Some(record), 1) };
}

#[cfg(not(any(unix, windows)))]
pub fn install() {}

/// The termination signal received, if any.
pub fn pending() -> Option<i32> {
    match SIGNAL.load(Ordering::Relaxed) {
        0 => None,
        signal => Some(signal),
    }
}
