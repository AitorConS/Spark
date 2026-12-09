// SPDX-License-Identifier: Apache-2.0
//! `ticker serve PORT DIR`: a service that keeps a journal on a disk, for
//! snapshots of a VM with a network, a disk and the control channel.
//!
//! Every TCP connection sends a number `n` and a newline. The service
//! checks that `DIR/journal` holds exactly the records 1 to `n - 1`,
//! appends record `n`, makes it durable with `fsync`, reads the whole file
//! back and answers `ok n usr1=U usr2=V` (the SIGUSR1s and SIGUSR2s it has
//! had), or
//! `bad ...` with what it found. A restored guest whose disk, network or
//! page cache lost or repeated a write answers `bad`.
//!
//! SIGUSR1 and SIGUSR2 are counted, each on its own: two signals of one
//! kind that are pending together are delivered once. SIGTERM ends the program with status 7 after a
//! last `sync`: a host that sees 7 knows the signal reached the program.

use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, Ordering};

unsafe extern "C" {
    fn signal(sig: i32, handler: usize) -> usize;
    fn pause() -> i32;
    fn sync();
}

const SIGUSR1: i32 = 10;
const SIGUSR2: i32 = 12;
const SIGTERM: i32 = 15;

static USR1: AtomicU32 = AtomicU32::new(0);
static USR2: AtomicU32 = AtomicU32::new(0);
static TERM: AtomicU32 = AtomicU32::new(0);
/// One request at a time touches the journal.
static JOURNAL: Mutex<()> = Mutex::new(());

extern "C" fn on_signal(sig: i32) {
    match sig {
        SIGUSR1 => USR1.fetch_add(1, Ordering::SeqCst),
        SIGUSR2 => USR2.fetch_add(1, Ordering::SeqCst),
        _ => TERM.fetch_add(1, Ordering::SeqCst),
    };
}

fn counts() -> String {
    format!(
        "usr1={} usr2={}",
        USR1.load(Ordering::SeqCst),
        USR2.load(Ordering::SeqCst)
    )
}

fn record(n: u64) -> String {
    format!("record {n}\n")
}

/// Whether `text` is the records 1 to `n`, and if not what it holds.
fn holds(text: &str, n: u64) -> Result<(), String> {
    let expected: String = (1..=n).map(record).collect();
    if text == expected {
        return Ok(());
    }
    let lines = text.lines().count();
    let last = text.lines().last().unwrap_or("nothing");
    Err(format!(
        "the journal has {lines} lines ({} bytes), the last {last:?}; wanted {n}",
        text.len()
    ))
}

fn read(path: &Path) -> Result<String, String> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(e) => Err(format!("read: {e}")),
    }
}

fn append(path: &Path, n: u64) -> Result<(), String> {
    let _one = JOURNAL.lock().unwrap();
    holds(&read(path)?, n - 1)?;
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| format!("open: {e}"))?;
    file.write_all(record(n).as_bytes())
        .map_err(|e| format!("write: {e}"))?;
    file.sync_all().map_err(|e| format!("fsync: {e}"))?;
    drop(file);
    holds(&read(path)?, n)
}

fn answer(mut stream: TcpStream, journal: &Path) {
    let mut line = String::new();
    let mut reader = BufReader::new((&stream).take(64));
    if reader.read_line(&mut line).is_err() {
        return;
    }
    let reply = match line.trim().parse::<u64>() {
        Ok(n) if n > 0 => match append(journal, n) {
            Ok(()) => format!("ok {n} {}\n", counts()),
            Err(e) => format!("bad {n}: {e}\n"),
        },
        _ => format!("bad request {:?}\n", line.trim()),
    };
    println!("serve: {}", reply.trim());
    let _ = stream.write_all(reply.as_bytes());
}

pub fn run(port: u16, dir: PathBuf) -> ! {
    // SAFETY: handlers that add one to an integer.
    unsafe {
        signal(SIGUSR1, on_signal as *const () as usize);
        signal(SIGUSR2, on_signal as *const () as usize);
        signal(SIGTERM, on_signal as *const () as usize);
    }
    let listener = TcpListener::bind(("0.0.0.0", port)).expect("bind");
    let journal = dir.join("journal");
    println!("serve: listening on {port}, journal {}", journal.display());
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let journal = journal.clone();
            std::thread::spawn(move || answer(stream, &journal));
        }
    });
    let mut seen = counts();
    while TERM.load(Ordering::SeqCst) == 0 {
        // SAFETY: returns when a handler has run.
        unsafe { pause() };
        let now = counts();
        if now != seen {
            println!("serve: signals {now}");
            seen = now;
        }
    }
    let _one = JOURNAL.lock().unwrap();
    // SAFETY: no arguments.
    unsafe { sync() };
    println!("serve: SIGTERM after {}, exiting with 7", counts());
    std::process::exit(7);
}
