// SPDX-License-Identifier: Apache-2.0
//! Threads that compute (integers and floating point), sleep and report,
//! for `TICKS` tenths of a second (default 200). Each thread carries a
//! state that a lost register, a lost timer or a clock that jumps
//! backwards would spoil; the last line is `ticker: ok` or names what
//! went wrong.
//!
//! `ticker serve PORT DIR` is another program: see `serve.rs`.

mod serve;

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

fn step(x: u64) -> u64 {
    x.wrapping_mul(6364136223846793005)
        .wrapping_add(1442695040888963407)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("serve") {
        let port = args.get(2).and_then(|p| p.parse().ok()).expect("PORT");
        serve::run(port, args.get(3).expect("DIR").into());
    }
    let ticks: u64 = std::env::var("TICKS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(200);
    let threads: u64 = std::env::var("THREADS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(4);
    let start = Instant::now();
    let rounds = Arc::new(AtomicU64::new(0));
    let shared = Arc::new(Mutex::new(0u64));
    let workers: Vec<_> = (0..threads)
        .map(|id| {
            let (rounds, shared) = (rounds.clone(), shared.clone());
            std::thread::spawn(move || {
                // The same sequence twice, once kept in registers across
                // the sleeps and once recomputed from the start.
                let (mut x, mut f, mut n) = (id + 1, 1.0f64 + id as f64, 0u64);
                let mut last = Instant::now();
                while start.elapsed() < Duration::from_millis(ticks * 100) {
                    for _ in 0..20_000 {
                        x = step(x);
                        f = (f * 1.000001 + 0.5).sqrt() + 1.0;
                        n += 1;
                    }
                    *shared.lock().unwrap() += 1;
                    rounds.fetch_add(1, Ordering::Relaxed);
                    if id % 2 == 0 {
                        std::thread::sleep(Duration::from_millis(3));
                    }
                    let now = Instant::now();
                    assert!(now >= last, "the clock went backwards");
                    last = now;
                }
                let (mut y, mut g) = (id + 1, 1.0f64 + id as f64);
                for _ in 0..n {
                    y = step(y);
                    g = (g * 1.000001 + 0.5).sqrt() + 1.0;
                }
                (x == y && f.to_bits() == g.to_bits(), n)
            })
        })
        .collect();
    for tick in 1..=ticks {
        std::thread::sleep(Duration::from_millis(100));
        if tick % 5 == 0 {
            println!("tick {tick} rounds {}", rounds.load(Ordering::Relaxed));
        }
    }
    let mut good = true;
    for (id, worker) in workers.into_iter().enumerate() {
        match worker.join() {
            Ok((true, n)) => println!("thread {id}: {n} steps, state intact"),
            Ok((false, n)) => {
                good = false;
                println!("thread {id}: {n} steps, STATE DIFFERS");
            }
            Err(_) => {
                good = false;
                println!("thread {id}: PANICKED");
            }
        }
    }
    if *shared.lock().unwrap() != rounds.load(Ordering::Relaxed) {
        good = false;
        println!("the shared counter lost updates");
    }
    println!("{}", if good { "ticker: ok" } else { "ticker: FAILED" });
    std::process::exit(if good { 0 } else { 1 });
}
