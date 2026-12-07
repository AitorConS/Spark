// SPDX-License-Identifier: Apache-2.0
//! The user-mode network as a program of its own. `spark usernet` runs the
//! same entry point; this binary exists so the crate can be tested and used
//! without the monitor.

fn main() -> std::process::ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    spark_usernet::main(&args)
}
