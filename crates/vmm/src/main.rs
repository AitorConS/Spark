// SPDX-License-Identifier: Apache-2.0
//! Spark: the microVM monitor behind Jerboa.
//!
//! One executable, several roles:
//!
//! - `spark --api-sock SOCKET [--config-file CONFIG]`: the supervisor a
//!   daemon launches; it serves the HTTP API and runs the VM in a child.
//! - `spark --no-api --config-file CONFIG`: runs the VM in this process and
//!   exits with its status. With `--check-config`, only validates.
//! - `spark --migrate-config`, `--capabilities`, `--version`, `--help`.
//! - `spark run ...`: the developer command line (`config::USAGE`).
//! - `spark usernet ...`: the user-mode network helper.
//! - `spark netrelay --socket PATH`: internal, the Windows monitor's relay
//!   to a Unix-socket switch (`net/relay.rs`).
//! - `spark --vmm-child ...`: internal, the supervisor's VMM child.

mod config;
mod firmware;
mod gdb;
mod jsonconfig;
mod machine;
mod os;
#[cfg_attr(not(unix), allow(dead_code))]
mod procstat;
mod sandbox;
// The supervisor and what only it uses await a Windows API transport.
#[cfg_attr(not(unix), allow(dead_code))]
mod snapshot;
#[cfg_attr(not(unix), allow(dead_code))]
mod staging;
#[cfg_attr(not(unix), allow(dead_code))]
mod supervisor;
#[cfg_attr(not(unix), allow(dead_code))]
mod termination;
mod vmmrole;

use jsonconfig::Config;
use std::path::PathBuf;
use std::process::ExitCode;

/// How a VM ended, as the process exit status.
pub const EXIT_OK: u8 = 0;
/// The monitor could not start or continue the VM.
pub const EXIT_VMM: u8 = 2;
/// The guest asked for a reset; Spark does not restart it by itself.
pub const EXIT_RESET: u8 = 3;
/// The guest kernel panicked.
pub const EXIT_PANIC: u8 = 4;
/// A power cut injected for testing (`--fault disk<n>:cut@<n>`).
pub const EXIT_CUT: u8 = 5;

const HELP: &str = "\
spark --no-api --config-file CONFIG [--check-config]
spark --api-sock SOCKET [--config-file CONFIG]
spark --migrate-config --config-file CONFIG
spark --capabilities
spark run --kernel ELF [options]    (developer command line; `spark run --help`)
Spark, the microVM monitor behind Jerboa";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("run") => match config::parse(&args[1..]) {
            Ok(spec) => match run(&spec) {
                Ok(code) => ExitCode::from(code),
                Err(e) => {
                    eprintln!("spark: {e}");
                    ExitCode::from(EXIT_VMM)
                }
            },
            Err(e) => {
                eprintln!("spark: {e}\n\n{}", config::USAGE);
                ExitCode::from(64)
            }
        },
        Some("usernet") => usernet(&args[1..]),
        Some("netrelay") => machine::net::relay::main(&args[1..]),
        None => {
            eprintln!("{HELP}");
            ExitCode::from(64)
        }
        Some(_) => match daemon_role(&args) {
            Ok(status) => ExitCode::from(status),
            Err(e) => {
                eprintln!("spark: {e}");
                ExitCode::FAILURE
            }
        },
    }
}

/// The user-mode network helper: it keeps the network and nothing else.
fn usernet(args: &[String]) -> ExitCode {
    if let Err(e) = sandbox::close_inherited() {
        eprintln!("usernet: {e}");
        return ExitCode::FAILURE;
    }
    // Started by the broker of a confined VM, the helper is told about
    // the host's networks instead of asking: its token would be refused.
    #[cfg(windows)]
    if let Some(handle) = std::env::var(sandbox::HOST_INFO)
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
    {
        use std::os::windows::io::FromRawHandle;
        // SAFETY: a pipe the broker made for this process and names once.
        let source = unsafe { std::fs::File::from_raw_handle(handle as _) };
        if let Err(e) = spark_usernet::hostnet::follow(source) {
            eprintln!("usernet: host information: {e}");
            return ExitCode::FAILURE;
        }
    }
    let profile = |stats: Option<&std::path::Path>| {
        sandbox::Profile::network(&stats.map(PathBuf::from).into_iter().collect::<Vec<_>>())
    };
    spark_usernet::main_confined(
        args,
        |stats| sandbox::prepare(&profile(stats)),
        |stats| sandbox::enter(&profile(stats)),
    )
}

fn run(spec: &config::VmSpec) -> Result<u8, String> {
    // Rate limiters and device timers count in milliseconds.
    spark_usernet::precise_timers();
    if !spec.confine {
        let vm = machine::Machine::start(spec, Box::new(std::io::stdout()))?;
        return Ok(vm.wait());
    }
    // Confined, the monitor needs a directory of its own to write in.
    let work = staging::Workspace::new()?;
    sandbox::private_tmp(work.path());
    let mut spec = spec.clone();
    let mut profile = sandbox::Profile::vmm(&spec, work.path());
    // On Linux the VMM cannot remove the directory its jail is built
    // around; the process left outside does.
    profile.remove_on_exit = vec![work.path().to_path_buf()];
    profile.run_as = spec.run_as;
    #[cfg(unix)]
    if let Some((uid, gid)) = spec.run_as {
        std::os::unix::fs::chown(work.path(), Some(uid), Some(gid))
            .map_err(|e| format!("{}: {e}", work.path().display()))?;
    }
    spec.sandbox = Some(profile);
    // On Windows a process cannot confine itself enough: this one stays
    // outside as the broker and the VM runs in a copy born confined.
    #[cfg(windows)]
    if !sandbox::is_confined_child() {
        let profile = spec.sandbox.as_ref().expect("set above");
        return sandbox::run_confined(profile, helper_config(&spec), &[], None);
    }
    let vm = machine::Machine::start(&spec, Box::new(std::io::stdout()))?;
    Ok(vm.wait())
}

/// The process the VM's network needs beside the VMM, if any: the
/// user-mode network, or the relay to a Unix-socket switch.
#[cfg(windows)]
fn helper_config(spec: &config::VmSpec) -> Option<sandbox::NetHelper<'_>> {
    match spec.net.as_ref().map(|net| &net.backend) {
        Some(config::NetBackend::User { config }) => Some(sandbox::NetHelper::User(config)),
        Some(config::NetBackend::UnixStream { path }) => Some(sandbox::NetHelper::Relay(path)),
        None => None,
    }
}

/// `--no-api` on Windows, for a confined VM: stages it here, outside, and
/// runs the role again in a process born confined.
#[cfg(windows)]
fn headless_broker(config: Config) -> Result<u8, String> {
    let work = staging::Workspace::new()?;
    let staged = work.stage(config, &std::sync::atomic::AtomicBool::new(false))?;
    let path = work.write_config(&staged)?;
    sandbox::private_tmp(work.path());
    let spec = staged.to_spec()?;
    let profile = spec
        .sandbox
        .as_ref()
        .ok_or("the staged VM is not confined")?;
    sandbox::run_confined(
        profile,
        helper_config(&spec),
        std::slice::from_ref(&path),
        Some(vec![
            "--no-api".into(),
            "--config-file".into(),
            path.clone().into(),
        ]),
    )
}

/// The roles a daemon uses, with the first Spark's flags. An option this
/// build does not know is an error, never ignored: a launcher must find out
/// from `--capabilities`, not by trial.
fn daemon_role(args: &[String]) -> Result<u8, String> {
    let mut config = None;
    let mut socket = None;
    let mut restore = None;
    let mut checked_drives = Vec::new();
    let (mut check, mut migrate, mut no_api, mut child) = (false, false, false, false);
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        let mut value = |what: &str| {
            args.next()
                .map(PathBuf::from)
                .ok_or_else(|| format!("missing {what} value"))
        };
        match arg.as_str() {
            "--version" => {
                println!(
                    "Spark {} ({} backend, {})",
                    env!("CARGO_PKG_VERSION"),
                    spark_hv::backend_name(),
                    std::env::consts::ARCH
                );
                return Ok(0);
            }
            "--help" => {
                println!("{HELP}");
                return Ok(0);
            }
            "--capabilities" => {
                println!("{}", jsonconfig::static_capabilities());
                return Ok(0);
            }
            "--no-api" => no_api = true,
            "--vmm-child" => child = true,
            "--check-config" => check = true,
            "--migrate-config" => migrate = true,
            "--api-sock" => socket = Some(value("api-sock")?),
            "--config-file" => config = Some(value("config-file")?),
            "--restore" => restore = Some(value("restore")?),
            // A drive the restore puts on a file of the host's, which the
            // VMM checks against the snapshot.
            "--check-drive" => checked_drives.push(
                value("check-drive")?
                    .to_str()
                    .and_then(|n| n.parse::<usize>().ok())
                    .ok_or("--check-drive takes a drive's place in the snapshot")?,
            ),
            other => return Err(format!("unsupported option: {other}")),
        }
    }
    if no_api && socket.is_some() {
        return Err("--no-api conflicts with --api-sock".into());
    }
    if child && (no_api || check || migrate || socket.is_some()) {
        return Err(
            "the internal child takes only --config-file, --restore and --check-drive".into(),
        );
    }
    if restore.is_some() && !child {
        return Err("unsupported option: --restore".into());
    }
    if !checked_drives.is_empty() && restore.is_none() {
        return Err("--check-drive needs --restore".into());
    }
    #[cfg(windows)]
    let config_path = config.clone();
    let config = config.as_deref().map(Config::read).transpose()?;
    if migrate {
        if check || socket.is_some() {
            return Err("--migrate-config conflicts with --check-config and --api-sock".into());
        }
        let migration = config.ok_or("--config-file is required")?.migration()?;
        println!(
            "{}",
            serde_json::to_string_pretty(&migration).map_err(|e| e.to_string())?
        );
        return Ok(0);
    }
    if check {
        config.ok_or("--config-file is required")?.validate()?;
        println!("configuration valid");
        return Ok(0);
    }
    if let Some(socket) = socket {
        return supervisor::serve(&socket, config);
    }
    let config = config.ok_or("--config-file or --api-sock is required")?;
    #[cfg(windows)]
    if !sandbox::is_confined_child() && config.to_spec().is_ok_and(|s| s.sandbox.is_some()) {
        if !child {
            return headless_broker(config);
        }
        // The supervisor staged the VM already; its channel (standard
        // input and an inherited handle) passes through untouched.
        let spec = config.to_spec()?;
        let profile = spec.sandbox.as_ref().expect("checked above");
        let files: Vec<PathBuf> = config_path.into_iter().chain(restore).collect();
        return sandbox::run_confined(profile, helper_config(&spec), &files, None);
    }
    if child {
        return vmm_child(config, restore.as_deref(), &checked_drives);
    }
    Ok(vmmrole::headless(config))
}

fn vmm_child(
    config: Config,
    restore: Option<&std::path::Path>,
    checked_drives: &[usize],
) -> Result<u8, String> {
    // Standard input is the supervisor's channel; nothing else it may have
    // left open belongs here.
    sandbox::close_inherited()?;
    Ok(vmmrole::child(config, restore, checked_drives))
}
