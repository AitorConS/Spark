// SPDX-License-Identifier: Apache-2.0
//! Windows: a broker that starts the VM's processes with a lockdown
//! token, a job object, Low integrity and process mitigation policies.
//!
//! Windows has no call by which a running process gives up reading files
//! or using the network, as Seatbelt, Landlock and seccomp allow: both
//! follow from the process token, and a process cannot replace its own.
//! So a confined VM takes two steps:
//!
//! 1. the process asked to run it ([`run_confined`]) stays outside as the
//!    **broker**: it grants the VM's made-up identity the files the
//!    profile names, starts the network helper and then the VMM, both
//!    born with a lockdown token (`windows/broker.rs` explains it), and
//!    waits. The VMM gets the helper's pipes by inheritance;
//! 2. the VMM does what a process can do to itself, in [`prepare`] and
//!    [`enter`], and ends `enter` by giving up the token it started with.
//!    From there on it can open no file by path and no socket, and
//!    nothing that does not name its identity.
//!
//! What the process does to itself:
//!
//! - the **job** (taken in `prepare`) ends every process of the VM when
//!   the VMM ends, allows no second process, caps the memory they commit,
//!   and cuts the desktop off (no clipboard, no handles of other
//!   processes' windows, no global atoms, no system parameters, no
//!   desktop switching, no logoff);
//! - the **integrity level** drops to Low in `enter`. Handles opened
//!   before keep working (disks, the hypervisor partition, pipes). The
//!   work directory is labelled Low in `prepare`;
//! - the **mitigation policies** set in `enter` close the usual ways of
//!   turning a memory-safety flaw into running code: no dynamic code (no
//!   new executable memory), no images that are not signed by Microsoft,
//!   none from a network share or labelled Low, no extension-point DLLs,
//!   no child processes, a fatal error on any use of an invalid handle,
//!   and, where the process has not touched the window system, no
//!   window-system calls at all (the kernel's largest attack surface).
//!
//! The level is left alone when the VMM serves a writable shared folder:
//! creating files in the user's directory is the feature, and a Low
//! process cannot. The lockdown token confines it to that folder all the
//! same.
//!
//! The network helper started by an unconfined VMM (no `--sandbox`) has
//! no broker: it does the second step only, as before.

pub(super) mod broker;

use super::{Profile, Role};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1, SE_FILE_OBJECT,
    SetNamedSecurityInfoW,
};
use windows_sys::Win32::Security::{
    ACL, AdjustTokenPrivileges, CreateWellKnownSid, GetSecurityDescriptorSacl, GetTokenInformation,
    LABEL_SECURITY_INFORMATION, LUID_AND_ATTRIBUTES, PSECURITY_DESCRIPTOR, SE_PRIVILEGE_REMOVED,
    SID_AND_ATTRIBUTES, SetTokenInformation, TOKEN_ADJUST_DEFAULT, TOKEN_ADJUST_PRIVILEGES,
    TOKEN_MANDATORY_LABEL, TOKEN_PRIVILEGES, TOKEN_QUERY, TokenIntegrityLevel, TokenPrivileges,
    WinLowLabelSid,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
    JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION, JOB_OBJECT_LIMIT_JOB_MEMORY,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_UILIMIT_DESKTOP,
    JOB_OBJECT_UILIMIT_DISPLAYSETTINGS, JOB_OBJECT_UILIMIT_EXITWINDOWS,
    JOB_OBJECT_UILIMIT_GLOBALATOMS, JOB_OBJECT_UILIMIT_HANDLES, JOB_OBJECT_UILIMIT_READCLIPBOARD,
    JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS, JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
    JOBOBJECT_BASIC_UI_RESTRICTIONS, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JobObjectBasicUIRestrictions, JobObjectExtendedLimitInformation, SetInformationJobObject,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

pub const MECHANISM: &str = "restricted-token+job-object+low-integrity+mitigations";

/// Set in the environment of a process the broker started.
const CONFINED: &str = "SPARK_CONFINED";
/// The helper's pipes and process, as inherited handle values:
/// `<to helper>,<from helper>,<process>`.
pub const HELPER: &str = "SPARK_HELPER";
/// A pipe on which the broker tells the helper the host's resolver and
/// networks, which a lockdown token may not ask for.
pub const HOST_INFO: &str = "SPARK_HOST_INFO";
/// The supervisor's event pipe (see `vmmrole`), passed on to the VMM.
const EVENTS_HANDLE: &str = "SPARK_EVENTS_HANDLE";

/// The process a VM's network needs beside its VMM.
pub enum NetHelper<'a> {
    /// The user-mode network, with its JSON configuration.
    User(&'a str),
    /// The relay to the switch listening at this path (`net/relay.rs`).
    Relay(&'a std::path::Path),
}

/// Whether this process was started by [`run_confined`].
pub fn is_confined_child() -> bool {
    std::env::var_os(CONFINED).is_some()
}

/// The broker: runs the VM of `profile` in a process born confined and
/// returns its exit status. `helper_config` is the configuration of the
/// user-mode network, if the VM has one; `extra_read` are files the VMM
/// reads besides the profile's (its configuration); `arguments` replace
/// this process's own for the VMM.
/// The directory where brokers write down what they grant, and the name
/// of the variable that tells it to a child with a bare environment.
pub fn grant_records() -> (&'static str, std::path::PathBuf) {
    (broker::RECORDS, broker::records())
}

/// Takes back what brokers that were killed had granted their VMs.
pub fn revoke_grants() {
    broker::sweep();
}

pub fn run_confined(
    profile: &Profile,
    helper_config: Option<NetHelper<'_>>,
    extra_read: &[std::path::PathBuf],
    arguments: Option<Vec<std::ffi::OsString>>,
) -> Result<u8, String> {
    use broker::{Grant, Grants, Identity, Job, VmSid};
    use std::os::windows::io::AsRawHandle;

    let program = std::env::current_exe().map_err(|e| format!("this executable: {e}"))?;
    let mut grants: Vec<Grant> = Vec::new();
    let mut grant = |path: &std::path::Path, write: bool| {
        grants.push(Grant {
            path: path.to_path_buf(),
            write,
        });
    };
    for (path, write) in &profile.opened_early {
        grant(path, *write);
    }
    for path in profile.read_only.iter().chain(extra_read) {
        grant(path, false);
    }
    for path in &profile.read_write {
        // A drive is never a VM's to write: this would be a profile built
        // from a temporary directory that was not set.
        if path.parent().is_none() {
            return Err(format!("{}: not a directory to grant a VM", path.display()));
        }
        grant(path, true);
    }
    let grants = Grants::apply(VmSid::new()?, &grants)?;
    let job = Job::new()?;
    let standard = [
        std::io::stdin().as_raw_handle(),
        std::io::stdout().as_raw_handle(),
        std::io::stderr().as_raw_handle(),
    ];
    ignore_console_events();

    // The helper first: the VMM is born holding its pipes.
    let mut helper = None;
    if let Some(NetHelper::Relay(socket)) = helper_config {
        let pipe = |what: &str| std::io::pipe().map_err(|e| format!("{what}: {e}"));
        let (relay_in, to_helper) = pipe("pipe to the network relay")?;
        let (from_helper, relay_out) = pipe("pipe from the network relay")?;
        let process = broker::spawn(
            Identity::Relay,
            grants.sid(),
            &job,
            &program,
            &[
                "netrelay".into(),
                "--socket".into(),
                socket.as_os_str().to_owned(),
            ],
            [
                relay_in.as_raw_handle(),
                relay_out.as_raw_handle(),
                standard[2],
            ],
            &[],
            &[(CONFINED, None), (HELPER, None), (EVENTS_HANDLE, None)],
        )
        .map_err(|e| format!("network relay: {e}"))?;
        helper = Some((process, to_helper, from_helper, None, None));
    }
    if let Some(NetHelper::User(config)) = helper_config {
        let file = HelperConfig::write(config)?;
        let pipe = |what: &str| std::io::pipe().map_err(|e| format!("{what}: {e}"));
        let (helper_in, to_helper) = pipe("pipe to the network helper")?;
        let (from_helper, helper_out) = pipe("pipe from the network helper")?;
        // An identity of its own, granted nothing: the helper reads its
        // configuration with the token it starts with.
        let identity = VmSid::new()?;
        let (host_info, mut host_news) = pipe("pipe for the host's networks")?;
        let process = broker::spawn(
            Identity::Network,
            &identity,
            &job,
            &program,
            &["usernet".into(), "--config".into(), file.0.clone().into()],
            [
                helper_in.as_raw_handle(),
                helper_out.as_raw_handle(),
                standard[2],
            ],
            &[host_info.as_raw_handle()],
            &[
                (CONFINED, Some("1".into())),
                (
                    HOST_INFO,
                    Some((host_info.as_raw_handle() as usize).to_string()),
                ),
                (HELPER, None),
                (EVENTS_HANDLE, None),
            ],
        )
        .map_err(|e| format!("network helper: {e}"))?;
        drop(host_info);
        // The helper learns of a change within a second, as when it reads
        // the list itself. The thread ends when the helper is gone.
        let news = std::thread::Builder::new()
            .name("host-info".into())
            .spawn(move || {
                use std::io::Write;
                let mut last = String::new();
                loop {
                    let now = spark_usernet::hostnet::describe();
                    if now != last {
                        if writeln!(host_news, "{now}").is_err() {
                            return;
                        }
                        last = now;
                    }
                    std::thread::sleep(std::time::Duration::from_secs(1));
                }
            });
        if let Err(e) = news {
            return Err(format!("host information thread: {e}"));
        }
        helper = Some((process, to_helper, from_helper, Some(file), Some(identity)));
    }

    let mut extra = Vec::new();
    let mut helper_handle = None;
    let mut environment = vec![(CONFINED, Some("1".to_string()))];
    if let Some((process, to_helper, from_helper, ..)) = &helper {
        // Its handle to the helper lets the VMM end it and wait for it,
        // nothing more: the copy carries only those rights. (Full access
        // to a process that has the network would be the network.)
        let limited = broker::Inheritable::limited(process.handle(), 0x0001 | 0x0010_0000)?;
        let ends = [
            to_helper.as_raw_handle(),
            from_helper.as_raw_handle(),
            limited.0,
        ];
        helper_handle = Some(limited);
        extra.extend(ends);
        environment.push((
            HELPER,
            Some(format!(
                "{},{},{}",
                ends[0] as usize, ends[1] as usize, ends[2] as usize
            )),
        ));
    }
    if let Some(events) = std::env::var(EVENTS_HANDLE)
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
    {
        extra.push(events as _);
    }
    let arguments = arguments.unwrap_or_else(|| std::env::args_os().skip(1).collect());
    let vmm = broker::spawn(
        Identity::Vmm,
        grants.sid(),
        &job,
        &program,
        &arguments,
        standard,
        &extra,
        &environment,
    )?;
    drop(helper_handle);
    let code = vmm.wait();
    // The job ends the helper with this process at the latest; ending it
    // now lets its configuration file be removed.
    if let Some((process, ..)) = &helper {
        process.kill();
        process.wait();
    }
    drop(helper);
    drop(grants);
    // An exit code that is not a status of ours is a crash.
    Ok(u8::try_from(code).unwrap_or(crate::EXIT_VMM))
}

/// The helper's configuration, in a file removed when this is dropped.
struct HelperConfig(std::path::PathBuf);

impl HelperConfig {
    fn write(config: &str) -> Result<Self, String> {
        use std::io::Write;
        let mut random = [0u8; 8];
        // SAFETY: fills the buffer given; the generator is the system's.
        unsafe {
            windows_sys::Win32::Security::Cryptography::BCryptGenRandom(
                std::ptr::null_mut(),
                random.as_mut_ptr(),
                random.len() as u32,
                windows_sys::Win32::Security::Cryptography::BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        let path = std::env::temp_dir().join(format!(
            "spark-usernet-{}-{:016x}.json",
            std::process::id(),
            u64::from_le_bytes(random)
        ));
        // `create_new` refuses a name someone else planted.
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        let guard = Self(path);
        file.write_all(config.as_bytes())
            .map_err(|e| format!("{}: {e}", guard.0.display()))?;
        Ok(guard)
    }
}

impl Drop for HelperConfig {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Ctrl+C, a closed console and a shutdown reach every process of the
/// console. The VMM answers them by shutting the guest down; the broker
/// only has to outlive it.
fn ignore_console_events() {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn SetConsoleCtrlHandler(
            handler: Option<unsafe extern "system" fn(u32) -> i32>,
            add: i32,
        ) -> i32;
    }
    unsafe extern "system" fn handled(_event: u32) -> i32 {
        1
    }
    // SAFETY: registers a function that touches nothing.
    unsafe { SetConsoleCtrlHandler(Some(handled), 1) };
}

/// Gives up the token the process started with. From here on the
/// lockdown token is all it has.
fn lock_down() -> Result<(), String> {
    use windows_sys::Win32::Security::{IsTokenRestricted, RevertToSelf};
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: a valid out-pointer; the process pseudo-handle is always
    // valid. The handle is closed below.
    let restricted = unsafe {
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(os_error("OpenProcessToken"));
        }
        let restricted = IsTokenRestricted(token) != 0;
        CloseHandle(token);
        restricted
    };
    if !restricted {
        return Err("marked as confined, but not started with a lockdown token".into());
    }
    // SAFETY: no preconditions; the thread goes back to the process token.
    if unsafe { RevertToSelf() } == 0 {
        return Err(os_error("RevertToSelf"));
    }
    Ok(())
}

/// `SE_GROUP_INTEGRITY`: the SID in a mandatory label is an integrity level.
const SE_GROUP_INTEGRITY: u32 = 0x20;

fn os_error(what: &str) -> String {
    format!("{what}: {}", std::io::Error::last_os_error())
}

/// Puts this process in a new job that dies with it.
pub fn prepare(profile: &Profile) -> Result<(), String> {
    // SAFETY: no name and default security: a private, anonymous job.
    let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
    if job.is_null() {
        return Err(os_error("CreateJobObject"));
    }
    // SAFETY: an all-zero limit structure is the documented "no limits".
    let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION
        | JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
    // This process and, at most, its network helper.
    // (A VMM started by the broker does not start its helper.)
    limits.BasicLimitInformation.ActiveProcessLimit =
        if profile.starts_helper && !is_confined_child() {
            2
        } else {
            1
        };
    if let Some(bytes) = profile.memory_limit {
        limits.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_JOB_MEMORY;
        limits.JobMemoryLimit = usize::try_from(bytes).unwrap_or(usize::MAX);
    }
    let ui = JOBOBJECT_BASIC_UI_RESTRICTIONS {
        UIRestrictionsClass: JOB_OBJECT_UILIMIT_DESKTOP
            | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS
            | JOB_OBJECT_UILIMIT_EXITWINDOWS
            | JOB_OBJECT_UILIMIT_GLOBALATOMS
            | JOB_OBJECT_UILIMIT_HANDLES
            | JOB_OBJECT_UILIMIT_READCLIPBOARD
            | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
            | JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
    };
    // SAFETY: each structure matches its information class and size; the
    // pseudo-handle of the current process needs no closing.
    let result = unsafe {
        if SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            (&raw const limits).cast(),
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        ) == 0
        {
            Err(os_error("SetInformationJobObject (limits)"))
        } else if SetInformationJobObject(
            job,
            JobObjectBasicUIRestrictions,
            (&raw const ui).cast(),
            size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as u32,
        ) == 0
        {
            Err(os_error("SetInformationJobObject (desktop)"))
        } else if AssignProcessToJobObject(job, GetCurrentProcess()) == 0 {
            Err(os_error("AssignProcessToJobObject"))
        } else {
            Ok(())
        }
    };
    if result.is_err() {
        // SAFETY: the handle was created above and is closed once.
        unsafe { CloseHandle(job) };
    }
    // On success the handle is kept open on purpose until the process
    // ends: closing the last handle is what ends the job's processes.
    result?;
    // The one directory the VMM keeps writing to must be writable from
    // the level it is about to drop to.
    if profile.role == Role::Vmm
        && !must_keep_integrity(profile)
        && let Some(work) = profile.read_write.first()
    {
        label_low(work)?;
    }
    // Once confined the VMM opens nothing by path: what it writes to its
    // work directory (a snapshot's capture) is opened relative to this.
    if profile.role == Role::Vmm
        && let Some(work) = profile.read_write.first()
    {
        crate::os::hold_work_directory(work)
            .map_err(|e| format!("sandbox: {}: {e}", work.display()))?;
    }
    Ok(())
}

/// Labels `path` and what is created below it Low integrity, so that a
/// Low process may write there. Lowering a label needs no privilege.
fn label_low(path: &std::path::Path) -> Result<(), String> {
    use std::os::windows::ffi::OsStrExt;
    let wide = |text: &std::ffi::OsStr| text.encode_wide().chain([0]).collect::<Vec<u16>>();
    // A mandatory label (ML), inherited by files and directories (OICI),
    // "no write up" (NW), Low (LW).
    let sddl = wide("S:(ML;OICI;NW;;;LW)".as_ref());
    let target = wide(path.as_os_str());
    let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: valid, NUL-terminated strings and out-pointers; the
    // descriptor is allocated by the system and freed below, and the list
    // inside it is used only while it lives.
    unsafe {
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            std::ptr::null_mut(),
        ) == 0
        {
            return Err(os_error("integrity label"));
        }
        let (mut present, mut defaulted) = (0, 0);
        let mut sacl: *mut ACL = std::ptr::null_mut();
        let result =
            if GetSecurityDescriptorSacl(descriptor, &mut present, &mut sacl, &mut defaulted) == 0
                || present == 0
            {
                Err(os_error("integrity label"))
            } else {
                match SetNamedSecurityInfoW(
                    target.as_ptr(),
                    SE_FILE_OBJECT,
                    LABEL_SECURITY_INFORMATION,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    sacl,
                ) {
                    0 => Ok(()),
                    code => Err(format!(
                        "{}: integrity label: {}",
                        path.display(),
                        std::io::Error::from_raw_os_error(code as i32)
                    )),
                }
            };
        LocalFree(descriptor);
        result
    }
}

/// Removes every privilege from the process token, for good: a removed
/// privilege cannot be enabled again. `SeChangeNotifyPrivilege` stays:
/// without it every path lookup checks every directory on the way, which
/// denies nothing useful and breaks opening files in deep trees.
fn drop_privileges() -> Result<(), String> {
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: a valid out-pointer; the process pseudo-handle is always valid.
    if unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        )
    } == 0
    {
        return Err(os_error("OpenProcessToken"));
    }
    // A token holds at most a few dozen privileges of 12 bytes each; u32
    // storage keeps the structure aligned.
    let mut buffer = [0u32; 1024];
    let mut used = 0u32;
    // SAFETY: `buffer` is writable for the size given; the structure read
    // back was written by the system, with `PrivilegeCount` entries.
    let result = unsafe {
        if GetTokenInformation(
            token,
            TokenPrivileges,
            buffer.as_mut_ptr().cast(),
            size_of_val(&buffer) as u32,
            &mut used,
        ) == 0
        {
            Err(os_error("GetTokenInformation (privileges)"))
        } else {
            // `SE_CHANGE_NOTIFY_PRIVILEGE`: a fixed number, not looked up
            // by name, which is a call to another process that a token
            // made by the broker may be refused.
            const KEEP: u32 = 23;
            let privileges = buffer.as_mut_ptr().cast::<TOKEN_PRIVILEGES>();
            let count = (*privileges).PrivilegeCount as usize;
            let list: *mut LUID_AND_ATTRIBUTES = (&raw mut (*privileges).Privileges).cast();
            for i in 0..count {
                let entry = &mut *list.add(i);
                let kept = entry.Luid.LowPart == KEEP && entry.Luid.HighPart == 0;
                if !kept {
                    entry.Attributes = SE_PRIVILEGE_REMOVED;
                }
            }
            if AdjustTokenPrivileges(
                token,
                0,
                privileges,
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            ) == 0
            {
                Err(os_error("AdjustTokenPrivileges"))
            } else {
                Ok(())
            }
        }
    };
    // SAFETY: the token handle was opened above and is closed once.
    unsafe { CloseHandle(token) };
    result
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn SetProcessMitigationPolicy(
        policy: i32,
        buffer: *const core::ffi::c_void,
        length: usize,
    ) -> i32;
}

/// One mitigation policy: its number in `PROCESS_MITIGATION_POLICY`, the
/// flags to set, and whether the process may go on without it.
struct Mitigation {
    name: &'static str,
    policy: i32,
    flags: u32,
    required: bool,
}

/// The policies of a confined process, in the order they are set. All are
/// one-way: once set, the process cannot clear them.
const MITIGATIONS: &[Mitigation] = &[
    // No DLL that the system injects on behalf of other software: AppInit,
    // window hooks, input methods, legacy Winsock providers.
    Mitigation {
        name: "extension-points",
        policy: 6,
        flags: 1,
        required: true,
    },
    // No images from a network share or labelled Low (which is where this
    // process can write), and system directories searched first.
    Mitigation {
        name: "image-load",
        policy: 10,
        flags: 0b111,
        required: true,
    },
    // Only images signed by Microsoft from here on. Everything Spark
    // links against is loaded already; what the system loads lazily
    // (Winsock's providers, cryptography) is Microsoft's.
    Mitigation {
        name: "signed-images",
        policy: 8,
        flags: 1,
        required: true,
    },
    // No new executable memory and no page made executable: injected
    // bytes cannot be run. Spark generates no code.
    Mitigation {
        name: "dynamic-code",
        policy: 2,
        flags: 1,
        required: true,
    },
    // Using a handle that is not one ends the process instead of failing
    // quietly, permanently.
    Mitigation {
        name: "strict-handles",
        policy: 3,
        flags: 0b11,
        required: true,
    },
    // The job already caps the process count; this denies the call.
    Mitigation {
        name: "child-processes",
        policy: 13,
        flags: 1,
        required: true,
    },
    // Only fonts installed in the system (nothing parses a font here).
    Mitigation {
        name: "fonts",
        policy: 9,
        flags: 1,
        required: false,
    },
    // No window-system calls. Refused when the process is already a
    // client of the window system, which a console program need not be.
    Mitigation {
        name: "win32k",
        policy: 4,
        flags: 1,
        required: false,
    },
];

/// For finding out which policy a host objects to: the names in
/// `SPARK_SANDBOX_RELAX` (comma-separated, as in [`MITIGATIONS`], or
/// `privileges`) are skipped, loudly. A diagnostic, not a setting.
fn relaxed(name: &str) -> bool {
    let relaxed = std::env::var("SPARK_SANDBOX_RELAX")
        .is_ok_and(|list| list.split(',').any(|item| item.trim() == name));
    if relaxed {
        eprintln!("spark: sandbox: WARNING: '{name}' skipped by SPARK_SANDBOX_RELAX");
    }
    relaxed
}

fn set_mitigations() -> Result<(), String> {
    for m in MITIGATIONS {
        if relaxed(m.name) {
            continue;
        }
        // SAFETY: every policy used here is a structure of one 32-bit
        // flags field.
        let set = unsafe { SetProcessMitigationPolicy(m.policy, (&raw const m.flags).cast(), 4) };
        if set == 0 {
            let error = std::io::Error::last_os_error();
            if m.required {
                return Err(format!("mitigation policy '{}': {error}", m.name));
            }
            eprintln!(
                "spark: sandbox: mitigation policy '{}' not applied: {error}",
                m.name
            );
        }
    }
    Ok(())
}

/// Whether dropping to Low integrity would break what the profile grants.
fn must_keep_integrity(profile: &Profile) -> bool {
    profile.role == Role::Vmm && profile.read_write.len() > 1
}

pub fn enter(profile: &Profile) -> Result<(), String> {
    let confined = is_confined_child();
    if profile.role == Role::Vmm && !confined {
        // Without the broker the VMM could still read the user's files
        // and use the network: that is not a confined VM.
        return Err("the VMM was not started by the broker".into());
    }
    if !relaxed("privileges") {
        drop_privileges()?;
    }
    if !must_keep_integrity(profile) && !relaxed("integrity") {
        lower_integrity()?;
    }
    set_mitigations()?;
    if confined && profile.role == Role::Network {
        // The first socket of each kind makes the system load its
        // network providers, which the lockdown token could not read.
        let _ = std::net::TcpListener::bind("127.0.0.1:0");
        let _ = std::net::UdpSocket::bind("127.0.0.1:0");
        let _ = std::net::UdpSocket::bind("[::1]:0");
    }
    // Last: everything above changes the process's own token, which the
    // lockdown token may not even open.
    if confined {
        lock_down()?;
    }
    Ok(())
}

fn lower_integrity() -> Result<(), String> {
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: a valid out-pointer; the process pseudo-handle is always valid.
    if unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_DEFAULT | TOKEN_QUERY,
            &mut token,
        )
    } == 0
    {
        return Err(os_error("OpenProcessToken"));
    }
    // A SID is at most 68 bytes; u32 storage keeps it aligned.
    let mut sid = [0u32; 17];
    let mut sid_size = size_of_val(&sid) as u32;
    // SAFETY: `sid` is `sid_size` bytes of writable, aligned storage.
    let result = unsafe {
        if CreateWellKnownSid(
            WinLowLabelSid,
            std::ptr::null_mut(),
            sid.as_mut_ptr().cast(),
            &mut sid_size,
        ) == 0
        {
            Err(os_error("CreateWellKnownSid"))
        } else {
            let label = TOKEN_MANDATORY_LABEL {
                Label: SID_AND_ATTRIBUTES {
                    Sid: sid.as_mut_ptr().cast(),
                    Attributes: SE_GROUP_INTEGRITY,
                },
            };
            // A process may always lower its own level.
            if SetTokenInformation(
                token,
                TokenIntegrityLevel,
                (&raw const label).cast(),
                size_of::<TOKEN_MANDATORY_LABEL>() as u32 + sid_size,
            ) == 0
            {
                Err(os_error("SetTokenInformation (integrity level)"))
            } else {
                Ok(())
            }
        }
    };
    // SAFETY: the token handle was opened above and is closed once.
    unsafe { CloseHandle(token) };
    result
}
