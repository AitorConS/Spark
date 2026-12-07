// SPDX-License-Identifier: Apache-2.0
//! Windows: starting a process that is born confined.
//!
//! A Windows process cannot give up reading the user's files or using the
//! network: both follow from its token, and a process cannot replace its
//! own. So the process that is asked to run a confined VM does not run it.
//! It stays outside as the **broker** and starts a second copy of this
//! executable, as browsers start their renderers:
//!
//! - the new process's token (the *lockdown* token) is the broker's with a
//!   second access check that only one identity passes, made up for this
//!   VM and held by nobody. Whatever does not name that identity in its
//!   access list (every file of the user, every other process, the
//!   registry) is out of reach, whoever the user is;
//! - for the VMM the lockdown token has **no privilege at all**, not even
//!   the one that lets a path be walked without checking each directory.
//!   Without it no file can be opened by path, and neither can a socket:
//!   the network driver is reached through a path. What a share needs is
//!   opened relative to a handle of its directory, which works;
//! - the network helper keeps that one privilege, and with it the network;
//! - the first thread starts with a second token (the *initial* token),
//!   equal in access to the broker's, so that the process can load, open
//!   its disks and create the hypervisor partition (which a lockdown
//!   token cannot). It gives that token up for good with `RevertToSelf`
//!   in `enter`, before the guest runs. Other threads never have it.
//!
//! The broker names the VM's identity in the access list of exactly the
//! files the profile grants, for as long as the VM lives, and removes it
//! afterwards.
//!
//! An AppContainer would deny the same and is the newer mechanism, but
//! the Windows Hypervisor Platform refuses it (`WHvGetCapability` fails
//! with access denied), and its network rules forbid the loopback
//! listeners that published ports are.

use std::ffi::{OsStr, OsString};
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use windows_sys::Win32::Foundation::{
    CloseHandle, DUPLICATE_SAME_ACCESS, DuplicateHandle, ERROR_SUCCESS, HANDLE,
    HANDLE_FLAG_INHERIT, LocalFree, SetHandleInformation, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSidToSidW, EXPLICIT_ACCESS_W, GRANT_ACCESS, GetNamedSecurityInfoW,
    NO_MULTIPLE_TRUSTEE, REVOKE_ACCESS, SE_FILE_OBJECT, SetEntriesInAclW, SetNamedSecurityInfoW,
    TRUSTEE_IS_SID, TRUSTEE_IS_UNKNOWN, TRUSTEE_W,
};
use windows_sys::Win32::Security::{
    ACL, CreateRestrictedToken, DACL_SECURITY_INFORMATION, DISABLE_MAX_PRIVILEGE,
    GetTokenInformation, PSECURITY_DESCRIPTOR, PSID, SID_AND_ATTRIBUTES, TOKEN_ASSIGN_PRIMARY,
    TOKEN_DUPLICATE, TOKEN_QUERY, TokenPrivileges,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
    SetInformationJobObject,
};
use windows_sys::Win32::System::Threading::{
    CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW, CreateProcessW,
    DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT, GetCurrentProcess,
    GetExitCodeProcess, INFINITE, InitializeProcThreadAttributeList, OpenProcess, OpenProcessToken,
    PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROCESS_INFORMATION, ResumeThread, STARTF_USESTDHANDLES,
    STARTUPINFOEXW, SetThreadToken, TerminateProcess, UpdateProcThreadAttribute,
    WaitForSingleObject,
};

/// `SE_GROUP_INTEGRITY`: the SID in a mandatory label is an integrity level.
const SE_GROUP_INTEGRITY: u32 = 0x20;
/// Inherited by the files and directories below a directory.
const INHERIT_BOTH: u32 = 0x1 | 0x2;
const GENERIC_READ_EXECUTE: u32 = 0x8000_0000 | 0x2000_0000;
const GENERIC_ALL: u32 = 0x1000_0000;

fn os_error(what: &str) -> String {
    format!("{what}: {}", std::io::Error::last_os_error())
}

fn code_error(what: &str, code: u32) -> String {
    format!("{what}: {}", std::io::Error::from_raw_os_error(code as i32))
}

fn wide(text: &OsStr) -> Vec<u16> {
    text.encode_wide().chain([0]).collect()
}

/// What the confined process keeps besides what it is granted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Identity {
    /// Nothing: no path, no socket.
    Vmm,
    /// The network.
    Network,
    /// The broker's own token, unrestricted: the relay to a Unix-socket
    /// switch (`net/relay.rs`), which must open the switch's socket by
    /// path, again at each reconnection, and copies whole frames without
    /// reading them. It is in the job and inherits only its pipes.
    Relay,
}

/// A file or directory (with what is below it) the confined process may
/// use.
#[derive(Debug, Clone)]
pub struct Grant {
    pub path: PathBuf,
    pub write: bool,
}

/// The identity made for one confined process: a SID nobody holds. In
/// a lockdown token it is the only identity the second access check is
/// made against.
pub struct VmSid(PSID, String);

// SAFETY: the SID is immutable memory owned by this value.
unsafe impl Send for VmSid {}
// SAFETY: as above; shared references only read it.
unsafe impl Sync for VmSid {}

impl VmSid {
    /// A new identity, different from every other.
    pub fn new() -> Result<Self, String> {
        let mut random = [0u8; 16];
        // SAFETY: fills the buffer given; the generator is the system's.
        let filled = unsafe {
            windows_sys::Win32::Security::Cryptography::BCryptGenRandom(
                std::ptr::null_mut(),
                random.as_mut_ptr(),
                random.len() as u32,
                windows_sys::Win32::Security::Cryptography::BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if filled != 0 {
            return Err(format!("random number: status {filled:#x}"));
        }
        let part = |i: usize| u32::from_le_bytes(random[i..i + 4].try_into().unwrap());
        // The shape of an account in a domain that does not exist.
        Self::named(format!(
            "S-1-5-21-{}-{}-{}-{}",
            part(0),
            part(4),
            part(8),
            part(12)
        ))
    }

    fn named(name: String) -> Result<Self, String> {
        let text = wide(name.as_ref());
        let mut sid: PSID = std::ptr::null_mut();
        // SAFETY: a NUL-terminated string and a valid out-pointer.
        if unsafe { ConvertStringSidToSidW(text.as_ptr(), &mut sid) } == 0 {
            return Err(os_error("VM identity"));
        }
        Ok(Self(sid, name))
    }
}

impl Drop for VmSid {
    fn drop(&mut self) {
        // SAFETY: allocated by ConvertStringSidToSidW, freed once.
        unsafe { LocalFree(self.0) };
    }
}

/// Adds (`rights` non-zero) or removes the entries of `sid` in the access
/// list of `path`.
fn set_access(path: &Path, sid: PSID, rights: u32) -> Result<(), String> {
    let target = wide(path.as_os_str());
    let is_dir = path.is_dir();
    let mut old: *mut ACL = std::ptr::null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: valid strings and out-pointers; `old` points into
    // `descriptor`, which is freed after its last use; the new list is
    // allocated by the system and freed below.
    unsafe {
        let code = GetNamedSecurityInfoW(
            target.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut old,
            std::ptr::null_mut(),
            &mut descriptor,
        );
        if code != ERROR_SUCCESS {
            return Err(code_error(
                &format!("{}: access list", path.display()),
                code,
            ));
        }
        let entry = EXPLICIT_ACCESS_W {
            grfAccessPermissions: rights,
            grfAccessMode: if rights == 0 {
                REVOKE_ACCESS
            } else {
                GRANT_ACCESS
            },
            grfInheritance: if is_dir { INHERIT_BOTH } else { 0 },
            Trustee: TRUSTEE_W {
                pMultipleTrustee: std::ptr::null_mut(),
                MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
                TrusteeForm: TRUSTEE_IS_SID,
                TrusteeType: TRUSTEE_IS_UNKNOWN,
                ptstrName: sid.cast(),
            },
        };
        let mut new: *mut ACL = std::ptr::null_mut();
        let code = SetEntriesInAclW(1, &entry, old, &mut new);
        let result = if code != ERROR_SUCCESS {
            Err(code_error(
                &format!("{}: access list", path.display()),
                code,
            ))
        } else {
            let code = SetNamedSecurityInfoW(
                target.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                new,
                std::ptr::null(),
            );
            LocalFree(new.cast());
            if code == ERROR_SUCCESS {
                Ok(())
            } else {
                Err(code_error(
                    &format!("{}: access list", path.display()),
                    code,
                ))
            }
        };
        LocalFree(descriptor);
        result
    }
}

/// What the broker changed in the file system for one VM, undone when it
/// is dropped.
///
/// A broker that is killed undoes nothing, so the change is first written
/// down ([`records`]) for [`sweep`] to undo later: the next broker does,
/// and so does the supervisor that killed this one.
pub struct Grants {
    sid: VmSid,
    granted: Vec<PathBuf>,
    record: PathBuf,
}

const RECORD_PREFIX: &str = "spark-grants-";

/// Names the directory of [`records`] to a process whose environment is
/// otherwise not the user's (the supervisor's VMM child).
pub const RECORDS: &str = "SPARK_GRANT_RECORDS";

/// Where brokers write down what they granted: a directory of the user's
/// own, the same for every process of theirs (a VMM child's temporary
/// directory is its VM's and goes with it).
pub fn records() -> PathBuf {
    let directory = match (std::env::var_os(RECORDS), std::env::var_os("LOCALAPPDATA")) {
        (Some(named), _) => PathBuf::from(named),
        (None, Some(local)) => PathBuf::from(local).join("Spark").join("grants"),
        (None, None) => std::env::temp_dir(),
    };
    let _ = std::fs::create_dir_all(&directory);
    directory
}

impl Grants {
    /// Names `sid` in the access list of every path of `grants`.
    pub fn apply(sid: VmSid, grants: &[Grant]) -> Result<Self, String> {
        sweep();
        let directory = records();
        let unique = sid.1.rsplit('-').next().unwrap_or_default();
        let record = directory.join(format!(
            "{RECORD_PREFIX}{}-{unique}.txt",
            std::process::id()
        ));
        if !grants.is_empty() {
            let mut text = format!("{}\n", sid.1);
            for grant in grants {
                text.push_str(&grant.path.to_string_lossy());
                text.push('\n');
            }
            std::fs::write(&record, text).map_err(|e| format!("{}: {e}", record.display()))?;
        }
        let mut done = Self {
            sid,
            granted: Vec::new(),
            record,
        };
        for grant in grants {
            // Recorded first: a partial change is undone too.
            done.granted.push(grant.path.clone());
            let rights = if grant.write {
                GENERIC_ALL
            } else {
                GENERIC_READ_EXECUTE
            };
            set_access(&grant.path, done.sid.0, rights)?;
        }
        Ok(done)
    }

    pub fn sid(&self) -> &VmSid {
        &self.sid
    }
}

impl Drop for Grants {
    fn drop(&mut self) {
        for path in &self.granted {
            if path.exists() {
                let _ = set_access(path, self.sid.0, 0);
            }
        }
        let _ = std::fs::remove_file(&self.record);
    }
}

/// Whether process `pid` is running.
fn is_running(pid: u32) -> bool {
    const SYNCHRONIZE: u32 = 0x0010_0000;
    const WAIT_TIMEOUT: u32 = 258;
    // SAFETY: asks for a handle, closed below; a process that is gone, or
    // never was, yields none.
    unsafe {
        let process = OpenProcess(SYNCHRONIZE, 0, pid);
        if process.is_null() {
            // Not ours to ask about is still somebody's.
            return std::io::Error::last_os_error().raw_os_error() == Some(5);
        }
        let running = WaitForSingleObject(process, 0) == WAIT_TIMEOUT;
        CloseHandle(process);
        running
    }
}

/// Undoes what brokers that did not end in order left written down:
/// those of processes that are gone.
pub fn sweep() {
    let Ok(entries) = std::fs::read_dir(records()) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(rest) = name.to_str().and_then(|n| n.strip_prefix(RECORD_PREFIX)) else {
            continue;
        };
        let owner = rest
            .split('-')
            .next()
            .and_then(|pid| pid.parse::<u32>().ok());
        if owner.is_none_or(|pid| pid == std::process::id() || is_running(pid)) {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(entry.path()) else {
            continue;
        };
        let mut lines = text.lines();
        if let Some(Ok(sid)) = lines.next().map(|name| VmSid::named(name.to_string())) {
            for path in lines.map(Path::new).filter(|path| path.exists()) {
                let _ = set_access(path, sid.0, 0);
            }
        }
        let _ = std::fs::remove_file(entry.path());
    }
}

/// A job whose processes end when its last handle closes, which is when
/// the broker ends, however it ends.
pub struct Job(HANDLE);

// SAFETY: a kernel handle, usable from any thread.
unsafe impl Send for Job {}
// SAFETY: as above; the kernel serialises calls on the handle.
unsafe impl Sync for Job {}

impl Job {
    pub fn new() -> Result<Self, String> {
        // SAFETY: no name and default security: a private, anonymous job.
        let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if job.is_null() {
            return Err(os_error("CreateJobObject"));
        }
        let job = Self(job);
        // SAFETY: an all-zero limit structure is the documented "no limits".
        let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        // SAFETY: the structure matches its information class and size.
        if unsafe {
            SetInformationJobObject(
                job.0,
                JobObjectExtendedLimitInformation,
                (&raw const limits).cast(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        } == 0
        {
            return Err(os_error("SetInformationJobObject"));
        }
        Ok(job)
    }
}

impl Drop for Job {
    fn drop(&mut self) {
        // SAFETY: created in `new`, closed once.
        unsafe { CloseHandle(self.0) };
    }
}

/// A process the broker started.
pub struct Confined {
    process: HANDLE,
}

// SAFETY: a kernel handle, usable from any thread.
unsafe impl Send for Confined {}
// SAFETY: as above; the kernel serialises calls on the handle.
unsafe impl Sync for Confined {}

impl Confined {
    /// The process handle, valid while this value lives.
    pub fn handle(&self) -> HANDLE {
        self.process
    }

    /// Waits for the process to end and returns its exit code.
    pub fn wait(&self) -> u32 {
        let mut code = 1;
        // SAFETY: a process handle this value owns.
        unsafe {
            if WaitForSingleObject(self.process, INFINITE) == WAIT_OBJECT_0 {
                GetExitCodeProcess(self.process, &mut code);
            }
        }
        code
    }

    pub fn kill(&self) {
        // SAFETY: a process handle this value owns.
        unsafe { TerminateProcess(self.process, 1) };
    }
}

impl Drop for Confined {
    fn drop(&mut self) {
        // SAFETY: opened by `spawn`, closed once.
        unsafe { CloseHandle(self.process) };
    }
}

/// An inheritable duplicate of `handle`, closed when dropped.
pub struct Inheritable(pub HANDLE);

impl Inheritable {
    /// A duplicate of `handle` with only the rights in `access`.
    pub fn limited(handle: HANDLE, access: u32) -> Result<Self, String> {
        let mut copy: HANDLE = std::ptr::null_mut();
        // SAFETY: duplicates a handle of this process into this process.
        if unsafe {
            DuplicateHandle(
                GetCurrentProcess(),
                handle,
                GetCurrentProcess(),
                &mut copy,
                access,
                1,
                0,
            )
        } == 0
        {
            return Err(os_error("DuplicateHandle"));
        }
        Ok(Self(copy))
    }

    #[allow(dead_code)]
    pub fn of(handle: HANDLE) -> Result<Self, String> {
        let mut copy: HANDLE = std::ptr::null_mut();
        // SAFETY: duplicates a handle of this process into this process.
        if unsafe {
            DuplicateHandle(
                GetCurrentProcess(),
                handle,
                GetCurrentProcess(),
                &mut copy,
                0,
                1,
                DUPLICATE_SAME_ACCESS,
            )
        } == 0
        {
            return Err(os_error("DuplicateHandle"));
        }
        Ok(Self(copy))
    }
}

impl Drop for Inheritable {
    fn drop(&mut self) {
        // SAFETY: made by `of`, closed once.
        unsafe { CloseHandle(self.0) };
    }
}

fn own_token(access: u32) -> Result<HANDLE, String> {
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: a valid out-pointer; the process pseudo-handle is always valid.
    if unsafe { OpenProcessToken(GetCurrentProcess(), access, &mut token) } == 0 {
        return Err(os_error("OpenProcessToken"));
    }
    Ok(token)
}

/// The token a confined process lives with: this process's, with a
/// second access check that only `sid` passes and, unless `traverse`,
/// without any privilege. With `traverse` it keeps the one that lets a
/// path be walked without access to each directory on the way, which is
/// also what reaching the network driver takes.
fn lockdown_token(sid: PSID, traverse: bool) -> Result<HANDLE, String> {
    let token = own_token(TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_QUERY)?;
    let restricting = [SID_AND_ATTRIBUTES {
        Sid: sid,
        Attributes: 0,
    }];
    // A token holds at most a few dozen privileges of 12 bytes each, after
    // a count; u32 storage keeps the structure aligned.
    let mut held = [0u32; 1024];
    let mut used = 0u32;
    let mut new: HANDLE = std::ptr::null_mut();
    // SAFETY: the buffer is writable for the size given; its first field
    // is the count and the entries follow it. Valid handles, one valid
    // SID and a valid out-pointer for the new token.
    let result = unsafe {
        if GetTokenInformation(
            token,
            TokenPrivileges,
            held.as_mut_ptr().cast(),
            size_of_val(&held) as u32,
            &mut used,
        ) == 0
        {
            Err(os_error("GetTokenInformation (privileges)"))
        } else if CreateRestrictedToken(
            token,
            // This flag removes all but the traversal privilege and
            // ignores the list; without it, the list is what goes.
            if traverse { DISABLE_MAX_PRIVILEGE } else { 0 },
            0,
            std::ptr::null(),
            if traverse { 0 } else { held[0] },
            held.as_ptr().add(1).cast(),
            1,
            restricting.as_ptr(),
            &mut new,
        ) == 0
        {
            Err(os_error("CreateRestrictedToken"))
        } else {
            Ok(new)
        }
    };
    // SAFETY: opened above, closed once.
    unsafe { CloseHandle(token) };
    result
}

/// The token a confined process starts with, on its first thread only,
/// until it has opened what it needs and calls `RevertToSelf`: this
/// process's access, as a restricted token (the system lets a process
/// with a restricted token impersonate only another restricted one), so
/// the second check is against the very identities the token holds.
fn initial_token() -> Result<HANDLE, String> {
    use windows_sys::Win32::Security::{
        DuplicateTokenEx, SecurityImpersonation, TOKEN_ALL_ACCESS, TOKEN_GROUPS, TOKEN_USER,
        TokenGroups, TokenImpersonation, TokenUser,
    };
    const ENABLED: u32 = 0x4;
    const DENY_ONLY: u32 = 0x10;
    let token = own_token(TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_QUERY)?;
    let mut groups = vec![0u64; 2048];
    let mut user = [0u64; 32];
    let mut used = 0u32;
    // SAFETY: both buffers are writable for the sizes given and aligned;
    // what is read back was written by the system.
    let result = unsafe {
        if GetTokenInformation(
            token,
            TokenGroups,
            groups.as_mut_ptr().cast(),
            size_of_val(groups.as_slice()) as u32,
            &mut used,
        ) == 0
            || GetTokenInformation(
                token,
                TokenUser,
                user.as_mut_ptr().cast(),
                size_of_val(&user) as u32,
                &mut used,
            ) == 0
        {
            Err(os_error("GetTokenInformation"))
        } else {
            let list = groups.as_ptr().cast::<TOKEN_GROUPS>();
            let first: *const SID_AND_ATTRIBUTES = (&raw const (*list).Groups).cast();
            let mut restricting = vec![SID_AND_ATTRIBUTES {
                Sid: (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid,
                Attributes: 0,
            }];
            for i in 0..(*list).GroupCount as usize {
                let group = &*first.add(i);
                if group.Attributes & ENABLED != 0
                    && group.Attributes & (DENY_ONLY | SE_GROUP_INTEGRITY) == 0
                {
                    restricting.push(SID_AND_ATTRIBUTES {
                        Sid: group.Sid,
                        Attributes: 0,
                    });
                }
            }
            let mut same: HANDLE = std::ptr::null_mut();
            if CreateRestrictedToken(
                token,
                0,
                0,
                std::ptr::null(),
                0,
                std::ptr::null(),
                restricting.len() as u32,
                restricting.as_ptr(),
                &mut same,
            ) == 0
            {
                Err(os_error("CreateRestrictedToken (initial)"))
            } else {
                let mut thread: HANDLE = std::ptr::null_mut();
                let made = DuplicateTokenEx(
                    same,
                    TOKEN_ALL_ACCESS,
                    std::ptr::null(),
                    SecurityImpersonation,
                    TokenImpersonation,
                    &mut thread,
                );
                let error = os_error("DuplicateTokenEx");
                CloseHandle(same);
                if made == 0 { Err(error) } else { Ok(thread) }
            }
        }
    };
    // SAFETY: opened above, closed once.
    unsafe { CloseHandle(token) };
    result
}

/// Starts `program` with `arguments` confined as `identity`, with `sid`
/// as the one identity it is checked against, in `job`. It gets the
/// handles in `standard` as its standard input, output and error and
/// inherits those and `extra`, nothing else. `environment` replaces
/// variables of this process's environment (`None` removes one).
// Each argument is a distinct input of the Win32 launch; a struct would only rename them.
#[allow(clippy::too_many_arguments)]
pub fn spawn(
    identity: Identity,
    sid: &VmSid,
    job: &Job,
    program: &Path,
    arguments: &[OsString],
    standard: [HANDLE; 3],
    extra: &[HANDLE],
    environment: &[(&str, Option<String>)],
) -> Result<Confined, String> {
    let mut line = quote(program.as_os_str());
    for argument in arguments {
        line.push(b' ' as u16);
        line.extend(quote(argument));
    }
    line.push(0);
    let program = wide(program.as_os_str());
    let block = environment_block(environment);

    let mut handles: Vec<HANDLE> = Vec::new();
    for handle in standard.iter().chain(extra) {
        if !handle.is_null() && !handles.contains(handle) {
            // SAFETY: only the inheritance of a handle of ours changes;
            // the list below is what limits inheritance to these.
            unsafe { SetHandleInformation(*handle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) };
            handles.push(*handle);
        }
    }

    let count = 1;
    let mut size = 0usize;
    // SAFETY: the documented two-call protocol: the first call reports the
    // size, the buffer (u64 elements for alignment) is then initialised
    // and filled with pointers that outlive the process creation.
    unsafe {
        InitializeProcThreadAttributeList(std::ptr::null_mut(), count, 0, &mut size);
        let mut buffer = vec![0u64; size.div_ceil(8)];
        let list = buffer.as_mut_ptr().cast();
        if InitializeProcThreadAttributeList(list, count, 0, &mut size) == 0 {
            return Err(os_error("InitializeProcThreadAttributeList"));
        }
        let mut result = Ok(());
        if UpdateProcThreadAttribute(
            list,
            0,
            PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
            handles.as_ptr().cast(),
            size_of_val(handles.as_slice()),
            std::ptr::null_mut(),
            std::ptr::null(),
        ) == 0
        {
            result = Err(os_error("UpdateProcThreadAttribute (handles)"));
        }
        let mut startup: STARTUPINFOEXW = std::mem::zeroed();
        startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
        startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        startup.StartupInfo.hStdInput = standard[0];
        startup.StartupInfo.hStdOutput = standard[1];
        startup.StartupInfo.hStdError = standard[2];
        startup.lpAttributeList = list;
        let mut info: PROCESS_INFORMATION = std::mem::zeroed();
        let flags = EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT | CREATE_SUSPENDED;
        if result.is_ok() {
            let created = match identity {
                Identity::Relay => CreateProcessW(
                    program.as_ptr(),
                    line.as_mut_ptr(),
                    std::ptr::null(),
                    std::ptr::null(),
                    1,
                    flags,
                    block.as_ptr().cast(),
                    std::ptr::null(),
                    &startup.StartupInfo,
                    &mut info,
                ),
                Identity::Vmm | Identity::Network => {
                    match lockdown_token(sid.0, identity == Identity::Network) {
                        Ok(token) => {
                            let created = CreateProcessAsUserW(
                                token,
                                program.as_ptr(),
                                line.as_mut_ptr(),
                                std::ptr::null(),
                                std::ptr::null(),
                                1,
                                flags,
                                block.as_ptr().cast(),
                                std::ptr::null(),
                                &startup.StartupInfo,
                                &mut info,
                            );
                            let error = std::io::Error::last_os_error();
                            CloseHandle(token);
                            windows_sys::Win32::Foundation::SetLastError(
                                error.raw_os_error().unwrap_or(0) as u32,
                            );
                            created
                        }
                        Err(e) => {
                            result = Err(e);
                            0
                        }
                    }
                }
            };
            if created == 0 && result.is_ok() {
                result = Err(os_error("CreateProcess (confined)"));
            }
        }
        DeleteProcThreadAttributeList(list);
        result?;
        let confined = Confined {
            process: info.hProcess,
        };
        // Born suspended so that it is in the job, and its first thread
        // has its starting token, before it runs.
        if identity != Identity::Relay {
            let given = initial_token().and_then(|token| {
                let set = SetThreadToken(&info.hThread, token);
                let error = os_error("SetThreadToken");
                CloseHandle(token);
                if set == 0 { Err(error) } else { Ok(()) }
            });
            if let Err(e) = given {
                confined.kill();
                CloseHandle(info.hThread);
                return Err(e);
            }
        }
        let joined = AssignProcessToJobObject(job.0, info.hProcess) != 0;
        let error = os_error("AssignProcessToJobObject");
        if joined {
            ResumeThread(info.hThread);
        }
        CloseHandle(info.hThread);
        if !joined {
            confined.kill();
            return Err(error);
        }
        Ok(confined)
    }
}

/// `argument` as the C runtime's command-line parser reads it back.
fn quote(argument: &OsStr) -> Vec<u16> {
    let units: Vec<u16> = argument.encode_wide().collect();
    let plain = !units.is_empty()
        && !units
            .iter()
            .any(|&c| c == b' ' as u16 || c == b'\t' as u16 || c == b'"' as u16);
    if plain {
        return units;
    }
    let mut out = vec![b'"' as u16];
    let mut backslashes = 0;
    for &c in &units {
        if c == b'\\' as u16 {
            backslashes += 1;
        } else if c == b'"' as u16 {
            // Backslashes before a quote are doubled, and the quote escaped.
            out.extend(std::iter::repeat_n(b'\\' as u16, backslashes + 1));
            backslashes = 0;
        } else {
            backslashes = 0;
        }
        out.push(c);
    }
    // Those before the closing quote are doubled as well.
    out.extend(std::iter::repeat_n(b'\\' as u16, backslashes));
    out.push(b'"' as u16);
    out
}

/// This process's environment with `changes` applied, as the
/// double-NUL-terminated block `CreateProcess` takes.
fn environment_block(changes: &[(&str, Option<String>)]) -> Vec<u16> {
    let mut block = Vec::new();
    let changed = |name: &OsStr| {
        changes
            .iter()
            .any(|(n, _)| name.to_str().is_some_and(|s| s.eq_ignore_ascii_case(n)))
    };
    for (name, value) in std::env::vars_os() {
        if changed(&name) {
            continue;
        }
        block.extend(name.encode_wide());
        block.push(b'=' as u16);
        block.extend(value.encode_wide());
        block.push(0);
    }
    for (name, value) in changes {
        if let Some(value) = value {
            block.extend(format!("{name}={value}").encode_utf16());
            block.push(0);
        }
    }
    block.push(0);
    block
}
