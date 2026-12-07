// SPDX-License-Identifier: Apache-2.0
//! Seatbelt, the macOS kernel's policy engine.
//!
//! A profile is installed once and binds the whole process, threads that
//! already exist included, and every process it starts afterwards. It can
//! never be widened. Descriptors opened before stay usable, which is how
//! the VMM keeps its disks without being able to name them.

use super::{Profile, Role, resolved};
use std::ffi::{CStr, CString, c_char, c_int};
use std::path::Path;

pub const MECHANISM: &str = "seatbelt";

unsafe extern "C" {
    /// `sandbox_init(3)`: deprecated in the SDK and still the only way for
    /// a process to confine itself with a profile of its own.
    fn sandbox_init(profile: *const c_char, flags: u64, error: *mut *mut c_char) -> c_int;
    fn sandbox_free_error(error: *mut c_char);
}

/// The profile language was validated on Darwin 25 (macOS 26). Older
/// kernels are refused; newer ones are accepted, because refusing them
/// would stop every VM on the day the host is updated, and a rule the
/// kernel no longer understands fails the installation rather than
/// loosening it.
const MIN_DARWIN: u32 = 25;

fn darwin_major() -> Option<u32> {
    let mut release = [0u8; 64];
    let mut size = release.len();
    // SAFETY: the buffer and its size are valid; the name is a C string.
    let failed = unsafe {
        libc::sysctlbyname(
            c"kern.osrelease".as_ptr(),
            release.as_mut_ptr().cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    } != 0;
    if failed {
        return None;
    }
    let text = std::str::from_utf8(&release[..size.min(release.len())]).ok()?;
    text.split('.').next()?.parse().ok()
}

/// A path as a string literal of the profile language.
fn quoted(path: &Path) -> Result<String, String> {
    let text = path
        .to_str()
        .ok_or_else(|| format!("{}: not UTF-8", path.display()))?;
    if text.chars().any(|c| c.is_control()) {
        return Err(format!("{}: control character in path", path.display()));
    }
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for c in text.chars() {
        if c == '"' || c == '\\' {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
    Ok(out)
}

/// The profile text for `profile`.
pub fn text(profile: &Profile) -> Result<String, String> {
    let mut out = String::from("(version 1)(deny default)");
    match profile.role {
        Role::Vmm => {
            // Ending the network helper it started.
            out.push_str("(allow signal (target children))");
        }
        Role::Network => {
            // Every kind of socket, and the interface list that tells the
            // policy which public addresses are this host's own.
            out.push_str(
                "(allow network*)(allow sysctl-read (sysctl-name \"net.routetable.0.0.3.0\"))",
            );
        }
    }
    if let Some(addr) = profile.debugger {
        // The debugger's socket is bound before the profile: what is left
        // is accepting its connections, on that port only.
        out.push_str(&format!(
            "(allow network-inbound (local tcp \"*:{}\"))",
            addr.port()
        ));
    }
    for dir in &profile.read_write {
        let path = quoted(&resolved(dir)?)?;
        out.push_str(&format!("(allow file-read* file-write* (subpath {path}))"));
    }
    for dir in &profile.read_only {
        let path = quoted(&resolved(dir)?)?;
        out.push_str(&format!("(allow file-read* (subpath {path}))"));
    }
    if profile.role == Role::Network {
        // The statistics file and the name it is written under first.
        for (file, _) in &profile.opened_early {
            let path = resolved(file)?;
            let mut partial = path.clone().into_os_string();
            partial.push(".tmp");
            for name in [path.as_path(), Path::new(&partial)] {
                let name = quoted(name)?;
                out.push_str(&format!("(allow file-read* file-write* (literal {name}))"));
            }
        }
    }
    // A path is usually named through links (`/var`, `/tmp`): following
    // them takes the right to look at each directory on the way, by the
    // name used and by the real one. Metadata only; nothing is listed.
    let mut ancestors = std::collections::BTreeSet::new();
    let named = profile
        .read_write
        .iter()
        .chain(&profile.read_only)
        .chain(&profile.unix_sockets);
    for path in named {
        for form in [path.clone(), resolved(path)?] {
            ancestors.extend(form.ancestors().skip(1).map(Path::to_path_buf));
        }
    }
    for dir in &ancestors {
        let path = quoted(dir)?;
        out.push_str(&format!("(allow file-read-metadata (literal {path}))"));
    }
    for socket in &profile.unix_sockets {
        let path = quoted(&resolved(socket)?)?;
        out.push_str(&format!(
            "(allow file-read-metadata (literal {path}))(allow network-outbound (remote unix-socket (path {path})))"
        ));
    }
    Ok(out)
}

/// Nothing to do early; the check is here so that a host that cannot
/// confine fails before any work is done.
pub fn prepare(_profile: &Profile) -> Result<(), String> {
    match darwin_major() {
        Some(major) if major >= MIN_DARWIN => Ok(()),
        Some(major) => Err(format!(
            "Seatbelt profiles need Darwin {MIN_DARWIN} (macOS 26) or newer; this is Darwin {major}"
        )),
        None => Err("cannot read the kernel version".into()),
    }
}

pub fn enter(profile: &Profile) -> Result<(), String> {
    prepare(profile)?;
    let text = CString::new(text(profile)?).map_err(|_| "NUL in profile".to_string())?;
    let mut error: *mut c_char = std::ptr::null_mut();
    // SAFETY: `text` is a NUL-terminated profile and `error` a valid
    // out-pointer. Flags 0 means the first argument is the profile itself.
    let result = unsafe { sandbox_init(text.as_ptr(), 0, &mut error) };
    if result == 0 {
        return Ok(());
    }
    let message = if error.is_null() {
        "unknown error".to_string()
    } else {
        // SAFETY: on failure the library returns a C string that this
        // caller owns until it is freed below.
        let message = unsafe { CStr::from_ptr(error) }
            .to_string_lossy()
            .into_owned();
        // SAFETY: `error` came from `sandbox_init` and is freed once.
        unsafe { sandbox_free_error(error) };
        message
    };
    Err(format!("Seatbelt refused the profile: {message}"))
}
