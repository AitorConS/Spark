// SPDX-License-Identifier: Apache-2.0
//! Memory and CPU time of processes, as the host accounts them.
//!
//! The supervisor samples the VMM's process group to enforce `limits` from
//! the outside: a limit the VMM applied to itself would not hold once the
//! guest had compromised it.

/// Resident memory and CPU time consumed so far.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Usage {
    pub resident_bytes: u64,
    pub cpu_ns: u64,
}

impl Usage {
    fn add(&mut self, other: Usage) {
        self.resident_bytes += other.resident_bytes;
        self.cpu_ns += other.cpu_ns;
    }
}

#[cfg(target_os = "macos")]
mod imp {
    use super::Usage;

    #[repr(C)]
    struct Timebase {
        numer: u32,
        denom: u32,
    }

    unsafe extern "C" {
        fn mach_timebase_info(info: *mut Timebase) -> i32;
        fn proc_listpgrppids(pgrp: libc::pid_t, buffer: *mut libc::c_void, size: i32) -> i32;
    }

    pub fn process(pid: u32) -> Option<Usage> {
        let mut info = std::mem::MaybeUninit::<libc::proc_taskinfo>::uninit();
        let size = size_of::<libc::proc_taskinfo>() as i32;
        // SAFETY: a writable buffer of `size` bytes; it is initialised only
        // when the call reports having filled all of it.
        let info = unsafe {
            if libc::proc_pidinfo(
                pid as i32,
                libc::PROC_PIDTASKINFO,
                0,
                info.as_mut_ptr().cast(),
                size,
            ) != size
            {
                return None;
            }
            info.assume_init()
        };
        // Task times are in Mach absolute time units.
        let mut timebase = Timebase { numer: 1, denom: 1 };
        // SAFETY: a valid out-pointer.
        if unsafe { mach_timebase_info(&mut timebase) } != 0 || timebase.denom == 0 {
            timebase = Timebase { numer: 1, denom: 1 };
        }
        let ticks = u128::from(info.pti_total_user) + u128::from(info.pti_total_system);
        Some(Usage {
            resident_bytes: info.pti_resident_size,
            cpu_ns: (ticks * u128::from(timebase.numer) / u128::from(timebase.denom)) as u64,
        })
    }

    pub fn group(pgid: u32) -> Option<Usage> {
        let mut pids = [0 as libc::pid_t; 256];
        // SAFETY: a writable buffer of the size given.
        let n = unsafe {
            proc_listpgrppids(
                pgid as libc::pid_t,
                pids.as_mut_ptr().cast(),
                size_of_val(&pids) as i32,
            )
        };
        if n <= 0 {
            return None;
        }
        let mut total = Usage::default();
        for &pid in pids.iter().take(n as usize).filter(|&&pid| pid > 0) {
            // A member may exit between the listing and the query.
            if let Some(usage) = process(pid as u32) {
                total.add(usage);
            }
        }
        Some(total)
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use super::Usage;

    /// Parses `/proc/<pid>/stat`, returning the process group as well.
    fn stat(pid: u32) -> Option<(u32, Usage)> {
        parse(&std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?)
    }

    /// This process's own `stat` file, held open by a process about to
    /// lose sight of `/proc`.
    static OWN: std::sync::Mutex<Option<std::fs::File>> = std::sync::Mutex::new(None);

    pub fn hold_own() {
        *OWN.lock().unwrap() = std::fs::File::open("/proc/self/stat").ok();
    }

    pub fn own() -> Option<Usage> {
        use std::os::unix::fs::FileExt;
        let held = OWN.lock().unwrap();
        let Some(file) = held.as_ref() else {
            return process(std::process::id());
        };
        let mut buffer = [0u8; 1024];
        let n = file.read_at(&mut buffer, 0).ok()?;
        parse(std::str::from_utf8(&buffer[..n]).ok()?).map(|(_, usage)| usage)
    }

    fn parse(text: &str) -> Option<(u32, Usage)> {
        // The command name is in parentheses and may contain anything.
        let rest = &text[text.rfind(')')? + 1..];
        let fields: Vec<&str> = rest.split_ascii_whitespace().collect();
        // After the name: state(0) ppid(1) pgrp(2) ... utime(11) stime(12)
        // ... rss(21), in pages.
        let pgrp = fields.get(2)?.parse().ok()?;
        let ticks: u64 =
            fields.get(11)?.parse::<u64>().ok()? + fields.get(12)?.parse::<u64>().ok()?;
        let pages: u64 = fields.get(21)?.parse().ok()?;
        // SAFETY: sysconf has no preconditions.
        let (hz, page) = unsafe {
            (
                libc::sysconf(libc::_SC_CLK_TCK).max(1) as u64,
                libc::sysconf(libc::_SC_PAGESIZE).max(1) as u64,
            )
        };
        Some((
            pgrp,
            Usage {
                resident_bytes: pages * page,
                cpu_ns: ticks.saturating_mul(1_000_000_000 / hz),
            },
        ))
    }

    pub fn process(pid: u32) -> Option<Usage> {
        stat(pid).map(|(_, usage)| usage)
    }

    pub fn group(pgid: u32) -> Option<Usage> {
        let mut total = Usage::default();
        let mut found = false;
        for entry in std::fs::read_dir("/proc").ok()?.flatten() {
            let Some(pid) = entry.file_name().to_str().and_then(|n| n.parse().ok()) else {
                continue;
            };
            if let Some((pgrp, usage)) = stat(pid)
                && pgrp == pgid
            {
                total.add(usage);
                found = true;
            }
        }
        found.then_some(total)
    }
}

#[cfg(windows)]
mod imp {
    use super::Usage;
    use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, HANDLE};
    use windows_sys::Win32::System::JobObjects::{
        JOBOBJECT_BASIC_ACCOUNTING_INFORMATION, JobObjectBasicAccountingInformation,
        JobObjectBasicProcessIdList, QueryInformationJobObject,
    };
    use windows_sys::Win32::System::ProcessStatus::{
        K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS,
    };
    use windows_sys::Win32::System::Threading::{
        GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    fn ticks(time: FILETIME) -> u64 {
        (u64::from(time.dwHighDateTime) << 32) | u64::from(time.dwLowDateTime)
    }

    fn resident(process: HANDLE) -> Option<u64> {
        // SAFETY: all-zero is a valid value of this plain structure.
        let mut memory: PROCESS_MEMORY_COUNTERS = unsafe { std::mem::zeroed() };
        let size = size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
        memory.cb = size;
        // SAFETY: a writable structure of the size given.
        (unsafe { K32GetProcessMemoryInfo(process, &mut memory, size) } != 0)
            .then_some(memory.WorkingSetSize as u64)
    }

    fn opened<T>(pid: u32, read: impl FnOnce(HANDLE) -> Option<T>) -> Option<T> {
        // SAFETY: opening a process by id has no preconditions; the handle
        // is closed below.
        let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if process.is_null() {
            return None;
        }
        let value = read(process);
        // SAFETY: opened above, closed once.
        unsafe { CloseHandle(process) };
        value
    }

    pub fn process(pid: u32) -> Option<Usage> {
        opened(pid, |process| {
            let zero = FILETIME {
                dwLowDateTime: 0,
                dwHighDateTime: 0,
            };
            let (mut created, mut exited, mut kernel, mut user) = (zero, zero, zero, zero);
            // SAFETY: four valid out-pointers.
            if unsafe {
                GetProcessTimes(process, &mut created, &mut exited, &mut kernel, &mut user)
            } == 0
            {
                return None;
            }
            Some(Usage {
                resident_bytes: resident(process)?,
                // File times count 100 ns.
                cpu_ns: (ticks(kernel) + ticks(user)).saturating_mul(100),
            })
        })
    }

    /// There are no process groups to add up here: see [`job`].
    pub fn group(_pgid: u32) -> Option<Usage> {
        None
    }

    /// Every process of a job, added up. CPU time includes the processes
    /// that already ended, so it never runs backwards.
    pub fn job(job: HANDLE) -> Option<Usage> {
        // SAFETY: all-zero is a valid value of this plain structure.
        let mut accounting: JOBOBJECT_BASIC_ACCOUNTING_INFORMATION = unsafe { std::mem::zeroed() };
        // Two counters, then the process ids; `usize` keeps it aligned.
        const MAX: usize = 64;
        let mut list = [0usize; 1 + MAX];
        // SAFETY: each buffer is writable and of the size given, and
        // matches its information class.
        let listed = unsafe {
            if QueryInformationJobObject(
                job,
                JobObjectBasicAccountingInformation,
                (&raw mut accounting).cast(),
                size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32,
                std::ptr::null_mut(),
            ) == 0
            {
                return None;
            }
            QueryInformationJobObject(
                job,
                JobObjectBasicProcessIdList,
                list.as_mut_ptr().cast(),
                size_of_val(&list) as u32,
                std::ptr::null_mut(),
            ) != 0
        };
        let mut resident_bytes = 0;
        if listed {
            // The second 32-bit counter is how many ids were written.
            let count = ((list[0] as u64) >> 32) as usize;
            for &pid in list[1..].iter().take(count.min(MAX)) {
                resident_bytes += opened(pid as u32, resident).unwrap_or(0);
            }
        }
        let cpu = accounting.TotalUserTime as u64 + accounting.TotalKernelTime as u64;
        Some(Usage {
            resident_bytes,
            cpu_ns: cpu.saturating_mul(100),
        })
    }
}

/// Every process of a job object, added up (Windows' process group).
#[cfg(windows)]
pub fn job(job: windows_sys::Win32::Foundation::HANDLE) -> Option<Usage> {
    imp::job(job)
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
mod imp {
    use super::Usage;
    pub fn process(_pid: u32) -> Option<Usage> {
        None
    }
    pub fn group(_pgid: u32) -> Option<Usage> {
        None
    }
}

/// This process's own usage, also where it can no longer see the host's
/// process table (a Linux jail).
pub fn own() -> Option<Usage> {
    #[cfg(target_os = "linux")]
    return imp::own();
    #[cfg(not(target_os = "linux"))]
    imp::process(std::process::id())
}

/// Keeps what [`own`] reads from within reach of a process about to be
/// jailed.
#[cfg(target_os = "linux")]
pub fn hold_own() {
    imp::hold_own();
}

/// One process, or `None` when it is gone or cannot be inspected.
pub fn process(pid: u32) -> Option<Usage> {
    imp::process(pid)
}

/// Every process of a process group, added up.
pub fn group(pgid: u32) -> Option<Usage> {
    imp::group(pgid)
}

#[cfg(all(test, any(target_os = "macos", target_os = "linux", windows)))]
mod tests {
    use super::*;

    #[test]
    fn this_process_has_memory_and_time() {
        // Busy for longer than the coarsest accounting tick (Windows
        // charges processor time in 15.6 ms steps): a fixed loop count
        // could finish inside one tick and read as no time at all.
        let mut spin = 0u64;
        let start = std::time::Instant::now();
        while start.elapsed() < std::time::Duration::from_millis(60) {
            for i in 0..10_000u64 {
                spin = spin.wrapping_add(std::hint::black_box(i));
            }
        }
        std::hint::black_box(spin);
        let usage = process(std::process::id()).unwrap();
        assert!(usage.resident_bytes > 1 << 20, "{usage:?}");
        assert!(usage.cpu_ns > 0, "{usage:?}");
        assert!(process(0x7fff_fff0).is_none());
    }
}
