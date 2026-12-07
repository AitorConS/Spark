// SPDX-License-Identifier: Apache-2.0
//! Saving and restoring a WHP VM.
//!
//! A vCPU is:
//!
//! - its architectural registers: general purpose, segments, descriptor
//!   tables, control and debug registers, `XCR0` and the MSRs a guest of
//!   this machine changes (EFER, the APIC base, PAT, the `syscall` and
//!   `sysenter` MSRs, `KERNEL_GS_BASE`, `TSC_AUX`, and `SPEC_CTRL`,
//!   `MTRR_DEF_TYPE` and `XSS` where the host has them);
//! - the extended state (x87, SSE, AVX...) as the XSAVE image the platform
//!   gives (`WHvGetVirtualProcessorXsaveState`);
//! - its local APIC, which the hypervisor emulates, as the APIC page the
//!   platform gives (`WHvGetVirtualProcessorInterruptControllerState2`),
//!   and its TSC deadline;
//! - its time-stamp counter;
//! - the event state: an interruption being delivered, the interrupt
//!   shadow, a pending event, and the activity state (halted, or a
//!   secondary still waiting for INIT and SIPI);
//! - what this backend itself holds between exits: an instruction under
//!   emulation that still waits for a device read, and exits already
//!   decided but not yet reported (the writes of a completed instruction).
//!   A pause can fall between any two exits, so these are part of the
//!   state, with the exit context the emulator works from.
//!
//! # The clock
//!
//! The guest's clock is its time-stamp counter. While the VM is paused the
//! partition's time is suspended (`WHvSuspendPartitionTime`): every vCPU's
//! counter stands still, so the values saved are the instant of the pause,
//! the same for every vCPU, and paused time never shows in the guest. A
//! restore suspends the new partition's time before any vCPU exists, puts
//! each counter back at its saved value and leaves the time suspended
//! until the VM is resumed: the guest's clock continues from where it was
//! saved, exactly, on every vCPU at once, and never runs backwards.
//!
//! The partition has no interrupt controller of its own beyond the local
//! APICs (the `v1` profile delivers every interrupt as an MSI), so the VM
//! state is only a header and the counter frequency, which must match.
//!
//! Every value is checked before anything is written: a restore refuses a
//! state it does not understand (an unknown register, a size that is not
//! the platform's) before it makes a single call.

use super::*;
use spark_core::state::{Reader, StateError, Writer};

const VCPU_MAGIC: &[u8; 8] = b"SPKWHV01";
const VM_MAGIC: &[u8; 8] = b"SPKWHM01";

/// `WHV_E_INSUFFICIENT_BUFFER`.
const INSUFFICIENT_BUFFER: HRESULT = 0x8037_0301_u32 as HRESULT;
/// The largest XSAVE image or APIC state accepted from a snapshot.
const MAX_BLOB: usize = 64 << 10;
/// The most exits an instruction can leave queued (a `rep outs` is
/// emulated one iteration at a time, so a handful at most).
const MAX_QUEUED: u32 = 64;

const DAMAGED: Error = Error {
    call: "saved WHP state (damaged)",
    code: 0,
};

fn damaged(_: StateError) -> Error {
    DAMAGED
}

/// Registers that always exist, read and written in one call, in the
/// order the platform is given them on a restore (segments and control
/// registers before what depends on them).
const CORE: [WHV_REGISTER_NAME; 52] = [
    WHvX64RegisterRax,
    WHvX64RegisterRcx,
    WHvX64RegisterRdx,
    WHvX64RegisterRbx,
    WHvX64RegisterRsp,
    WHvX64RegisterRbp,
    WHvX64RegisterRsi,
    WHvX64RegisterRdi,
    WHvX64RegisterR8,
    WHvX64RegisterR9,
    WHvX64RegisterR10,
    WHvX64RegisterR11,
    WHvX64RegisterR12,
    WHvX64RegisterR13,
    WHvX64RegisterR14,
    WHvX64RegisterR15,
    WHvX64RegisterRip,
    WHvX64RegisterRflags,
    WHvX64RegisterEs,
    WHvX64RegisterCs,
    WHvX64RegisterSs,
    WHvX64RegisterDs,
    WHvX64RegisterFs,
    WHvX64RegisterGs,
    WHvX64RegisterLdtr,
    WHvX64RegisterTr,
    WHvX64RegisterIdtr,
    WHvX64RegisterGdtr,
    WHvX64RegisterCr0,
    WHvX64RegisterCr2,
    WHvX64RegisterCr3,
    WHvX64RegisterCr4,
    WHvX64RegisterCr8,
    WHvX64RegisterDr0,
    WHvX64RegisterDr1,
    WHvX64RegisterDr2,
    WHvX64RegisterDr3,
    WHvX64RegisterDr6,
    WHvX64RegisterDr7,
    WHvX64RegisterXCr0,
    WHvX64RegisterEfer,
    WHvX64RegisterKernelGsBase,
    WHvX64RegisterApicBase,
    WHvX64RegisterPat,
    WHvX64RegisterSysenterCs,
    WHvX64RegisterSysenterEip,
    WHvX64RegisterSysenterEsp,
    WHvX64RegisterStar,
    WHvX64RegisterLstar,
    WHvX64RegisterCstar,
    WHvX64RegisterSfmask,
    WHvX64RegisterTscAux,
];

/// MSRs that depend on the host's processor: each is read on its own and
/// kept only where it exists.
const OPTIONAL: [WHV_REGISTER_NAME; 3] = [
    WHvX64RegisterSpecCtrl,
    WHvX64RegisterMsrMtrrDefType,
    WHvX64RegisterXss,
];

/// Event state, written last, once everything it refers to is in place:
/// the interruption being delivered, the interrupt shadow, a pending
/// event, and the activity state (halted; waiting for INIT and SIPI).
const EVENTS: [WHV_REGISTER_NAME; 5] = [
    WHvRegisterPendingInterruption,
    WHvRegisterInterruptState,
    WHvRegisterPendingEvent,
    WHvX64RegisterDeliverabilityNotifications,
    WHvRegisterInternalActivityState,
];

/// The entry points of `WinHvPlatform.dll` that snapshots need. They came
/// with later versions of the platform than the rest of this backend, so
/// they are looked up, not linked: a host without them still runs VMs and
/// only reports that it cannot capture them.
pub(super) struct Api {
    suspend_time: PartitionTime,
    resume_time: PartitionTime,
    get_xsave: GetState,
    set_xsave: SetState,
    get_apic: GetState,
    set_apic: SetState,
}

type PartitionTime = unsafe extern "system" fn(WHV_PARTITION_HANDLE) -> HRESULT;
type GetState =
    unsafe extern "system" fn(WHV_PARTITION_HANDLE, u32, *mut c_void, u32, *mut u32) -> HRESULT;
type SetState = unsafe extern "system" fn(WHV_PARTITION_HANDLE, u32, *const c_void, u32) -> HRESULT;

pub(super) fn api() -> Option<&'static Api> {
    static API: std::sync::OnceLock<Option<Api>> = std::sync::OnceLock::new();
    API.get_or_init(|| {
        let find = |name: &std::ffi::CStr| {
            let entry = platform_export(name);
            (!entry.is_null()).then_some(entry)
        };
        // SAFETY: each export has the signature of the field it fills, as
        // the platform's header declares it.
        unsafe {
            Some(Api {
                suspend_time: std::mem::transmute::<*mut c_void, PartitionTime>(find(
                    c"WHvSuspendPartitionTime",
                )?),
                resume_time: std::mem::transmute::<*mut c_void, PartitionTime>(find(
                    c"WHvResumePartitionTime",
                )?),
                get_xsave: std::mem::transmute::<*mut c_void, GetState>(find(
                    c"WHvGetVirtualProcessorXsaveState",
                )?),
                set_xsave: std::mem::transmute::<*mut c_void, SetState>(find(
                    c"WHvSetVirtualProcessorXsaveState",
                )?),
                get_apic: std::mem::transmute::<*mut c_void, GetState>(find(
                    c"WHvGetVirtualProcessorInterruptControllerState2",
                )?),
                set_apic: std::mem::transmute::<*mut c_void, SetState>(find(
                    c"WHvSetVirtualProcessorInterruptControllerState2",
                )?),
            })
        }
    })
    .as_ref()
}

fn need_api() -> Result<&'static Api> {
    api().ok_or(Error {
        call: "snapshots (this Windows has no WHvSuspendPartitionTime, WHvGetVirtualProcessorXsaveState or WHvGetVirtualProcessorInterruptControllerState2)",
        code: 0,
    })
}

/// Stops the partition's clock: every vCPU's counter stands still until
/// [`resume_time`] or until a vCPU runs.
pub(super) fn suspend_time(partition: &Partition) -> Result<()> {
    let api = need_api()?;
    // SAFETY: a valid handle.
    check("WHvSuspendPartitionTime", unsafe {
        (api.suspend_time)(partition.handle)
    })
}

pub(super) fn resume_time(partition: &Partition) -> Result<()> {
    let api = need_api()?;
    // SAFETY: a valid handle.
    check("WHvResumePartitionTime", unsafe {
        (api.resume_time)(partition.handle)
    })
}

/// Reads a variable-sized state of the platform: asked first with a buffer
/// that is usually enough, then with the size the platform says it needs.
fn get_blob(call: &'static str, get: GetState, partition: &Partition, vp: u32) -> Result<Vec<u8>> {
    let mut buffer = vec![0u8; 4096];
    for _ in 0..2 {
        let mut written = 0u32;
        // SAFETY: `buffer` is writable for the size passed.
        let hr = unsafe {
            get(
                partition.handle,
                vp,
                buffer.as_mut_ptr().cast(),
                buffer.len() as u32,
                &mut written,
            )
        };
        if hr == INSUFFICIENT_BUFFER && (written as usize) > buffer.len() {
            if written as usize > MAX_BLOB {
                break;
            }
            buffer = vec![0u8; written as usize];
            continue;
        }
        check(call, hr)?;
        buffer.truncate(written as usize);
        return Ok(buffer);
    }
    Err(Error {
        call,
        code: i64::from(INSUFFICIENT_BUFFER as u32),
    })
}

fn put_registers(w: &mut Writer, names: &[WHV_REGISTER_NAME], values: &[WHV_REGISTER_VALUE]) {
    w.u32(names.len() as u32);
    for (name, value) in names.iter().zip(values) {
        w.u32(*name as u32);
        // SAFETY: a register value is 16 bytes of plain data.
        w.raw(&unsafe { value.Reg128.Dword }.map(u32::to_le_bytes).concat());
    }
}

fn take_registers(
    r: &mut Reader,
    allowed: &[WHV_REGISTER_NAME],
) -> Result<(Vec<WHV_REGISTER_NAME>, Vec<WHV_REGISTER_VALUE>)> {
    let count = r.u32().map_err(damaged)? as usize;
    if count > allowed.len() {
        return Err(DAMAGED);
    }
    let mut names = Vec::with_capacity(count);
    let mut values = Vec::with_capacity(count);
    for _ in 0..count {
        let name = r.u32().map_err(damaged)? as WHV_REGISTER_NAME;
        // Each known name once, and nothing else.
        if !allowed.contains(&name) || names.contains(&name) {
            return Err(DAMAGED);
        }
        let raw = r.raw(16).map_err(damaged)?;
        // SAFETY: every bit pattern is a valid WHV_REGISTER_VALUE.
        let mut value: WHV_REGISTER_VALUE = unsafe { std::mem::zeroed() };
        for (i, dword) in raw.as_chunks::<4>().0.iter().enumerate() {
            // SAFETY: writing plain integers of the union.
            unsafe { value.Reg128.Dword[i] = u32::from_le_bytes(*dword) };
        }
        names.push(name);
        values.push(value);
    }
    Ok((names, values))
}

/// The registers of `names` that this vCPU has, each asked for alone.
fn present(
    partition: &Partition,
    vp: u32,
    names: &[WHV_REGISTER_NAME],
) -> (Vec<WHV_REGISTER_NAME>, Vec<WHV_REGISTER_VALUE>) {
    let mut found = (Vec::new(), Vec::new());
    for &name in names {
        if let Ok(value) = partition.get(vp, &[name]) {
            found.0.push(name);
            found.1.push(value[0]);
        }
    }
    found
}

fn put_access(w: &mut Writer, a: &Access) {
    w.u8(match a.space {
        Space::Memory => 0,
        Space::Port => 1,
    });
    w.u64(a.addr);
    w.u8(a.size);
    w.u64(a.value);
}

fn take_access(r: &mut Reader) -> Result<Access> {
    let space = match r.u8().map_err(damaged)? {
        0 => Space::Memory,
        1 => Space::Port,
        _ => return Err(DAMAGED),
    };
    let addr = r.u64().map_err(damaged)?;
    let size = r.u8().map_err(damaged)?;
    let value = r.u64().map_err(damaged)?;
    let sizes: &[u8] = match space {
        Space::Memory => &[1, 2, 4, 8],
        Space::Port => &[1, 2, 4],
    };
    if !sizes.contains(&size) || (space == Space::Port && addr > 0xffff) {
        return Err(DAMAGED);
    }
    Ok(Access {
        space,
        addr,
        size,
        value: value & mask(size),
    })
}

fn put_exit(w: &mut Writer, exit: &Exit) -> Result<()> {
    match exit {
        Exit::MmioRead { addr, size } => {
            w.u8(0);
            w.u64(*addr);
            w.u8(*size);
        }
        Exit::MmioWrite { addr, size, value } => {
            w.u8(1);
            w.u64(*addr);
            w.u8(*size);
            w.u64(*value);
        }
        Exit::IoIn { port, size } => {
            w.u8(2);
            w.u16(*port);
            w.u8(*size);
        }
        Exit::IoOut { port, size, value } => {
            w.u8(3);
            w.u16(*port);
            w.u8(*size);
            w.u32(*value);
        }
        Exit::Unhandled(what) => {
            w.u8(4);
            w.bytes(what.as_bytes());
        }
        // Nothing else is ever queued.
        _ => {
            return Err(Error {
                call: "save_state (an exit of an unexpected kind is queued)",
                code: 0,
            });
        }
    }
    Ok(())
}

fn take_exit(r: &mut Reader) -> Result<Exit> {
    let size = |r: &mut Reader, max: u8| -> Result<u8> {
        let size = r.u8().map_err(damaged)?;
        if !size.is_power_of_two() || size > max {
            return Err(DAMAGED);
        }
        Ok(size)
    };
    Ok(match r.u8().map_err(damaged)? {
        0 => Exit::MmioRead {
            addr: r.u64().map_err(damaged)?,
            size: size(r, 8)?,
        },
        1 => {
            let addr = r.u64().map_err(damaged)?;
            let size = size(r, 8)?;
            Exit::MmioWrite {
                addr,
                size,
                value: r.u64().map_err(damaged)? & mask(size),
            }
        }
        2 => Exit::IoIn {
            port: r.u16().map_err(damaged)?,
            size: size(r, 4)?,
        },
        3 => {
            let port = r.u16().map_err(damaged)?;
            let size = size(r, 4)?;
            Exit::IoOut {
                port,
                size,
                value: (u64::from(r.u32().map_err(damaged)?) & mask(size)) as u32,
            }
        }
        4 => Exit::Unhandled(
            String::from_utf8(r.bytes().map_err(damaged)?.to_vec()).map_err(|_| DAMAGED)?,
        ),
        _ => return Err(DAMAGED),
    })
}

/// The exit context as bytes.
fn exit_bytes(exit: &ExitContext) -> &[u8] {
    // SAFETY: the context is plain data, readable for its whole size.
    unsafe {
        std::slice::from_raw_parts(
            (&raw const exit.0).cast::<u8>(),
            size_of::<WHV_RUN_VP_EXIT_CONTEXT>(),
        )
    }
}

/// A vCPU's saved state, decoded.
struct Saved {
    /// The values of [`CORE`], in its order.
    core: Vec<WHV_REGISTER_VALUE>,
    optional: (Vec<WHV_REGISTER_NAME>, Vec<WHV_REGISTER_VALUE>),
    xsave: Vec<u8>,
    tsc: u64,
    apic: Vec<u8>,
    deadline: Option<u64>,
    events: (Vec<WHV_REGISTER_NAME>, Vec<WHV_REGISTER_VALUE>),
    /// The exit context, `size_of::<WHV_RUN_VP_EXIT_CONTEXT>()` bytes.
    context: Vec<u8>,
    pending: Option<Pending>,
    queued: VecDeque<Exit>,
    supplied: Vec<Access>,
}

fn encode(s: &Saved) -> Result<Vec<u8>> {
    let mut w = Writer::new();
    w.raw(VCPU_MAGIC);
    put_registers(&mut w, &CORE, &s.core);
    put_registers(&mut w, &s.optional.0, &s.optional.1);
    w.bytes(&s.xsave);
    w.u64(s.tsc);
    w.bytes(&s.apic);
    w.bool(s.deadline.is_some());
    w.u64(s.deadline.unwrap_or(0));
    put_registers(&mut w, &s.events.0, &s.events.1);
    w.bytes(&s.context);
    match &s.pending {
        None => w.u8(0),
        Some(Pending::PortIn {
            size,
            rax,
            next_rip,
        }) => {
            w.u8(1);
            w.u8(*size);
            w.u64(*rax);
            w.u64(*next_rip);
        }
        Some(Pending::Emulated(access)) => {
            w.u8(2);
            put_access(&mut w, access);
        }
    }
    w.u32(s.queued.len() as u32);
    for exit in &s.queued {
        put_exit(&mut w, exit)?;
    }
    w.u32(s.supplied.len() as u32);
    for access in &s.supplied {
        put_access(&mut w, access);
    }
    Ok(w.finish())
}

fn blob(r: &mut Reader) -> Result<Vec<u8>> {
    let data = r.bytes().map_err(damaged)?;
    if data.is_empty() || data.len() > MAX_BLOB {
        return Err(DAMAGED);
    }
    Ok(data.to_vec())
}

/// Reads and checks all of a saved state; nothing is applied.
fn decode(state: &[u8]) -> Result<Saved> {
    let mut r = Reader::new(state);
    if r.raw(VCPU_MAGIC.len()).map_err(damaged)? != VCPU_MAGIC {
        return Err(DAMAGED);
    }
    let (core_names, core) = take_registers(&mut r, &CORE)?;
    if core_names != CORE {
        return Err(DAMAGED);
    }
    let optional = take_registers(&mut r, &OPTIONAL)?;
    let xsave = blob(&mut r)?;
    let tsc = r.u64().map_err(damaged)?;
    let apic = blob(&mut r)?;
    let has_deadline = r.bool().map_err(damaged)?;
    let deadline = r.u64().map_err(damaged)?;
    let events = take_registers(&mut r, &EVENTS)?;
    let context = r.bytes().map_err(damaged)?.to_vec();
    if context.len() != size_of::<WHV_RUN_VP_EXIT_CONTEXT>() {
        return Err(DAMAGED);
    }
    let pending = match r.u8().map_err(damaged)? {
        0 => None,
        1 => {
            let size = r.u8().map_err(damaged)?;
            if !matches!(size, 1 | 2 | 4) {
                return Err(DAMAGED);
            }
            Some(Pending::PortIn {
                size,
                rax: r.u64().map_err(damaged)?,
                next_rip: r.u64().map_err(damaged)?,
            })
        }
        2 => Some(Pending::Emulated(take_access(&mut r)?)),
        _ => return Err(DAMAGED),
    };
    let count = r.u32().map_err(damaged)?;
    if count > MAX_QUEUED {
        return Err(DAMAGED);
    }
    let mut queued = VecDeque::with_capacity(count as usize);
    for _ in 0..count {
        queued.push_back(take_exit(&mut r)?);
    }
    let count = r.u32().map_err(damaged)?;
    if count > MAX_QUEUED {
        return Err(DAMAGED);
    }
    let mut supplied = Vec::with_capacity(count as usize);
    for _ in 0..count {
        supplied.push(take_access(&mut r)?);
    }
    r.end().map_err(damaged)?;
    Ok(Saved {
        core,
        optional,
        xsave,
        tsc,
        apic,
        deadline: has_deadline.then_some(deadline),
        events,
        context,
        pending,
        queued,
        supplied,
    })
}

pub(super) fn save_vcpu(vcpu: &WhpVcpu) -> Result<Vec<u8>> {
    let api = need_api()?;
    let partition = vcpu.partition();
    let vp = vcpu.index;
    let pending = match &vcpu.pending {
        None => None,
        Some(Pending::PortIn {
            size,
            rax,
            next_rip,
        }) => Some(Pending::PortIn {
            size: *size,
            rax: *rax,
            next_rip: *next_rip,
        }),
        Some(Pending::Emulated(access)) => Some(Pending::Emulated(*access)),
    };
    encode(&Saved {
        core: partition.get(vp, &CORE)?,
        optional: present(partition, vp, &OPTIONAL),
        xsave: get_blob(
            "WHvGetVirtualProcessorXsaveState",
            api.get_xsave,
            partition,
            vp,
        )?,
        // SAFETY: a 64-bit register.
        tsc: unsafe { partition.get(vp, &[WHvX64RegisterTsc])?[0].Reg64 },
        apic: get_blob(
            "WHvGetVirtualProcessorInterruptControllerState2",
            api.get_apic,
            partition,
            vp,
        )?,
        deadline: partition
            .get(vp, &[WHvX64RegisterTscDeadline])
            .ok()
            // SAFETY: a 64-bit register.
            .map(|v| unsafe { v[0].Reg64 }),
        events: present(partition, vp, &EVENTS),
        // What this backend holds between exits.
        context: exit_bytes(&vcpu.exit).to_vec(),
        pending,
        queued: vcpu.queued.clone(),
        supplied: vcpu.emu.supplied.clone(),
    })
}

pub(super) fn restore_vcpu(vcpu: &mut WhpVcpu, state: &[u8]) -> Result<()> {
    let api = need_api()?;
    let s = decode(state)?;

    // Everything is understood; now the platform. Registers first, the
    // extended state over them, then the counter, then the APIC (whose
    // timer counts against the counter), its deadline, and the events.
    let partition = vcpu.emu.partition.clone();
    let vp = vcpu.index;
    partition.set(vp, &CORE, &s.core)?;
    for (name, value) in s.optional.0.iter().zip(&s.optional.1) {
        partition.set(vp, &[*name], &[*value])?;
    }
    // SAFETY: the image is readable for the size passed; the platform
    // checks its contents.
    check("WHvSetVirtualProcessorXsaveState", unsafe {
        (api.set_xsave)(
            partition.handle,
            vp,
            s.xsave.as_ptr().cast(),
            s.xsave.len() as u32,
        )
    })?;
    partition.set(vp, &[WHvX64RegisterTsc], &[reg64(s.tsc)])?;
    // SAFETY: as for the extended state.
    check("WHvSetVirtualProcessorInterruptControllerState2", unsafe {
        (api.set_apic)(
            partition.handle,
            vp,
            s.apic.as_ptr().cast(),
            s.apic.len() as u32,
        )
    })?;
    if let Some(deadline) = s.deadline {
        partition.set(vp, &[WHvX64RegisterTscDeadline], &[reg64(deadline)])?;
    }
    for (name, value) in s.events.0.iter().zip(&s.events.1) {
        partition.set(vp, &[*name], &[*value])?;
    }

    // SAFETY: the bytes are a context of exactly this size (checked by
    // `decode`), and every bit pattern is a valid one: it is plain data,
    // which the emulator reads only when an access is pending, as when it
    // was saved.
    unsafe {
        std::ptr::copy_nonoverlapping(
            s.context.as_ptr(),
            (&raw mut vcpu.exit.0).cast::<u8>(),
            s.context.len(),
        );
    }
    vcpu.pending = s.pending;
    vcpu.queued = s.queued;
    vcpu.emu.supplied = s.supplied;
    vcpu.emu.writes.clear();
    vcpu.emu.need = None;
    vcpu.idle_halts = 0;
    Ok(())
}

pub(super) fn save_vm(partition: &Partition) -> Result<Vec<u8>> {
    need_api()?;
    let mut w = Writer::new();
    w.raw(VM_MAGIC);
    w.u32(partition.cpus);
    w.u32(partition.tsc_khz);
    Ok(w.finish())
}

/// Checks a saved VM state against this partition.
pub(super) fn check_vm(partition: &Partition, state: &[u8]) -> Result<()> {
    need_api()?;
    let mut r = Reader::new(state);
    if r.raw(VM_MAGIC.len()).map_err(damaged)? != VM_MAGIC {
        return Err(DAMAGED);
    }
    let cpus = r.u32().map_err(damaged)?;
    let tsc_khz = r.u32().map_err(damaged)?;
    r.end().map_err(damaged)?;
    if cpus != partition.cpus {
        return Err(DAMAGED);
    }
    if tsc_khz != partition.tsc_khz {
        return Err(Error {
            call: "restore (the snapshot was taken with another time-stamp counter frequency, in kHz)",
            code: i64::from(tsc_khz),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use spark_core::state::testing::{refuses_damage, survives_corruption};

    fn value(n: u64) -> WHV_REGISTER_VALUE {
        let mut v = reg64(n);
        // SAFETY: writing plain integers of the union.
        unsafe { v.Reg128.Dword[3] = n as u32 ^ 0xdead_beef };
        v
    }

    fn sample() -> Saved {
        Saved {
            core: (0..CORE.len() as u64).map(value).collect(),
            optional: (
                vec![WHvX64RegisterSpecCtrl, WHvX64RegisterXss],
                vec![value(7), value(8)],
            ),
            xsave: vec![0x5a; 4096],
            tsc: 0x1234_5678_9abc,
            apic: vec![0xa5; 4096],
            deadline: Some(0x1234_5679_0000),
            events: (vec![WHvRegisterInternalActivityState], vec![value(1)]),
            context: vec![0x11; size_of::<WHV_RUN_VP_EXIT_CONTEXT>()],
            pending: Some(Pending::Emulated(Access {
                space: Space::Memory,
                addr: 0xfeb0_0010,
                size: 4,
                value: 0,
            })),
            queued: VecDeque::from([
                Exit::MmioWrite {
                    addr: 0xfeb0_0000,
                    size: 2,
                    value: 0xbeef,
                },
                Exit::IoOut {
                    port: 0x3f8,
                    size: 1,
                    value: 0x41,
                },
                Exit::MmioRead {
                    addr: 0xfeb0_0010,
                    size: 4,
                },
            ]),
            supplied: vec![Access {
                space: Space::Port,
                addr: 0x60,
                size: 1,
                value: 0x2a,
            }],
        }
    }

    fn raw(values: &[WHV_REGISTER_VALUE]) -> Vec<[u32; 4]> {
        // SAFETY: plain integers of the union.
        values.iter().map(|v| unsafe { v.Reg128.Dword }).collect()
    }

    #[test]
    fn a_vcpu_state_round_trips() {
        let saved = sample();
        let back = decode(&encode(&saved).unwrap()).unwrap();
        assert_eq!(raw(&back.core), raw(&saved.core));
        assert_eq!(back.optional.0, saved.optional.0);
        assert_eq!(raw(&back.optional.1), raw(&saved.optional.1));
        assert_eq!((back.xsave, back.apic), (saved.xsave, saved.apic));
        assert_eq!((back.tsc, back.deadline), (saved.tsc, saved.deadline));
        assert_eq!(back.events.0, saved.events.0);
        assert_eq!(back.context, saved.context);
        assert!(matches!(
            back.pending,
            Some(Pending::Emulated(Access {
                addr: 0xfeb0_0010,
                size: 4,
                ..
            }))
        ));
        assert_eq!(back.queued, saved.queued);
        assert_eq!(back.supplied.len(), 1);
        assert_eq!(back.supplied[0].value, 0x2a);
    }

    #[test]
    fn a_damaged_vcpu_state_is_refused() {
        let good = encode(&sample()).unwrap();
        refuses_damage(&good, |s| decode(s).map(drop));
        survives_corruption(&good, 7, |s| decode(s).map(drop));
        // A register this backend never saves is not written.
        let mut other = sample();
        other.optional.0[0] = WHvX64RegisterHypercall;
        assert!(decode(&encode(&other).unwrap()).is_err());
        // Nor is one twice.
        let mut twice = sample();
        twice.optional.0[1] = twice.optional.0[0];
        assert!(decode(&encode(&twice).unwrap()).is_err());
        // An exit context of another size is another platform's.
        let mut short = sample();
        short.context.pop();
        assert!(decode(&encode(&short).unwrap()).is_err());
    }

    #[test]
    fn exits_that_are_never_queued_are_not_saved() {
        let mut odd = sample();
        odd.queued.push_back(Exit::Kicked);
        assert!(encode(&odd).is_err());
    }
}
