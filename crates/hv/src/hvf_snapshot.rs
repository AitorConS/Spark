// SPDX-License-Identifier: Apache-2.0
//! Saving and restoring a Hypervisor.framework VM.
//!
//! A vCPU's state is everything the framework lets a monitor read: the
//! general and SIMD registers, the EL1 system registers, the CPU interface
//! of the GIC, the virtual timer mask and, on processors with SME, the
//! streaming state. The interrupt controller is the framework's own opaque
//! blob. The register lists are part of the format: a saved state names
//! each register, and a state that names anything else is refused before a
//! single register is written.
//!
//! Order matters on restore: the clock first (the vCPUs need the new
//! counter offset and the shift of the physical timer), then every vCPU on
//! its own thread, and the interrupt controller last, as the framework
//! requires all vCPUs to exist and be stopped for it.

use super::{
    Clock, HV_SUCCESS, HvfVcpu, check, hv_return_t, hv_vcpu_get_reg, hv_vcpu_get_sys_reg,
    hv_vcpu_set_reg, hv_vcpu_set_sys_reg, mach_absolute_time, os_release,
};
use crate::{Error, Result};
use spark_core::state::{Reader, Writer};
use std::ffi::c_void;
use std::sync::atomic::Ordering;

const VCPU_MAGIC: &[u8; 8] = b"SPKCPU01";
const VM_MAGIC: &[u8; 8] = b"SPKHVF01";
const HV_UNSUPPORTED: hv_return_t = 0xfae9_400fu32 as i32;

/// X0–X30, PC, FPCR, FPSR and CPSR, in the framework's numbering.
const CORE_REGS: u32 = 35;
const REG_CPSR: u32 = 34;
const SYS_CNTP_CVAL_EL0: u16 = 0xdf12;

/// System registers kept in a snapshot. One the host does not have is
/// recorded as absent.
#[rustfmt::skip]
const SYS_REGS: [u16; 110] = [
    // SMPRI_EL1, SMCR_EL1, TPIDR2_EL0, SCXTNUM_EL0, SCXTNUM_EL1.
    0xc094, 0xc096, 0xde85, 0xde87, 0xc687,
    // Breakpoints and watchpoints 0 to 15 (BVR, BCR, WVR, WCR), with
    // MDCCINT_EL1 and MDSCR_EL1 where the encoding puts them.
    0x8004, 0x8005, 0x8006, 0x8007, 0x800c, 0x800d, 0x800e, 0x800f,
    0x8010, 0x8012,
    0x8014, 0x8015, 0x8016, 0x8017, 0x801c, 0x801d, 0x801e, 0x801f,
    0x8024, 0x8025, 0x8026, 0x8027, 0x802c, 0x802d, 0x802e, 0x802f,
    0x8034, 0x8035, 0x8036, 0x8037, 0x803c, 0x803d, 0x803e, 0x803f,
    0x8044, 0x8045, 0x8046, 0x8047, 0x804c, 0x804d, 0x804e, 0x804f,
    0x8054, 0x8055, 0x8056, 0x8057, 0x805c, 0x805d, 0x805e, 0x805f,
    0x8064, 0x8065, 0x8066, 0x8067, 0x806c, 0x806d, 0x806e, 0x806f,
    0x8074, 0x8075, 0x8076, 0x8077, 0x807c, 0x807d, 0x807e, 0x807f,
    // MPIDR, SCTLR, ACTLR, CPACR, TTBR0, TTBR1, TCR.
    0xc005, 0xc080, 0xc081, 0xc082, 0xc100, 0xc101, 0xc102,
    // Pointer authentication keys.
    0xc108, 0xc109, 0xc10a, 0xc10b, 0xc110, 0xc111, 0xc112, 0xc113, 0xc118, 0xc119,
    // SPSR, ELR, SP_EL0, AFSR0, AFSR1, ESR, FAR, PAR, MAIR, AMAIR, VBAR,
    // CONTEXTIDR, TPIDR_EL1, CNTKCTL, CSSELR, TPIDR_EL0, TPIDRRO_EL0.
    0xc200, 0xc201, 0xc208, 0xc288, 0xc289, 0xc290, 0xc300, 0xc3a0, 0xc510, 0xc518, 0xc600,
    0xc681, 0xc684, 0xc708, 0xd000, 0xde82, 0xde83,
    // CNTV_CTL, CNTV_CVAL, SP_EL1, CNTP_CTL, CNTP_CVAL.
    0xdf19, 0xdf1a, 0xe208, 0xdf11, SYS_CNTP_CVAL_EL0,
];

/// The GIC CPU interface: SRE, CTLR, PMR, BPR0, BPR1, AP0R0, AP1R0,
/// IGRPEN0 and IGRPEN1.
const ICC_REGS: [u16; 9] = [
    0xc665, 0xc664, 0xc230, 0xc643, 0xc663, 0xc644, 0xc648, 0xc666, 0xc667,
];

#[repr(C)]
#[derive(Default)]
struct SmeState {
    streaming: bool,
    za: bool,
}

#[repr(C, align(64))]
struct Zt0([u8; 64]);

#[link(name = "Hypervisor", kind = "framework")]
unsafe extern "C" {
    fn hv_vcpu_get_simd_fp_reg(vcpu: u64, reg: u32, value: *mut Simd) -> hv_return_t;
    fn hv_vcpu_get_vtimer_mask(vcpu: u64, masked: *mut bool) -> hv_return_t;
    fn hv_vcpu_set_vtimer_mask(vcpu: u64, masked: bool) -> hv_return_t;
    fn hv_gic_get_icc_reg(vcpu: u64, reg: u16, value: *mut u64) -> hv_return_t;
    fn hv_gic_set_icc_reg(vcpu: u64, reg: u16, value: u64) -> hv_return_t;
    fn hv_gic_state_create() -> *mut c_void;
    fn hv_gic_state_get_size(state: *mut c_void, size: *mut usize) -> hv_return_t;
    fn hv_gic_state_get_data(state: *mut c_void, data: *mut c_void) -> hv_return_t;
    fn hv_gic_set_state(data: *const c_void, size: usize) -> hv_return_t;
    fn hv_vcpu_get_sme_state(vcpu: u64, state: *mut SmeState) -> hv_return_t;
    fn hv_vcpu_set_sme_state(vcpu: u64, state: *const SmeState) -> hv_return_t;
    fn hv_vcpu_get_sme_z_reg(vcpu: u64, reg: u32, value: *mut u8, len: usize) -> hv_return_t;
    fn hv_vcpu_set_sme_z_reg(vcpu: u64, reg: u32, value: *const u8, len: usize) -> hv_return_t;
    fn hv_vcpu_get_sme_p_reg(vcpu: u64, reg: u32, value: *mut u8, len: usize) -> hv_return_t;
    fn hv_vcpu_set_sme_p_reg(vcpu: u64, reg: u32, value: *const u8, len: usize) -> hv_return_t;
    fn hv_vcpu_get_sme_za_reg(vcpu: u64, value: *mut u8, len: usize) -> hv_return_t;
    fn hv_vcpu_set_sme_za_reg(vcpu: u64, value: *const u8, len: usize) -> hv_return_t;
    fn hv_vcpu_get_sme_zt0_reg(vcpu: u64, value: *mut Zt0) -> hv_return_t;
    fn hv_vcpu_set_sme_zt0_reg(vcpu: u64, value: *const Zt0) -> hv_return_t;
}

// `hv_vcpu_set_simd_fp_reg` takes the 128-bit value in register v0, which
// stable Rust cannot express in a foreign signature. This shim takes a
// pointer instead, loads v0 from it and continues in the framework, with
// the vCPU and the register number untouched in x0 and x1.
std::arch::global_asm!(
    ".globl _spark_hvf_set_simd_fp_reg",
    ".p2align 2",
    "_spark_hvf_set_simd_fp_reg:",
    "ldr q0, [x2]",
    "b _hv_vcpu_set_simd_fp_reg",
);

unsafe extern "C" {
    fn spark_hvf_set_simd_fp_reg(vcpu: u64, reg: u32, value: *const Simd) -> hv_return_t;
}

/// A SIMD register's bytes, aligned as the framework's vector type.
#[repr(C, align(16))]
struct Simd([u8; 16]);

fn invalid(what: &'static str) -> Error {
    Error {
        call: what,
        code: 0,
    }
}

fn truncated<T>(r: spark_core::state::Result<T>) -> Result<T> {
    r.map_err(|_| invalid("saved vCPU state is truncated or corrupt"))
}

/// What a saved vCPU holds, decoded and checked before any of it is applied.
struct Decoded {
    os_lock: u64,
    os_double_lock: u64,
    core: [u64; CORE_REGS as usize],
    simd: [[u8; 16]; 32],
    sys: Vec<(u16, Option<u64>)>,
    icc: [u64; ICC_REGS.len()],
    vtimer_masked: bool,
    sme: Option<Sme>,
}

struct Sme {
    streaming: bool,
    za: bool,
    /// Streaming vector length in bytes, when either mode is on.
    width: usize,
    z: Vec<u8>,
    p: Vec<u8>,
    za_data: Vec<u8>,
    zt0: Option<[u8; 64]>,
}

impl HvfVcpu {
    /// SAFETY of every call below: valid pointers to locals of the size the
    /// framework documents, on the thread that owns the vCPU.
    pub(super) fn save_snapshot(&mut self, index: u32) -> Result<Vec<u8>> {
        if self.pending_read.is_some() {
            return Err(invalid("vCPU captured in the middle of a device read"));
        }
        let id = self.id;
        let mut w = Writer::new();
        w.raw(VCPU_MAGIC);
        w.u32(index);
        w.u64(self.os_lock);
        w.u64(self.os_double_lock);
        for reg in 0..CORE_REGS {
            let mut value = 0u64;
            // SAFETY: see the function's note.
            check("hv_vcpu_get_reg", unsafe {
                hv_vcpu_get_reg(id, reg, &mut value)
            })?;
            w.u64(value);
        }
        for reg in 0..32u32 {
            let mut value = Simd([0; 16]);
            // SAFETY: see the function's note.
            check("hv_vcpu_get_simd_fp_reg", unsafe {
                hv_vcpu_get_simd_fp_reg(id, reg, &mut value)
            })?;
            w.raw(&value.0);
        }
        w.u32(SYS_REGS.len() as u32);
        for reg in SYS_REGS {
            let mut value = 0u64;
            // SAFETY: see the function's note.
            let present = unsafe { hv_vcpu_get_sys_reg(id, reg, &mut value) } == HV_SUCCESS;
            w.u16(reg);
            w.bool(present);
            w.u64(value);
        }
        for reg in ICC_REGS {
            let mut value = 0u64;
            // SAFETY: see the function's note.
            check("hv_gic_get_icc_reg", unsafe {
                hv_gic_get_icc_reg(id, reg, &mut value)
            })?;
            w.u16(reg);
            w.u64(value);
        }
        let mut masked = false;
        // SAFETY: see the function's note.
        check("hv_vcpu_get_vtimer_mask", unsafe {
            hv_vcpu_get_vtimer_mask(id, &mut masked)
        })?;
        w.bool(masked);
        self.save_sme(&mut w)?;
        Ok(w.finish())
    }

    fn save_sme(&self, w: &mut Writer) -> Result<()> {
        let id = self.id;
        let mut state = SmeState::default();
        // SAFETY: a valid out-pointer, on the owning thread.
        let r = unsafe { hv_vcpu_get_sme_state(id, &mut state) };
        if r == HV_UNSUPPORTED {
            w.bool(false);
            return Ok(());
        }
        check("hv_vcpu_get_sme_state", r)?;
        w.bool(true);
        w.bool(state.streaming);
        w.bool(state.za);
        if !state.streaming && !state.za {
            return Ok(());
        }
        // The vector length is not exposed: it is the one length the
        // framework accepts.
        let mut buffer = vec![0u8; 256 * 256];
        let width = [16usize, 32, 64, 128, 256]
            .into_iter()
            .find(|&width| {
                // SAFETY: `buffer` holds at least `width * width` bytes.
                unsafe {
                    if state.streaming {
                        hv_vcpu_get_sme_z_reg(id, 0, buffer.as_mut_ptr(), width) == HV_SUCCESS
                    } else {
                        hv_vcpu_get_sme_za_reg(id, buffer.as_mut_ptr(), width * width) == HV_SUCCESS
                    }
                }
            })
            .ok_or(invalid("the SME vector length could not be determined"))?;
        w.u16(width as u16);
        if state.streaming {
            for reg in 0..32 {
                // SAFETY: `buffer` holds at least `width` bytes.
                check("hv_vcpu_get_sme_z_reg", unsafe {
                    hv_vcpu_get_sme_z_reg(id, reg, buffer.as_mut_ptr(), width)
                })?;
                w.raw(&buffer[..width]);
            }
            for reg in 0..16 {
                // SAFETY: `buffer` holds at least `width / 8` bytes.
                check("hv_vcpu_get_sme_p_reg", unsafe {
                    hv_vcpu_get_sme_p_reg(id, reg, buffer.as_mut_ptr(), width / 8)
                })?;
                w.raw(&buffer[..width / 8]);
            }
        }
        if state.za {
            // SAFETY: `buffer` holds at least `width * width` bytes.
            check("hv_vcpu_get_sme_za_reg", unsafe {
                hv_vcpu_get_sme_za_reg(id, buffer.as_mut_ptr(), width * width)
            })?;
            w.raw(&buffer[..width * width]);
            let mut zt0 = Zt0([0; 64]);
            // SAFETY: a valid, suitably aligned out-pointer. ZT0 exists
            // only with SME2.
            let present = unsafe { hv_vcpu_get_sme_zt0_reg(id, &mut zt0) } == HV_SUCCESS;
            w.bool(present);
            if present {
                w.raw(&zt0.0);
            }
        }
        Ok(())
    }

    fn decode(state: &[u8], index: u32) -> Result<Decoded> {
        let mut r = Reader::new(state);
        if truncated(r.raw(8))? != VCPU_MAGIC {
            return Err(invalid("not a saved vCPU of this format"));
        }
        if truncated(r.u32())? != index {
            return Err(invalid("saved state of another vCPU"));
        }
        let os_lock = truncated(r.u64())?;
        let os_double_lock = truncated(r.u64())?;
        // The trap path keeps only bit 0 of each lock: so must a restore.
        if os_lock > 1 || os_double_lock > 1 {
            return Err(invalid("saved debug lock out of range"));
        }
        let mut core = [0u64; CORE_REGS as usize];
        for value in &mut core {
            *value = truncated(r.u64())?;
        }
        // A guest only ever runs at EL0t, EL1t or EL1h: the format, not
        // the framework, refuses any other saved mode.
        if !matches!(core[REG_CPSR as usize] & 0x1f, 0x0 | 0x4 | 0x5) {
            return Err(invalid("saved processor mode is not a guest mode"));
        }
        let mut simd = [[0u8; 16]; 32];
        for value in &mut simd {
            value.copy_from_slice(truncated(r.raw(16))?);
        }
        if truncated(r.u32())? as usize != SYS_REGS.len() {
            return Err(invalid("saved system register list differs"));
        }
        let mut sys = Vec::with_capacity(SYS_REGS.len());
        for expected in SYS_REGS {
            let reg = truncated(r.u16())?;
            let present = truncated(r.bool())?;
            let value = truncated(r.u64())?;
            if reg != expected {
                return Err(invalid("saved system register list differs"));
            }
            sys.push((reg, present.then_some(value)));
        }
        let mut icc = [0u64; ICC_REGS.len()];
        for (value, expected) in icc.iter_mut().zip(ICC_REGS) {
            if truncated(r.u16())? != expected {
                return Err(invalid("saved interrupt register list differs"));
            }
            *value = truncated(r.u64())?;
        }
        let vtimer_masked = truncated(r.bool())?;
        let sme = if truncated(r.bool())? {
            let streaming = truncated(r.bool())?;
            let za = truncated(r.bool())?;
            let mut sme = Sme {
                streaming,
                za,
                width: 0,
                z: Vec::new(),
                p: Vec::new(),
                za_data: Vec::new(),
                zt0: None,
            };
            if streaming || za {
                sme.width = usize::from(truncated(r.u16())?);
                if !matches!(sme.width, 16 | 32 | 64 | 128 | 256) {
                    return Err(invalid("saved SME vector length is not valid"));
                }
            }
            if streaming {
                sme.z = truncated(r.raw(32 * sme.width))?.to_vec();
                sme.p = truncated(r.raw(16 * sme.width / 8))?.to_vec();
            }
            if za {
                sme.za_data = truncated(r.raw(sme.width * sme.width))?.to_vec();
                if truncated(r.bool())? {
                    sme.zt0 = Some(truncated(r.raw(64))?.try_into().unwrap());
                }
            }
            Some(sme)
        } else {
            None
        };
        truncated(r.end())?;
        Ok(Decoded {
            os_lock,
            os_double_lock,
            core,
            simd,
            sys,
            icc,
            vtimer_masked,
            sme,
        })
    }

    /// SAFETY of every call below: plain values or valid pointers to
    /// buffers of the documented size, on the thread that owns the vCPU.
    pub(super) fn restore_snapshot(&mut self, index: u32, state: &[u8]) -> Result<()> {
        let saved = Self::decode(state, index)?;
        let id = self.id;
        if let Some(sme) = &saved.sme {
            // The mode first: it decides which registers exist.
            let state = SmeState {
                streaming: sme.streaming,
                za: sme.za,
            };
            // SAFETY: see the function's note.
            check("hv_vcpu_set_sme_state", unsafe {
                hv_vcpu_set_sme_state(id, &state)
            })?;
        }
        for (reg, value) in (0..CORE_REGS).zip(saved.core) {
            // SAFETY: see the function's note.
            check("hv_vcpu_set_reg", unsafe {
                hv_vcpu_set_reg(id, reg, value)
            })?;
        }
        for (reg, bytes) in (0..32u32).zip(saved.simd) {
            let value = Simd(bytes);
            // SAFETY: see the function's note; the shim reads 16 bytes.
            check("hv_vcpu_set_simd_fp_reg", unsafe {
                spark_hvf_set_simd_fp_reg(id, reg, &value)
            })?;
        }
        // The physical counter is the host's and cannot be offset, so the
        // physical timer's deadline moves with the time the VM was away.
        let physical_delta = self.clock.physical_delta.load(Ordering::Acquire);
        for (reg, value) in saved.sys {
            let Some(mut value) = value else { continue };
            if reg == SYS_CNTP_CVAL_EL0 {
                value = value.wrapping_add(physical_delta);
            }
            // SAFETY: see the function's note.
            check("hv_vcpu_set_sys_reg (saved register refused)", unsafe {
                hv_vcpu_set_sys_reg(id, reg, value)
            })?;
        }
        for (reg, value) in ICC_REGS.into_iter().zip(saved.icc) {
            // SAFETY: see the function's note.
            check("hv_gic_set_icc_reg", unsafe {
                hv_gic_set_icc_reg(id, reg, value)
            })?;
        }
        // SAFETY: see the function's note.
        check("hv_vcpu_set_vtimer_mask", unsafe {
            hv_vcpu_set_vtimer_mask(id, saved.vtimer_masked)
        })?;
        if let Some(sme) = &saved.sme {
            let width = sme.width;
            if sme.streaming {
                for (reg, value) in sme.z.chunks(width).enumerate() {
                    // SAFETY: `value` holds `width` bytes.
                    check("hv_vcpu_set_sme_z_reg", unsafe {
                        hv_vcpu_set_sme_z_reg(id, reg as u32, value.as_ptr(), width)
                    })?;
                }
                for (reg, value) in sme.p.chunks(width / 8).enumerate() {
                    // SAFETY: `value` holds `width / 8` bytes.
                    check("hv_vcpu_set_sme_p_reg", unsafe {
                        hv_vcpu_set_sme_p_reg(id, reg as u32, value.as_ptr(), width / 8)
                    })?;
                }
            }
            if sme.za {
                // SAFETY: `za_data` holds `width * width` bytes.
                check("hv_vcpu_set_sme_za_reg", unsafe {
                    hv_vcpu_set_sme_za_reg(id, sme.za_data.as_ptr(), width * width)
                })?;
                if let Some(zt0) = sme.zt0 {
                    let zt0 = Zt0(zt0);
                    // SAFETY: a valid, suitably aligned pointer.
                    check("hv_vcpu_set_sme_zt0_reg", unsafe {
                        hv_vcpu_set_sme_zt0_reg(id, &zt0)
                    })?;
                }
            }
        }
        self.os_lock = saved.os_lock;
        self.os_double_lock = saved.os_double_lock;
        self.pending_read = None;
        Ok(())
    }
}

/// The state of the VM itself: the guest's clock and the interrupt
/// controller. Every vCPU is stopped and the clock is paused.
pub(super) fn save_vm(clock: &Clock) -> Result<Vec<u8>> {
    let frozen = clock
        .paused_at
        .lock()
        .unwrap()
        .ok_or(invalid("the VM must be paused to be captured"))?;
    let mut w = Writer::new();
    w.raw(VM_MAGIC);
    // The guest's virtual counter, and the host's physical one, as they
    // stand while the VM is stopped.
    w.u64(frozen.wrapping_sub(clock.offset.load(Ordering::Acquire)));
    w.u64(frozen);
    // SAFETY: the state object is created, read and released here; the
    // buffer has the size the framework reports for it.
    let gic = unsafe {
        let state = hv_gic_state_create();
        if state.is_null() {
            return Err(invalid("hv_gic_state_create"));
        }
        let mut size = 0usize;
        let mut data = Vec::new();
        let result = check(
            "hv_gic_state_get_size",
            hv_gic_state_get_size(state, &mut size),
        )
        .and_then(|()| {
            if size == 0 || size > MAX_GIC_STATE {
                return Err(invalid("interrupt controller state has an absurd size"));
            }
            data.resize(size, 0u8);
            check(
                "hv_gic_state_get_data",
                hv_gic_state_get_data(state, data.as_mut_ptr().cast()),
            )
        });
        os_release(state);
        result?;
        data
    };
    w.bytes(&gic);
    Ok(w.finish())
}

const MAX_GIC_STATE: usize = 64 << 20;

/// First half of a restore, before any vCPU exists: sets the guest's clock
/// so its counter continues from the saved value, and keeps the interrupt
/// controller's state for [`restore_gic`]. The VM is left paused.
pub(super) fn prepare_restore(clock: &Clock, state: &[u8]) -> Result<()> {
    let mut r = Reader::new(state);
    if truncated(r.raw(8))? != VM_MAGIC {
        return Err(invalid("not a saved VM of this format"));
    }
    let virtual_ticks = truncated(r.u64())?;
    let physical_ticks = truncated(r.u64())?;
    let gic = truncated(r.bytes())?;
    truncated(r.end())?;
    if gic.is_empty() || gic.len() > MAX_GIC_STATE {
        return Err(invalid(
            "saved interrupt controller state has an absurd size",
        ));
    }
    // SAFETY: no arguments, no side effects.
    let now = unsafe { mach_absolute_time() };
    clock
        .offset
        .store(now.wrapping_sub(virtual_ticks), Ordering::Release);
    clock
        .physical_delta
        .store(now.wrapping_sub(physical_ticks), Ordering::Release);
    // Paused from this instant: the time until the VM resumes is added to
    // the offset like any other pause.
    *clock.paused_at.lock().unwrap() = Some(now);
    *clock.gic_restore.lock().unwrap() = Some(gic.to_vec());
    Ok(())
}

/// Second half of a restore, after every vCPU has its state back.
pub(super) fn restore_gic(clock: &Clock) -> Result<()> {
    let gic = clock
        .gic_restore
        .lock()
        .unwrap()
        .take()
        .ok_or(invalid("no saved interrupt controller state to restore"))?;
    // SAFETY: `gic` holds `gic.len()` bytes; the framework validates them.
    check("hv_gic_set_state", unsafe {
        hv_gic_set_state(gic.as_ptr().cast(), gic.len())
    })
}
