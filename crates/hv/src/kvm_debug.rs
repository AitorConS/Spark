// SPDX-License-Identifier: Apache-2.0
//! Debugger support for the KVM backend: registers in the layout the
//! debugger's target description announces, and `KVM_SET_GUEST_DEBUG`.

use super::err;
use crate::{DebugConfig, DebugStop, Error, Result, WatchKind};
use kvm_bindings::*;
use kvm_ioctls::VcpuFd;

fn too_many() -> Error {
    Error {
        call: "debugger asked for more breakpoints than the CPU has",
        code: 0,
    }
}

fn bad_block(len: usize) -> Error {
    Error {
        call: "debugger register block of the wrong size",
        code: len as i64,
    }
}

#[cfg(target_arch = "aarch64")]
mod arch {
    use super::*;

    const CORE: u64 = KVM_REG_ARM64 | KVM_REG_ARM_CORE as u64;
    const U32: u64 = KVM_REG_SIZE_U32;
    const U64: u64 = KVM_REG_SIZE_U64;
    const U128: u64 = KVM_REG_SIZE_U128;
    /// Offsets in `struct kvm_regs`, in 32-bit words: `regs.regs[n]` at
    /// `2n`, then `sp` (SP_EL0), `pc`, `pstate`, `sp_el1`, and the
    /// floating-point block at byte 336.
    const SP_EL0: u64 = 31 * 2;
    const PC: u64 = 32 * 2;
    const PSTATE: u64 = 33 * 2;
    const SP_EL1: u64 = 34 * 2;
    const VREGS: u64 = 336 / 4;
    const FPSR: u64 = (336 + 512) / 4;
    const FPCR: u64 = FPSR + 1;
    const _: () = assert!(std::mem::offset_of!(kvm_regs, fp_regs) == 336);

    const fn sys(op0: u64, op1: u64, crn: u64, crm: u64, op2: u64) -> u64 {
        KVM_REG_ARM64
            | U64
            | KVM_REG_ARM64_SYSREG as u64
            | (op0 << 14)
            | (op1 << 11)
            | (crn << 7)
            | (crm << 3)
            | op2
    }
    const SCTLR_EL1: u64 = sys(3, 0, 1, 0, 0);
    const TTBR0_EL1: u64 = sys(3, 0, 2, 0, 0);
    const TTBR1_EL1: u64 = sys(3, 0, 2, 0, 1);
    const TCR_EL1: u64 = sys(3, 0, 2, 0, 2);
    const ID_AA64DFR0_EL1: u64 = sys(3, 0, 0, 5, 0);

    pub const REGISTERS_LEN: usize = 33 * 8 + 4 + 32 * 16 + 8;

    fn get(fd: &VcpuFd, id: u64, out: &mut [u8]) -> Result<()> {
        fd.get_one_reg(id, out)
            .map(drop)
            .map_err(err("KVM_GET_ONE_REG"))
    }

    fn set(fd: &VcpuFd, id: u64, data: &[u8]) -> Result<()> {
        fd.set_one_reg(id, data)
            .map(drop)
            .map_err(err("KVM_SET_ONE_REG"))
    }

    fn get64(fd: &VcpuFd, id: u64) -> Result<u64> {
        let mut bytes = [0u8; 8];
        get(fd, id, &mut bytes)?;
        Ok(u64::from_le_bytes(bytes))
    }

    /// The stack pointer the guest is using: `PSTATE.SP` selects it.
    fn sp(fd: &VcpuFd) -> Result<u64> {
        let pstate = get64(fd, CORE | U64 | PSTATE)?;
        Ok(CORE | U64 | if pstate & 1 != 0 { SP_EL1 } else { SP_EL0 })
    }

    pub fn read_registers(fd: &VcpuFd) -> Result<Vec<u8>> {
        let mut out = vec![0u8; REGISTERS_LEN];
        for n in 0..31usize {
            get(fd, CORE | U64 | (n as u64 * 2), &mut out[n * 8..n * 8 + 8])?;
        }
        get(fd, sp(fd)?, &mut out[248..256])?;
        get(fd, CORE | U64 | PC, &mut out[256..264])?;
        let pstate = get64(fd, CORE | U64 | PSTATE)?;
        out[264..268].copy_from_slice(&(pstate as u32).to_le_bytes());
        for n in 0..32usize {
            let at = 268 + n * 16;
            get(
                fd,
                CORE | U128 | (VREGS + n as u64 * 4),
                &mut out[at..at + 16],
            )?;
        }
        get(fd, CORE | U32 | FPSR, &mut out[780..784])?;
        get(fd, CORE | U32 | FPCR, &mut out[784..788])?;
        Ok(out)
    }

    pub fn write_registers(fd: &VcpuFd, data: &[u8]) -> Result<()> {
        if data.len() != REGISTERS_LEN {
            return Err(bad_block(data.len()));
        }
        // The mode first: it decides which stack pointer `sp` names.
        let pstate = u64::from(u32::from_le_bytes(data[264..268].try_into().unwrap()));
        set(fd, CORE | U64 | PSTATE, &pstate.to_le_bytes())?;
        for n in 0..31usize {
            set(fd, CORE | U64 | (n as u64 * 2), &data[n * 8..n * 8 + 8])?;
        }
        set(fd, sp(fd)?, &data[248..256])?;
        set(fd, CORE | U64 | PC, &data[256..264])?;
        for n in 0..32usize {
            let at = 268 + n * 16;
            set(fd, CORE | U128 | (VREGS + n as u64 * 4), &data[at..at + 16])?;
        }
        set(fd, CORE | U32 | FPSR, &data[780..784])?;
        set(fd, CORE | U32 | FPCR, &data[784..788])
    }

    pub fn translation_registers(fd: &VcpuFd) -> Result<[u64; 4]> {
        Ok([
            get64(fd, SCTLR_EL1)?,
            get64(fd, TCR_EL1)?,
            get64(fd, TTBR0_EL1)?,
            get64(fd, TTBR1_EL1)?,
        ])
    }

    pub fn capacity(fd: &VcpuFd) -> (usize, usize) {
        let dfr = get64(fd, ID_AA64DFR0_EL1).unwrap_or(0);
        let count = |shift: u32| (((dfr >> shift) & 0xf) as usize + 1).min(16);
        (count(12), count(20))
    }

    pub fn apply(fd: &VcpuFd, config: &DebugConfig) -> Result<()> {
        let (breakpoints, watchpoints) = capacity(fd);
        if config.breakpoints.len() > breakpoints || config.watchpoints.len() > watchpoints {
            return Err(too_many());
        }
        let mut debug = kvm_guest_debug::default();
        if !config.is_idle() {
            debug.control = KVM_GUESTDBG_ENABLE;
        }
        if config.single_step {
            debug.control |= KVM_GUESTDBG_SINGLESTEP;
        }
        if config.software_breakpoints {
            debug.control |= KVM_GUESTDBG_USE_SW_BP;
        }
        if !config.breakpoints.is_empty() || !config.watchpoints.is_empty() {
            debug.control |= KVM_GUESTDBG_USE_HW;
        }
        for (slot, &addr) in config.breakpoints.iter().enumerate() {
            debug.arch.dbg_bvr[slot] = addr & !3;
            // Enabled, at EL0 and EL1, matching the whole instruction.
            debug.arch.dbg_bcr[slot] = 0x1e7;
        }
        for (slot, &(addr, len, kind)) in config.watchpoints.iter().enumerate() {
            let lsc = match kind {
                WatchKind::Read => 1,
                WatchKind::Write => 2,
                WatchKind::Access => 3,
            };
            let bytes = ((1u64 << len.clamp(1, 8)) - 1) << (addr & 7);
            debug.arch.dbg_wvr[slot] = addr & !7;
            debug.arch.dbg_wcr[slot] = 1 | (3 << 1) | (lsc << 3) | ((bytes & 0xff) << 5);
        }
        fd.set_guest_debug(&debug)
            .map_err(err("KVM_SET_GUEST_DEBUG"))
    }

    pub fn stop(exit: &kvm_debug_exit_arch, _config: &DebugConfig) -> DebugStop {
        // The exception class of the syndrome, as on any ARM64 hypervisor.
        match (u64::from(exit.hsr) >> 26) & !1 {
            0x30 => DebugStop::Breakpoint,
            0x34 => DebugStop::Watchpoint(exit.far),
            0x3c => DebugStop::SoftwareBreakpoint,
            _ => DebugStop::Step,
        }
    }
}

#[cfg(target_arch = "x86_64")]
mod arch {
    use super::*;

    pub const REGISTERS_LEN: usize = 536;
    /// Debug registers are shared by breakpoints and watchpoints; each
    /// kind gets half.
    const SLOTS: usize = 2;

    pub fn read_registers(fd: &VcpuFd) -> Result<Vec<u8>> {
        let regs = fd.get_regs().map_err(err("KVM_GET_REGS"))?;
        let sregs = fd.get_sregs().map_err(err("KVM_GET_SREGS"))?;
        let fpu = fd.get_fpu().map_err(err("KVM_GET_FPU"))?;
        let mut out = Vec::with_capacity(REGISTERS_LEN);
        for value in [
            regs.rax, regs.rbx, regs.rcx, regs.rdx, regs.rsi, regs.rdi, regs.rbp, regs.rsp,
            regs.r8, regs.r9, regs.r10, regs.r11, regs.r12, regs.r13, regs.r14, regs.r15, regs.rip,
        ] {
            out.extend_from_slice(&value.to_le_bytes());
        }
        out.extend_from_slice(&(regs.rflags as u32).to_le_bytes());
        for segment in [sregs.cs, sregs.ss, sregs.ds, sregs.es, sregs.fs, sregs.gs] {
            out.extend_from_slice(&u32::from(segment.selector).to_le_bytes());
        }
        for st in &fpu.fpr {
            out.extend_from_slice(&st[..10]);
        }
        for value in [
            u32::from(fpu.fcw),
            u32::from(fpu.fsw),
            u32::from(fpu.ftwx),
            0,
            fpu.last_ip as u32,
            0,
            fpu.last_dp as u32,
            u32::from(fpu.last_opcode),
        ] {
            out.extend_from_slice(&value.to_le_bytes());
        }
        for xmm in &fpu.xmm {
            out.extend_from_slice(xmm);
        }
        out.extend_from_slice(&fpu.mxcsr.to_le_bytes());
        debug_assert_eq!(out.len(), REGISTERS_LEN);
        Ok(out)
    }

    /// Writes the general registers, flags, x87 stack, SSE registers and
    /// `mxcsr`. Segment selectors and the x87 pointers are left alone: a
    /// selector alone does not define a segment.
    pub fn write_registers(fd: &VcpuFd, data: &[u8]) -> Result<()> {
        if data.len() != REGISTERS_LEN {
            return Err(bad_block(data.len()));
        }
        let u64_at = |n: usize| u64::from_le_bytes(data[n * 8..n * 8 + 8].try_into().unwrap());
        let u32_at = |at: usize| u32::from_le_bytes(data[at..at + 4].try_into().unwrap());
        let mut regs = fd.get_regs().map_err(err("KVM_GET_REGS"))?;
        regs.rax = u64_at(0);
        regs.rbx = u64_at(1);
        regs.rcx = u64_at(2);
        regs.rdx = u64_at(3);
        regs.rsi = u64_at(4);
        regs.rdi = u64_at(5);
        regs.rbp = u64_at(6);
        regs.rsp = u64_at(7);
        regs.r8 = u64_at(8);
        regs.r9 = u64_at(9);
        regs.r10 = u64_at(10);
        regs.r11 = u64_at(11);
        regs.r12 = u64_at(12);
        regs.r13 = u64_at(13);
        regs.r14 = u64_at(14);
        regs.r15 = u64_at(15);
        regs.rip = u64_at(16);
        regs.rflags = (regs.rflags & !0xffff_ffff) | u64::from(u32_at(136));
        fd.set_regs(&regs).map_err(err("KVM_SET_REGS"))?;
        let mut fpu = fd.get_fpu().map_err(err("KVM_GET_FPU"))?;
        for (n, st) in fpu.fpr.iter_mut().enumerate() {
            st[..10].copy_from_slice(&data[164 + n * 10..174 + n * 10]);
        }
        fpu.fcw = u32_at(244) as u16;
        fpu.fsw = u32_at(248) as u16;
        fpu.ftwx = u32_at(252) as u8;
        for (n, xmm) in fpu.xmm.iter_mut().enumerate() {
            xmm.copy_from_slice(&data[276 + n * 16..292 + n * 16]);
        }
        fpu.mxcsr = u32_at(532);
        fd.set_fpu(&fpu).map_err(err("KVM_SET_FPU"))
    }

    pub fn translation_registers(fd: &VcpuFd) -> Result<[u64; 4]> {
        let sregs = fd.get_sregs().map_err(err("KVM_GET_SREGS"))?;
        Ok([sregs.cr0, sregs.cr3, sregs.cr4, sregs.efer])
    }

    pub fn capacity(_fd: &VcpuFd) -> (usize, usize) {
        (SLOTS, SLOTS)
    }

    pub fn apply(fd: &VcpuFd, config: &DebugConfig) -> Result<()> {
        if config.breakpoints.len() > SLOTS || config.watchpoints.len() > SLOTS {
            return Err(too_many());
        }
        let mut debug = kvm_guest_debug::default();
        if !config.is_idle() {
            debug.control = KVM_GUESTDBG_ENABLE;
        }
        if config.single_step {
            debug.control |= KVM_GUESTDBG_SINGLESTEP;
        }
        if config.software_breakpoints {
            debug.control |= KVM_GUESTDBG_USE_SW_BP;
        }
        if config.single_step && config.step_masks_interrupts {
            debug.control |= KVM_GUESTDBG_BLOCKIRQ;
        }
        let mut dr7 = 0u64;
        for (slot, &addr) in config.breakpoints.iter().enumerate() {
            debug.arch.debugreg[slot] = addr;
            // Locally enabled; type and length zero mean "execute".
            dr7 |= 1 << (slot * 2);
        }
        for (i, &(addr, len, kind)) in config.watchpoints.iter().enumerate() {
            let slot = SLOTS + i;
            let rw = match kind {
                WatchKind::Write => 1,
                // The processor has no read-only watchpoints.
                WatchKind::Read | WatchKind::Access => 3,
            };
            let size = match len {
                1 => 0,
                2 => 1,
                4 => 3,
                _ => 2,
            };
            debug.arch.debugreg[slot] = addr;
            dr7 |= (1 << (slot * 2)) | (rw << (16 + slot * 4)) | (size << (18 + slot * 4));
        }
        if dr7 != 0 {
            debug.control |= KVM_GUESTDBG_USE_HW_BP;
            debug.arch.debugreg[7] = dr7;
        }
        fd.set_guest_debug(&debug)
            .map_err(err("KVM_SET_GUEST_DEBUG"))
    }

    pub fn stop(exit: &kvm_debug_exit_arch, config: &DebugConfig) -> DebugStop {
        // Vector 3 is `int3`; vector 1 says which in DR6.
        if exit.exception == 3 {
            return DebugStop::SoftwareBreakpoint;
        }
        for i in 0..config.watchpoints.len() {
            if exit.dr6 & (1 << (SLOTS + i)) != 0 {
                return DebugStop::Watchpoint(config.watchpoints[i].0);
            }
        }
        if exit.dr6 & ((1 << SLOTS) - 1) != 0 {
            return DebugStop::Breakpoint;
        }
        DebugStop::Step
    }
}

pub use arch::*;
