// SPDX-License-Identifier: Apache-2.0
//! Debugger support for the Hypervisor.framework backend.
//!
//! The framework can route the guest's debug exceptions to the host. With
//! that on, the guest's own debug registers are used on the debugger's
//! behalf: breakpoints and watchpoints go in `DBGB*`/`DBGW*`, and a single
//! step is the architectural software step (`MDSCR_EL1.SS` + `PSTATE.SS`).
//! A guest that uses those registers itself cannot be debugged at the same
//! time; unikernel guests do not.

use super::{HV_SUCCESS, HvfVcpu, REG_CPSR, REG_PC, REG_X0, check, hv_return_t};
use crate::{DebugConfig, DebugStop, Error, Result, WatchKind};

const REG_FPCR: u32 = 32;
const REG_FPSR: u32 = 33;

const SYS_SP_EL0: u16 = 0xc208;
const SYS_SP_EL1: u16 = 0xe208;
const SYS_SCTLR_EL1: u16 = 0xc080;
const SYS_TTBR0_EL1: u16 = 0xc100;
const SYS_TTBR1_EL1: u16 = 0xc101;
const SYS_TCR_EL1: u16 = 0xc102;
const SYS_MDSCR_EL1: u16 = 0x8012;
const SYS_ID_AA64DFR0_EL1: u16 = 0xc028;
/// `DBGBVR<n>_EL1`; the control, watch value and watch control registers
/// follow at +1, +2 and +3, and each index is 8 apart.
const SYS_DBGBVR0_EL1: u16 = 0x8004;

const MDSCR_SS: u64 = 1 << 0;
const MDSCR_KDE: u64 = 1 << 13;
const MDSCR_MDE: u64 = 1 << 15;
const PSTATE_SS: u64 = 1 << 21;
/// `PSTATE.I` and `PSTATE.F`.
const PSTATE_IF: u64 = 0xc0;

const EC_BREAKPOINT: u64 = 0x30;
const EC_STEP: u64 = 0x32;
const EC_WATCHPOINT: u64 = 0x34;
const EC_BRK: u64 = 0x3c;

/// Bytes of the register block: 31 `x`, `sp`, `pc`, `cpsr`, 32 `v`, `fpsr`,
/// `fpcr`.
pub const REGISTERS_LEN: usize = 33 * 8 + 4 + 32 * 16 + 8;

/// The signature of `hv_vcpu_set_simd_fp_reg`. NEON is part of the baseline
/// of every ARM64 target, so the vector argument travels in `v0` as the C
/// declaration expects.
#[allow(improper_ctypes_definitions)]
type SetSimd = unsafe extern "C" fn(u64, u32, Simd) -> hv_return_t;

/// The bytes of a vector register, with a vector's alignment, for the
/// call that returns one through a pointer.
#[repr(C, align(16))]
struct SimdBytes([u8; 16]);

/// The framework's vector type: 16 bytes with the alignment of a NEON
/// register, passed in one.
type Simd = core::arch::aarch64::uint8x16_t;

#[link(name = "Hypervisor", kind = "framework")]
unsafe extern "C" {
    fn hv_vcpu_get_simd_fp_reg(vcpu: u64, reg: u32, value: *mut SimdBytes) -> hv_return_t;
    /// Really `(vcpu: u64, reg: u32, value: Simd) -> hv_return_t`. Stable
    /// Rust refuses vector types in foreign declarations, so the symbol is
    /// declared without a signature and called through [`SetSimd`].
    fn hv_vcpu_set_simd_fp_reg();
    fn hv_vcpu_set_trap_debug_exceptions(vcpu: u64, value: bool) -> hv_return_t;
}

/// The debug stop an exception class stands for, if it is one.
pub fn stop_for(ec: u64, far: u64) -> Option<DebugStop> {
    // Each class has a twin (+1) for exceptions "from the same level",
    // which the framework does not use for a guest but costs nothing here.
    match ec & !1 {
        EC_BREAKPOINT => Some(DebugStop::Breakpoint),
        EC_STEP => Some(DebugStop::Step),
        EC_WATCHPOINT => Some(DebugStop::Watchpoint(far)),
        EC_BRK => Some(DebugStop::SoftwareBreakpoint),
        _ => None,
    }
}

impl HvfVcpu {
    /// The stack pointer the guest is using: `PSTATE.SP` selects it.
    fn sp_register(&self) -> Result<u16> {
        Ok(if self.get(REG_CPSR)? & 1 != 0 {
            SYS_SP_EL1
        } else {
            SYS_SP_EL0
        })
    }

    pub(super) fn read_registers(&mut self) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(REGISTERS_LEN);
        for n in 0..31 {
            out.extend_from_slice(&self.get(REG_X0 + n)?.to_le_bytes());
        }
        out.extend_from_slice(&self.get_sys(self.sp_register()?)?.to_le_bytes());
        out.extend_from_slice(&self.get(REG_PC)?.to_le_bytes());
        out.extend_from_slice(&(self.get(REG_CPSR)? as u32).to_le_bytes());
        for n in 0..32 {
            let mut value = SimdBytes([0; 16]);
            // SAFETY: the out-pointer is valid for the 16 aligned bytes the
            // framework writes; the call is on the owning thread.
            check("hv_vcpu_get_simd_fp_reg", unsafe {
                hv_vcpu_get_simd_fp_reg(self.id, n, &mut value)
            })?;
            out.extend_from_slice(&value.0);
        }
        out.extend_from_slice(&(self.get(REG_FPSR)? as u32).to_le_bytes());
        out.extend_from_slice(&(self.get(REG_FPCR)? as u32).to_le_bytes());
        Ok(out)
    }

    pub(super) fn write_registers(&mut self, data: &[u8]) -> Result<()> {
        if data.len() != REGISTERS_LEN {
            return Err(Error {
                call: "debugger register block of the wrong size",
                code: data.len() as i64,
            });
        }
        let u64_at = |at: usize| u64::from_le_bytes(data[at..at + 8].try_into().unwrap());
        let u32_at =
            |at: usize| u64::from(u32::from_le_bytes(data[at..at + 4].try_into().unwrap()));
        // The mode first: it decides which stack pointer `sp` names.
        self.set(REG_CPSR, u32_at(33 * 8))?;
        for n in 0..31 {
            self.set(REG_X0 + n, u64_at(n as usize * 8))?;
        }
        self.set_sys(self.sp_register()?, u64_at(31 * 8))?;
        self.set(REG_PC, u64_at(32 * 8))?;
        let simd = 33 * 8 + 4;
        for n in 0..32usize {
            let bytes: [u8; 16] = data[simd + n * 16..simd + n * 16 + 16].try_into().unwrap();
            // SAFETY: the symbol has the `SetSimd` signature (see its
            // declaration); `Simd` is 16 plain bytes; called on the owning
            // thread.
            check("hv_vcpu_set_simd_fp_reg", unsafe {
                let set = core::mem::transmute::<unsafe extern "C" fn(), SetSimd>(
                    hv_vcpu_set_simd_fp_reg,
                );
                set(
                    self.id,
                    n as u32,
                    core::mem::transmute::<[u8; 16], Simd>(bytes),
                )
            })?;
        }
        self.set(REG_FPSR, u32_at(simd + 32 * 16))?;
        self.set(REG_FPCR, u32_at(simd + 32 * 16 + 4))?;
        Ok(())
    }

    pub(super) fn translation_registers(&mut self) -> Result<[u64; 4]> {
        Ok([
            self.get_sys(SYS_SCTLR_EL1)?,
            self.get_sys(SYS_TCR_EL1)?,
            self.get_sys(SYS_TTBR0_EL1)?,
            self.get_sys(SYS_TTBR1_EL1)?,
        ])
    }

    /// Breakpoint and watchpoint register pairs of this CPU.
    pub(super) fn debug_slots(&mut self) -> (usize, usize) {
        let dfr = self.get_sys(SYS_ID_AA64DFR0_EL1).unwrap_or(0);
        // Each field holds the count minus one. The framework names 16 of
        // each at most.
        let count = |shift: u32| (((dfr >> shift) & 0xf) as usize + 1).min(16);
        (count(12), count(20))
    }

    /// Gives the guest back the interrupt masks it had before a step that
    /// ran with interrupts masked. Called after every exit.
    pub(super) fn end_masked_step(&mut self) -> Result<()> {
        if let Some(masks) = self.step_masks.take() {
            let cpsr = self.get(REG_CPSR)?;
            self.set(REG_CPSR, (cpsr & !PSTATE_IF) | masks)?;
        }
        Ok(())
    }

    pub(super) fn apply_debug(&mut self, config: &DebugConfig) -> Result<()> {
        let (breakpoints, watchpoints) = self.debug_slots();
        if config.breakpoints.len() > breakpoints || config.watchpoints.len() > watchpoints {
            return Err(Error {
                call: "debugger asked for more breakpoints than the CPU has",
                code: 0,
            });
        }
        let active = !config.is_idle();
        if !active && !self.debugging {
            return Ok(());
        }
        // SAFETY: called on the owning thread.
        check("hv_vcpu_set_trap_debug_exceptions", unsafe {
            hv_vcpu_set_trap_debug_exceptions(self.id, active)
        })?;
        self.debugging = active;

        for slot in 0..breakpoints {
            let base = SYS_DBGBVR0_EL1 + slot as u16 * 8;
            let (value, control) = match config.breakpoints.get(slot) {
                // Enabled, at EL0 and EL1, matching the whole instruction.
                Some(&addr) => (addr & !3, 0x1e7),
                None => (0, 0),
            };
            self.set_sys(base, value)?;
            self.set_sys(base + 1, control)?;
        }
        for slot in 0..watchpoints {
            let base = SYS_DBGBVR0_EL1 + 2 + slot as u16 * 8;
            let (value, control) = match config.watchpoints.get(slot) {
                Some(&(addr, len, kind)) => {
                    let lsc = match kind {
                        WatchKind::Read => 1,
                        WatchKind::Write => 2,
                        WatchKind::Access => 3,
                    };
                    // The byte-select field covers `len` bytes from the
                    // address's offset in its doubleword.
                    let bytes = ((1u64 << len.clamp(1, 8)) - 1) << (addr & 7);
                    (addr & !7, 1 | (3 << 1) | (lsc << 3) | ((bytes & 0xff) << 5))
                }
                None => (0, 0),
            };
            self.set_sys(base, value)?;
            self.set_sys(base + 1, control)?;
        }

        let mut mdscr = self.get_sys(SYS_MDSCR_EL1)? & !(MDSCR_SS | MDSCR_KDE | MDSCR_MDE);
        let mut cpsr = self.get(REG_CPSR)? & !PSTATE_SS;
        if !config.breakpoints.is_empty() || !config.watchpoints.is_empty() {
            mdscr |= MDSCR_MDE | MDSCR_KDE;
        }
        if config.single_step {
            mdscr |= MDSCR_SS | MDSCR_KDE;
            cpsr |= PSTATE_SS;
            if config.step_masks_interrupts {
                self.step_masks = Some(cpsr & PSTATE_IF);
                cpsr |= PSTATE_IF;
            }
        }
        self.set_sys(SYS_MDSCR_EL1, mdscr)?;
        self.set(REG_CPSR, cpsr)
    }
}

const _: () = assert!(HV_SUCCESS == 0);
