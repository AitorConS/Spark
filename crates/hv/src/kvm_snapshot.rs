// SPDX-License-Identifier: Apache-2.0
//! Saving and restoring a KVM VM.
//!
//! The ARM64 half runs (`tests/nested-kvm/run.sh arm64`: a guest saved and
//! restored into a new process five times over keeps serving). The x86_64
//! half is written from the KVM API documentation and type-checked, but
//! has never run; [`crate::Vm::supports_snapshots`] stays false there and
//! nothing reaches it.
//!
//! x86_64: a vCPU is its registers, the extended state (`KVM_GET_XSAVE`,
//! `KVM_GET_XCRS`), the debug registers, the local APIC, the MSRs a guest
//! can change, pending events and the multiprocessing state. The VM adds
//! the PIC pair, the IOAPIC, the PIT when the machine has one, and the
//! paravirtual clock. They are restored in the order the KVM documentation
//! and its users settled on: MP state, registers, extended state, APIC,
//! MSRs, events.
//!
//! ARM64: a vCPU is every register `KVM_GET_REG_LIST` names (which includes
//! the timer, so the guest's counter continues from the saved value) and
//! its power state. The interrupt controller is read through the VGICv3
//! device attributes of `Documentation/virt/kvm/devices/arm-vgic-v3.rst`,
//! and saved as the list of writes that rebuilds it, in the order they have
//! to be made.
//!
//! Every structure is saved as the bytes the kernel gave, with its length;
//! a restore refuses anything of another length before a single call is
//! made, and the kernel validates the contents.

use super::{KvmVcpu, KvmVm, err};
use crate::{Error, Result};
use kvm_bindings::*;
use spark_core::state::{Reader, StateError, Writer};

const VCPU_MAGIC: &[u8; 8] = b"SPKKVC01";
const VM_MAGIC: &[u8; 8] = b"SPKKVM01";

fn damaged(_: StateError) -> Error {
    Error {
        call: "saved KVM state (damaged)",
        code: 0,
    }
}

const DAMAGED: Error = Error {
    call: "saved KVM state (damaged)",
    code: 0,
};

/// The bytes of a kernel structure.
///
/// # Safety
/// `T` must be a plain C structure of integers without padding that
/// matters: every KVM state structure used here is.
#[cfg(target_arch = "x86_64")]
unsafe fn bytes_of<T>(value: &T) -> &[u8] {
    // SAFETY: `value` is a valid reference, readable for its whole size.
    unsafe { std::slice::from_raw_parts(std::ptr::from_ref(value).cast::<u8>(), size_of::<T>()) }
}

/// A kernel structure from saved bytes of exactly its size.
///
/// # Safety
/// Every bit pattern must be a valid `T`: true of the KVM state structures,
/// which hold only integers.
#[cfg(target_arch = "x86_64")]
unsafe fn from_bytes<T>(r: &mut Reader) -> Result<T> {
    let data = r.bytes().map_err(damaged)?;
    if data.len() != size_of::<T>() {
        return Err(DAMAGED);
    }
    // SAFETY: `data` holds `size_of::<T>()` bytes, read unaligned; the
    // caller guarantees any bit pattern is a valid `T`.
    Ok(unsafe { std::ptr::read_unaligned(data.as_ptr().cast::<T>()) })
}

fn header(r: &mut Reader, magic: &[u8; 8]) -> Result<()> {
    if r.raw(magic.len()).map_err(damaged)? != magic {
        return Err(DAMAGED);
    }
    Ok(())
}

#[cfg(target_arch = "x86_64")]
mod arch {
    use super::*;
    use kvm_ioctls::VmFd;

    /// MSRs a guest of this machine can change and that no other state
    /// call covers (EFER, the APIC base and the segment bases are in
    /// `kvm_sregs`). One the host does not have is recorded as absent.
    const MSRS: [u32; 19] = [
        0x10,        // IA32_TSC
        0x48,        // IA32_SPEC_CTRL
        0x174,       // IA32_SYSENTER_CS
        0x175,       // IA32_SYSENTER_ESP
        0x176,       // IA32_SYSENTER_EIP
        0x1a0,       // IA32_MISC_ENABLE
        0x277,       // IA32_PAT
        0x2ff,       // IA32_MTRR_DEF_TYPE
        0x6e0,       // IA32_TSC_DEADLINE
        0xc000_0081, // STAR
        0xc000_0082, // LSTAR
        0xc000_0083, // CSTAR
        0xc000_0084, // SFMASK
        0xc000_0102, // KERNEL_GS_BASE
        0xc000_0103, // TSC_AUX
        0x4b56_4d00, // MSR_KVM_WALL_CLOCK_NEW
        0x4b56_4d01, // MSR_KVM_SYSTEM_TIME_NEW
        0x4b56_4d02, // MSR_KVM_ASYNC_PF_EN
        0x4b56_4d04, // MSR_KVM_PV_EOI_EN
    ];

    fn one_msr(index: u32, data: u64) -> Result<Msrs> {
        Msrs::from_entries(&[kvm_msr_entry {
            index,
            data,
            ..Default::default()
        }])
        .map_err(|_| DAMAGED)
    }

    pub fn save_vcpu(vcpu: &KvmVcpu) -> Result<Vec<u8>> {
        let fd = &vcpu.fd;
        let mut w = Writer::new();
        w.raw(VCPU_MAGIC);
        // SAFETY: every `bytes_of` below reads a plain KVM state structure.
        unsafe {
            w.bytes(bytes_of(
                &fd.get_mp_state().map_err(err("KVM_GET_MP_STATE"))?,
            ));
            w.bytes(bytes_of(&fd.get_regs().map_err(err("KVM_GET_REGS"))?));
            w.bytes(bytes_of(&fd.get_sregs().map_err(err("KVM_GET_SREGS"))?));
            w.bytes(bytes_of(&fd.get_xsave().map_err(err("KVM_GET_XSAVE"))?));
            w.bytes(bytes_of(&fd.get_xcrs().map_err(err("KVM_GET_XCRS"))?));
            w.bytes(bytes_of(
                &fd.get_debug_regs().map_err(err("KVM_GET_DEBUGREGS"))?,
            ));
            w.bytes(bytes_of(&fd.get_lapic().map_err(err("KVM_GET_LAPIC"))?));
            w.bytes(bytes_of(
                &fd.get_vcpu_events().map_err(err("KVM_GET_VCPU_EVENTS"))?,
            ));
        }
        for index in MSRS {
            // One at a time: KVM_GET_MSRS stops at the first MSR it does
            // not have, and which ones exist depends on the host.
            let mut msr = one_msr(index, 0)?;
            let present = fd.get_msrs(&mut msr).is_ok_and(|read| read == 1);
            w.bool(present);
            w.u64(if present { msr.as_slice()[0].data } else { 0 });
        }
        let offset = tsc_offset(fd, None);
        w.bool(offset.is_some());
        w.u64(offset.unwrap_or(0));
        Ok(w.finish())
    }

    const IA32_TSC: u32 = 0x10;
    const KVM_GET_DEVICE_ATTR: libc::c_ulong = 0x4018_aee2;
    const KVM_SET_DEVICE_ATTR: libc::c_ulong = 0x4018_aee1;

    /// Reads (or, given a value, writes) the offset between the host's
    /// time-stamp counter and this vCPU's. `None` where the kernel has no
    /// such attribute (before Linux 5.16).
    fn tsc_offset(fd: &kvm_ioctls::VcpuFd, set: Option<u64>) -> Option<u64> {
        use std::os::fd::AsRawFd;
        let mut value = set.unwrap_or(0);
        let attr = kvm_device_attr {
            group: KVM_VCPU_TSC_CTRL,
            attr: u64::from(KVM_VCPU_TSC_OFFSET),
            addr: &raw mut value as u64,
            flags: 0,
        };
        let request = if set.is_some() {
            KVM_SET_DEVICE_ATTR
        } else {
            KVM_GET_DEVICE_ATTR
        };
        // SAFETY: `attr` names `value`, eight bytes that outlive the call.
        let result = unsafe { libc::ioctl(fd.as_raw_fd(), request as _, &attr) };
        (result == 0).then_some(value)
    }

    /// The host's time-stamp counter, the reference the offsets are
    /// relative to.
    pub fn host_tsc() -> u64 {
        // SAFETY: every x86_64 processor has the instruction.
        unsafe { core::arch::x86_64::_rdtsc() }
    }

    pub fn restore_vcpu(vcpu: &mut KvmVcpu, state: &[u8]) -> Result<()> {
        let mut r = Reader::new(state);
        header(&mut r, VCPU_MAGIC)?;
        // SAFETY: every `from_bytes` below makes a plain KVM state structure,
        // valid for any bit pattern; the kernel checks their contents.
        let (mp_state, regs, sregs, xsave, xcrs, debug, lapic, events) = unsafe {
            (
                from_bytes::<kvm_mp_state>(&mut r)?,
                from_bytes::<kvm_regs>(&mut r)?,
                from_bytes::<kvm_sregs>(&mut r)?,
                from_bytes::<kvm_xsave>(&mut r)?,
                from_bytes::<kvm_xcrs>(&mut r)?,
                from_bytes::<kvm_debugregs>(&mut r)?,
                from_bytes::<kvm_lapic_state>(&mut r)?,
                from_bytes::<kvm_vcpu_events>(&mut r)?,
            )
        };
        let mut msrs = Vec::new();
        for index in MSRS {
            let present = r.bool().map_err(damaged)?;
            let data = r.u64().map_err(damaged)?;
            if present {
                msrs.push((index, data));
            }
        }
        let offset = r.bool().map_err(damaged)?;
        let offset = (r.u64().map_err(damaged)?, offset);
        r.end().map_err(damaged)?;

        let fd = &vcpu.fd;
        fd.set_mp_state(mp_state).map_err(err("KVM_SET_MP_STATE"))?;
        fd.set_regs(&regs).map_err(err("KVM_SET_REGS"))?;
        fd.set_sregs(&sregs).map_err(err("KVM_SET_SREGS"))?;
        // SAFETY: `xsave` is the fixed 4096-byte structure this call reads;
        // the machine enables no dynamically sized extended state.
        unsafe { fd.set_xsave(&xsave) }.map_err(err("KVM_SET_XSAVE"))?;
        fd.set_xcrs(&xcrs).map_err(err("KVM_SET_XCRS"))?;
        fd.set_debug_regs(&debug)
            .map_err(err("KVM_SET_DEBUGREGS"))?;
        fd.set_lapic(&lapic).map_err(err("KVM_SET_LAPIC"))?;
        // Every vCPU's counter moves by the same amount, the host time the
        // VM was away: what they showed relative to each other is exact.
        // (Writing each counter's value instead leaves them apart by the
        // time between the writes, and a guest that reads time from the
        // counter sees it run backwards between processors.)
        let shifted = offset.1
            && tsc_offset(
                fd,
                Some(
                    offset
                        .0
                        .wrapping_add(vcpu.tsc_shift.load(std::sync::atomic::Ordering::Acquire)),
                ),
            )
            .is_some();
        for (index, data) in msrs {
            if index == IA32_TSC && shifted {
                continue;
            }
            // A value the new vCPU already holds is not written. KVM can
            // read an MSR the host processor lacks (it reports the vCPU's
            // copy, 0) and then refuses any write of it, 0 included,
            // because it tries the value on the host first: IA32_SPEC_CTRL
            // under some nested hypervisors. The guest could not have
            // changed such an MSR, so there is nothing to restore.
            let mut current = one_msr(index, 0)?;
            if fd
                .get_msrs(&mut current)
                .is_ok_and(|read| read == 1 && current.as_slice()[0].data == data)
            {
                continue;
            }
            let written = fd
                .set_msrs(&one_msr(index, data)?)
                .map_err(err("KVM_SET_MSRS"))?;
            if written != 1 {
                return Err(Error {
                    call: "KVM_SET_MSRS (a saved MSR was refused)",
                    code: i64::from(index),
                });
            }
        }
        fd.set_vcpu_events(&events)
            .map_err(err("KVM_SET_VCPU_EVENTS"))?;
        // The guest was stopped for an arbitrary time: its watchdogs
        // should not count it. Not every guest has a paravirtual clock.
        let _ = fd.kvmclock_ctrl();
        Ok(())
    }

    const CHIPS: [u32; 3] = [
        KVM_IRQCHIP_PIC_MASTER,
        KVM_IRQCHIP_PIC_SLAVE,
        KVM_IRQCHIP_IOAPIC,
    ];

    pub fn save_vm(vm: &KvmVm) -> Result<Vec<u8>> {
        let fd: &VmFd = &vm.vm;
        let mut w = Writer::new();
        w.raw(VM_MAGIC);
        for chip_id in CHIPS {
            let mut chip = kvm_irqchip {
                chip_id,
                ..Default::default()
            };
            fd.get_irqchip(&mut chip).map_err(err("KVM_GET_IRQCHIP"))?;
            // SAFETY: a plain KVM state structure.
            w.bytes(unsafe { bytes_of(&chip) });
        }
        // Only the `legacy` profile creates the PIT.
        match fd.get_pit2() {
            Ok(pit) => {
                w.bool(true);
                // SAFETY: a plain KVM state structure.
                w.bytes(unsafe { bytes_of(&pit) });
            }
            Err(_) => w.bool(false),
        }
        let clock = fd.get_clock().map_err(err("KVM_GET_CLOCK"))?;
        w.u64(clock.clock);
        w.u64(host_tsc());
        Ok(w.finish())
    }

    /// The host counter recorded in a saved VM state (its last field).
    pub fn saved_host_tsc(state: &[u8]) -> Result<u64> {
        let at = state.len().checked_sub(8).ok_or(DAMAGED)?;
        Ok(u64::from_le_bytes(state[at..].try_into().unwrap()))
    }

    /// Checks all of `state` and applies it. Called last in a restore:
    /// the PIT exists by then, and the local APICs are back.
    pub fn restore_vm(vm: &KvmVm, state: &[u8]) -> Result<()> {
        let fd: &VmFd = &vm.vm;
        let mut r = Reader::new(state);
        header(&mut r, VM_MAGIC)?;
        let mut chips = Vec::new();
        for chip_id in CHIPS {
            // SAFETY: a plain KVM state structure, valid for any bits.
            let chip = unsafe { from_bytes::<kvm_irqchip>(&mut r)? };
            if chip.chip_id != chip_id {
                return Err(DAMAGED);
            }
            chips.push(chip);
        }
        let pit = if r.bool().map_err(damaged)? {
            // SAFETY: a plain KVM state structure, valid for any bits.
            Some(unsafe { from_bytes::<kvm_pit_state2>(&mut r)? })
        } else {
            None
        };
        let clock = r.u64().map_err(damaged)?;
        let _host_tsc = r.u64().map_err(damaged)?;
        r.end().map_err(damaged)?;

        for chip in &chips {
            fd.set_irqchip(chip).map_err(err("KVM_SET_IRQCHIP"))?;
        }
        if let Some(pit) = &pit {
            fd.set_pit2(pit).map_err(err("KVM_SET_PIT2"))?;
        }
        // The paravirtual clock continues from the saved instant.
        fd.set_clock(&kvm_clock_data {
            clock,
            ..Default::default()
        })
        .map_err(err("KVM_SET_CLOCK"))
    }
}

#[cfg(target_arch = "aarch64")]
mod arch {
    use super::*;
    use kvm_ioctls::DeviceFd;

    /// More registers than any vCPU has.
    const MAX_REGS: usize = 4096;
    /// More interrupt controller registers than eight vCPUs and 1024
    /// interrupts need.
    const MAX_GIC_WRITES: u32 = 65_536;

    fn reg_size(id: u64) -> usize {
        1 << ((id & KVM_REG_SIZE_MASK) >> KVM_REG_SIZE_SHIFT)
    }

    /// The identifiers of every register of a vCPU. Asked of the kernel
    /// directly: the bindings' wrapper stops at 500 registers, and a host
    /// with nested virtualization or SVE has more.
    fn reg_list(fd: &kvm_ioctls::VcpuFd) -> Result<Vec<u64>> {
        use std::os::fd::AsRawFd;
        /// `_IOWR(KVMIO, 0xb0, struct kvm_reg_list)`.
        const KVM_GET_REG_LIST: libc::c_ulong = 0xc008_aeb0;
        // `struct kvm_reg_list`: the count, then that many identifiers.
        let mut list = vec![0u64; 1];
        for _ in 0..2 {
            // SAFETY: `list` is a `kvm_reg_list` with room for `list[0]`
            // identifiers after the count, which is what the call writes.
            let r =
                unsafe { libc::ioctl(fd.as_raw_fd(), KVM_GET_REG_LIST as _, list.as_mut_ptr()) };
            let count = list[0] as usize;
            if r == 0 {
                list.remove(0);
                return Ok(list);
            }
            let error = std::io::Error::last_os_error();
            // E2BIG leaves the count the vCPU has.
            if error.raw_os_error() != Some(libc::E2BIG) || count == 0 || count > MAX_REGS {
                return Err(Error {
                    call: "KVM_GET_REG_LIST",
                    code: i64::from(error.raw_os_error().unwrap_or(0)),
                });
            }
            list = vec![0u64; count + 1];
            list[0] = count as u64;
        }
        Err(Error {
            call: "KVM_GET_REG_LIST",
            code: i64::from(libc::E2BIG),
        })
    }

    pub fn save_vcpu(vcpu: &KvmVcpu) -> Result<Vec<u8>> {
        let fd = &vcpu.fd;
        let list = reg_list(fd)?;
        let mut w = Writer::new();
        w.raw(VCPU_MAGIC);
        w.u32(fd.get_mp_state().map_err(err("KVM_GET_MP_STATE"))?.mp_state);
        w.u32(list.len() as u32);
        for &id in &list {
            let mut value = [0u8; 256];
            let value = value.get_mut(..reg_size(id)).ok_or(Error {
                call: "KVM_GET_REG_LIST (a register wider than 2048 bits)",
                code: id as i64,
            })?;
            fd.get_one_reg(id, value).map_err(err("KVM_GET_ONE_REG"))?;
            w.u64(id);
            w.raw(value);
        }
        Ok(w.finish())
    }

    pub fn restore_vcpu(vcpu: &mut KvmVcpu, state: &[u8]) -> Result<()> {
        let mut r = Reader::new(state);
        header(&mut r, VCPU_MAGIC)?;
        let mp_state = r.u32().map_err(damaged)?;
        let count = r.u32().map_err(damaged)? as usize;
        if count > MAX_REGS {
            return Err(DAMAGED);
        }
        let mut regs = Vec::with_capacity(count);
        for _ in 0..count {
            let id = r.u64().map_err(damaged)?;
            let size = reg_size(id);
            if id & (KVM_REG_ARCH_MASK as u64) != KVM_REG_ARM64 || size > 256 {
                return Err(DAMAGED);
            }
            regs.push((id, r.raw(size).map_err(damaged)?));
        }
        r.end().map_err(damaged)?;

        let fd = &vcpu.fd;
        for (id, value) in regs {
            fd.set_one_reg(id, value).map_err(err("KVM_SET_ONE_REG"))?;
        }
        fd.set_mp_state(kvm_mp_state { mp_state })
            .map_err(err("KVM_SET_MP_STATE"))
    }

    // Offsets of the GICv3 distributor and redistributor registers.
    const GICD_CTLR: u64 = 0x0000;
    const GICD_STATUSR: u64 = 0x0010;
    const GICD_IGROUPR: u64 = 0x0080;
    const GICD_ISENABLER: u64 = 0x0100;
    const GICD_ISPENDR: u64 = 0x0200;
    const GICD_ISACTIVER: u64 = 0x0300;
    const GICD_IPRIORITYR: u64 = 0x0400;
    const GICD_ICFGR: u64 = 0x0c00;
    const GICD_IGRPMODR: u64 = 0x0d00;
    const GICD_IROUTER: u64 = 0x6000;
    const GICR_CTLR: u64 = 0x0000;
    const GICR_STATUSR: u64 = 0x0010;
    const GICR_WAKER: u64 = 0x0014;
    const GICR_PROPBASER: u64 = 0x0070;
    const GICR_PENDBASER: u64 = 0x0078;
    /// The SGI and PPI frame of a redistributor.
    const SGI: u64 = 0x1_0000;

    /// `Op0 | Op1 | CRn | CRm | Op2`, as the VGIC attribute packs them.
    const fn sys(op1: u64, crn: u64, crm: u64, op2: u64) -> u64 {
        3 << 14 | op1 << 11 | crn << 7 | crm << 3 | op2
    }
    /// CPU interface registers, in the order they are restored: system
    /// register access and control first, then priorities.
    const ICC_REGS: [u64; 15] = [
        sys(0, 12, 12, 5), // ICC_SRE_EL1
        sys(0, 12, 12, 4), // ICC_CTLR_EL1
        sys(0, 12, 12, 6), // ICC_IGRPEN0_EL1
        sys(0, 12, 12, 7), // ICC_IGRPEN1_EL1
        sys(0, 4, 6, 0),   // ICC_PMR_EL1
        sys(0, 12, 8, 3),  // ICC_BPR0_EL1
        sys(0, 12, 12, 3), // ICC_BPR1_EL1
        sys(0, 12, 8, 4),  // ICC_AP0R0_EL1 to ICC_AP0R3_EL1
        sys(0, 12, 8, 5),
        sys(0, 12, 8, 6),
        sys(0, 12, 8, 7),
        sys(0, 12, 9, 0), // ICC_AP1R0_EL1 to ICC_AP1R3_EL1
        sys(0, 12, 9, 1),
        sys(0, 12, 9, 2),
        sys(0, 12, 9, 3),
    ];

    /// The affinity KVM gives vCPU `index`, in the attribute's packing
    /// (Aff0 in the lowest byte of the upper word).
    fn mpidr(index: u64) -> u64 {
        ((index & 0xf) | ((index >> 4) & 0xff) << 8 | ((index >> 12) & 0xff) << 16) << 32
    }

    fn read(gic: &DeviceFd, group: u32, attr: u64) -> Result<u64> {
        let mut value = 0u64;
        let mut request = kvm_device_attr {
            group,
            attr,
            addr: std::ptr::from_mut(&mut value) as u64,
            flags: 0,
        };
        // SAFETY: `addr` points to eight writable bytes, as much as any
        // attribute of these groups writes.
        unsafe { gic.get_device_attr(&mut request) }.map_err(err("KVM_GET_DEVICE_ATTR"))?;
        Ok(value)
    }

    fn write(gic: &DeviceFd, group: u32, attr: u64, value: u64) -> Result<()> {
        gic.set_device_attr(&kvm_device_attr {
            group,
            attr,
            addr: std::ptr::from_ref(&value) as u64,
            flags: 0,
        })
        .map_err(err("KVM_SET_DEVICE_ATTR"))
    }

    /// Reads the interrupt controller as the list of attribute writes that
    /// rebuilds it on a new VM, in order: configuration before pending
    /// state, so that an edge is latched as an edge.
    pub fn save_vm(vm: &KvmVm) -> Result<Vec<u8>> {
        let gic = &vm._gic;
        let cpus = vm.vcpus.lock().unwrap().len() as u64;
        let irqs = read(gic, KVM_DEV_ARM_VGIC_GRP_NR_IRQS, 0)? & 0xffff_ffff;
        let mut writes: Vec<(u32, u64, u64)> = Vec::new();
        let mut keep = |group: u32, attr: u64| -> Result<()> {
            writes.push((group, attr, read(gic, group, attr)?));
            Ok(())
        };
        let dist = KVM_DEV_ARM_VGIC_GRP_DIST_REGS;
        let redist = KVM_DEV_ARM_VGIC_GRP_REDIST_REGS;
        keep(dist, GICD_CTLR)?;
        keep(dist, GICD_STATUSR)?;
        for cpu in 0..cpus {
            let at = mpidr(cpu);
            for offset in [
                GICR_CTLR,
                GICR_STATUSR,
                GICR_WAKER,
                GICR_PROPBASER,
                GICR_PROPBASER + 4,
                GICR_PENDBASER,
                GICR_PENDBASER + 4,
                SGI + GICD_IGROUPR,
                SGI + GICD_IGRPMODR,
                SGI + GICD_ISENABLER,
                SGI + GICD_ICFGR,
                SGI + GICD_ICFGR + 4,
            ] {
                keep(redist, at | offset)?;
            }
            for word in 0..8 {
                keep(redist, at | (SGI + GICD_IPRIORITYR + 4 * word))?;
            }
            keep(KVM_DEV_ARM_VGIC_GRP_LEVEL_INFO, at)?;
            keep(redist, at | (SGI + GICD_ISPENDR))?;
            keep(redist, at | (SGI + GICD_ISACTIVER))?;
        }
        // Shared interrupts: 32 to a bitmap word, from the second word on.
        for word in 1..irqs / 32 {
            for base in [GICD_IGROUPR, GICD_IGRPMODR, GICD_ISENABLER] {
                keep(dist, base + 4 * word)?;
            }
            keep(dist, GICD_ICFGR + 8 * word)?;
            keep(dist, GICD_ICFGR + 8 * word + 4)?;
            for byte in 0..8 {
                keep(dist, GICD_IPRIORITYR + 32 * word + 4 * byte)?;
            }
            for irq in 32 * word..32 * word + 32 {
                keep(dist, GICD_IROUTER + 8 * irq)?;
                keep(dist, GICD_IROUTER + 8 * irq + 4)?;
            }
            keep(KVM_DEV_ARM_VGIC_GRP_LEVEL_INFO, 32 * word)?;
            keep(dist, GICD_ISPENDR + 4 * word)?;
            keep(dist, GICD_ISACTIVER + 4 * word)?;
        }
        for cpu in 0..cpus {
            for reg in ICC_REGS {
                let attr = mpidr(cpu) | reg;
                // The active priority registers beyond the first exist
                // only with more priority bits than most hosts have.
                if let Ok(value) = read(gic, KVM_DEV_ARM_VGIC_GRP_CPU_SYSREGS, attr) {
                    writes.push((KVM_DEV_ARM_VGIC_GRP_CPU_SYSREGS, attr, value));
                }
            }
        }
        let mut w = Writer::new();
        w.raw(VM_MAGIC);
        w.u32(writes.len() as u32);
        for (group, attr, value) in writes {
            w.u32(group);
            w.u64(attr);
            w.u64(value);
        }
        Ok(w.finish())
    }

    pub fn restore_vm(vm: &KvmVm, state: &[u8]) -> Result<()> {
        let mut r = Reader::new(state);
        header(&mut r, VM_MAGIC)?;
        let count = r.u32().map_err(damaged)?;
        if count > MAX_GIC_WRITES {
            return Err(DAMAGED);
        }
        let mut writes = Vec::with_capacity(count as usize);
        for _ in 0..count {
            let group = r.u32().map_err(damaged)?;
            let known = [
                KVM_DEV_ARM_VGIC_GRP_DIST_REGS,
                KVM_DEV_ARM_VGIC_GRP_REDIST_REGS,
                KVM_DEV_ARM_VGIC_GRP_CPU_SYSREGS,
                KVM_DEV_ARM_VGIC_GRP_LEVEL_INFO,
            ]
            .contains(&group);
            if !known {
                return Err(DAMAGED);
            }
            writes.push((group, r.u64().map_err(damaged)?, r.u64().map_err(damaged)?));
        }
        r.end().map_err(damaged)?;
        for (group, attr, value) in writes {
            write(&vm._gic, group, attr, value)?;
        }
        Ok(())
    }
}

impl KvmVcpu {
    pub(super) fn save_snapshot(&self) -> Result<Vec<u8>> {
        arch::save_vcpu(self)
    }

    pub(super) fn restore_snapshot(&mut self, state: &[u8]) -> Result<()> {
        arch::restore_vcpu(self, state)
    }
}

impl KvmVm {
    pub(super) fn save_snapshot(&self) -> Result<Vec<u8>> {
        self.snapshot_gic()?;
        arch::save_vm(self)
    }

    pub(super) fn restore_snapshot(&self, state: &[u8]) -> Result<()> {
        self.snapshot_gic()?;
        arch::restore_vm(self, state)
    }

    /// A snapshot holds the GICv3's registers; a GICv2 has none of them.
    fn snapshot_gic(&self) -> Result<()> {
        #[cfg(target_arch = "aarch64")]
        if self.gic_version == crate::GicVersion::V2 {
            return Err(Error {
                call: "snapshots need a GICv3, and this host's VMs have a GICv2",
                code: 0,
            });
        }
        Ok(())
    }
}

#[cfg(target_arch = "x86_64")]
pub(super) use arch::{host_tsc, saved_host_tsc};
