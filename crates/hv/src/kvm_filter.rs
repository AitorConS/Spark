// SPDX-License-Identifier: Apache-2.0
//! The KVM requests this backend makes once a VM runs, by number, for a
//! system-call filter that lets through these and no others (as
//! Firecracker's does). Requests made only while the VM is built (creating
//! it, its vCPUs and interrupt controller, CPUID, memory) are left out:
//! the filter is installed after that.
//!
//! A request added to the backend and not here kills a confined VMM the
//! first time it is made; `docs/security.md` says how to find it.

use kvm_bindings::*;
use std::mem::size_of;

const KVMIO: u32 = 0xae;
const NONE: u32 = 0;
const WRITE: u32 = 1;
const READ: u32 = 2;

const fn ioc(dir: u32, nr: u32, size: usize) -> u32 {
    (dir << 30) | ((size as u32) << 16) | (KVMIO << 8) | nr
}
const fn io(nr: u32) -> u32 {
    ioc(NONE, nr, 0)
}
const fn ior<T>(nr: u32) -> u32 {
    ioc(READ, nr, size_of::<T>())
}
const fn iow<T>(nr: u32) -> u32 {
    ioc(WRITE, nr, size_of::<T>())
}
const fn iowr<T>(nr: u32) -> u32 {
    ioc(READ | WRITE, nr, size_of::<T>())
}

/// What the thread of a vCPU asks of its vCPU: running it, placing its
/// entry point, and capturing or restoring it for a snapshot.
pub fn vcpu_requests() -> Vec<u32> {
    // A device emulated on the vCPU's thread raises its interrupt there.
    let mut list = interrupt_requests();
    list.extend([
        io(0x80),                     // KVM_RUN
        iow::<kvm_signal_mask>(0x8b), // KVM_SET_SIGNAL_MASK
        ior::<kvm_mp_state>(0x98),    // KVM_GET_MP_STATE
        iow::<kvm_mp_state>(0x99),    // KVM_SET_MP_STATE
    ]);
    #[cfg(target_arch = "x86_64")]
    list.extend([
        ior::<kvm_regs>(0x81),        // KVM_GET_REGS
        iow::<kvm_regs>(0x82),        // KVM_SET_REGS
        ior::<kvm_sregs>(0x83),       // KVM_GET_SREGS
        iow::<kvm_sregs>(0x84),       // KVM_SET_SREGS
        iowr::<kvm_msrs>(0x88),       // KVM_GET_MSRS
        iow::<kvm_msrs>(0x89),        // KVM_SET_MSRS
        ior::<kvm_lapic_state>(0x8e), // KVM_GET_LAPIC
        iow::<kvm_lapic_state>(0x8f), // KVM_SET_LAPIC
        ior::<kvm_vcpu_events>(0x9f), // KVM_GET_VCPU_EVENTS
        iow::<kvm_vcpu_events>(0xa0), // KVM_SET_VCPU_EVENTS
        ior::<kvm_debugregs>(0xa1),   // KVM_GET_DEBUGREGS
        iow::<kvm_debugregs>(0xa2),   // KVM_SET_DEBUGREGS
        ior::<kvm_xsave>(0xa4),       // KVM_GET_XSAVE
        iow::<kvm_xsave>(0xa5),       // KVM_SET_XSAVE
        ior::<kvm_xcrs>(0xa6),        // KVM_GET_XCRS
        iow::<kvm_xcrs>(0xa7),        // KVM_SET_XCRS
        io(0xad),                     // KVM_KVMCLOCK_CTRL
        iow::<kvm_device_attr>(0xe1), // KVM_SET_DEVICE_ATTR (counter offset)
        iow::<kvm_device_attr>(0xe2), // KVM_GET_DEVICE_ATTR
    ]);
    #[cfg(target_arch = "aarch64")]
    list.extend([
        iow::<kvm_one_reg>(0xab),   // KVM_GET_ONE_REG
        iow::<kvm_one_reg>(0xac),   // KVM_SET_ONE_REG
        iowr::<kvm_reg_list>(0xb0), // KVM_GET_REG_LIST
    ]);
    list
}

/// What a debugger (`--gdb`) adds on the vCPU threads: hardware
/// breakpoints and single steps, and the registers it reads beyond those
/// of a snapshot. Allowed only when a debugger was asked for.
pub fn debug_requests() -> Vec<u32> {
    #[cfg_attr(not(target_arch = "x86_64"), allow(unused_mut))]
    let mut list = vec![
        iow::<kvm_guest_debug>(0x9b), // KVM_SET_GUEST_DEBUG
    ];
    #[cfg(target_arch = "x86_64")]
    list.extend([
        ior::<kvm_fpu>(0x8c), // KVM_GET_FPU
        iow::<kvm_fpu>(0x8d), // KVM_SET_FPU
    ]);
    list
}

/// What the other threads of the monitor ask of the VM: interrupts from
/// the devices, and the state of the in-kernel devices for a snapshot.
pub fn vm_requests() -> Vec<u32> {
    let mut list = interrupt_requests();
    #[cfg(target_arch = "x86_64")]
    list.extend([
        iowr::<kvm_irqchip>(0x62),   // KVM_GET_IRQCHIP
        ior::<kvm_irqchip>(0x63),    // KVM_SET_IRQCHIP
        ior::<kvm_pit_state2>(0x9f), // KVM_GET_PIT2
        iow::<kvm_pit_state2>(0xa0), // KVM_SET_PIT2
        iow::<kvm_clock_data>(0x7b), // KVM_SET_CLOCK
        ior::<kvm_clock_data>(0x7c), // KVM_GET_CLOCK
    ]);
    #[cfg(target_arch = "aarch64")]
    list.extend([
        iow::<kvm_device_attr>(0xe1), // KVM_SET_DEVICE_ATTR (the GIC's state)
        iow::<kvm_device_attr>(0xe2), // KVM_GET_DEVICE_ATTR
    ]);
    list
}

/// Raising an interrupt of a device, from whichever thread emulates it.
fn interrupt_requests() -> Vec<u32> {
    vec![
        iow::<kvm_irq_level>(0x61), // KVM_IRQ_LINE
        #[cfg(target_arch = "x86_64")]
        iow::<kvm_msi>(0xa5), // KVM_SIGNAL_MSI
    ]
}
