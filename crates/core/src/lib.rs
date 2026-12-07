// SPDX-License-Identifier: Apache-2.0
//! Spark's device model.
//!
//! Nothing here talks to a hypervisor or to an operating system API. A
//! backend hands in guest memory and an interrupt sink, and forwards the
//! guest's MMIO and port accesses; everything else (virtio queues, the PCI
//! bus, the devices, the loaders) is plain Rust that the unit tests and the
//! fuzzers drive without a virtual machine.
//!
//! No device keeps global state, and every device may be called from any
//! vCPU thread at once: a guest notification can be a synchronous exit
//! (Hypervisor.framework has no asynchronous notification path), so the
//! notify path only takes the lock of the queue it concerns.

pub mod budget;
pub mod bus;
pub mod control;
pub mod devices;
#[cfg(any(test, feature = "stress"))]
pub mod fuzzing;
pub mod irq;
pub mod loader;
pub mod mem;
pub mod p9;
pub mod pci;
pub mod state;
pub mod virtio;

/// Version of the machine contract (`contract/machine.md`) this model implements.
pub const CONTRACT_VERSION: u16 = 1;
