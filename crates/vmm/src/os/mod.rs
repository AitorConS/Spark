// SPDX-License-Identifier: Apache-2.0
//! What Spark asks of the host operating system: memory for the guest,
//! durable disk I/O and entropy.

#[cfg(unix)]
mod unix;
#[cfg(unix)]
pub use unix::*;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::*;
