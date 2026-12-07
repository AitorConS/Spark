// SPDX-License-Identifier: Apache-2.0
//! Host directories shared with the guest: the host side of virtio-9p.
//!
//! The 9P server in `spark_core::p9` names files by lists of plain names
//! below the shared root. What lives here turns such a list into host file
//! system calls, and is where confinement is enforced against the host: no
//! name is ever resolved through a symbolic link, a mount-point trick or a
//! reparse point, because every step opens exactly one name relative to the
//! directory opened by the previous step and refuses anything that is not
//! what it expects.

#[cfg(unix)]
mod unix;
#[cfg(unix)]
pub use unix::ShareFs;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::ShareFs;

#[cfg(all(test, unix))]
mod tests;

use spark_core::p9::server::{Limits, Server};
use spark_core::virtio::p9::P9;
use std::path::Path;
use std::sync::Arc;

/// The virtio-9p device of one shared folder.
pub fn device(tag: &str, path: &Path, read_only: bool) -> Result<P9, String> {
    let fs = ShareFs::open(path, read_only).map_err(|e| format!("{}: {e}", path.display()))?;
    let server = Arc::new(Server::new(Arc::new(fs), read_only, Limits::default()));
    P9::new(tag, server).map_err(|e| format!("share {tag}: {e}"))
}
