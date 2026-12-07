// SPDX-License-Identifier: Apache-2.0
//! The private directory a VM is staged in.
//!
//! It holds what must not outlive the VM or be visible to anyone else: the
//! configuration handed to the VMM child and the private copies of drives
//! marked `copy_on_start`. It is removed when the value is dropped.

use crate::jsonconfig::Config;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

pub struct Workspace(PathBuf);

impl Workspace {
    /// Creates a fresh directory only its owner can enter.
    pub fn new() -> Result<Self, String> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos());
        let base = std::env::temp_dir();
        // `create` fails on an existing name, so a planted directory is
        // never adopted; the loop only rides out an unlikely collision.
        for attempt in 0..16u32 {
            let path = base.join(format!(
                "spark-{}-{:08x}",
                std::process::id(),
                nanos.wrapping_add(attempt)
            ));
            #[cfg_attr(not(unix), allow(unused_mut))]
            let mut builder = std::fs::DirBuilder::new();
            #[cfg(unix)]
            std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
            match builder.create(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(format!("{}: {e}", path.display())),
            }
        }
        Err(format!("{}: no free workspace name", base.display()))
    }

    /// Removes everything a previous VM left, keeping the directory.
    pub fn path(&self) -> &std::path::Path {
        &self.0
    }

    pub fn clear(&self) {
        for entry in std::fs::read_dir(&self.0).into_iter().flatten().flatten() {
            let path = entry.path();
            if std::fs::remove_file(&path).is_err() {
                let _ = std::fs::remove_dir_all(&path);
            }
        }
    }

    /// Validates `config` and makes it startable from this directory: every
    /// `copy_on_start` drive is copied here and the configuration points at
    /// the copy. `cancel` abandons the copies between drives.
    pub fn stage(&self, mut config: Config, cancel: &AtomicBool) -> Result<Config, String> {
        config.validate()?;
        for (i, drive) in config.drives.iter_mut().enumerate() {
            if cancel.load(Ordering::Relaxed) {
                return Err("start cancelled".into());
            }
            if !drive.copy_on_start {
                continue;
            }
            let copy = self.0.join(format!("disk-{i}.img"));
            // On file systems that can, this is a copy-on-write clone.
            std::fs::copy(&drive.path_on_host, &copy)
                .map_err(|e| format!("{}: {e}", drive.path_on_host.display()))?;
            let mut permissions = std::fs::metadata(&copy)
                .map_err(|e| format!("{}: {e}", copy.display()))?
                .permissions();
            // The source may be read-only; the copy is the VM's to write,
            // unless the drive itself is read-only.
            #[cfg(unix)]
            std::os::unix::fs::PermissionsExt::set_mode(&mut permissions, 0o600);
            #[cfg(not(unix))]
            #[allow(clippy::permissions_set_readonly_false)]
            permissions.set_readonly(false);
            std::fs::set_permissions(&copy, permissions)
                .map_err(|e| format!("{}: {e}", copy.display()))?;
            drive.path_on_host = copy;
            drive.copy_on_start = false;
        }
        Ok(config)
    }

    /// Writes `config` where the VMM child reads it.
    pub fn write_config(&self, config: &Config) -> Result<PathBuf, String> {
        let path = self.0.join("config.json");
        let text = serde_json::to_vec(config).map_err(|e| e.to_string())?;
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        options
            .open(&path)
            .and_then(|mut f| std::io::Write::write_all(&mut f, &text))
            .map_err(|e| format!("{}: {e}", path.display()))?;
        Ok(path)
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn copy_on_start_drives_are_private_copies() {
        let source = Workspace::new().unwrap();
        let kernel = source.0.join("kernel");
        let disk = source.0.join("disk.img");
        std::fs::write(&kernel, b"kernel").unwrap();
        std::fs::write(&disk, vec![7u8; 1024]).unwrap();
        let config: Config = serde_json::from_value(json!({
            "boot-source": {"kernel_image_path": kernel},
            "drives": [{"drive_id": "rootfs", "path_on_host": disk, "is_root_device": true, "copy_on_start": true}],
            "security": {"version": 1}
        }))
        .unwrap();

        let work = Workspace::new().unwrap();
        let staged = work.stage(config.clone(), &AtomicBool::new(false)).unwrap();
        let copy = &staged.drives[0].path_on_host;
        assert!(copy.starts_with(work.0.as_path()) && !staged.drives[0].copy_on_start);
        std::fs::write(copy, vec![9u8; 1024]).unwrap();
        assert_eq!(std::fs::read(&disk).unwrap(), vec![7u8; 1024]);

        let written = work.write_config(&staged).unwrap();
        assert_eq!(
            Config::read(&written).unwrap().drives[0].path_on_host,
            *copy
        );
        assert!(work.stage(config, &AtomicBool::new(true)).is_err());

        let path = work.0.clone();
        work.clear();
        assert!(path.is_dir() && std::fs::read_dir(&path).unwrap().next().is_none());
        drop(work);
        assert!(!path.exists());
    }
}
