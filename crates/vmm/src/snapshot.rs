// SPDX-License-Identifier: Apache-2.0
//! Snapshots of a paused VM.
//!
//! A snapshot is a private directory:
//!
//! | file | contents |
//! |---|---|
//! | `manifest.json` | format version, compatibility, configuration, and the size and SHA-256 of every other file |
//! | `state.bin` | devices, vCPUs and the hypervisor's interrupt controller and clock |
//! | `ram.bin` | guest memory, sparse: pages of zeros are holes |
//! | `disk-N.bin` | each drive, root first; a clone where the file system has them |
//! | `kernel`, `firmware-N` | the files the configuration names |
//!
//! Two processes make one. The VMM child, which holds the guest, is
//! confined to its work directory, so it writes there what only it has
//! ([`create`]): state, memory and disks. The supervisor, which is not
//! confined, adds the files of the configuration and the manifest, and
//! puts the directory in its place in one rename ([`publish`]): a snapshot
//! is there whole or not at all, and one being replaced stays valid until
//! the new one is.
//!
//! A restore goes the other way: the supervisor reads the manifest, refuses
//! what another host, system or build wrote, and takes security, limits and
//! the network from its own configuration ([`restored_config`]); it checks
//! every file against the manifest ([`verify`]); the child maps the memory
//! privately, so a restore costs what the guest touches, and rebuilds the
//! machine paused ([`open`]).
//!
//! `format_version` is the directory layout, which the daemon reads too.
//! `compatibility.device_model` is this monitor's device and vCPU encoding:
//! snapshots of the first Spark (model 1) are refused by it.

/// `snapshots` in `GET /capabilities`: true where the hypervisor backend
/// captures and restores a VM and that has been exercised.
pub const AVAILABLE: bool = cfg!(any(
    all(target_os = "macos", target_arch = "aarch64"),
    target_os = "linux",
    all(target_os = "windows", target_arch = "x86_64")
));
/// Version of the directory layout a snapshot declares.
pub const FORMAT_VERSION: u32 = 1;

/// One file of a snapshot, as the manifest records it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Component {
    pub size: u64,
    pub sha256: String,
}

/// The files of a snapshot (or of the part of one a process wrote), by name.
pub type Components = std::collections::BTreeMap<String, Component>;

/// A drive a load restores onto a file of the host's (`drive_overrides` in
/// `PUT /snapshot/load`) instead of a private copy of the snapshot's: what
/// the guest writes after the restore stays in that file. The file must
/// hold what the snapshot holds for the drive, byte for byte.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DriveOverride {
    pub drive_id: String,
    pub path_on_host: std::path::PathBuf,
}

/// A snapshot to restore, and the drives (by their place in it: `N` of
/// `disk-N.bin`) that are restored onto files of the host's and must be
/// checked against it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Load {
    pub source: std::path::PathBuf,
    pub checked: Vec<usize>,
}

pub use imp::*;

mod imp {
    use super::{AVAILABLE, Component, Components, DriveOverride, FORMAT_VERSION};
    use crate::jsonconfig::{Config, Limits, Network, Options, Security};
    use crate::machine::{Machine, MachineState, Restore, SavedCpu};
    use serde::{Deserialize, Serialize};
    use serde_json::Value;
    use sha2::{Digest, Sha256};
    use spark_core::state::{Reader, Writer};
    use std::fs::{self, File};
    use std::io::{Read, Write};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, Ordering};

    /// The encoding of devices and vCPUs. The first Spark's was 1.
    const DEVICE_MODEL: u32 = 2;
    const STATE_MAGIC: &[u8; 8] = b"SPKSNAP1";
    const STATE_VERSION: u32 = 1;
    /// More state than any machine has; a file beyond it is not read.
    const MAX_STATE_BYTES: u64 = 256 << 20;
    const MAX_MANIFEST_BYTES: u64 = 1 << 20;
    const UNAVAILABLE: &str = "snapshots are not available in this build";
    /// Guest memory is examined in pieces of this size; a piece of zeros
    /// becomes a hole. A multiple of every host's page size.
    const RAM_PIECE: usize = 64 << 10;

    /// What must match for a snapshot to be restored: vCPU and interrupt
    /// controller state are the hypervisor's own, of this machine and this
    /// system, and the device encoding is this build's.
    #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Compatibility {
        host: String,
        os_build: String,
        vmm_build_sha256: String,
        device_model: u32,
    }

    #[derive(Debug, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Manifest {
        format_version: u32,
        compatibility: Compatibility,
        config: Config,
        components: Components,
    }

    fn at(path: &Path, e: impl std::fmt::Display) -> String {
        format!("{}: {e}", path.display())
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Opens a file of a snapshot: a regular file, never something a link
    /// leads to.
    fn open_regular(path: &Path) -> Result<File, String> {
        let file = sys::open_nofollow(path).map_err(|e| at(path, e))?;
        if !file.metadata().map_err(|e| at(path, e))?.is_file() {
            return Err(at(path, "not a regular file"));
        }
        Ok(file)
    }

    fn create_private(path: &Path) -> Result<File, String> {
        sys::create_private(path).map_err(|e| at(path, e))
    }

    /// A new directory only this user can enter.
    fn private_dir(path: &Path) -> Result<(), String> {
        sys::private_dir(path).map_err(|e| at(path, e))
    }

    /// Makes what is in a directory durable: its entries.
    fn sync_dir(path: &Path) -> Result<(), String> {
        sys::sync_dir(path).map_err(|e| at(path, e))
    }

    /// Size and SHA-256 of an open file, read from its start.
    fn hash_file(
        file: &File,
        path: &Path,
        cancel: Option<&AtomicBool>,
    ) -> Result<Component, String> {
        let mut hash = Sha256::new();
        let mut buffer = vec![0u8; 1 << 20];
        let mut offset = 0u64;
        loop {
            if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                return Err("cancelled".into());
            }
            let n = sys::read_at(file, &mut buffer, offset).map_err(|e| at(path, e))?;
            if n == 0 {
                break;
            }
            hash.update(&buffer[..n]);
            offset += n as u64;
        }
        Ok(Component {
            size: offset,
            sha256: hex(&hash.finalize()),
        })
    }

    /// Writes `data` to a new private file and makes it durable.
    fn write_file(path: &Path, data: &[u8]) -> Result<Component, String> {
        let mut file = create_private(path)?;
        file.write_all(data)
            .and_then(|()| file.sync_all())
            .map_err(|e| at(path, e))?;
        Ok(Component {
            size: data.len() as u64,
            sha256: hex(&Sha256::digest(data)),
        })
    }

    /// Copies `source` to a new private file (a clone where the file system
    /// makes them, which is what keeps a disk's copy cheap), makes it
    /// durable and returns what the copy holds.
    fn copy_file(source: &Path, target: &Path) -> Result<Component, String> {
        if !fs::symlink_metadata(source)
            .map_err(|e| at(source, e))?
            .is_file()
        {
            return Err(at(source, "not a regular file"));
        }
        fs::copy(source, target).map_err(|e| at(source, e))?;
        sys::make_private(target).map_err(|e| at(target, e))?;
        let file = open_regular(target)?;
        let component = hash_file(&file, target, None)?;
        sys::sync_file(&file, target).map_err(|e| at(target, e))?;
        Ok(component)
    }

    // ---- state.bin ----------------------------------------------------

    fn encode_state(state: &MachineState) -> Vec<u8> {
        let mut w = Writer::new();
        w.raw(STATE_MAGIC);
        w.u32(STATE_VERSION);
        w.u32(state.devices.len() as u32);
        for (name, data) in &state.devices {
            w.bytes(name.as_bytes());
            w.bytes(data);
        }
        w.u32(state.cpus.len() as u32);
        for cpu in &state.cpus {
            w.bool(cpu.start.is_some());
            let (entry, arg) = cpu.start.unwrap_or_default();
            w.u64(entry);
            w.u64(arg);
            w.bytes(&cpu.state);
        }
        w.bytes(&state.vm);
        w.finish()
    }

    fn decode_state(data: &[u8]) -> Result<MachineState, String> {
        let mut r = Reader::new(data);
        if r.raw(STATE_MAGIC.len())? != STATE_MAGIC {
            return Err("not a Spark machine state".into());
        }
        let version = r.u32()?;
        if version != STATE_VERSION {
            return Err(format!("machine state version {version} is not supported"));
        }
        let count = r.u32()?;
        // Each entry takes at least its two lengths: a count the data
        // cannot hold is refused before anything is allocated for it.
        if u64::from(count) * 8 > r.remaining() as u64 {
            return Err("saved state is truncated".into());
        }
        let mut devices = Vec::with_capacity(count as usize);
        for _ in 0..count {
            let name = std::str::from_utf8(r.bytes()?)
                .map_err(|_| "a saved device name is not UTF-8")?
                .to_string();
            devices.push((name, r.bytes()?.to_vec()));
        }
        let count = r.u32()?;
        if u64::from(count) * 21 > r.remaining() as u64 {
            return Err("saved state is truncated".into());
        }
        let mut cpus = Vec::with_capacity(count as usize);
        for _ in 0..count {
            let on = r.bool()?;
            let start = (r.u64()?, r.u64()?);
            cpus.push(SavedCpu {
                start: on.then_some(start),
                state: r.bytes()?.to_vec(),
            });
        }
        let vm = r.bytes()?.to_vec();
        r.end()?;
        Ok(MachineState { devices, cpus, vm })
    }

    // ---- capture (the VMM child) ---------------------------------------

    /// Writes guest memory to `path`, leaving holes where it is zero, and
    /// returns the size and hash of the whole of it.
    fn write_ram(machine: &Machine, path: &Path) -> Result<Component, String> {
        let file = create_private(path)?;
        // Holes are only holes in a sparse file.
        sys::make_sparse(&file);
        let mut hash = Sha256::new();
        let mut offset = 0u64;
        static ZEROS: [u8; RAM_PIECE] = [0; RAM_PIECE];
        for (_, ptr, len) in machine.memory().host_regions() {
            // SAFETY: the region is mapped for as long as the machine
            // lives, and nothing writes to it: the vCPUs are parked and the
            // capture brought every device to rest.
            let region = unsafe { std::slice::from_raw_parts(ptr.cast_const(), len) };
            for piece in region.chunks(RAM_PIECE) {
                hash.update(piece);
                if piece != &ZEROS[..piece.len()] {
                    sys::write_all_at(&file, piece, offset).map_err(|e| at(path, e))?;
                }
                offset += piece.len() as u64;
            }
        }
        // The length covers a hole at the end.
        file.set_len(offset)
            .and_then(|()| file.sync_all())
            .map_err(|e| at(path, e))?;
        Ok(Component {
            size: offset,
            sha256: hex(&hash.finalize()),
        })
    }

    /// The files only the process that holds the guest can write.
    fn dynamic_names(config: &Config) -> Vec<String> {
        let mut names = vec!["state.bin".to_string(), "ram.bin".to_string()];
        names.extend((0..config.drives.len()).map(|i| format!("disk-{i}.bin")));
        names
    }

    /// Captures the paused `machine` into the new directory `dir`: its
    /// state, its memory and its drives. `config` is the configuration the
    /// machine was built from. The VM is still paused, and whole, when this
    /// returns, whatever the outcome.
    pub fn create(machine: &Machine, config: &Config, dir: &Path) -> Result<Components, String> {
        if !AVAILABLE {
            return Err(UNAVAILABLE.into());
        }
        // What an earlier capture left; there may be nothing.
        let _ = fs::remove_dir_all(dir);
        sys::capture_dir(dir).map_err(|e| at(dir, e))?;
        let result = machine.capture().and_then(|state| {
            let mut components = Components::new();
            components.insert(
                "state.bin".into(),
                write_file(&dir.join("state.bin"), &encode_state(&state))?,
            );
            components.insert("ram.bin".into(), write_ram(machine, &dir.join("ram.bin"))?);
            // The capture flushed the drives and nothing writes to them
            // until the thaw: each file is the disk the saved guest sees.
            // The drives copy themselves from the files they hold open: this
            // process may no longer be allowed to open them by name.
            if machine.blocks().len() != config.drives.len() {
                return Err("the machine's drives are not the configuration's".into());
            }
            for (i, block) in machine.blocks().iter().enumerate() {
                let name = format!("disk-{i}.bin");
                let path = dir.join(&name);
                block.copy_to(&path).map_err(|e| at(&path, e))?;
                sys::restrict_captured(&path).map_err(|e| at(&path, e))?;
                let file = open_regular(&path)?;
                let copy = hash_file(&file, &path, None)?;
                sys::sync_file(&file, &path).map_err(|e| at(&path, e))?;
                components.insert(name, copy);
            }
            sync_dir(dir)?;
            Ok(components)
        });
        machine.thaw();
        if result.is_err() {
            let _ = fs::remove_dir_all(dir);
        }
        result
    }

    // ---- compatibility ---------------------------------------------------

    #[cfg(target_os = "macos")]
    fn host_identity() -> Result<(String, String), String> {
        let last = || std::io::Error::last_os_error().to_string();
        let mut uuid = [0u8; 16];
        let timeout = libc::timespec {
            tv_sec: 1,
            tv_nsec: 0,
        };
        // SAFETY: gethostuuid writes exactly 16 bytes and reads the timeout.
        if unsafe { libc::gethostuuid(uuid.as_mut_ptr(), &timeout) } != 0 {
            return Err(format!("host identity: {}", last()));
        }
        let mut build = [0u8; 256];
        let mut size = build.len();
        // SAFETY: a writable buffer of `size` bytes, a terminated name and
        // no new value.
        let failed = unsafe {
            libc::sysctlbyname(
                c"kern.osversion".as_ptr(),
                build.as_mut_ptr().cast(),
                &mut size,
                std::ptr::null_mut(),
                0,
            )
        } != 0;
        if failed || size > build.len() {
            return Err(format!("system build: {}", last()));
        }
        let build = String::from_utf8_lossy(&build[..size])
            .trim_end_matches('\0')
            .to_string();
        Ok((hex(&uuid), build))
    }

    #[cfg(windows)]
    fn host_identity() -> Result<(String, String), String> {
        sys::host_identity()
    }

    #[cfg(target_os = "linux")]
    fn host_identity() -> Result<(String, String), String> {
        let read = |path: &str| {
            fs::read_to_string(path)
                .map(|s| s.trim().to_string())
                .map_err(|e| format!("{path}: {e}"))
        };
        Ok((
            read("/etc/machine-id")?,
            read("/proc/sys/kernel/osrelease")? + " " + &read("/proc/sys/kernel/version")?,
        ))
    }

    /// SHA-256 of this executable: the build a snapshot's state belongs to.
    fn build_sha256() -> Result<String, String> {
        static BUILD: std::sync::OnceLock<Result<String, String>> = std::sync::OnceLock::new();
        BUILD
            .get_or_init(|| {
                let path = std::env::current_exe().map_err(|e| format!("this executable: {e}"))?;
                let file = File::open(&path).map_err(|e| at(&path, e))?;
                Ok(hash_file(&file, &path, None)?.sha256)
            })
            .clone()
    }

    fn compatibility() -> Result<Compatibility, String> {
        let (host, os_build) = host_identity()?;
        Ok(Compatibility {
            host,
            os_build,
            vmm_build_sha256: build_sha256()?,
            device_model: DEVICE_MODEL,
        })
    }

    // ---- publication (the supervisor) ----------------------------------

    /// The files of a snapshot of `config` that come from the
    /// configuration, with where each is in `config`.
    fn static_files(config: &Config) -> Vec<(String, PathBuf)> {
        let mut files = vec![(
            "kernel".to_string(),
            config.boot_source.kernel_image_path.clone(),
        )];
        files.extend(
            config
                .firmware
                .values()
                .enumerate()
                .map(|(i, path)| (format!("firmware-{i}"), path.clone())),
        );
        files
    }

    /// The drives of `config` (their indexes) in the order a snapshot
    /// numbers them, and the VM sees them: the root first.
    fn disk_order(config: &Config) -> Vec<usize> {
        let mut order: Vec<usize> = (0..config.drives.len()).collect();
        order.sort_by_key(|&i| !config.drives[i].is_root_device);
        order
    }

    /// Rewrites every path of `config` as the name of its file in a
    /// snapshot of it, relative to `base`.
    fn point_into(config: &mut Config, base: &Path) {
        config.boot_source.kernel_image_path = base.join("kernel");
        for (ordinal, index) in disk_order(config).into_iter().enumerate() {
            config.drives[index].path_on_host = base.join(format!("disk-{ordinal}.bin"));
        }
        for (i, path) in config.firmware.values_mut().enumerate() {
            *path = base.join(format!("firmware-{i}"));
        }
    }

    #[cfg(target_os = "macos")]
    fn rename_flagged(from: &Path, to: &Path, flags: libc::c_uint) -> std::io::Result<()> {
        use std::os::unix::ffi::OsStrExt;
        let from = std::ffi::CString::new(from.as_os_str().as_bytes())?;
        let to = std::ffi::CString::new(to.as_os_str().as_bytes())?;
        // SAFETY: two terminated paths.
        if unsafe { libc::renamex_np(from.as_ptr(), to.as_ptr(), flags) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    /// Puts the finished directory `staged` at `destination`. Nothing is
    /// ever at `destination` that is not a whole snapshot: a new name is
    /// taken only if it is free, and an existing snapshot is exchanged for
    /// the new one in one step and then removed.
    fn install(staged: &Path, destination: &Path) -> Result<(), String> {
        let existing = match fs::symlink_metadata(destination) {
            Ok(meta) => {
                // Only a snapshot is replaced, never some other directory.
                if !meta.is_dir() {
                    return Err(at(destination, "exists and is not a snapshot"));
                }
                manifest_text(destination)
                    .and_then(|(path, text)| declared_version(&path, &text))
                    .map_err(|e| format!("{e}; not replacing what is not a snapshot"))?;
                true
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(e) => return Err(at(destination, e)),
        };
        #[cfg(target_os = "macos")]
        {
            let flags = if existing {
                libc::RENAME_SWAP
            } else {
                libc::RENAME_EXCL
            };
            rename_flagged(staged, destination, flags).map_err(|e| at(destination, e))?;
        }
        #[cfg(not(target_os = "macos"))]
        {
            // No exchange here: the old snapshot steps aside first, so for
            // an instant the name is free rather than half written.
            if existing {
                let aside = staged.with_extension("old");
                fs::rename(destination, &aside).map_err(|e| at(destination, e))?;
                if let Err(e) = fs::rename(staged, destination) {
                    let _ = fs::rename(&aside, destination);
                    return Err(at(destination, e));
                }
                fs::rename(&aside, staged).map_err(|e| at(staged, e))?;
            } else {
                fs::rename(staged, destination).map_err(|e| at(destination, e))?;
            }
        }
        if existing {
            // After the exchange the staging name holds the old snapshot.
            let _ = fs::remove_dir_all(staged);
        }
        Ok(())
    }

    /// Moves one file the child wrote into the snapshot. The child is
    /// confined but not trusted: only a private regular file of the size it
    /// reported is taken, and never by following a link.
    fn adopt(from: &Path, to: &Path, expected: &Component) -> Result<(), String> {
        let meta = fs::symlink_metadata(from).map_err(|e| at(from, e))?;
        let links = sys::links(from).map_err(|e| at(from, e))?;
        if !meta.is_file() || links != 1 || meta.len() != expected.size {
            return Err(at(from, "not the file the capture reported"));
        }
        match fs::rename(from, to) {
            Ok(()) => {}
            // Another file system: the bytes have to travel.
            Err(e) if sys::cross_device(&e) => {
                let copy = copy_file(from, to)?;
                if copy != *expected {
                    return Err(at(from, "changed while it was copied"));
                }
            }
            Err(e) => return Err(at(from, e)),
        }
        sys::make_private(to).map_err(|e| at(to, e))
    }

    /// Copies the files of `config` that a snapshot carries into `work`,
    /// under their snapshot names. A VM restored from a snapshot is
    /// configured with the snapshot's own kernel and firmware files; with
    /// these copies it can be captured again after that snapshot is gone.
    pub fn keep_static(config: &Config, work: &Path) -> Result<(), String> {
        for (name, source) in static_files(config) {
            copy_file(&source, &work.join(name))?;
        }
        Ok(())
    }

    /// Completes the capture the child left in `captured` and installs it
    /// as the snapshot `destination`. `config` is the VM's configuration as
    /// the supervisor holds it; `components` is what the child reported;
    /// `work` may hold the copies [`keep_static`] made.
    pub fn publish(
        captured: &Path,
        destination: &Path,
        config: &Config,
        components: Components,
        work: &Path,
    ) -> Result<(), String> {
        let expected = dynamic_names(config);
        if components.len() != expected.len()
            || expected.iter().any(|n| !components.contains_key(n))
        {
            return Err("the capture does not hold the files of this VM".into());
        }
        let parent = destination
            .parent()
            .ok_or("a snapshot needs a parent directory")?;
        let parent = fs::canonicalize(parent).map_err(|e| at(parent, e))?;
        let name = destination.file_name().ok_or("a snapshot needs a name")?;
        let destination = parent.join(name);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos());
        let staged = parent.join(format!(
            ".spark-snapshot-{}-{nanos:08x}",
            std::process::id()
        ));
        private_dir(&staged)?;
        let result = (|| {
            let mut components = components;
            for name in &expected {
                adopt(&captured.join(name), &staged.join(name), &components[name])?;
            }
            for (name, source) in static_files(config) {
                let kept = work.join(&name);
                let source = if kept.exists() { kept } else { source };
                let copy = copy_file(&source, &staged.join(&name))?;
                components.insert(name, copy);
            }
            let mut config = config.clone();
            point_into(&mut config, Path::new(""));
            for drive in &mut config.drives {
                drive.copy_on_start = false;
            }
            let manifest = Manifest {
                format_version: FORMAT_VERSION,
                compatibility: compatibility()?,
                config,
                components,
            };
            let text = serde_json::to_vec(&manifest).map_err(|e| e.to_string())?;
            write_file(&staged.join("manifest.json"), &text)?;
            sync_dir(&staged)?;
            install(&staged, &destination)?;
            sync_dir(&parent)
        })();
        if result.is_err() {
            let _ = fs::remove_dir_all(&staged);
        }
        let _ = fs::remove_dir_all(captured);
        result
    }

    // ---- restore ---------------------------------------------------------

    fn manifest_text(source: &Path) -> Result<(PathBuf, Vec<u8>), String> {
        let path = source.join("manifest.json");
        let mut text = Vec::new();
        open_regular(&path)?
            .take(MAX_MANIFEST_BYTES + 1)
            .read_to_end(&mut text)
            .map_err(|e| at(&path, e))?;
        if text.len() as u64 > MAX_MANIFEST_BYTES {
            return Err(at(&path, "larger than a manifest"));
        }
        Ok((path, text))
    }

    /// The format version and device model a manifest declares. Read on
    /// their own: a snapshot of another version or model has another shape,
    /// and should be refused for what it is, not for where it differs.
    fn declared_version(path: &Path, text: &[u8]) -> Result<u32, String> {
        #[derive(Deserialize)]
        struct Model {
            device_model: u32,
        }
        #[derive(Deserialize)]
        struct Version {
            format_version: u32,
            compatibility: Model,
        }
        let version: Version = serde_json::from_slice(text).map_err(|e| at(path, e))?;
        if version.format_version != FORMAT_VERSION {
            return Err(format!(
                "snapshot format {} is not supported (this build reads {FORMAT_VERSION})",
                version.format_version
            ));
        }
        Ok(version.compatibility.device_model)
    }

    /// Reads and checks the manifest of the snapshot in `source`: its
    /// version and device model, and that it lists exactly the files of its
    /// configuration.
    fn read_manifest(source: &Path) -> Result<Manifest, String> {
        let (path, text) = manifest_text(source)?;
        let model = declared_version(&path, &text)?;
        if model != DEVICE_MODEL {
            return Err(format!(
                "the snapshot was taken by another generation of Spark (device model {model}, this build has {DEVICE_MODEL}); it cannot be restored"
            ));
        }
        let manifest: Manifest = serde_json::from_slice(&text).map_err(|e| at(&path, e))?;
        manifest.config.validate_shape()?;
        let mut names = dynamic_names(&manifest.config);
        names.extend(static_files(&manifest.config).into_iter().map(|(n, _)| n));
        if manifest.components.len() != names.len()
            || names.iter().any(|n| !manifest.components.contains_key(n))
        {
            return Err("the snapshot does not list the files of its configuration".into());
        }
        let ram = u64::from(manifest.config.machine_config.mem_size_mib) << 20;
        if manifest.components["ram.bin"].size != ram
            || manifest.components["state.bin"].size > MAX_STATE_BYTES
        {
            return Err("the snapshot's memory or state has the wrong size".into());
        }
        Ok(manifest)
    }

    fn section<T: serde::de::DeserializeOwned + Default>(
        current: &Value,
        name: &str,
    ) -> Result<T, String> {
        match current.get(name) {
            None | Some(Value::Null) => Ok(T::default()),
            Some(value) => {
                serde_json::from_value(value.clone()).map_err(|e| format!("{name}: {e}"))
            }
        }
    }

    /// The configuration to restore the snapshot in `source` with.
    ///
    /// The machine is the snapshot's. What binds a VM to its host is the
    /// restoring supervisor's (`current`, its configuration as the API left
    /// it): security policy, limits, run options, and where the network
    /// interface is attached. The interface itself must be the saved one,
    /// because the guest keeps using it. Drives are marked `copy_on_start`:
    /// a restored VM writes to its own copy and the snapshot stays intact.
    pub fn restored_config(source: &Path, current: &Value) -> Result<Config, String> {
        if !AVAILABLE {
            return Err(UNAVAILABLE.into());
        }
        let source = fs::canonicalize(source).map_err(|e| at(source, e))?;
        let manifest = read_manifest(&source)?;
        let here = compatibility()?;
        let saved = &manifest.compatibility;
        if *saved != here {
            let what = if saved.host != here.host {
                "host"
            } else if saved.os_build != here.os_build {
                "system build"
            } else {
                "Spark build"
            };
            return Err(format!(
                "the snapshot was taken with a different {what}; it can only be restored where it was taken"
            ));
        }
        let mut config = manifest.config;
        let networks: Vec<Network> = section(current, "network-interfaces")?;
        if let Some(saved) = config.network_interfaces.first_mut() {
            match networks.as_slice() {
                // Nothing declared: a user-mode network needs nothing from
                // the host, but its forwards were the old supervisor's.
                [] if saved.socket_path.is_none() => saved.forwards.clear(),
                [now]
                    if now.backend == saved.backend
                        && now.iface_id == saved.iface_id
                        && now.guest_mac.eq_ignore_ascii_case(&saved.guest_mac) =>
                {
                    saved.socket_path = now.socket_path.clone();
                    saved.forwards = now.forwards.clone();
                }
                _ => {
                    return Err(format!(
                        "the snapshot's network interface must be declared as it was: {} with MAC {} on the {} backend",
                        saved.iface_id, saved.guest_mac, saved.backend
                    ));
                }
            }
        } else if !networks.is_empty() {
            return Err("the snapshot has no network interface to attach".into());
        }
        config.security = Some(section::<Security>(current, "security")?);
        config.limits = section::<Limits>(current, "limits")?;
        config.hvf = section::<Options>(current, "hvf")?;
        point_into(&mut config, &source);
        for drive in &mut config.drives {
            drive.copy_on_start = true;
        }
        config.validate_shape()?;
        Ok(config)
    }

    /// Points the drives `overrides` names at the files given, in the
    /// configuration [`restored_config`] made: they are opened in place,
    /// with no copy, and read-only where the configuration says so. Returns
    /// their places in the snapshot, which the VMM checks the files against
    /// ([`open`]) before the machine runs.
    pub fn override_drives(
        config: &mut Config,
        overrides: &[DriveOverride],
    ) -> Result<Vec<usize>, String> {
        let order = disk_order(config);
        let mut checked = Vec::new();
        for (i, wanted) in overrides.iter().enumerate() {
            if overrides[..i].iter().any(|o| o.drive_id == wanted.drive_id) {
                return Err(format!(
                    "drive_overrides names drive \"{}\" twice",
                    wanted.drive_id
                ));
            }
            if !wanted.path_on_host.is_absolute() {
                return Err(format!(
                    "drive_overrides: the path for drive \"{}\" must be absolute",
                    wanted.drive_id
                ));
            }
            let Some(index) = config
                .drives
                .iter()
                .position(|d| d.drive_id == wanted.drive_id)
            else {
                return Err(format!(
                    "drive_overrides: the snapshot has no drive \"{}\"",
                    wanted.drive_id
                ));
            };
            let drive = &mut config.drives[index];
            drive.path_on_host = wanted.path_on_host.clone();
            drive.copy_on_start = false;
            checked.extend(order.iter().position(|&o| o == index));
        }
        checked.sort_unstable();
        config.validate_shape()?;
        Ok(checked)
    }

    /// Checks every file of the snapshot in `source` against its manifest,
    /// and that the directory holds nothing else. Reads all of it: run it
    /// where taking seconds is acceptable.
    pub fn verify(source: &Path, cancel: &AtomicBool) -> Result<(), String> {
        let manifest = read_manifest(source)?;
        let mut found = 0;
        for entry in fs::read_dir(source).map_err(|e| at(source, e))? {
            let name = entry.map_err(|e| at(source, e))?.file_name();
            let known = name
                .to_str()
                .is_some_and(|n| n == "manifest.json" || manifest.components.contains_key(n));
            if !known {
                return Err(format!(
                    "the snapshot holds a file it does not list: {}",
                    name.to_string_lossy()
                ));
            }
            found += 1;
        }
        if found != manifest.components.len() + 1 {
            return Err("the snapshot is missing files it lists".into());
        }
        for (name, expected) in &manifest.components {
            let path = source.join(name);
            let observed = hash_file(&open_regular(&path)?, &path, Some(cancel))?;
            if observed != *expected {
                return Err(format!("snapshot integrity mismatch: {name}"));
            }
        }
        Ok(())
    }

    /// Opens the snapshot in `source` for the machine that will run it:
    /// its memory file and its decoded state. The state is checked against
    /// the manifest here, in the process that uses it; the memory was
    /// checked by [`verify`] and is only mapped. The drives in `checked`
    /// (their places in the snapshot) are restored onto files of the
    /// host's: the machine checks each against the snapshot's
    /// ([`DriveCheck`]) once it has it open.
    pub fn open(source: &Path, checked: &[usize]) -> Result<Restore, String> {
        if !AVAILABLE {
            return Err(UNAVAILABLE.into());
        }
        let manifest = read_manifest(source)?;
        let path = source.join("state.bin");
        let expected = &manifest.components["state.bin"];
        let mut data = Vec::new();
        open_regular(&path)?
            .take(MAX_STATE_BYTES + 1)
            .read_to_end(&mut data)
            .map_err(|e| at(&path, e))?;
        if data.len() as u64 != expected.size || hex(&Sha256::digest(&data)) != expected.sha256 {
            return Err("snapshot integrity mismatch: state.bin".into());
        }
        let state = decode_state(&data).map_err(|e| at(&path, e))?;
        let path = source.join("ram.bin");
        let ram = open_regular(&path)?;
        if ram.metadata().map_err(|e| at(&path, e))?.len() != manifest.components["ram.bin"].size {
            return Err("snapshot integrity mismatch: ram.bin".into());
        }
        let order = disk_order(&manifest.config);
        let drives = checked
            .iter()
            .map(|&place| {
                let index = *order
                    .get(place)
                    .ok_or_else(|| format!("the snapshot has no drive {place}"))?;
                Ok(DriveCheck {
                    place,
                    drive_id: manifest.config.drives[index].drive_id.clone(),
                    expected: manifest.components[&format!("disk-{place}.bin")].clone(),
                })
            })
            .collect::<Result<_, String>>()?;
        Ok(Restore { ram, state, drives })
    }

    /// A drive restored onto a file of the host's, which must hold what
    /// the snapshot holds for it.
    #[derive(Debug)]
    pub struct DriveCheck {
        /// Its place in the snapshot, which is its place in the VM.
        pub place: usize,
        drive_id: String,
        expected: Component,
    }

    impl DriveCheck {
        /// Checks the drive's file through `file`, the handle the machine
        /// keeps for it (never the path again, which could lead elsewhere
        /// by now).
        pub fn check(&self, file: &File, path: &Path) -> Result<(), String> {
            let changed = || format!("drive \"{}\" changed since the snapshot", self.drive_id);
            let meta = file.metadata().map_err(|e| at(path, e))?;
            // A size that differs says so at once; a device has none here.
            if meta.is_file() && meta.len() != self.expected.size {
                return Err(changed());
            }
            if hash_file(file, path, None)? != self.expected {
                return Err(changed());
            }
            Ok(())
        }
    }

    // ---- what differs between hosts ------------------------------------

    #[cfg(unix)]
    mod sys {
        use std::fs::{self, File, OpenOptions};
        use std::io;
        use std::os::unix::fs::{
            DirBuilderExt, FileExt, MetadataExt, OpenOptionsExt, PermissionsExt,
        };
        use std::path::Path;

        /// Opens for reading without following a link (nor waiting on a
        /// FIFO).
        pub fn open_nofollow(path: &Path) -> io::Result<File> {
            OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(path)
        }

        pub fn create_private(path: &Path) -> io::Result<File> {
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(path)
        }

        pub fn private_dir(path: &Path) -> io::Result<()> {
            fs::DirBuilder::new().mode(0o700).create(path)
        }

        /// The directory the confined VMM writes a capture to.
        pub fn capture_dir(path: &Path) -> io::Result<()> {
            private_dir(path)
        }

        /// A file the confined VMM wrote by other means than
        /// [`create_private`] (a disk's copy).
        pub fn restrict_captured(path: &Path) -> io::Result<()> {
            make_private(path)
        }

        pub fn make_private(path: &Path) -> io::Result<()> {
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        }

        pub fn make_sparse(_: &File) {}

        pub fn read_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
            file.read_at(buf, offset)
        }

        pub fn write_all_at(file: &File, buf: &[u8], offset: u64) -> io::Result<()> {
            file.write_all_at(buf, offset)
        }

        /// How many names the file has, without following a link.
        pub fn links(path: &Path) -> io::Result<u64> {
            Ok(fs::symlink_metadata(path)?.nlink())
        }

        pub fn cross_device(e: &io::Error) -> bool {
            e.raw_os_error() == Some(libc::EXDEV)
        }

        pub fn sync_dir(path: &Path) -> io::Result<()> {
            File::open(path)?.sync_all()
        }

        /// Makes `file`, open for reading at `path`, durable.
        pub fn sync_file(file: &File, _path: &Path) -> io::Result<()> {
            file.sync_all()
        }
    }

    /// Windows. A snapshot directory is private by its access list: the
    /// supervisor creates it with one entry, full access for this user,
    /// inherited by everything in it; each file in it inherits that entry
    /// and nothing else (a file the confined VMM wrote is moved in, and
    /// loses what it had where it was written). A link is a reparse
    /// point, opened as itself and refused.
    #[cfg(windows)]
    mod sys {
        use std::fs::{File, OpenOptions};
        use std::io;
        use std::os::windows::ffi::OsStrExt;
        use std::os::windows::fs::{FileExt, MetadataExt, OpenOptionsExt};
        use std::os::windows::io::AsRawHandle;
        use std::path::Path;
        use windows_sys::Win32::Foundation::{
            CloseHandle, ERROR_NOT_SAME_DEVICE, HANDLE, LocalFree,
        };
        use windows_sys::Win32::Security::Authorization::{
            ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
            SDDL_REVISION_1, SE_FILE_OBJECT, SetNamedSecurityInfoW,
        };
        use windows_sys::Win32::Security::{
            ACL, ACL_REVISION, DACL_SECURITY_INFORMATION, GetTokenInformation, InitializeAcl,
            PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER, TokenUser,
            UNPROTECTED_DACL_SECURITY_INFORMATION,
        };
        use windows_sys::Win32::Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, CreateDirectoryW, FILE_ATTRIBUTE_REPARSE_POINT,
            FILE_FLAG_OPEN_REPARSE_POINT, GetFileInformationByHandle,
        };
        use windows_sys::Win32::System::IO::DeviceIoControl;
        use windows_sys::Win32::System::Ioctl::FSCTL_SET_SPARSE;
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

        fn wide(path: &Path) -> Vec<u16> {
            path.as_os_str().encode_wide().chain([0]).collect()
        }

        /// Below the work directory of a confined VMM, opened through the
        /// handle it holds (and so for writing too: it is the capture it
        /// is writing); elsewhere only to read.
        pub fn open_nofollow(path: &Path) -> io::Result<File> {
            let file = if crate::os::in_work(path) {
                crate::os::open_in_work(path, crate::os::Disposition::Existing)?
            } else {
                OpenOptions::new()
                    .read(true)
                    .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                    .open(path)?
            };
            if file.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "a link, not a regular file",
                ));
            }
            Ok(file)
        }

        pub fn create_private(path: &Path) -> io::Result<File> {
            // A new name only, so never through a link; the access list is
            // the directory's.
            crate::os::open_in_work(path, crate::os::Disposition::New)
        }

        /// The SID of the user this process runs as, as text.
        fn user_sid() -> io::Result<String> {
            let mut token: HANDLE = std::ptr::null_mut();
            // SAFETY: a valid out-pointer; the pseudo-handle is valid.
            if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
                return Err(io::Error::last_os_error());
            }
            // A TOKEN_USER and its SID fit; u64 storage aligns it.
            let mut user = [0u64; 32];
            let mut used = 0u32;
            // SAFETY: `user` is writable for the size given; the string is
            // allocated by the system and freed here.
            unsafe {
                let got = GetTokenInformation(
                    token,
                    TokenUser,
                    user.as_mut_ptr().cast(),
                    size_of_val(&user) as u32,
                    &mut used,
                );
                CloseHandle(token);
                if got == 0 {
                    return Err(io::Error::last_os_error());
                }
                let sid = (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid;
                let mut text: *mut u16 = std::ptr::null_mut();
                if ConvertSidToStringSidW(sid, &mut text) == 0 {
                    return Err(io::Error::last_os_error());
                }
                let mut len = 0;
                while *text.add(len) != 0 {
                    len += 1;
                }
                let sid = String::from_utf16_lossy(std::slice::from_raw_parts(text, len));
                LocalFree(text.cast());
                Ok(sid)
            }
        }

        /// Created with its access list in place: there is no moment at
        /// which another user could open it.
        pub fn private_dir(path: &Path) -> io::Result<()> {
            // Protected (nothing inherited from above); one entry, full
            // access for this user, inherited by files and directories.
            let sddl: Vec<u16> = format!("D:P(A;OICI;FA;;;{})", user_sid()?)
                .encode_utf16()
                .chain([0])
                .collect();
            let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
            // SAFETY: a terminated string and a valid out-pointer; the
            // descriptor is freed below.
            unsafe {
                if ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl.as_ptr(),
                    SDDL_REVISION_1,
                    &mut descriptor,
                    std::ptr::null_mut(),
                ) == 0
                {
                    return Err(io::Error::last_os_error());
                }
                let attributes = SECURITY_ATTRIBUTES {
                    nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
                    lpSecurityDescriptor: descriptor,
                    bInheritHandle: 0,
                };
                let created = CreateDirectoryW(wide(path).as_ptr(), &attributes);
                let error = io::Error::last_os_error();
                LocalFree(descriptor);
                if created == 0 {
                    return Err(error);
                }
            }
            Ok(())
        }

        /// The confined VMM's capture: inside its work directory, whose
        /// access list it inherits (its token could not open a directory
        /// that named only the user), created through the handle it holds.
        /// The supervisor removed what an earlier capture left.
        pub fn capture_dir(path: &Path) -> io::Result<()> {
            crate::os::open_in_work(path, crate::os::Disposition::Directory).map(drop)
        }

        pub fn restrict_captured(_: &Path) -> io::Result<()> {
            Ok(())
        }

        /// Drops whatever access list the file brought and gives it its
        /// directory's: an empty list that is not protected leaves only
        /// the inherited entries.
        pub fn make_private(path: &Path) -> io::Result<()> {
            let mut empty = [0u64; 2];
            // SAFETY: `empty` is aligned and large enough for an ACL
            // header, which is all an empty list is; the path is
            // terminated.
            unsafe {
                let acl = empty.as_mut_ptr().cast::<ACL>();
                if InitializeAcl(acl, size_of::<ACL>() as u32, ACL_REVISION) == 0 {
                    return Err(io::Error::last_os_error());
                }
                let code = SetNamedSecurityInfoW(
                    wide(path).as_ptr(),
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    acl,
                    std::ptr::null(),
                );
                if code != 0 {
                    return Err(io::Error::from_raw_os_error(code as i32));
                }
            }
            Ok(())
        }

        /// Zeros that are never written stay unallocated. Where the file
        /// system has no sparse files they are allocated; nothing else
        /// changes.
        pub fn make_sparse(file: &File) {
            let mut returned = 0u32;
            // SAFETY: a valid handle; this control code takes no buffers
            // when it sets the flag.
            unsafe {
                DeviceIoControl(
                    file.as_raw_handle() as HANDLE,
                    FSCTL_SET_SPARSE,
                    std::ptr::null(),
                    0,
                    std::ptr::null_mut(),
                    0,
                    &mut returned,
                    std::ptr::null_mut(),
                )
            };
        }

        pub fn read_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
            match file.seek_read(buf, offset) {
                // Reading at the end of the file.
                Err(e) if e.raw_os_error() == Some(38) => Ok(0),
                other => other,
            }
        }

        pub fn write_all_at(file: &File, mut buf: &[u8], mut offset: u64) -> io::Result<()> {
            while !buf.is_empty() {
                let n = file.seek_write(buf, offset)?;
                if n == 0 {
                    return Err(io::ErrorKind::WriteZero.into());
                }
                buf = &buf[n..];
                offset += n as u64;
            }
            Ok(())
        }

        pub fn links(path: &Path) -> io::Result<u64> {
            let file = open_nofollow(path)?;
            // SAFETY: every bit pattern of this plain-integer struct is valid.
            let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
            // SAFETY: `file` is an open handle for the whole call and `info`
            // is a valid, writable out-pointer of the right type.
            if unsafe { GetFileInformationByHandle(file.as_raw_handle() as HANDLE, &mut info) } == 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(u64::from(info.nNumberOfLinks))
        }

        pub fn cross_device(e: &io::Error) -> bool {
            e.raw_os_error() == Some(ERROR_NOT_SAME_DEVICE as i32)
        }

        /// NTFS journals its metadata: a rename is durable once the volume
        /// has it, and a directory cannot be flushed by a handle that may
        /// only read it.
        pub fn sync_dir(_: &Path) -> io::Result<()> {
            Ok(())
        }

        /// Makes the file at `path` durable. Flushing needs a handle that
        /// may write, which `file` (opened to read it) is not.
        pub fn sync_file(file: &File, path: &Path) -> io::Result<()> {
            if crate::os::in_work(path) {
                // Opened for writing already, and nothing else can be.
                return file.sync_all();
            }
            OpenOptions::new()
                .write(true)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .open(path)?
                .sync_all()
        }

        #[link(name = "advapi32")]
        unsafe extern "system" {
            fn RegGetValueW(
                key: isize,
                subkey: *const u16,
                value: *const u16,
                flags: u32,
                kind: *mut u32,
                data: *mut std::ffi::c_void,
                size: *mut u32,
            ) -> u32;
        }

        /// `HKEY_LOCAL_MACHINE`, sign-extended as the headers define it.
        const HKEY_LOCAL_MACHINE: isize = 0x8000_0002_u32 as i32 as isize;
        const RRF_RT_REG_SZ: u32 = 0x2;
        const RRF_RT_REG_DWORD: u32 = 0x10;

        fn registry(subkey: &str, value: &str, flags: u32) -> Result<Vec<u8>, String> {
            let name = |s: &str| s.encode_utf16().chain([0]).collect::<Vec<u16>>();
            let (subkey_w, value_w) = (name(subkey), name(value));
            let mut data = vec![0u8; 512];
            let mut size = data.len() as u32;
            // SAFETY: terminated names; `data` is writable for `size`.
            let code = unsafe {
                RegGetValueW(
                    HKEY_LOCAL_MACHINE,
                    subkey_w.as_ptr(),
                    value_w.as_ptr(),
                    flags,
                    std::ptr::null_mut(),
                    data.as_mut_ptr().cast(),
                    &mut size,
                )
            };
            if code != 0 {
                return Err(format!(
                    "HKLM\\{subkey}\\{value}: {}",
                    io::Error::from_raw_os_error(code as i32)
                ));
            }
            data.truncate(size as usize);
            Ok(data)
        }

        fn registry_text(subkey: &str, value: &str) -> Result<String, String> {
            let data = registry(subkey, value, RRF_RT_REG_SZ)?;
            let units: Vec<u16> = data
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes(*c))
                .take_while(|&u| u != 0)
                .collect();
            Ok(String::from_utf16_lossy(&units))
        }

        /// The machine's installation identity and the system build down
        /// to its update revision: a snapshot's hypervisor state is only
        /// restored where it was taken.
        pub fn host_identity() -> Result<(String, String), String> {
            const VERSION: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
            let machine = registry_text(r"SOFTWARE\Microsoft\Cryptography", "MachineGuid")?;
            let build = registry_text(VERSION, "CurrentBuild")?;
            let revision = registry(VERSION, "UBR", RRF_RT_REG_DWORD)
                .ok()
                .and_then(|d| {
                    d.get(..4)
                        .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
                })
                .unwrap_or(0);
            Ok((machine, format!("{build}.{revision}")))
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::fs::OpenOptions;

        /// An absolute socket path on this host.
        fn sock(name: &str) -> String {
            if cfg!(windows) {
                format!(r"C:\spark-test\{name}.sock")
            } else {
                format!("/private/tmp/{name}.sock")
            }
        }

        /// Makes a link to a file. Windows lets only some users make them:
        /// false where this one cannot, and the check is skipped.
        fn symlink(original: &Path, link: &Path) -> bool {
            #[cfg(unix)]
            return std::os::unix::fs::symlink(original, link)
                .map(|()| true)
                .unwrap();
            #[cfg(windows)]
            return std::os::windows::fs::symlink_file(original, link).is_ok();
        }

        fn state() -> MachineState {
            MachineState {
                devices: vec![("uart".into(), vec![1, 2, 3]), ("pci".into(), vec![0; 300])],
                cpus: vec![
                    SavedCpu {
                        start: Some((0x4008_0000, 0x4000_0000)),
                        state: vec![7; 64],
                    },
                    SavedCpu {
                        start: None,
                        state: vec![],
                    },
                ],
                vm: vec![9; 17],
            }
        }

        #[test]
        fn machine_state_round_trips() {
            let saved = state();
            let back = decode_state(&encode_state(&saved)).unwrap();
            assert_eq!(back.devices, saved.devices);
            assert_eq!(back.vm, saved.vm);
            assert_eq!(back.cpus.len(), 2);
            assert_eq!(back.cpus[0].start, saved.cpus[0].start);
            assert_eq!(back.cpus[0].state, saved.cpus[0].state);
            assert_eq!(back.cpus[1].start, None);
        }

        #[test]
        fn damaged_machine_state_is_refused() {
            let good = encode_state(&state());
            // Every truncation, and trailing bytes.
            for len in 0..good.len() {
                assert!(decode_state(&good[..len]).is_err(), "truncated to {len}");
            }
            let mut long = good.clone();
            long.push(0);
            assert!(decode_state(&long).is_err());
            // Wrong magic, wrong version, absurd counts, a flag that is no flag.
            let mut bad = good.clone();
            bad[0] ^= 1;
            assert!(decode_state(&bad).is_err());
            let mut bad = good.clone();
            bad[8] = 2;
            assert!(decode_state(&bad).is_err());
            let mut bad = good.clone();
            bad[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
            assert!(decode_state(&bad).is_err());
            // No single flipped bit may be accepted as a different machine
            // of the same shape without the hash noticing: here only that
            // decoding never panics.
            for i in 0..good.len() {
                let mut bad = good.clone();
                bad[i] ^= 0x80;
                let _ = decode_state(&bad);
            }
        }

        #[test]
        fn paths_point_into_the_snapshot_root_first() {
            let mut config: Config = serde_json::from_value(serde_json::json!({
                "boot-source": {"kernel_image_path": "/k"},
                "drives": [
                    {"drive_id": "data", "path_on_host": "/d"},
                    {"drive_id": "rootfs", "path_on_host": "/r", "is_root_device": true}
                ],
                "firmware": {"opt/a": "/fa", "opt/b": "/fb"},
                "security": {"version": 1}
            }))
            .unwrap();
            assert_eq!(
                dynamic_names(&config),
                ["state.bin", "ram.bin", "disk-0.bin", "disk-1.bin"]
            );
            assert_eq!(
                static_files(&config),
                [
                    ("kernel".to_string(), PathBuf::from("/k")),
                    ("firmware-0".to_string(), PathBuf::from("/fa")),
                    ("firmware-1".to_string(), PathBuf::from("/fb")),
                ]
            );
            point_into(&mut config, Path::new("/snap"));
            assert_eq!(
                config.boot_source.kernel_image_path,
                Path::new("/snap/kernel")
            );
            assert_eq!(config.drives[0].path_on_host, Path::new("/snap/disk-1.bin"));
            assert_eq!(config.drives[1].path_on_host, Path::new("/snap/disk-0.bin"));
            assert_eq!(config.firmware["opt/b"], Path::new("/snap/firmware-1"));
        }

        /// A VM's configuration with its files in `dir`, and the capture a
        /// child would leave for it in `dir/capture`.
        fn captured(dir: &Path, ram_fill: u8) -> (Config, Components) {
            fs::write(dir.join("k"), b"kernel").unwrap();
            fs::write(dir.join("fw"), b"A=1").unwrap();
            let config: Config = serde_json::from_value(serde_json::json!({
                "boot-source": {"kernel_image_path": dir.join("k")},
                "machine-config": {"vcpu_count": 1, "mem_size_mib": 64},
                "drives": [{"drive_id": "rootfs", "path_on_host": dir.join("d"), "is_root_device": true}],
                "firmware": {"opt/uni/env": dir.join("fw")},
                "network-interfaces": [{"iface_id": "eth0", "guest_mac": "02:00:00:00:00:01",
                    "backend": "unix-stream", "socket_path": sock("old")}],
                "security": {"version": 1, "unix_stream": sock("old")}
            }))
            .unwrap();
            let capture = dir.join("capture");
            let _ = fs::remove_dir_all(&capture);
            private_dir(&capture).unwrap();
            let mut components = Components::new();
            for (name, data) in [
                ("state.bin", encode_state(&state())),
                ("ram.bin", vec![ram_fill; 64 << 20]),
                ("disk-0.bin", vec![3u8; 4096]),
            ] {
                components.insert(name.into(), write_file(&capture.join(name), &data).unwrap());
            }
            (config, components)
        }

        #[test]
        fn a_published_snapshot_verifies_restores_and_is_replaced_whole() {
            if !AVAILABLE {
                return;
            }
            let work = crate::staging::Workspace::new().unwrap();
            let dir = fs::canonicalize(work.path()).unwrap();
            let target = dir.join("snap");
            let cancel = AtomicBool::new(false);
            let (config, components) = captured(&dir, 1);
            publish(&dir.join("capture"), &target, &config, components, &dir).unwrap();
            assert!(!dir.join("capture").exists(), "the capture was consumed");
            verify(&target, &cancel).unwrap();
            let mut names: Vec<_> = fs::read_dir(&target)
                .unwrap()
                .map(|e| e.unwrap().file_name().into_string().unwrap())
                .collect();
            names.sort();
            assert_eq!(
                names,
                [
                    "disk-0.bin",
                    "firmware-0",
                    "kernel",
                    "manifest.json",
                    "ram.bin",
                    "state.bin"
                ]
            );
            for name in &names {
                assert_eq!(sys::links(&target.join(name)).unwrap(), 1, "{name}");
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    let meta = fs::metadata(target.join(name)).unwrap();
                    assert_eq!(meta.mode() & 0o777, 0o600, "{name}");
                }
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                assert_eq!(fs::metadata(&target).unwrap().mode() & 0o777, 0o700);
            }
            // The manifest is the one a daemon reads: relative names only.
            let manifest: Value =
                serde_json::from_slice(&fs::read(target.join("manifest.json")).unwrap()).unwrap();
            assert_eq!(manifest["format_version"], 1);
            assert_eq!(
                manifest["config"]["drives"][0]["path_on_host"],
                "disk-0.bin"
            );
            assert_eq!(
                manifest["config"]["boot-source"]["kernel_image_path"],
                "kernel"
            );
            assert_eq!(manifest["components"]["ram.bin"]["size"], 64 << 20);

            // The machine is the snapshot's; the host bindings are the
            // restoring supervisor's.
            let current = serde_json::json!({
                "network-interfaces": [{"iface_id": "eth0", "guest_mac": "02:00:00:00:00:01",
                    "backend": "unix-stream", "socket_path": sock("new")}],
                "security": {"version": 1, "unix_stream": sock("new")},
                "limits": {"version": 1, "open_files": 512}
            });
            let restored = restored_config(&target, &current).unwrap();
            assert_eq!(restored.machine_config.mem_size_mib, 64);
            assert_eq!(restored.drives[0].path_on_host, target.join("disk-0.bin"));
            assert!(restored.drives[0].copy_on_start);
            assert_eq!(
                restored.network_interfaces[0].socket_path.as_deref(),
                Some(Path::new(&sock("new")))
            );
            assert_eq!(restored.limits.open_files, 512);
            // Another interface than the saved one is refused.
            let mut other = current.clone();
            other["network-interfaces"][0]["guest_mac"] = "02:00:00:00:00:09".into();
            assert!(restored_config(&target, &other).is_err());
            let opened = open(&target, &[]).unwrap();
            assert_eq!(opened.state.cpus.len(), 2);
            // Windows renames no directory with a file open in it: a
            // snapshot is replaced once nothing reads it any more.
            drop(opened);

            // A second snapshot under the same name replaces the first in
            // one step, and leaves nothing else behind.
            let (config, components) = captured(&dir, 2);
            let new_ram = components["ram.bin"].sha256.clone();
            publish(&dir.join("capture"), &target, &config, components, &dir).unwrap();
            verify(&target, &cancel).unwrap();
            let manifest: Value =
                serde_json::from_slice(&fs::read(target.join("manifest.json")).unwrap()).unwrap();
            assert_eq!(
                manifest["components"]["ram.bin"]["sha256"],
                new_ram.as_str()
            );
            let leftovers = fs::read_dir(&dir)
                .unwrap()
                .filter(|e| {
                    let name = e.as_ref().unwrap().file_name();
                    name.to_string_lossy().starts_with(".spark-snapshot-")
                })
                .count();
            assert_eq!(leftovers, 0);
            // A directory that is not a snapshot is never replaced.
            let precious = dir.join("precious");
            fs::create_dir(&precious).unwrap();
            fs::write(precious.join("file"), b"x").unwrap();
            let (config, components) = captured(&dir, 3);
            assert!(publish(&dir.join("capture"), &precious, &config, components, &dir).is_err());
            assert_eq!(fs::read(precious.join("file")).unwrap(), b"x");
        }

        #[test]
        fn a_damaged_snapshot_is_refused() {
            if !AVAILABLE {
                return;
            }
            let work = crate::staging::Workspace::new().unwrap();
            let dir = fs::canonicalize(work.path()).unwrap();
            let target = dir.join("snap");
            let cancel = AtomicBool::new(false);
            let (config, components) = captured(&dir, 1);
            publish(&dir.join("capture"), &target, &config, components, &dir).unwrap();
            let current = serde_json::json!({
                "network-interfaces": [{"iface_id": "eth0", "guest_mac": "02:00:00:00:00:01",
                    "backend": "unix-stream", "socket_path": sock("new")}],
                "security": {"version": 1, "unix_stream": sock("new")}
            });
            let manifest_path = target.join("manifest.json");
            let manifest = fs::read(&manifest_path).unwrap();
            let rewrite = |change: &dyn Fn(&mut Value)| {
                let mut value: Value = serde_json::from_slice(&manifest).unwrap();
                change(&mut value);
                fs::write(&manifest_path, serde_json::to_vec(&value).unwrap()).unwrap();
            };

            // One flipped bit of memory, with the size intact.
            let ram = OpenOptions::new()
                .write(true)
                .open(target.join("ram.bin"))
                .unwrap();
            sys::write_all_at(&ram, &[0xfe], 12345).unwrap();
            assert_eq!(
                verify(&target, &cancel).unwrap_err(),
                "snapshot integrity mismatch: ram.bin"
            );
            sys::write_all_at(&ram, &[1], 12345).unwrap();
            verify(&target, &cancel).unwrap();

            // A file nobody listed, and a listed file that is a link.
            fs::write(target.join("extra"), b"x").unwrap();
            assert!(
                verify(&target, &cancel)
                    .unwrap_err()
                    .contains("does not list")
            );
            fs::remove_file(target.join("extra")).unwrap();
            fs::rename(target.join("kernel"), dir.join("moved")).unwrap();
            assert!(verify(&target, &cancel).is_err(), "a missing file");
            if symlink(&dir.join("moved"), &target.join("kernel")) {
                assert!(
                    verify(&target, &cancel).is_err(),
                    "a link in place of a file"
                );
                fs::remove_file(target.join("kernel")).unwrap();
            }
            fs::rename(dir.join("moved"), target.join("kernel")).unwrap();
            verify(&target, &cancel).unwrap();

            // State cut short: the process that would use it refuses it.
            let state_path = target.join("state.bin");
            let state = fs::read(&state_path).unwrap();
            fs::write(&state_path, &state[..state.len() - 1]).unwrap();
            assert_eq!(
                open(&target, &[]).err().unwrap(),
                "snapshot integrity mismatch: state.bin"
            );
            fs::write(&state_path, &state).unwrap();
            assert!(open(&target, &[]).is_ok());

            // Manifests of another format, model, host or build, and one
            // that lists other files than its configuration has.
            rewrite(&|m| m["format_version"] = 2.into());
            assert!(
                restored_config(&target, &current)
                    .unwrap_err()
                    .contains("format 2")
            );
            rewrite(&|m| m["compatibility"]["device_model"] = 1.into());
            assert!(
                restored_config(&target, &current)
                    .unwrap_err()
                    .contains("generation")
            );
            assert!(verify(&target, &cancel).is_err() && open(&target, &[]).is_err());
            rewrite(&|m| m["compatibility"]["host"] = "00".into());
            assert!(
                restored_config(&target, &current)
                    .unwrap_err()
                    .contains("different host")
            );
            rewrite(&|m| m["compatibility"]["vmm_build_sha256"] = "00".into());
            assert!(
                restored_config(&target, &current)
                    .unwrap_err()
                    .contains("Spark build")
            );
            rewrite(&|m| {
                m["components"].as_object_mut().unwrap().remove("kernel");
            });
            assert!(restored_config(&target, &current).is_err());
            rewrite(&|m| m["components"]["ram.bin"]["size"] = 4096.into());
            assert!(restored_config(&target, &current).is_err());
            rewrite(&|m| m["unknown"] = 1.into());
            assert!(restored_config(&target, &current).is_err());
            fs::write(&manifest_path, b"{").unwrap();
            assert!(restored_config(&target, &current).is_err());
            fs::write(&manifest_path, &manifest).unwrap();
            restored_config(&target, &current).unwrap();
        }

        fn overrides(list: &[(&str, &str)]) -> Vec<DriveOverride> {
            list.iter()
                .map(|(id, path)| DriveOverride {
                    drive_id: id.to_string(),
                    path_on_host: path.into(),
                })
                .collect()
        }

        #[test]
        fn drive_overrides_point_drives_at_the_files_given() {
            let restored = || -> Config {
                let mut config: Config = serde_json::from_value(serde_json::json!({
                    "boot-source": {"kernel_image_path": "/k"},
                    "drives": [
                        {"drive_id": "data", "path_on_host": "/d", "is_read_only": true},
                        {"drive_id": "rootfs", "path_on_host": "/r", "is_root_device": true},
                        {"drive_id": "logs", "path_on_host": "/l"}
                    ],
                    "security": {"version": 1}
                }))
                .unwrap();
                point_into(&mut config, Path::new("/snap"));
                for drive in &mut config.drives {
                    drive.copy_on_start = true;
                }
                config
            };
            let (data, root) = if cfg!(windows) {
                (r"C:\vol\data.img", r"C:\vol\root.img")
            } else {
                ("/vol/data.img", "/vol/root.img")
            };

            // The volume and the root, named in any order: each runs on its
            // file, without a copy, and is checked at its place (data is
            // disk-1.bin, the root disk-0.bin). The other stays a copy.
            let mut config = restored();
            let checked =
                override_drives(&mut config, &overrides(&[("data", data), ("rootfs", root)]))
                    .unwrap();
            assert_eq!(checked, [0, 1]);
            assert_eq!(config.drives[0].path_on_host, Path::new(data));
            assert!(!config.drives[0].copy_on_start && config.drives[0].is_read_only);
            assert_eq!(config.drives[1].path_on_host, Path::new(root));
            assert!(!config.drives[1].copy_on_start);
            assert_eq!(config.drives[2].path_on_host, Path::new("/snap/disk-2.bin"));
            assert!(config.drives[2].copy_on_start);
            // None: the restore is as before.
            let mut config = restored();
            assert!(override_drives(&mut config, &[]).unwrap().is_empty());
            assert!(config.drives.iter().all(|d| d.copy_on_start));

            // A drive the snapshot does not have, one named twice, and a
            // relative path are refused.
            let mut config = restored();
            assert_eq!(
                override_drives(&mut config, &overrides(&[("nope", data)])).unwrap_err(),
                "drive_overrides: the snapshot has no drive \"nope\""
            );
            assert!(
                override_drives(&mut config, &overrides(&[("data", data), ("data", root)]))
                    .unwrap_err()
                    .contains("twice")
            );
            assert!(
                override_drives(&mut config, &overrides(&[("data", "vol.img")]))
                    .unwrap_err()
                    .contains("absolute")
            );
        }

        #[test]
        fn a_drive_restored_in_place_must_hold_the_snapshot_s_bytes() {
            if !AVAILABLE {
                return;
            }
            let work = crate::staging::Workspace::new().unwrap();
            let dir = fs::canonicalize(work.path()).unwrap();
            let target = dir.join("snap");
            let (config, components) = captured(&dir, 1);
            publish(&dir.join("capture"), &target, &config, components, &dir).unwrap();
            let current = serde_json::json!({
                "network-interfaces": [{"iface_id": "eth0", "guest_mac": "02:00:00:00:00:01",
                    "backend": "unix-stream", "socket_path": sock("new")}],
                "security": {"version": 1, "unix_stream": sock("new")}
            });
            // The root drive, restored onto a file of the host's.
            let volume = dir.join("volume.img");
            fs::copy(target.join("disk-0.bin"), &volume).unwrap();
            let mut restored = restored_config(&target, &current).unwrap();
            let volume_text = volume.to_str().unwrap();
            let checked =
                override_drives(&mut restored, &overrides(&[("rootfs", volume_text)])).unwrap();
            assert_eq!(checked, [0]);
            assert_eq!(restored.drives[0].path_on_host, volume);
            assert!(!restored.drives[0].copy_on_start);

            let opened = open(&target, &checked).unwrap();
            assert_eq!(opened.drives.len(), 1);
            let check = &opened.drives[0];
            assert_eq!(check.place, 0);
            let changed = "drive \"rootfs\" changed since the snapshot";
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .open(&volume)
                .unwrap();
            check.check(&file, &volume).unwrap();
            // One byte changed, the size intact.
            sys::write_all_at(&file, &[4], 100).unwrap();
            assert_eq!(check.check(&file, &volume).unwrap_err(), changed);
            sys::write_all_at(&file, &[3], 100).unwrap();
            check.check(&file, &volume).unwrap();
            // Grown by a byte.
            sys::write_all_at(&file, &[3], 4096).unwrap();
            assert_eq!(check.check(&file, &volume).unwrap_err(), changed);
            drop(file);
            drop(opened);
            // A place the snapshot does not have.
            assert!(open(&target, &[1]).is_err());
        }

        #[test]
        fn hashes_and_sizes_are_those_of_the_bytes() {
            let work = crate::staging::Workspace::new().unwrap();
            let path = work.path().join("f");
            let written = write_file(&path, b"abc").unwrap();
            assert_eq!(written.size, 3);
            assert_eq!(
                written.sha256,
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
            );
            let copy = copy_file(&path, &work.path().join("g")).unwrap();
            assert_eq!(copy, written);
            // A link is not followed, wherever it leads.
            if symlink(&path, &work.path().join("link")) {
                assert!(open_regular(&work.path().join("link")).is_err());
                assert!(copy_file(&work.path().join("link"), &work.path().join("h")).is_err());
            }
        }
    }
}
