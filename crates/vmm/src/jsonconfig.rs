// SPDX-License-Identifier: Apache-2.0
//! The configuration file the Jerboa daemon writes.
//!
//! The schema is the one the first Spark defined (itself modelled on
//! Firecracker's), key for key, so a daemon needs no change to drive this
//! monitor. The single extension is the optional top-level `"profile"`,
//! which selects the machine profile of `contract/`; without it the VM gets
//! the `legacy` profile, because the kernels a daemon ships today are the C
//! kernel.
//!
//! Validation comes in two steps, as before: the shape (no file is touched,
//! so the API can check a section as it is set) and the files.

use crate::config::{self, Disk, Limits as DeviceLimits, NetBackend, NetSpec, Profile, VmSpec};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::net::Ipv4Addr;
use std::path::{Component, Path, PathBuf};

pub const MAX_VCPUS: u32 = 8;
pub const MIN_MEMORY_MIB: u32 = 64;
pub const MAX_MEMORY_MIB: u32 = 8192;
/// The root disk and the seven volume slots of the contract.
pub const MAX_DRIVES: usize = 8;
pub const MAX_USER_MTU: u32 = 9000;
const MAX_CONFIG_BYTES: u64 = 1 << 20;

/// The user-mode network is the classic 10.0.2.0/24: the daemon writes the
/// guest's address into `opt/uni/network` and into every forward.
const USER_GUEST_IP: &str = "10.0.2.15";
const USER_GATEWAY: &str = "10.0.2.2";
const USER_DNS: &str = "10.0.2.3";

type Result<T> = std::result::Result<T, String>;

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Config {
    pub boot_source: BootSource,
    #[serde(default)]
    pub machine_config: Machine,
    #[serde(default)]
    pub drives: Vec<Drive>,
    #[serde(default)]
    pub firmware: BTreeMap<String, PathBuf>,
    #[serde(default)]
    pub network_interfaces: Vec<Network>,
    /// Named after the first backend; the options apply on every host.
    #[serde(default)]
    pub hvf: Options,
    #[serde(default)]
    pub security: Option<Security>,
    #[serde(default)]
    pub limits: Limits,
    /// Extension: the machine profile. `legacy` when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<ProfileName>,
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ProfileName {
    V1,
    Legacy,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BootSource {
    pub kernel_image_path: PathBuf,
    #[serde(default)]
    pub boot_protocol: BootProtocol,
    pub initrd_path: Option<PathBuf>,
    pub boot_args: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum BootProtocol {
    #[default]
    Elf,
    LinuxImage,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Machine {
    #[serde(default = "one")]
    pub vcpu_count: u32,
    #[serde(default = "default_memory")]
    pub mem_size_mib: u32,
    #[serde(default)]
    pub smt: bool,
    #[serde(default)]
    pub power_button: bool,
    /// A virtio-balloon: the guest returns the memory it frees.
    #[serde(default)]
    pub memory_reclaim: bool,
}

fn one() -> u32 {
    1
}
fn default_memory() -> u32 {
    128
}

impl Default for Machine {
    fn default() -> Self {
        Self {
            vcpu_count: 1,
            mem_size_mib: 128,
            smt: false,
            power_button: false,
            memory_reclaim: false,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Drive {
    pub drive_id: String,
    pub path_on_host: PathBuf,
    #[serde(default)]
    pub is_root_device: bool,
    /// The VM runs on a private copy that is discarded when it ends.
    #[serde(default)]
    pub copy_on_start: bool,
    #[serde(default)]
    pub is_read_only: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Network {
    pub iface_id: String,
    pub guest_mac: String,
    /// `slirp` (the name the daemon knows the user-mode network by) or
    /// `unix-stream`.
    pub backend: String,
    #[serde(default)]
    pub socket_path: Option<PathBuf>,
    #[serde(default)]
    pub forwards: Vec<Forward>,
    /// The MTU of the user-mode link, 1500 when absent. A unix-stream link
    /// takes it from its switch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u32>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Forward {
    pub protocol: String,
    pub host_addr: Ipv4Addr,
    pub host_port: u16,
    pub guest_addr: Ipv4Addr,
    pub guest_port: u16,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Options {
    /// The VM is ended with status 124 after this long; 0 is no limit.
    #[serde(default)]
    pub max_runtime_ms: u32,
    /// Accepted for compatibility. This monitor has no per-exit trace.
    #[serde(default)]
    pub trace: bool,
}

#[derive(Debug, Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Mode {
    #[default]
    Hardened,
    Development,
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Tcp,
    Udp,
}

impl Protocol {
    fn name(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
pub struct Endpoint {
    pub protocol: Protocol,
    pub address: Ipv4Addr,
    pub port: u16,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Resolver {
    pub address: Ipv4Addr,
    pub port: u16,
}

/// Versioned, explicit permissions. Nothing is reachable unless listed.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Security {
    pub version: u32,
    #[serde(default)]
    pub mode: Mode,
    #[serde(default)]
    pub egress: Vec<Endpoint>,
    #[serde(default)]
    pub listeners: Vec<Endpoint>,
    pub dns: Option<Resolver>,
    /// TCP and UDP to every public IPv4 address, beside the exact `egress`
    /// rules. It names no resolver; `dns` does.
    #[serde(default)]
    pub public_egress: bool,
    #[serde(default)]
    pub unix_stream: Option<PathBuf>,
    /// Peer control socket of the external switch. Validated as before;
    /// this monitor does not open it (`peer_control` is false in
    /// `--capabilities`), so every frame goes through the switch.
    #[serde(default)]
    pub unix_control: Option<PathBuf>,
    /// The identity the VMM takes once its jail is built, when the
    /// supervisor runs as root (Linux): the jailer's `--uid` and `--gid`.
    /// Disks, kernel and shared folders must be accessible to it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_as: Option<Identity>,
}

/// A user and group of the host, by number. Never root.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    pub uid: u32,
    pub gid: u32,
}

impl Default for Security {
    fn default() -> Self {
        Self {
            version: 1,
            mode: Mode::Hardened,
            egress: Vec::new(),
            listeners: Vec::new(),
            dns: None,
            public_egress: false,
            unix_stream: None,
            unix_control: None,
            run_as: None,
        }
    }
}

fn endpoint(address: Ipv4Addr, port: u16) -> Result<()> {
    if port == 0 || address.octets()[0] == 0 || address.octets()[0] >= 224 {
        return Err(
            "security endpoints require a concrete unicast IPv4 address and nonzero port".into(),
        );
    }
    Ok(())
}

impl Security {
    pub fn validate(&self) -> Result<()> {
        if self.version != 1 {
            return Err("unsupported security version".into());
        }
        if let Some(identity) = self.run_as {
            if !cfg!(target_os = "linux") {
                return Err("security.run_as is for Linux hosts".into());
            }
            if identity.uid == 0 || identity.gid == 0 {
                return Err("security.run_as must not be root".into());
            }
            if self.mode != Mode::Hardened {
                return Err("security.run_as needs the hardened mode".into());
            }
        }
        for (list, listener) in [(&self.egress, false), (&self.listeners, true)] {
            if list.len() > 64 {
                return Err("at most 64 security endpoints per list".into());
            }
            let mut seen = BTreeSet::new();
            for rule in list {
                // 0.0.0.0 is an explicit bind capability, never a wildcard
                // destination.
                if !(listener && rule.address.is_unspecified() && rule.port != 0) {
                    endpoint(rule.address, rule.port)?;
                }
                if !seen.insert(rule) {
                    return Err("duplicate security endpoint".into());
                }
            }
        }
        if let Some(dns) = &self.dns {
            endpoint(dns.address, dns.port)?;
        }
        if self.mode == Mode::Development
            && (!self.egress.is_empty()
                || !self.listeners.is_empty()
                || self.dns.is_some()
                || self.public_egress)
        {
            return Err("development mode cannot imply enforcement of permission lists".into());
        }
        Ok(())
    }

    fn permits_listener(&self, protocol: &str, address: Ipv4Addr, port: u16) -> bool {
        self.mode == Mode::Development
            || self
                .listeners
                .iter()
                .any(|r| r.address == address && r.port == port && r.protocol.name() == protocol)
    }
}

/// Hard ceilings of the VMM process and budgets of its devices.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Limits {
    pub version: u32,
    pub open_files: u64,
    pub file_size_bytes: u64,
    pub cpu_seconds: u64,
    /// Absent charges the guest's own size: `max(2 * memory + 1024, 5120)` MiB.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rss_mib: Option<u64>,
    /// Ceiling on processor time, in hundredths of one processor (200 is
    /// two processors' worth); 0 is none. Needs a cgroup (Linux): the
    /// jailer's `cpu.max`.
    pub cpu_percent: u64,
    pub nice: i32,
    pub disk_bytes_per_second: u64,
    pub disk_operations_per_second: u64,
    pub network_bytes_per_second: u64,
    pub network_packets_per_second: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            version: 1,
            open_files: 1024,
            file_size_bytes: 16 << 30,
            cpu_seconds: 86400,
            rss_mib: None,
            cpu_percent: 0,
            nice: 5,
            disk_bytes_per_second: 8 << 30,
            disk_operations_per_second: 250_000,
            network_bytes_per_second: 0,
            network_packets_per_second: 0,
        }
    }
}

impl Limits {
    pub fn validate(&self) -> Result<()> {
        if self.cpu_percent != 0 && !cfg!(target_os = "linux") {
            return Err("limits.cpu_percent is for Linux hosts (it needs a cgroup)".into());
        }
        if !(1 << 20..=1 << 40).contains(&self.disk_bytes_per_second)
            || !(1..=1_000_000).contains(&self.disk_operations_per_second)
            || (self.network_bytes_per_second != 0
                && !(1 << 20..=1 << 40).contains(&self.network_bytes_per_second))
            || (self.network_packets_per_second != 0
                && !(1..=1_000_000).contains(&self.network_packets_per_second))
        {
            return Err("I/O limits require disk 1 MiB/s..1 TiB/s and 1..1000000 operations/s; network rates are 0 (unlimited), 1 MiB/s..1 TiB/s, or 1..1000000 packets/s".into());
        }
        if self.version != 1
            || !(64..=4096).contains(&self.open_files)
            || !(1 << 20..=1 << 40).contains(&self.file_size_bytes)
            || !(1..=31_536_000).contains(&self.cpu_seconds)
            || self.rss_mib.is_some_and(|rss| !(64..=32768).contains(&rss))
            || !(0..=19).contains(&self.nice)
            || !(self.cpu_percent == 0 || (1..=6400).contains(&self.cpu_percent))
        {
            return Err("invalid limits v1: open_files 64..4096, file_size_bytes 1 MiB..1 TiB, cpu_seconds 1..31536000, rss_mib 64..32768, nice 0..19".into());
        }
        Ok(())
    }

    /// The resident-memory ceiling of the VMM's process group, in bytes.
    #[cfg_attr(not(unix), allow(dead_code))]
    pub fn rss_bytes(&self, memory_mib: u32) -> u64 {
        let mib = self
            .rss_mib
            .unwrap_or_else(|| (2 * u64::from(memory_mib) + 1024).max(5120));
        mib << 20
    }
}

pub fn mac_bytes(value: &str) -> Result<[u8; 6]> {
    let bytes: Vec<u8> = value
        .split(':')
        .map(|s| match s.len() {
            2 => u8::from_str_radix(s, 16).map_err(|_| "invalid MAC".to_string()),
            _ => Err("invalid MAC".to_string()),
        })
        .collect::<Result<_>>()?;
    let mac: [u8; 6] = bytes.try_into().map_err(|_| "MAC needs six octets")?;
    if mac[0] & 1 != 0 || mac == [0; 6] {
        return Err("MAC must be nonzero and unicast".into());
    }
    Ok(mac)
}

/// An absolute socket path that fits `sun_path` and cannot escape its
/// directory.
fn socket_path_ok(path: &Path) -> bool {
    path.to_str().is_some_and(|value| {
        path.is_absolute()
            && value.len() < 104
            && !value.chars().any(char::is_control)
            && !path.components().any(|c| matches!(c, Component::ParentDir))
    })
}

fn file_error(path: &Path, e: std::io::Error) -> String {
    format!("{}: {e}", path.display())
}

impl Config {
    /// Reads and parses a configuration file. Nothing is validated yet.
    pub fn read(path: &Path) -> Result<Self> {
        let mut bytes = Vec::new();
        std::fs::File::open(path)
            .and_then(|f| f.take(MAX_CONFIG_BYTES + 1).read_to_end(&mut bytes))
            .map_err(|e| file_error(path, e))?;
        if bytes.len() as u64 > MAX_CONFIG_BYTES {
            return Err("configuration exceeds 1 MiB".into());
        }
        serde_json::from_slice(&bytes).map_err(|e| e.to_string())
    }

    pub fn profile(&self) -> Profile {
        match self.profile {
            Some(ProfileName::V1) => Profile::V1,
            Some(ProfileName::Legacy) | None => Profile::Legacy,
        }
    }

    /// Whether the guest can be asked to shut down: over the control channel
    /// in `v1`, with the power button in `legacy`.
    #[cfg_attr(not(unix), allow(dead_code))]
    pub fn can_shut_down(&self) -> bool {
        self.profile() == Profile::V1 || self.machine_config.power_button
    }

    pub fn validate(&self) -> Result<()> {
        self.validate_shape()?;
        self.validate_files()
    }

    pub fn validate_shape(&self) -> Result<()> {
        let security = self.security.as_ref().ok_or("SECURITY_MIGRATION_REQUIRED: add security version 1; use --migrate-config to inspect required permissions")?;
        security.validate()?;
        self.limits.validate()?;
        let m = &self.machine_config;
        if !(1..=MAX_VCPUS).contains(&m.vcpu_count)
            || !(MIN_MEMORY_MIB..=MAX_MEMORY_MIB).contains(&m.mem_size_mib)
            || m.smt
        {
            return Err(format!(
                "Spark supports 1..{MAX_VCPUS} vCPUs, {MIN_MEMORY_MIB}..{MAX_MEMORY_MIB} MiB and no SMT"
            ));
        }
        let boot = &self.boot_source;
        if boot.boot_protocol != BootProtocol::Elf {
            return Err("this build boots ELF kernels only (boot_protocol \"elf\")".into());
        }
        // The contract's `v1` machine passes both to the kernel; the first
        // Spark's machine has neither.
        if self.profile() != Profile::V1 && (boot.initrd_path.is_some() || boot.boot_args.is_some())
        {
            return Err("ELF boot does not define initrd or boot_args".into());
        }
        if self.drives.len() > MAX_DRIVES
            || self.drives.iter().filter(|d| d.is_root_device).count() > 1
        {
            return Err(format!(
                "at most {MAX_DRIVES} block devices and one optional root designation"
            ));
        }
        let mut ids = BTreeSet::new();
        for drive in &self.drives {
            if drive.drive_id.is_empty() || !ids.insert(&drive.drive_id) {
                return Err("drive IDs must be unique and nonempty".into());
            }
        }
        if self.firmware.len() > 64 {
            return Err("at most 64 firmware files".into());
        }
        for name in self.firmware.keys() {
            if name.is_empty() || name.len() > 55 || name.contains('\0') {
                return Err("invalid firmware name".into());
            }
        }
        if self.network_interfaces.len() > 1 {
            return Err("at most one network interface".into());
        }
        for net in &self.network_interfaces {
            self.validate_network(net, security)?;
        }
        Ok(())
    }

    fn validate_network(&self, net: &Network, security: &Security) -> Result<()> {
        if net.iface_id.is_empty()
            || !["slirp", "unix-stream"].contains(&net.backend.as_str())
            || net.forwards.len() > 64
        {
            return Err("invalid network interface or backend".into());
        }
        if let Some(mtu) = net.mtu
            && (net.backend != "slirp" || !(576..=MAX_USER_MTU).contains(&mtu))
        {
            return Err(format!(
                "mtu is for the slirp backend, 576..{MAX_USER_MTU}; a unix-stream link takes it from its switch"
            ));
        }
        if net.backend == "unix-stream" {
            let path = net
                .socket_path
                .as_ref()
                .ok_or("unix-stream requires socket_path")?;
            if !socket_path_ok(path) {
                return Err("invalid Unix stream socket path".into());
            }
            if security.unix_stream.as_ref() != Some(path)
                || !net.forwards.is_empty()
                || !security.egress.is_empty()
                || !security.listeners.is_empty()
                || security.dns.is_some()
            {
                return Err("unix-stream requires matching security.unix_stream; IP policy and forwards belong to the external switch".into());
            }
            if let Some(control) = &security.unix_control
                && (!socket_path_ok(control)
                    || control == path
                    || control.parent() != path.parent())
            {
                return Err("invalid peer control socket path".into());
            }
        } else if net.socket_path.is_some()
            || security.unix_stream.is_some()
            || security.unix_control.is_some()
        {
            return Err(
                "socket_path/security.unix_stream/unix_control require unix-stream backend".into(),
            );
        }
        mac_bytes(&net.guest_mac)?;
        let mut bindings = BTreeSet::new();
        for f in &net.forwards {
            if !security.permits_listener(&f.protocol, f.host_addr, f.host_port) {
                return Err("forwarding listener is not authorized by security.listeners".into());
            }
            if !["tcp", "udp"].contains(&f.protocol.as_str())
                || f.host_port == 0
                || f.guest_port == 0
                || !bindings.insert((&f.protocol, f.host_addr, f.host_port))
            {
                return Err("invalid or duplicate forwarding rule".into());
            }
        }
        Ok(())
    }

    pub fn validate_files(&self) -> Result<()> {
        for path in self.firmware.values() {
            let m = std::fs::metadata(path).map_err(|e| file_error(path, e))?;
            if !m.is_file() || m.len() > 65536 {
                return Err("firmware must be a regular file of at most 64 KiB".into());
            }
        }
        let kernel = &self.boot_source.kernel_image_path;
        let m = std::fs::metadata(kernel).map_err(|e| file_error(kernel, e))?;
        if !m.is_file() || m.len() > u64::from(self.machine_config.mem_size_mib) << 20 {
            return Err("kernel must be a regular file no larger than RAM".into());
        }
        for drive in &self.drives {
            let path = &drive.path_on_host;
            let m = std::fs::metadata(path).map_err(|e| file_error(path, e))?;
            if !m.is_file() || m.len() < 512 || m.len() % 512 != 0 {
                return Err(
                    "drives must be regular files whose size is a positive multiple of 512 bytes"
                        .into(),
                );
            }
        }
        if let Some(path) = self.security.as_ref().and_then(|s| s.unix_stream.as_ref()) {
            private_parent(path)?;
        }
        Ok(())
    }

    /// The drives in device order: the root first, then the rest as listed.
    pub fn ordered_drives(&self) -> Vec<&Drive> {
        let mut drives: Vec<&Drive> = self.drives.iter().collect();
        drives.sort_by_key(|d| !d.is_root_device);
        drives
    }

    /// The VM this configuration describes. `validate` must have passed.
    pub fn to_spec(&self) -> Result<VmSpec> {
        // The developer command line is the one place that knows every
        // field's default.
        let kernel = self
            .boot_source
            .kernel_image_path
            .to_str()
            .ok_or("kernel_image_path must be UTF-8")?;
        let mut spec = config::parse(&["--kernel".to_string(), kernel.to_string()])?;
        spec.cpus = self.machine_config.vcpu_count;
        spec.memory_mib = u64::from(self.machine_config.mem_size_mib);
        spec.profile = self.profile();
        if spec.profile == Profile::V1 {
            spec.initrd = self.boot_source.initrd_path.clone();
            spec.bootargs = self.boot_source.boot_args.clone();
        }
        spec.power_button = self.machine_config.power_button;
        spec.memory_reclaim = self.machine_config.memory_reclaim;
        spec.disks = self
            .ordered_drives()
            .into_iter()
            .map(|d| Disk {
                path: d.path_on_host.clone(),
                read_only: d.is_read_only,
            })
            .collect();
        spec.fw_cfg = self
            .firmware
            .iter()
            .map(|(name, path)| {
                std::fs::read(path)
                    .map(|data| (name.clone(), data))
                    .map_err(|e| file_error(path, e))
            })
            .collect::<Result<_>>()?;
        spec.limits = DeviceLimits {
            disk_bytes_per_second: self.limits.disk_bytes_per_second,
            disk_operations_per_second: self.limits.disk_operations_per_second,
            network_bytes_per_second: self.limits.network_bytes_per_second,
            network_packets_per_second: self.limits.network_packets_per_second,
        };
        spec.net = match self.network_interfaces.first() {
            None => None,
            Some(net) => Some(NetSpec {
                mac: mac_bytes(&net.guest_mac)?,
                backend: match &net.socket_path {
                    Some(path) => NetBackend::UnixStream { path: path.clone() },
                    None => NetBackend::User {
                        config: self.user_network(net).to_string(),
                    },
                },
            }),
        };
        if spec.profile == Profile::V1 {
            // No fw_cfg in `v1`: the same settings go in the control
            // channel's CONFIG.
            let files = std::mem::take(&mut spec.fw_cfg);
            spec.guest = crate::firmware::guest_config(&files, spec.shares.len())?;
            // The resolver is the user-mode network's, or the gateway of a
            // switched network.
            spec.guest.dns = match (&spec.net, spec.guest.address) {
                (
                    Some(NetSpec {
                        backend: NetBackend::User { .. },
                        ..
                    }),
                    _,
                ) => {
                    vec![USER_DNS.to_string()]
                }
                (Some(_), Some(a)) if a.gateway != [0; 4] => {
                    vec![std::net::Ipv4Addr::from(a.gateway).to_string()]
                }
                _ => Vec::new(),
            };
        }
        // Hardened mode confines the process that runs the guest. Its
        // private directory is its temporary directory, which the roles
        // that run a VM point at their work directory first.
        let hardened = self
            .security
            .as_ref()
            .is_none_or(|s| s.mode == Mode::Hardened);
        if hardened {
            let mut profile = crate::sandbox::Profile::vmm(&spec, &std::env::temp_dir());
            profile.memory_limit = Some(self.limits.rss_bytes(self.machine_config.mem_size_mib));
            profile.cpu_limit = (self.limits.cpu_percent != 0).then_some(self.limits.cpu_percent);
            profile.run_as = self
                .security
                .as_ref()
                .and_then(|s| s.run_as)
                .map(|identity| (identity.uid, identity.gid));
            spec.sandbox = Some(profile);
        }
        Ok(spec)
    }

    /// The configuration of the user-mode network helper.
    fn user_network(&self, net: &Network) -> Value {
        let security = self.security.clone().unwrap_or_default();
        json!({
            "mac": net.guest_mac,
            "mtu": net.mtu.unwrap_or(1500),
            "guest_ip": USER_GUEST_IP,
            "prefix": 24,
            "gateway": USER_GATEWAY,
            "dns_ip": USER_DNS,
            "forwards": net.forwards,
            "policy": {
                "mode": security.mode,
                "public_egress": security.public_egress,
                "egress": security.egress,
                "dns": security.dns,
                "listeners": security.listeners,
            },
        })
    }

    /// What `--migrate-config` prints: the configuration with an empty
    /// security section and the permissions its forwards will need.
    pub fn migration(mut self) -> Result<Value> {
        if self.security.is_some() {
            return Err("configuration already declares security".into());
        }
        self.security = Some(Security::default());
        let listeners: Vec<Value> = self
            .network_interfaces
            .iter()
            .flat_map(|n| &n.forwards)
            .map(|f| json!({"protocol": f.protocol, "address": f.host_addr, "port": f.host_port}))
            .collect();
        Ok(json!({
            "configuration": self,
            "required_listener_permissions": listeners,
            "review_required": "No listener, outbound or DNS permission has been granted. Add the required exact endpoints before starting; outbound requirements cannot be inferred from the configuration.",
        }))
    }
}

/// A switch socket is a capability: its directory must be the user's own
/// and closed to everyone else.
#[cfg(unix)]
fn private_parent(path: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let parent = path.parent().ok_or("missing socket parent")?;
    let m = std::fs::metadata(parent).map_err(|e| file_error(parent, e))?;
    // SAFETY: no arguments, cannot fail.
    if m.uid() != unsafe { libc::geteuid() } || m.mode() & 0o077 != 0 {
        return Err("Unix stream socket parent must be owned and private (0700)".into());
    }
    Ok(())
}

#[cfg(not(unix))]
fn private_parent(_path: &Path) -> Result<()> {
    Ok(())
}

/// What a launcher must know before it writes a configuration. The daemon
/// reads `max_vcpus`, `memory_mib`, `max_drives`, `peer_control`,
/// `slirp_mtu_max` and `public_egress`.
pub fn static_capabilities() -> Value {
    json!({
        "api_version": "1.0",
        "vmm_build_id": build_id(),
        "max_vcpus": MAX_VCPUS,
        "memory_mib": [MIN_MEMORY_MIB, MAX_MEMORY_MIB],
        "max_drives": MAX_DRIVES,
        "boot_protocols": ["elf"],
        "network_backends": ["slirp", "unix-stream"],
        "peer_control": false,
        "slirp_mtu_max": MAX_USER_MTU,
        "public_egress": true,
        "contract": spark_core::CONTRACT_VERSION,
        "isolation": crate::sandbox::mechanism(),
        "backend": spark_hv::backend_name(),
        "arch": std::env::consts::ARCH,
        "profiles": ["v1", "legacy"],
        // `machine-config.memory_reclaim`: a virtio-balloon with free page
        // reporting, whose reports go back to the host.
        "memory_reclaim": true,
        // `GET /`'s `exit_code` of a VM that ended cleanly is its program's
        // (the control channel's `EXIT`), not the VMM's own status.
        "program_exit_code": true,
        // ARM64: the interrupt controller VMs get ("v3", or "v2" on a
        // GIC-400 host, where snapshots are refused).
        "gic": cfg!(target_arch = "aarch64").then(|| spark_hv::gic_version().name()),
    })
}

/// Identifies the build for snapshot compatibility.
pub fn build_id() -> String {
    format!(
        "spark-{}-{}-{}",
        env!("CARGO_PKG_VERSION"),
        std::env::consts::OS,
        std::env::consts::ARCH
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stream() -> Config {
        serde_json::from_value(json!({
            "boot-source": {"kernel_image_path": "/unused"},
            "network-interfaces": [{"iface_id": "eth0", "guest_mac": "02:00:00:00:00:01", "backend": "unix-stream", "socket_path": "/private/tmp/link"}],
            "security": {"version": 1, "unix_stream": "/private/tmp/link"}
        }))
        .unwrap()
    }

    fn user() -> Config {
        serde_json::from_value(json!({
            "boot-source": {"kernel_image_path": "/unused", "boot_protocol": "elf"},
            "machine-config": {"vcpu_count": 2, "mem_size_mib": 256, "power_button": true},
            "drives": [
                {"drive_id": "vol0", "path_on_host": "/v0"},
                {"drive_id": "rootfs", "path_on_host": "/root", "is_root_device": true, "is_read_only": true}
            ],
            "network-interfaces": [{"iface_id": "eth0", "guest_mac": "52:54:00:12:34:56", "backend": "slirp",
                "forwards": [{"protocol": "tcp", "host_addr": "0.0.0.0", "host_port": 8080, "guest_addr": "10.0.2.15", "guest_port": 80}]}],
            "security": {"version": 1, "public_egress": true, "dns": {"address": "1.1.1.1", "port": 53},
                "listeners": [{"protocol": "tcp", "address": "0.0.0.0", "port": 8080}]},
            "limits": {"version": 1, "disk_bytes_per_second": 1048576}
        }))
        .unwrap()
    }

    #[test]
    fn the_daemon_configuration_becomes_a_spec() {
        let c = user();
        c.validate_shape().unwrap();
        let spec = c.to_spec().unwrap();
        assert_eq!((spec.cpus, spec.memory_mib), (2, 256));
        assert_eq!(spec.profile, Profile::Legacy);
        assert!(spec.power_button);
        // The root disk comes first whatever its position in the file.
        assert_eq!(spec.disks[0].path, PathBuf::from("/root"));
        assert!(spec.disks[0].read_only && !spec.disks[1].read_only);
        assert_eq!(spec.limits.disk_bytes_per_second, 1 << 20);
        assert_eq!(spec.limits.disk_operations_per_second, 250_000);
        let net = spec.net.unwrap();
        assert_eq!(net.mac, [0x52, 0x54, 0, 0x12, 0x34, 0x56]);
        let NetBackend::User { config } = net.backend else {
            panic!("slirp is the user-mode network");
        };
        let helper: Value = serde_json::from_str(&config).unwrap();
        assert_eq!(helper["mtu"], 1500);
        assert_eq!(helper["guest_ip"], "10.0.2.15");
        assert_eq!(helper["forwards"][0]["host_port"], 8080);
        assert_eq!(helper["policy"]["mode"], "hardened");
        assert_eq!(helper["policy"]["public_egress"], true);
        assert_eq!(helper["policy"]["dns"]["address"], "1.1.1.1");
        assert_eq!(helper["policy"]["listeners"][0]["protocol"], "tcp");
    }

    #[test]
    fn a_v1_guest_gets_the_daemon_firmware_over_the_control_channel() {
        let dir = std::env::temp_dir().join(format!("spark-fw-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = |name: &str, text: &str| {
            let path = dir.join(name);
            std::fs::write(&path, text).unwrap();
            path
        };
        let mut c = user();
        c.profile = Some(ProfileName::V1);
        c.machine_config.memory_reclaim = true;
        c.firmware = BTreeMap::from([
            ("opt/uni/env".to_string(), file("env", "A=1\nB=two=2\n")),
            (
                "opt/uni/network".to_string(),
                file("network", "10.0.2.15/24,10.0.2.2,1400"),
            ),
            (
                "opt/uni/mounts".to_string(),
                file("mounts", "data:/var/lib/data\n"),
            ),
        ]);
        let spec = c.to_spec().unwrap();
        assert!(spec.fw_cfg.is_empty() && spec.memory_reclaim);
        assert_eq!(
            spec.guest.env,
            [
                ("A".to_string(), "1".to_string()),
                ("B".to_string(), "two=2".to_string())
            ]
        );
        let address = spec.guest.address.unwrap();
        assert_eq!((address.address, address.prefix), ([10, 0, 2, 15], 24));
        assert_eq!((address.gateway, address.mtu), ([10, 0, 2, 2], 1400));
        // The user-mode network resolves names itself.
        assert_eq!(spec.guest.dns, [USER_DNS.to_string()]);
        assert_eq!(spec.guest.mounts.len(), 1);
        assert_eq!(
            spec.guest.mounts[0].index,
            crate::config::GuestMount::BY_LABEL
        );
        assert_eq!(spec.guest.mounts[0].path, "/var/lib/data");

        // A file the `v1` guest has no place for is an error, not silence.
        c.firmware
            .insert("opt/uni/other".to_string(), file("other", "x"));
        assert!(c.to_spec().unwrap_err().contains("opt/uni/other"));
        // The `legacy` guest reads whatever it is given from fw_cfg.
        c.profile = None;
        assert_eq!(c.to_spec().unwrap().fw_cfg.len(), 4);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn unknown_keys_and_missing_security_are_rejected() {
        assert!(
            serde_json::from_value::<Config>(
                json!({"boot-source": {"kernel_image_path": "/k"}, "balloon": {}})
            )
            .is_err()
        );
        let mut c = user();
        c.security = None;
        assert!(
            c.validate_shape()
                .unwrap_err()
                .starts_with("SECURITY_MIGRATION_REQUIRED")
        );
        let migrated = c.migration().unwrap();
        assert_eq!(migrated["configuration"]["security"]["version"], 1);
        assert_eq!(
            migrated["required_listener_permissions"][0],
            json!({"protocol": "tcp", "address": "0.0.0.0", "port": 8080})
        );
    }

    #[test]
    fn machine_shape_is_bounded() {
        for (cpus, mem, smt, ok) in [
            (1, 64, false, true),
            (8, 8192, false, true),
            (0, 128, false, false),
            (9, 128, false, false),
            (1, 63, false, false),
            (1, 8193, false, false),
            (1, 128, true, false),
        ] {
            let mut c = user();
            c.machine_config.vcpu_count = cpus;
            c.machine_config.mem_size_mib = mem;
            c.machine_config.smt = smt;
            assert_eq!(c.validate_shape().is_ok(), ok, "{cpus} {mem} {smt}");
        }
        let mut c = user();
        c.boot_source.boot_protocol = BootProtocol::LinuxImage;
        assert!(c.validate_shape().is_err());
        let mut c = user();
        c.boot_source.boot_args = Some("console=ttyS0".into());
        assert!(c.validate_shape().is_err());
    }

    #[test]
    fn drives_are_bounded_and_unique() {
        let mut c = user();
        c.drives[0].drive_id = "rootfs".into();
        assert!(c.validate_shape().is_err());
        let mut c = user();
        c.drives[0].is_root_device = true;
        assert!(c.validate_shape().is_err());
        let mut c = user();
        for i in 1..MAX_DRIVES - 1 {
            c.drives.push(Drive {
                drive_id: format!("vol{i}"),
                path_on_host: "/v".into(),
                is_root_device: false,
                copy_on_start: false,
                is_read_only: false,
            });
        }
        c.validate_shape().unwrap();
        c.drives.push(c.drives[0].clone());
        assert!(c.validate_shape().is_err());
    }

    #[test]
    fn forwards_need_a_listener_permission() {
        let mut c = user();
        c.security.as_mut().unwrap().listeners.clear();
        assert!(c.validate_shape().is_err());
        let mut c = user();
        let again = c.network_interfaces[0].forwards[0].clone();
        c.network_interfaces[0].forwards.push(again);
        assert!(c.validate_shape().is_err());
        let mut c = user();
        c.network_interfaces[0].forwards[0].protocol = "sctp".into();
        assert!(c.validate_shape().is_err());
    }

    #[test]
    #[cfg_attr(windows, ignore = "the fixture paths are POSIX")]
    fn stream_requires_explicit_matching_capability() {
        let mut c = stream();
        c.validate_shape().unwrap();
        assert!(matches!(
            c.to_spec().unwrap().net.unwrap().backend,
            NetBackend::UnixStream { .. }
        ));
        c.security.as_mut().unwrap().unix_stream = None;
        assert!(c.validate_shape().is_err());
        c.security.as_mut().unwrap().unix_stream = Some("/other".into());
        assert!(c.validate_shape().is_err());
    }

    #[test]
    fn stream_rejects_ip_policy_and_invalid_paths() {
        let mut c = stream();
        c.security.as_mut().unwrap().dns = Some(Resolver {
            address: Ipv4Addr::LOCALHOST,
            port: 53,
        });
        assert!(c.validate_shape().is_err());
        for path in [
            "relative",
            "/tmp/../link",
            "/tmp/\nlink",
            &format!("/tmp/{}", "x".repeat(104)),
        ] {
            let mut c = stream();
            c.network_interfaces[0].socket_path = Some(path.into());
            c.security.as_mut().unwrap().unix_stream = Some(path.into());
            assert!(c.validate_shape().is_err(), "{path}");
        }
        let mut c = stream();
        c.network_interfaces[0].backend = "slirp".into();
        assert!(c.validate_shape().is_err());
    }

    #[test]
    #[cfg_attr(windows, ignore = "the fixture paths are POSIX")]
    fn control_socket_shares_the_stream_directory() {
        let mut c = stream();
        c.security.as_mut().unwrap().unix_control = Some("/private/tmp/link.ctl".into());
        c.validate_shape().unwrap();
        for path in [
            "/private/tmp/link",
            "/private/other/link.ctl",
            "relative.ctl",
            "/private/tmp/../tmp/x.ctl",
        ] {
            let mut c = stream();
            c.security.as_mut().unwrap().unix_control = Some(path.into());
            assert!(c.validate_shape().is_err(), "{path}");
        }
    }

    #[test]
    fn mtu_is_for_the_user_network_and_bounded() {
        let mut c = stream();
        c.network_interfaces[0].mtu = Some(9000);
        assert!(c.validate_shape().is_err());
        let mut c = user();
        for (mtu, valid) in [
            (None, true),
            (Some(576), true),
            (Some(9000), true),
            (Some(575), false),
            (Some(9001), false),
        ] {
            c.network_interfaces[0].mtu = mtu;
            assert_eq!(c.validate_shape().is_ok(), valid, "{mtu:?}");
        }
        c.network_interfaces[0].mtu = None;
        assert!(!serde_json::to_string(&c).unwrap().contains("mtu"));
    }

    #[test]
    fn security_and_limits_are_validated() {
        let mut c = user();
        c.security.as_mut().unwrap().egress = vec![Endpoint {
            protocol: Protocol::Tcp,
            address: Ipv4Addr::UNSPECIFIED,
            port: 80,
        }];
        assert!(c.validate_shape().is_err(), "0.0.0.0 is not a destination");
        let mut c = user();
        c.security.as_mut().unwrap().mode = Mode::Development;
        assert!(c.validate_shape().is_err());
        let mut c = user();
        c.limits.nice = 20;
        assert!(c.validate_shape().is_err());
        let mut c = user();
        c.limits.network_bytes_per_second = 1;
        assert!(c.validate_shape().is_err());
        assert_eq!(Limits::default().rss_bytes(256), 5120 << 20);
        assert_eq!(Limits::default().rss_bytes(8192), (2 * 8192 + 1024) << 20);
    }

    #[test]
    fn mac_must_be_unicast() {
        assert!(mac_bytes("02:00:00:00:00:01").is_ok());
        for bad in [
            "01:00:00:00:00:01",
            "00:00:00:00:00:00",
            "02:00:00:00:00",
            "2:0:0:0:0:1",
            "zz:00:00:00:00:01",
        ] {
            assert!(mac_bytes(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn capabilities_announce_what_a_v1_launcher_relies_on() {
        let c = static_capabilities();
        assert_eq!(c["profiles"], json!(["v1", "legacy"]));
        assert_eq!(c["memory_reclaim"], json!(true));
        assert_eq!(c["program_exit_code"], json!(true));
        // And the configuration it announces is accepted.
        let mut cfg = user();
        cfg.machine_config.memory_reclaim = true;
        assert!(cfg.to_spec().unwrap().memory_reclaim);
    }
}
