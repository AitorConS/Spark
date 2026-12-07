// SPDX-License-Identifier: Apache-2.0
//! What a VM is made of, as given on the command line.

use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    /// The contract in `contract/`: control channel, MSI-X only.
    V1,
    /// What the C kernel expects: fw_cfg, pvpanic and wired interrupts.
    Legacy,
}

#[derive(Debug, Clone)]
pub struct Disk {
    pub path: PathBuf,
    pub read_only: bool,
}

#[derive(Debug, Clone)]
pub struct VmSpec {
    pub kernel: PathBuf,
    pub cpus: u32,
    pub memory_mib: u64,
    pub profile: Profile,
    /// The root disk first, then volumes in order.
    pub disks: Vec<Disk>,
    /// `legacy` profile: fw_cfg files as (name, contents).
    pub fw_cfg: Vec<(String, Vec<u8>)>,
    pub bootargs: Option<String>,
    /// A file loaded into RAM and described to the kernel (device tree
    /// `linux,initrd-*` on ARM64, the PVH module on x86_64).
    pub initrd: Option<PathBuf>,
    /// A GDB remote stub for the guest (`gdb.rs`).
    pub gdb: Option<crate::gdb::GdbSpec>,
    /// `legacy` profile: the virtio-input power button the C kernel shuts
    /// down from. The `v1` profile always uses the control channel.
    pub power_button: bool,
    /// A virtio-balloon through which the guest returns memory it does not
    /// use. Off by default: a guest that never frees gains nothing from it.
    pub memory_reclaim: bool,
    pub net: Option<NetSpec>,
    /// Host directories shared with the guest over virtio-9p, in order.
    pub shares: Vec<Share>,
    pub limits: Limits,
    /// The developer command line asked for confinement (`--sandbox`).
    pub confine: bool,
    /// `--sandbox-id`: the user and group a VMM started as root runs as
    /// once confined (Linux).
    pub run_as: Option<(u32, u32)>,
    /// What the process keeps once the guest runs; `None` leaves it
    /// unconfined. Applied by `Machine::start`.
    pub sandbox: Option<crate::sandbox::Profile>,
    /// `v1` profile: what the guest is told over the control channel.
    pub guest: GuestConfig,
    /// Development: faults the devices inject (`--fault`), as written.
    pub faults: Vec<String>,
    /// Development: where the root disk's writes are recorded
    /// (`--disk-log`), in the format of `dm-log-writes`.
    pub disk_log: Option<PathBuf>,
}

/// What the control channel's `CONFIG` message carries besides what the
/// machine itself determines.
#[derive(Debug, Clone, Default)]
pub struct GuestConfig {
    /// Empty: the image's own.
    pub hostname: String,
    pub env: Vec<(String, String)>,
    /// The address of the network interface, when the VM has one.
    pub address: Option<GuestAddress>,
    pub dns: Vec<String>,
    pub mounts: Vec<GuestMount>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GuestAddress {
    pub address: [u8; 4],
    pub prefix: u8,
    /// `0.0.0.0`: none.
    pub gateway: [u8; 4],
    pub mtu: u16,
}

/// Where the guest mounts a volume or a shared folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestMount {
    /// Index into `disks` (1 is the first volume) or into `shares`.
    pub index: usize,
    pub shared_folder: bool,
    /// File system label of the volume; unused for a shared folder, whose
    /// mount tag is the share's.
    pub label: String,
    pub path: String,
}

impl GuestMount {
    /// As the `index` of a volume: the host does not know which disk it
    /// is; the guest finds the one whose file system has the label.
    pub const BY_LABEL: usize = usize::MAX;
}

#[derive(Debug, Clone)]
pub struct NetSpec {
    pub mac: [u8; 6],
    pub backend: NetBackend,
}

#[derive(Debug, Clone)]
pub enum NetBackend {
    /// A switch outside Spark, reached over a Unix stream socket that
    /// carries `u32` big-endian length + Ethernet frame.
    UnixStream { path: PathBuf },
    /// Spark's own user-mode network (NAT, port forwards, egress policy),
    /// run as a separate process. The value is its JSON configuration.
    User { config: String },
}

#[derive(Debug, Clone)]
pub struct Share {
    /// The mount tag the guest asks for.
    pub tag: String,
    pub path: PathBuf,
    pub read_only: bool,
}

/// Budgets shared by the VM's devices; zero means unlimited.
#[derive(Debug, Clone, Copy, Default)]
pub struct Limits {
    pub disk_bytes_per_second: u64,
    pub disk_operations_per_second: u64,
    pub network_bytes_per_second: u64,
    pub network_packets_per_second: u64,
}

pub const USAGE: &str = "\
usage: spark run --kernel <elf> [options]
       spark --capabilities | --version

  --kernel <path>          kernel image (ELF64)
  --cpus <n>               virtual CPUs, 1-8 (default 1)
  --memory <MiB>           guest memory, 64-8192 (default 256)
  --disk <path>[,ro]       disk image; the first is the root disk
  --share <tag>=<path>[,ro] host directory shared over virtio-9p (up to 8)
  --profile v1|legacy      machine profile (default v1)
  --fw-cfg <name>=<file>   legacy profile: expose <file> as fw_cfg <name>
  --fw-cfg-string <name>=<text>
  --bootargs <text>        kernel command line
  --sandbox                confine the monitor as the daemon roles do
  --sandbox-id <uid>:<gid> confine, and run as that user and group (Linux,
                           started as root); the VM's files must be theirs
  --initrd <path>          file loaded into RAM for the kernel
  --gdb [<addr>:]<port>    serve a GDB remote stub (loopback by default)
  --gdb-wait               with --gdb: do not run the guest until a debugger says so
  --net-unix <socket>      network: a switch on a Unix stream socket
  --net-user <json-file>   network: Spark's user-mode network, so configured
  --mac <aa:bb:cc:dd:ee:ff>
                           address of the network device
  --power-button           legacy profile: power button for graceful stop
  --balloon                virtio-balloon: the guest returns free memory to the host
  --hostname <name>        v1 profile: guest host name
  --env <KEY>=<value>      v1 profile: environment variable (repeatable)
  --ip <addr>/<prefix>[,<gateway>[,<mtu>]]
                           v1 profile: address of the network interface
  --dns <addr>             v1 profile: DNS server (repeatable)
  --mount volume:<n>:<label>:<path> | share:<n>:<path>
                           v1 profile: mount disk <n> (1 = first volume) or
                           shared folder <n> (0 = first) at <path>

Development (testing a guest's drivers):
  --disk-log <path>        record every write, flush and discard the root
                           disk is sent, in the format of dm-log-writes
                           (what QEMU's blklogwrites writes)
  --fault <device>:<kind>@<n>[+][/<queue>][,...]
                           make a device misbehave the n-th time (n+: from
                           then on). Devices: disk0.., control, rng, net.
                           Disk kinds count requests: ioerr, status (an
                           invalid status byte), cut (power cut: the VM ends
                           with status 5). Queue kinds count completions on
                           a queue (0 unless /<queue>): head (a descriptor
                           never given), head-range, extra (used.idx moves
                           by two), twice, len, scribble (descriptors
                           overwritten), drop (never completed)
";

fn parse_ipv4(text: &str) -> Result<[u8; 4], String> {
    text.parse::<std::net::Ipv4Addr>()
        .map(|a| a.octets())
        .map_err(|_| format!("{text}: not an IPv4 address"))
}

/// `<addr>/<prefix>[,<gateway>[,<mtu>]]`
fn parse_address(text: &str) -> Result<GuestAddress, String> {
    let mut parts = text.split(',');
    let (address, prefix) = parts
        .next()
        .and_then(|cidr| cidr.split_once('/'))
        .ok_or("--ip: expected <addr>/<prefix>[,<gateway>[,<mtu>]]")?;
    let prefix: u8 = prefix
        .parse()
        .ok()
        .filter(|p| *p <= 32)
        .ok_or("--ip: the prefix must be between 0 and 32")?;
    let gateway = parts.next().map(parse_ipv4).transpose()?.unwrap_or([0; 4]);
    let mtu = match parts.next() {
        Some(m) => m
            .parse()
            .ok()
            .filter(|m| (576..=9000).contains(m))
            .ok_or("--ip: the MTU must be between 576 and 9000")?,
        None => 1500,
    };
    if parts.next().is_some() {
        return Err("--ip: too many fields".into());
    }
    Ok(GuestAddress {
        address: parse_ipv4(address)?,
        prefix,
        gateway,
        mtu,
    })
}

/// `volume:<n>:<label>:<path>` or `share:<n>:<path>`
fn parse_mount(text: &str) -> Result<GuestMount, String> {
    let usage = "--mount: expected volume:<n>:<label>:<path> or share:<n>:<path>";
    // The path comes last so that it may contain the separator.
    let (shared_folder, index, label, path) = if let Some(rest) = text.strip_prefix("volume:") {
        let mut fields = rest.splitn(3, ':');
        match (fields.next(), fields.next(), fields.next()) {
            (Some(n), Some(label), Some(path)) => (false, n, label, path),
            _ => return Err(usage.into()),
        }
    } else if let Some(rest) = text.strip_prefix("share:") {
        let (n, path) = rest.split_once(':').ok_or(usage)?;
        (true, n, "", path)
    } else {
        return Err(usage.into());
    };
    let index: usize = index.parse().map_err(|_| usage)?;
    if !path.starts_with('/') {
        return Err("--mount: the guest path must be absolute".into());
    }
    Ok(GuestMount {
        index,
        shared_folder,
        label: label.to_string(),
        path: path.to_string(),
    })
}

pub fn parse(args: &[String]) -> Result<VmSpec, String> {
    let mut spec = VmSpec {
        kernel: PathBuf::new(),
        cpus: 1,
        memory_mib: 256,
        profile: Profile::V1,
        disks: Vec::new(),
        fw_cfg: Vec::new(),
        bootargs: None,
        initrd: None,
        gdb: None,
        power_button: false,
        memory_reclaim: false,
        net: None,
        shares: Vec::new(),
        limits: Limits::default(),
        confine: false,
        run_as: None,
        sandbox: None,
        guest: GuestConfig::default(),
        faults: Vec::new(),
        disk_log: None,
    };
    let mut gdb_wait = false;
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        let mut value = || {
            it.next()
                .cloned()
                .ok_or_else(|| format!("{flag} needs a value"))
        };
        match flag.as_str() {
            "--kernel" => spec.kernel = value()?.into(),
            "--cpus" => {
                spec.cpus = value()?.parse().map_err(|_| "--cpus: not a number")?;
            }
            "--memory" => {
                spec.memory_mib = value()?.parse().map_err(|_| "--memory: not a number")?;
            }
            "--disk" => {
                let v = value()?;
                let (path, read_only) = match v.strip_suffix(",ro") {
                    Some(p) => (p, true),
                    None => (v.as_str(), false),
                };
                spec.disks.push(Disk {
                    path: path.into(),
                    read_only,
                });
            }
            "--share" => {
                let v = value()?;
                let (tag, rest) = v
                    .split_once('=')
                    .ok_or("--share: expected <tag>=<path>[,ro]")?;
                let (path, read_only) = match rest.strip_suffix(",ro") {
                    Some(p) => (p, true),
                    None => (rest, false),
                };
                spec.shares.push(Share {
                    tag: tag.to_string(),
                    path: path.into(),
                    read_only,
                });
            }
            "--profile" => {
                spec.profile = match value()?.as_str() {
                    "v1" => Profile::V1,
                    "legacy" => Profile::Legacy,
                    other => return Err(format!("unknown profile {other}")),
                };
            }
            "--fw-cfg" | "--fw-cfg-string" => {
                let v = value()?;
                let (name, rest) = v
                    .split_once('=')
                    .ok_or_else(|| format!("{flag}: expected <name>=<value>"))?;
                let data = if flag == "--fw-cfg" {
                    std::fs::read(rest).map_err(|e| format!("{rest}: {e}"))?
                } else {
                    rest.as_bytes().to_vec()
                };
                spec.fw_cfg.push((name.to_string(), data));
            }
            "--bootargs" => spec.bootargs = Some(value()?),
            "--sandbox" => spec.confine = true,
            "--sandbox-id" => {
                let text = value()?;
                let ids = text
                    .split_once(':')
                    .and_then(|(u, g)| Some((u.parse().ok()?, g.parse().ok()?)))
                    .ok_or_else(|| format!("--sandbox-id {text}: expected <uid>:<gid>"))?;
                spec.confine = true;
                spec.run_as = Some(ids);
            }
            "--initrd" => spec.initrd = Some(value()?.into()),
            "--gdb" => {
                // The WHP backend has no debugger support: refuse instead
                // of listening for a debugger that could do nothing.
                if spark_hv::backend_name() == "whp" {
                    return Err(
                        "--gdb is not available with the Windows Hypervisor Platform backend"
                            .into(),
                    );
                }
                let addr = crate::gdb::parse_addr(&value()?)?;
                spec.gdb = Some(crate::gdb::GdbSpec { addr, wait: false });
            }
            "--gdb-wait" => gdb_wait = true,
            "--fault" => {
                let rule = value()?;
                spark_core::virtio::fault::FaultPlan::parse(&rule)?;
                spec.faults.push(rule);
            }
            "--disk-log" => spec.disk_log = Some(value()?.into()),
            "--power-button" => spec.power_button = true,
            "--balloon" => spec.memory_reclaim = true,
            "--hostname" => spec.guest.hostname = value()?,
            "--env" => {
                let v = value()?;
                let (key, val) = v
                    .split_once('=')
                    .filter(|(key, _)| !key.is_empty())
                    .ok_or("--env: expected <KEY>=<value>")?;
                spec.guest.env.push((key.to_string(), val.to_string()));
            }
            "--ip" => spec.guest.address = Some(parse_address(&value()?)?),
            "--dns" => spec.guest.dns.push(value()?),
            "--mount" => spec.guest.mounts.push(parse_mount(&value()?)?),
            "--net-unix" => set_net_backend(
                &mut spec,
                NetBackend::UnixStream {
                    path: value()?.into(),
                },
            )?,
            "--net-user" => {
                let file = value()?;
                let config = std::fs::read_to_string(&file).map_err(|e| format!("{file}: {e}"))?;
                set_net_backend(&mut spec, NetBackend::User { config })?;
            }
            "--mac" => {
                let mac = crate::machine::net::parse_mac(&value()?)?;
                net_spec(&mut spec).mac = mac;
            }
            other => return Err(format!("unknown option {other}")),
        }
    }
    if let Some(NetSpec {
        backend: NetBackend::UnixStream { path },
        ..
    }) = &spec.net
        && path.as_os_str().is_empty()
    {
        return Err("--mac needs --net-unix or --net-user".into());
    }
    match &mut spec.gdb {
        Some(gdb) => gdb.wait = gdb_wait,
        None if gdb_wait => return Err("--gdb-wait needs --gdb".into()),
        None => {}
    }
    if spec.kernel.as_os_str().is_empty() {
        return Err("--kernel is required".into());
    }
    if !(1..=8).contains(&spec.cpus) {
        return Err("--cpus must be between 1 and 8".into());
    }
    if !(64..=8192).contains(&spec.memory_mib) {
        return Err("--memory must be between 64 and 8192 MiB".into());
    }
    if spec.disks.len() > 8 {
        return Err("at most 8 disks".into());
    }
    if spec.profile == Profile::V1 && !spec.fw_cfg.is_empty() {
        return Err("--fw-cfg needs --profile legacy".into());
    }
    if spec.profile == Profile::V1 && spec.power_button {
        return Err("--power-button needs --profile legacy".into());
    }
    for m in &spec.guest.mounts {
        let known = if m.shared_folder {
            m.index < spec.shares.len()
        } else {
            (1..spec.disks.len()).contains(&m.index)
        };
        if !known {
            return Err(format!("--mount: nothing to mount at {}", m.path));
        }
    }
    Ok(spec)
}

/// MAC address of a network device given none: locally administered.
const DEFAULT_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];

/// The network of `spec`, created without a backend when `--mac` comes
/// before the option that chooses one.
fn net_spec(spec: &mut VmSpec) -> &mut NetSpec {
    spec.net.get_or_insert_with(|| NetSpec {
        mac: DEFAULT_MAC,
        backend: NetBackend::UnixStream {
            path: PathBuf::new(),
        },
    })
}

fn set_net_backend(spec: &mut VmSpec, backend: NetBackend) -> Result<(), String> {
    let net = net_spec(spec);
    let unset =
        matches!(&net.backend, NetBackend::UnixStream { path } if path.as_os_str().is_empty());
    if !unset {
        return Err("a VM has one network device".into());
    }
    net.backend = backend;
    Ok(())
}
