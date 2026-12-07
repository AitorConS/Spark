// SPDX-License-Identifier: Apache-2.0
//! The daemon's firmware files, read for a `v1` guest.
//!
//! The daemon hands a VM its environment, network address and mount points
//! as three fw_cfg files (`jerboa/kernel/INTERFACE.md`). The `legacy`
//! machine exposes them as they are. The `v1` machine has no fw_cfg: the
//! same settings travel in the control channel's `CONFIG`, so here they
//! are parsed into the form that message is built from.

use crate::config::{GuestAddress, GuestConfig, GuestMount};

pub const ENV: &str = "opt/uni/env";
pub const NETWORK: &str = "opt/uni/network";
pub const MOUNTS: &str = "opt/uni/mounts";

/// Mount tag prefix of a shared folder: `virtfs<N>:/path` mounts share N.
const SHARE_PREFIX: &str = "virtfs";

fn text<'a>(name: &str, data: &'a [u8]) -> Result<&'a str, String> {
    std::str::from_utf8(data).map_err(|_| format!("firmware {name}: not UTF-8"))
}

/// `KEY=VALUE` lines. The key is everything before the first `=`.
fn env(data: &str) -> Result<Vec<(String, String)>, String> {
    data.split('\n')
        .filter(|line| !line.is_empty())
        .map(|line| match line.split_once('=') {
            Some((key, value)) if !key.is_empty() => Ok((key.to_string(), value.to_string())),
            _ => Err(format!("firmware {ENV}: `{line}` is not KEY=VALUE")),
        })
        .collect()
}

fn ipv4(text: &str) -> Option<[u8; 4]> {
    text.parse::<std::net::Ipv4Addr>().ok().map(|a| a.octets())
}

/// `IP/CIDR,GATEWAY[,MTU]`.
fn network(data: &str) -> Result<Option<GuestAddress>, String> {
    let data = data.trim();
    if data.is_empty() {
        return Ok(None);
    }
    let bad = || format!("firmware {NETWORK}: `{data}` is not IP/CIDR,GATEWAY[,MTU]");
    let mut fields = data.split(',');
    let (address, prefix) = fields
        .next()
        .and_then(|f| f.split_once('/'))
        .ok_or_else(bad)?;
    let address = ipv4(address).ok_or_else(bad)?;
    let prefix: u8 = prefix.parse().ok().filter(|p| *p <= 32).ok_or_else(bad)?;
    let gateway = match fields.next() {
        Some("") | None => [0; 4],
        Some(gateway) => ipv4(gateway).ok_or_else(bad)?,
    };
    let mtu = match fields.next() {
        None => 1500,
        Some(mtu) => mtu
            .parse()
            .ok()
            .filter(|m| (576..=9000).contains(m))
            .ok_or_else(bad)?,
    };
    if fields.next().is_some() {
        return Err(bad());
    }
    Ok(Some(GuestAddress {
        address,
        prefix,
        gateway,
        mtu,
    }))
}

/// `LABEL:/path` lines for volumes, `virtfs<N>:/path` for shared folders.
fn mounts(data: &str, shares: usize) -> Result<Vec<GuestMount>, String> {
    data.split('\n')
        .filter(|line| !line.is_empty())
        .map(|line| {
            let bad = || format!("firmware {MOUNTS}: `{line}` is not LABEL:/path");
            let (label, path) = line.split_once(':').ok_or_else(bad)?;
            if label.is_empty() || !path.starts_with('/') {
                return Err(bad());
            }
            let share = label
                .strip_prefix(SHARE_PREFIX)
                .and_then(|n| n.parse::<usize>().ok());
            Ok(match share {
                Some(index) if index < shares => GuestMount {
                    index,
                    shared_folder: true,
                    label: String::new(),
                    path: path.to_string(),
                },
                Some(_) => return Err(format!("firmware {MOUNTS}: `{label}` names no share")),
                // The daemon names a volume by its file system label only;
                // the guest finds the disk that carries it.
                None => GuestMount {
                    index: GuestMount::BY_LABEL,
                    shared_folder: false,
                    label: label.to_string(),
                    path: path.to_string(),
                },
            })
        })
        .collect()
}

/// What a `v1` guest is told, from the firmware files of a VM with
/// `shares` shared folders. A name the kernel interface does not define is
/// an error: nothing would ever read it.
pub fn guest_config(files: &[(String, Vec<u8>)], shares: usize) -> Result<GuestConfig, String> {
    let mut guest = GuestConfig::default();
    for (name, data) in files {
        match name.as_str() {
            ENV => guest.env = env(text(name, data)?)?,
            NETWORK => guest.address = network(text(name, data)?)?,
            MOUNTS => guest.mounts = mounts(text(name, data)?, shares)?,
            other => {
                return Err(format!(
                    "firmware {other}: the v1 profile has no fw_cfg; only {ENV}, {NETWORK} and {MOUNTS} are understood"
                ));
            }
        }
    }
    Ok(guest)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn files(list: &[(&str, &str)]) -> Vec<(String, Vec<u8>)> {
        list.iter()
            .map(|(n, d)| (n.to_string(), d.as_bytes().to_vec()))
            .collect()
    }

    #[test]
    fn reads_the_three_files_the_daemon_writes() {
        let guest = guest_config(
            &files(&[
                (ENV, "A=1\nPATH=/bin:/usr/bin\nEMPTY=\nEQ=a=b"),
                (NETWORK, "10.0.0.2/24,10.0.0.1,9000"),
                (MOUNTS, "data:/var/lib/data\nvirtfs1:/srv/site"),
            ]),
            2,
        )
        .unwrap();
        assert_eq!(
            guest.env,
            [
                ("A", "1"),
                ("PATH", "/bin:/usr/bin"),
                ("EMPTY", ""),
                ("EQ", "a=b")
            ]
            .map(|(k, v)| (k.to_string(), v.to_string()))
        );
        assert_eq!(
            guest.address,
            Some(GuestAddress {
                address: [10, 0, 0, 2],
                prefix: 24,
                gateway: [10, 0, 0, 1],
                mtu: 9000
            })
        );
        assert_eq!(guest.mounts.len(), 2);
        assert_eq!(guest.mounts[0].index, GuestMount::BY_LABEL);
        assert_eq!(
            (
                guest.mounts[0].label.as_str(),
                guest.mounts[0].path.as_str()
            ),
            ("data", "/var/lib/data")
        );
        assert!(guest.mounts[1].shared_folder);
        assert_eq!(guest.mounts[1].index, 1);
    }

    #[test]
    fn the_address_without_an_mtu_uses_the_ethernet_default() {
        let guest = guest_config(&files(&[(NETWORK, "10.0.2.15/24,10.0.2.2\n")]), 0).unwrap();
        let address = guest.address.unwrap();
        assert_eq!((address.gateway, address.mtu), ([10, 0, 2, 2], 1500));
        // Empty files are what the daemon writes for "nothing".
        let guest = guest_config(&files(&[(NETWORK, ""), (ENV, ""), (MOUNTS, "")]), 0).unwrap();
        assert!(guest.env.is_empty() && guest.address.is_none() && guest.mounts.is_empty());
    }

    #[test]
    fn refuses_what_it_cannot_pass_on() {
        for (name, data) in [
            (ENV, "NOVALUE"),
            (ENV, "=x"),
            (NETWORK, "10.0.0.2"),
            (NETWORK, "10.0.0.2/40,10.0.0.1"),
            (NETWORK, "10.0.0.2/24,gw"),
            (NETWORK, "10.0.0.2/24,10.0.0.1,100"),
            (NETWORK, "10.0.0.2/24,10.0.0.1,1500,x"),
            (MOUNTS, "data"),
            (MOUNTS, "data:relative"),
            (MOUNTS, ":/x"),
            (MOUNTS, "virtfs3:/x"),
            ("opt/other", "x"),
        ] {
            assert!(
                guest_config(&files(&[(name, data)]), 2).is_err(),
                "{name}: {data}"
            );
        }
        assert!(guest_config(&[(ENV.to_string(), vec![0xff])], 0).is_err());
    }
}
