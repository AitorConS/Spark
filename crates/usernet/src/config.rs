// SPDX-License-Identifier: Apache-2.0
//! The configuration file and the egress policy.
//!
//! The policy is Spark's (`security.rs` and `policy.c` of the Hypervisor
//! framework monitor), rule for rule: every host socket this process opens
//! is first checked against it, with the address the host would really see.

use serde::Deserialize;
use std::collections::BTreeSet;
use std::net::{Ipv4Addr, SocketAddrV4};

pub const MIN_MTU: u16 = 576;
pub const MAX_MTU: u16 = 9000;
/// Entries per list, as in Spark.
pub const MAX_RULES: usize = 64;

#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Mode {
    #[default]
    Hardened,
    /// No enforcement at all. It cannot be combined with permission lists,
    /// so that a list is never mistaken for something that is enforced.
    Development,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
pub struct Endpoint {
    pub protocol: Protocol,
    pub address: Ipv4Addr,
    pub port: u16,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Resolver {
    pub address: Ipv4Addr,
    pub port: u16,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    #[serde(default)]
    pub mode: Mode,
    /// Grants TCP and UDP to every public IPv4 address, besides the exact
    /// `egress` rules: the Internet, but not loopback, private, shared,
    /// link-local or other special-purpose networks, nor this host's own
    /// addresses and the subnets of its interfaces.
    #[serde(default)]
    pub public_egress: bool,
    #[serde(default)]
    pub egress: Vec<Endpoint>,
    #[serde(default)]
    pub dns: Option<Resolver>,
    #[serde(default)]
    pub listeners: Vec<Endpoint>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Forward {
    pub protocol: Protocol,
    pub host_addr: Ipv4Addr,
    pub host_port: u16,
    pub guest_addr: Ipv4Addr,
    pub guest_port: u16,
}

fn default_mtu() -> u16 {
    1500
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// The guest's MAC address.
    pub mac: String,
    #[serde(default = "default_mtu")]
    pub mtu: u16,
    pub guest_ip: Ipv4Addr,
    pub prefix: u8,
    /// The router the guest sees. Connections to it reach the host's
    /// loopback, subject to the policy.
    pub gateway: Ipv4Addr,
    /// Where the guest finds DNS, inside the virtual subnet.
    pub dns_ip: Ipv4Addr,
    /// More addresses that serve DNS, anywhere (Jerboa guests resolve
    /// through 10.53.0.53 on every runtime).
    #[serde(default)]
    pub dns_aliases: Vec<Ipv4Addr>,
    #[serde(default)]
    pub forwards: Vec<Forward>,
    #[serde(default)]
    pub policy: Policy,
}

/// A concrete unicast address and a nonzero port.
fn concrete(address: Ipv4Addr, port: u16) -> Result<(), String> {
    let first = address.octets()[0];
    if port == 0 || first == 0 || first >= 224 {
        return Err(
            "policy endpoints require a concrete unicast IPv4 address and nonzero port".into(),
        );
    }
    Ok(())
}

pub fn parse_mac(text: &str) -> Result<[u8; 6], String> {
    let mut mac = [0u8; 6];
    let mut parts = text.split(':');
    for byte in &mut mac {
        let part = parts.next().ok_or("mac: expected xx:xx:xx:xx:xx:xx")?;
        if part.len() != 2 {
            return Err("mac: expected xx:xx:xx:xx:xx:xx".into());
        }
        *byte = u8::from_str_radix(part, 16).map_err(|_| "mac: not hexadecimal")?;
    }
    if parts.next().is_some() {
        return Err("mac: expected xx:xx:xx:xx:xx:xx".into());
    }
    if mac == [0; 6] || mac[0] & 1 != 0 {
        return Err("mac: must be a nonzero unicast address".into());
    }
    Ok(mac)
}

impl Policy {
    pub fn validate(&self) -> Result<(), String> {
        for (list, listener) in [(&self.egress, false), (&self.listeners, true)] {
            if list.len() > MAX_RULES {
                return Err(format!("at most {MAX_RULES} policy endpoints per list"));
            }
            let mut seen = BTreeSet::new();
            for rule in list {
                // The wildcard address is a bind capability of its own: it
                // is never a destination, and it does not stand for every
                // concrete listener address.
                if !(listener && rule.address.is_unspecified() && rule.port != 0) {
                    concrete(rule.address, rule.port)?;
                }
                if !seen.insert(rule) {
                    return Err("duplicate policy endpoint".into());
                }
            }
        }
        if let Some(dns) = &self.dns {
            concrete(dns.address, dns.port)?;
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

    fn matches(list: &[Endpoint], protocol: Protocol, to: SocketAddrV4) -> bool {
        list.iter()
            .any(|r| r.protocol == protocol && r.address == *to.ip() && r.port == to.port())
    }

    /// Whether binding `at` to receive from anyone is permitted.
    pub fn permits_listener(&self, protocol: Protocol, at: SocketAddrV4) -> bool {
        self.mode == Mode::Development || Self::matches(&self.listeners, protocol, at)
    }

    /// Whether the guest may reach `to`. `host_local` says whether an
    /// address is this host's own or on the subnet of one of its interfaces;
    /// it is only consulted for what `public_egress` would grant.
    pub fn permits_egress(
        &self,
        protocol: Protocol,
        to: SocketAddrV4,
        host_local: &mut dyn FnMut(Ipv4Addr) -> bool,
    ) -> bool {
        if self.mode == Mode::Development {
            return true;
        }
        if let Some(dns) = &self.dns
            && dns.port == to.port()
            && dns.address == *to.ip()
        {
            return true;
        }
        if self.public_egress && to.port() != 0 && is_public(*to.ip()) && !host_local(*to.ip()) {
            return true;
        }
        Self::matches(&self.egress, protocol, to)
    }

    /// Whether the guest gets a resolver at all.
    pub fn dns_enabled(&self) -> bool {
        self.mode == Mode::Development || self.dns.is_some()
    }
}

/// Whether `address` is globally reachable unicast: not in any of the
/// special-purpose blocks that `public_egress` never grants.
pub fn is_public(address: Ipv4Addr) -> bool {
    // (network, prefix length)
    const CLOSED: [(u32, u32); 14] = [
        (0x0000_0000, 8),  // this network
        (0x0a00_0000, 8),  // private
        (0x6440_0000, 10), // shared address space (CGNAT)
        (0x7f00_0000, 8),  // loopback
        (0xa9fe_0000, 16), // link-local, cloud metadata
        (0xac10_0000, 12), // private
        (0xc0a8_0000, 16), // private
        (0xe000_0000, 3),  // multicast, reserved, broadcast
        (0xc000_0000, 24), // IETF protocol assignments
        (0xc000_0200, 24), // documentation
        (0xc058_6300, 24), // 6to4 relay anycast
        (0xc612_0000, 15), // benchmarking
        (0xc633_6400, 24), // documentation
        (0xcb00_7100, 24), // documentation
    ];
    let value = u32::from(address);
    !CLOSED
        .iter()
        .any(|&(net, bits)| value >> (32 - bits) == net >> (32 - bits))
}

impl Config {
    pub fn parse(text: &str) -> Result<Self, String> {
        let config: Self = serde_json::from_str(text).map_err(|e| e.to_string())?;
        config.validate()?;
        Ok(config)
    }

    pub fn netmask(&self) -> u32 {
        u32::MAX << (32 - u32::from(self.prefix))
    }

    pub fn in_subnet(&self, address: Ipv4Addr) -> bool {
        (u32::from(address) ^ u32::from(self.gateway)) & self.netmask() == 0
    }

    pub fn validate(&self) -> Result<(), String> {
        parse_mac(&self.mac)?;
        if !(MIN_MTU..=MAX_MTU).contains(&self.mtu) {
            return Err(format!("mtu must be between {MIN_MTU} and {MAX_MTU}"));
        }
        if !(8..=30).contains(&self.prefix) {
            return Err("prefix must be between 8 and 30".into());
        }
        let mask = self.netmask();
        let hosts = [self.guest_ip, self.gateway, self.dns_ip];
        for (i, &host) in hosts.iter().enumerate() {
            let value = u32::from(host);
            let first = host.octets()[0];
            if first == 0 || first == 127 || first >= 224 {
                return Err("guest_ip, gateway and dns_ip must be unicast addresses".into());
            }
            if !self.in_subnet(host) || value & !mask == 0 || value & !mask == !mask {
                return Err("guest_ip, gateway and dns_ip must be hosts of one subnet".into());
            }
            if hosts[..i].contains(&host) {
                return Err("guest_ip, gateway and dns_ip must differ".into());
            }
        }
        if self.dns_aliases.len() > 8 {
            return Err("at most 8 dns_aliases".into());
        }
        for alias in &self.dns_aliases {
            let first = alias.octets()[0];
            if first == 0 || first == 127 || first >= 224 || self.in_subnet(*alias) {
                return Err("dns_aliases must be unicast addresses outside the subnet".into());
            }
        }
        self.policy.validate()?;
        if self.forwards.len() > MAX_RULES {
            return Err(format!("at most {MAX_RULES} forwards"));
        }
        let mut seen = BTreeSet::new();
        for f in &self.forwards {
            if f.host_port == 0 || f.guest_port == 0 {
                return Err("forward ports must be nonzero".into());
            }
            if f.guest_addr != self.guest_ip {
                return Err("forwards must target guest_ip".into());
            }
            let first = f.host_addr.octets()[0];
            if !f.host_addr.is_unspecified() && (first == 0 || first >= 224) {
                return Err("forward host_addr must be a unicast address or 0.0.0.0".into());
            }
            if !seen.insert((f.protocol, f.host_addr, f.host_port)) {
                return Err("duplicate forward".into());
            }
            let at = SocketAddrV4::new(f.host_addr, f.host_port);
            if !self.policy.permits_listener(f.protocol, at) {
                return Err(format!(
                    "forward {at} is not a declared listener of the policy"
                ));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base(policy: &str, extra: &str) -> String {
        format!(
            r#"{{"mac":"02:00:00:00:00:01","guest_ip":"10.0.2.15","prefix":24,
            "gateway":"10.0.2.2","dns_ip":"10.0.2.3"{extra},"policy":{policy}}}"#
        )
    }

    fn not_local(_: Ipv4Addr) -> bool {
        false
    }

    #[test]
    fn default_policy_denies_everything() {
        let c = Config::parse(&base("{}", "")).unwrap();
        assert_eq!(c.mtu, 1500);
        let to = SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 443);
        assert!(!c.policy.permits_egress(Protocol::Tcp, to, &mut not_local));
        assert!(!c.policy.permits_listener(Protocol::Tcp, to));
        assert!(!c.policy.dns_enabled());
    }

    #[test]
    fn development_allows_all_and_rejects_lists() {
        let c = Config::parse(&base(r#"{"mode":"development"}"#, "")).unwrap();
        let to = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 22);
        assert!(c.policy.permits_egress(Protocol::Udp, to, &mut not_local));
        assert!(c.policy.permits_listener(Protocol::Tcp, to));
        assert!(c.policy.dns_enabled());
        for bad in [
            r#"{"mode":"development","public_egress":true}"#,
            r#"{"mode":"development","dns":{"address":"1.1.1.1","port":53}}"#,
            r#"{"mode":"development","egress":[{"protocol":"tcp","address":"1.1.1.1","port":1}]}"#,
        ] {
            assert!(Config::parse(&base(bad, "")).is_err(), "{bad}");
        }
    }

    #[test]
    fn exact_rules_match_protocol_address_and_port() {
        let c = Config::parse(&base(
            r#"{"egress":[{"protocol":"tcp","address":"127.0.0.1","port":8080}],
                "dns":{"address":"9.9.9.9","port":53}}"#,
            "",
        ))
        .unwrap();
        let p = &c.policy;
        let lo = |port| SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
        assert!(p.permits_egress(Protocol::Tcp, lo(8080), &mut not_local));
        assert!(!p.permits_egress(Protocol::Udp, lo(8080), &mut not_local));
        assert!(!p.permits_egress(Protocol::Tcp, lo(8081), &mut not_local));
        // The resolver is reachable over both protocols, on its port only.
        let dns = |port| SocketAddrV4::new(Ipv4Addr::new(9, 9, 9, 9), port);
        assert!(p.permits_egress(Protocol::Udp, dns(53), &mut not_local));
        assert!(p.permits_egress(Protocol::Tcp, dns(53), &mut not_local));
        assert!(!p.permits_egress(Protocol::Tcp, dns(443), &mut not_local));
    }

    #[test]
    fn public_egress_excludes_special_and_host_local_networks() {
        let c = Config::parse(&base(r#"{"public_egress":true}"#, "")).unwrap();
        let p = &c.policy;
        let to = |a: [u8; 4]| SocketAddrV4::new(Ipv4Addr::from(a), 443);
        assert!(p.permits_egress(Protocol::Tcp, to([1, 1, 1, 1]), &mut not_local));
        assert!(p.permits_egress(Protocol::Udp, to([8, 8, 8, 8]), &mut not_local));
        for closed in [
            [0, 1, 2, 3],
            [10, 0, 0, 1],
            [100, 64, 0, 1],
            [100, 127, 255, 255],
            [127, 0, 0, 1],
            [169, 254, 169, 254],
            [172, 16, 0, 1],
            [172, 31, 255, 255],
            [192, 168, 1, 1],
            [224, 0, 0, 1],
            [240, 0, 0, 1],
            [255, 255, 255, 255],
            [192, 0, 0, 8],
            [192, 0, 2, 1],
            [192, 88, 99, 1],
            [198, 18, 0, 1],
            [198, 19, 255, 255],
            [198, 51, 100, 1],
            [203, 0, 113, 1],
        ] {
            assert!(
                !p.permits_egress(Protocol::Tcp, to(closed), &mut not_local),
                "{closed:?}"
            );
        }
        for open in [
            [100, 63, 0, 1],
            [100, 128, 0, 1],
            [172, 32, 0, 1],
            [198, 20, 0, 1],
        ] {
            assert!(
                p.permits_egress(Protocol::Tcp, to(open), &mut not_local),
                "{open:?}"
            );
        }
        // A public address of this host or on one of its links is refused.
        assert!(!p.permits_egress(Protocol::Tcp, to([1, 1, 1, 1]), &mut |_| true));
        // Port zero is never granted by the wide rule.
        let zero = SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 0);
        assert!(!p.permits_egress(Protocol::Udp, zero, &mut not_local));
    }

    #[test]
    fn forwards_need_a_declared_listener() {
        let forward = r#","forwards":[{"protocol":"tcp","host_addr":"0.0.0.0","host_port":8080,
            "guest_addr":"10.0.2.15","guest_port":80}]"#;
        assert!(Config::parse(&base("{}", forward)).is_err());
        // A concrete listener does not cover the wildcard bind, nor the reverse.
        let concrete = r#"{"listeners":[{"protocol":"tcp","address":"127.0.0.1","port":8080}]}"#;
        assert!(Config::parse(&base(concrete, forward)).is_err());
        let any = r#"{"listeners":[{"protocol":"tcp","address":"0.0.0.0","port":8080}]}"#;
        assert!(Config::parse(&base(any, forward)).is_ok());
        assert!(Config::parse(&base(r#"{"mode":"development"}"#, forward)).is_ok());
    }

    #[test]
    fn rejects_bad_shapes() {
        for (policy, extra) in [
            ("{}", r#","unknown":1"#),
            ("{}", r#","mtu":100"#),
            (
                r#"{"egress":[{"protocol":"tcp","address":"0.0.0.0","port":80}]}"#,
                "",
            ),
            (
                r#"{"egress":[{"protocol":"tcp","address":"224.0.0.1","port":80}]}"#,
                "",
            ),
            (
                r#"{"egress":[{"protocol":"tcp","address":"1.1.1.1","port":0}]}"#,
                "",
            ),
            (
                r#"{"listeners":[{"protocol":"tcp","address":"0.0.0.0","port":0}]}"#,
                "",
            ),
            (r#"{"dns":{"address":"0.0.0.0","port":53}}"#, ""),
            (r#"{"bogus":true}"#, ""),
        ] {
            assert!(
                Config::parse(&base(policy, extra)).is_err(),
                "{policy} {extra}"
            );
        }
        let dup = r#"{"egress":[{"protocol":"tcp","address":"1.1.1.1","port":80},
            {"protocol":"tcp","address":"1.1.1.1","port":80}]}"#;
        assert!(Config::parse(&base(dup, "")).is_err());
        assert!(parse_mac("02:00:00:00:00:01").is_ok());
        for mac in [
            "",
            "00:00:00:00:00:00",
            "01:00:00:00:00:01",
            "02:00:00:00:00",
            "zz:00:00:00:00:01",
        ] {
            assert!(parse_mac(mac).is_err(), "{mac}");
        }
        let same = r#"{"mac":"02:00:00:00:00:01","guest_ip":"10.0.2.2","prefix":24,
            "gateway":"10.0.2.2","dns_ip":"10.0.2.3"}"#;
        assert!(Config::parse(same).is_err());
        let off = r#"{"mac":"02:00:00:00:00:01","guest_ip":"10.0.3.15","prefix":24,
            "gateway":"10.0.2.2","dns_ip":"10.0.2.3"}"#;
        assert!(Config::parse(off).is_err());
    }
}
