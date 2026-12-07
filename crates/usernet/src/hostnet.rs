// SPDX-License-Identifier: Apache-2.0
//! What the host's own network looks like: its interface addresses and
//! subnets, and its resolver.
//!
//! `public_egress` grants public addresses, and a public address can be this
//! host's own or on one of its links (a host on a public subnet). Those are
//! refused, so the list of local networks is needed; no portable API in the
//! standard library provides it, which is why this module calls the
//! operating system directly.

use std::io;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

/// An interface address and its netmask, both in host byte order.
pub type Network = (u32, u32);

/// A prefix shorter than /8 (tunnels that report no mask) counts as the
/// address alone, as in Spark.
fn widen(address: u32, mask: u32) -> Network {
    if mask < 0xff00_0000 {
        (address, u32::MAX)
    } else {
        (address, mask)
    }
}

#[cfg(unix)]
fn read_networks() -> io::Result<Vec<Network>> {
    fn v4(addr: *const libc::sockaddr) -> Option<u32> {
        if addr.is_null() {
            return None;
        }
        // SAFETY: a non-null `sockaddr` from `getifaddrs` is at least as
        // large as its family field, and as large as `sockaddr_in` when the
        // family is AF_INET. Netmasks on some systems carry no family, so
        // the caller decides whether the address is meaningful.
        unsafe {
            let sin = addr.cast::<libc::sockaddr_in>();
            Some(u32::from_be((*sin).sin_addr.s_addr))
        }
    }
    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: `list` is a valid out-pointer; the list is freed below.
    if unsafe { libc::getifaddrs(&mut list) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut out = Vec::new();
    let mut cursor = list;
    while !cursor.is_null() && out.len() < 256 {
        // SAFETY: `cursor` is a node of the list `getifaddrs` returned.
        let entry = unsafe { &*cursor };
        cursor = entry.ifa_next;
        if entry.ifa_addr.is_null() {
            continue;
        }
        // SAFETY: a non-null address of a node `getifaddrs` returned.
        let family = unsafe { (*entry.ifa_addr).sa_family };
        if i32::from(family) != libc::AF_INET {
            continue;
        }
        let Some(address) = v4(entry.ifa_addr) else {
            continue;
        };
        out.push(widen(address, v4(entry.ifa_netmask).unwrap_or(u32::MAX)));
        #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
        let peer = entry.ifa_dstaddr;
        #[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "freebsd")))]
        let peer = entry.ifa_ifu;
        if entry.ifa_flags & libc::IFF_POINTOPOINT as libc::c_uint != 0
            && !peer.is_null()
            // SAFETY: checked for null.
            && i32::from(unsafe { (*peer).sa_family }) == libc::AF_INET
            && let Some(far) = v4(peer)
        {
            out.push((far, u32::MAX));
        }
    }
    // SAFETY: the list returned by `getifaddrs`, freed once.
    unsafe { libc::freeifaddrs(list) };
    Ok(out)
}

#[cfg(windows)]
fn read_networks() -> io::Result<Vec<Network>> {
    use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_SUCCESS};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST,
        GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, SOCKADDR_IN};

    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    let mut size: u32 = 16 * 1024;
    // u64 elements keep the buffer aligned for the structures written to it.
    let mut buffer: Vec<u64> = Vec::new();
    for _ in 0..4 {
        buffer.resize((size as usize).div_ceil(8), 0);
        // SAFETY: `buffer` holds at least `size` writable bytes, suitably
        // aligned, and `size` is a valid in/out pointer.
        let status = unsafe {
            GetAdaptersAddresses(
                u32::from(AF_INET),
                flags,
                std::ptr::null(),
                buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
                &mut size,
            )
        };
        if status == ERROR_BUFFER_OVERFLOW {
            continue;
        }
        if status != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        let mut out = Vec::new();
        let mut adapter = buffer.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        while !adapter.is_null() && out.len() < 256 {
            // SAFETY: a node of the list the system wrote into `buffer`,
            // which is alive and unmodified.
            let a = unsafe { &*adapter };
            let mut unicast = a.FirstUnicastAddress;
            while !unicast.is_null() && out.len() < 256 {
                // SAFETY: as above; the node lies inside `buffer`.
                let u = unsafe { &*unicast };
                let sockaddr = u.Address.lpSockaddr;
                if !sockaddr.is_null()
                    && u.Address.iSockaddrLength as usize >= size_of::<SOCKADDR_IN>()
                    // SAFETY: non-null and at least a `sockaddr` long.
                    && unsafe { (*sockaddr).sa_family } == AF_INET
                {
                    // SAFETY: an AF_INET address of sufficient length;
                    // every view of the address union has the same size.
                    let raw = unsafe { (*sockaddr.cast::<SOCKADDR_IN>()).sin_addr.S_un.S_addr };
                    let bits = u32::from(u.OnLinkPrefixLength).min(32);
                    let mask = if bits == 0 {
                        0
                    } else {
                        u32::MAX << (32 - bits)
                    };
                    out.push(widen(u32::from_be(raw), mask));
                }
                unicast = u.Next;
            }
            adapter = a.Next;
        }
        return Ok(out);
    }
    Err(io::Error::other("the adapter list kept growing"))
}

#[cfg(not(any(unix, windows)))]
fn read_networks() -> io::Result<Vec<Network>> {
    Err(io::ErrorKind::Unsupported.into())
}

/// What a process outside reads about the host on behalf of this one,
/// where this one may not ask the host itself (a confined helper on
/// Windows: its token is refused the interface list and the resolver).
struct Provided {
    resolver: Option<Ipv4Addr>,
    networks: Vec<Network>,
}

static PROVIDED: std::sync::Mutex<Option<Provided>> = std::sync::Mutex::new(None);

/// The host's resolver and local networks as one line of text, for
/// [`follow`] in another process.
pub fn describe() -> String {
    let resolver = system_resolver().map_or("-".to_string(), |ip| ip.to_string());
    let networks: Vec<String> = read_networks()
        .unwrap_or_default()
        .iter()
        .map(|&(net, mask)| format!("{}/{}", Ipv4Addr::from(net), Ipv4Addr::from(mask)))
        .collect();
    format!("{resolver};{}", networks.join(","))
}

fn parse_description(line: &str) -> Option<Provided> {
    let (resolver, networks) = line.trim().split_once(';')?;
    let resolver = match resolver {
        "-" => None,
        text => Some(text.parse().ok()?),
    };
    let networks = networks
        .split(',')
        .filter(|item| !item.is_empty())
        .map(|item| {
            let (net, mask) = item.split_once('/')?;
            Some((
                u32::from(net.parse::<Ipv4Addr>().ok()?),
                u32::from(mask.parse::<Ipv4Addr>().ok()?),
            ))
        })
        .collect::<Option<Vec<Network>>>()?;
    Some(Provided { resolver, networks })
}

/// From here on the host's resolver and networks are what `source` says
/// ([`describe`] lines, the latest standing), and the host is not asked.
/// Returns once the first line is in. If the source ends the last line
/// stands.
pub fn follow(source: impl io::Read + Send + 'static) -> io::Result<()> {
    use io::BufRead;
    let mut lines = io::BufReader::new(source).lines();
    let bad = || io::Error::new(io::ErrorKind::InvalidData, "host description");
    let first = lines.next().ok_or_else(bad)??;
    *PROVIDED.lock().unwrap() = Some(parse_description(&first).ok_or_else(bad)?);
    std::thread::Builder::new()
        .name("host-info".into())
        .spawn(move || {
            for line in lines.map_while(Result::ok) {
                if let Some(provided) = parse_description(&line) {
                    *PROVIDED.lock().unwrap() = Some(provided);
                }
            }
        })?;
    Ok(())
}

/// The host's local networks, read again at most once a second.
#[derive(Default)]
pub struct LocalNetworks {
    networks: Vec<Network>,
    read_at: Option<Instant>,
}

impl LocalNetworks {
    /// Whether `address` is one of the host's own or on the subnet of one
    /// of its interfaces. When the list cannot be read the answer is yes:
    /// the grant this guards fails closed.
    pub fn contains(&mut self, address: Ipv4Addr) -> bool {
        if let Some(provided) = PROVIDED.lock().unwrap().as_ref() {
            let value = u32::from(address);
            return provided
                .networks
                .iter()
                .any(|&(net, mask)| (value ^ net) & mask == 0);
        }
        let stale = self
            .read_at
            .is_none_or(|at| at.elapsed() >= Duration::from_secs(1));
        if stale {
            match read_networks() {
                Ok(networks) => {
                    self.networks = networks;
                    self.read_at = Some(Instant::now());
                }
                Err(_) => {
                    self.read_at = None;
                    return true;
                }
            }
        }
        let value = u32::from(address);
        self.networks
            .iter()
            .any(|&(net, mask)| (value ^ net) & mask == 0)
    }
}

/// The first IPv4 resolver of `resolv.conf` text.
pub fn parse_resolv_conf(text: &str) -> Option<Ipv4Addr> {
    text.lines().find_map(|line| {
        let mut words = line.split_whitespace();
        if words.next()? != "nameserver" {
            return None;
        }
        words.next()?.parse().ok()
    })
}

/// The resolver the host itself uses: the first of `resolv.conf` on Unix,
/// the first IPv4 server of a connected adapter on Windows. Read once, as
/// the network starts. (On Windows the system's own lookup would be the
/// faithful choice, but it is a service another process provides, and a
/// confined helper may not talk to it.)
pub fn system_resolver() -> Option<Ipv4Addr> {
    if let Some(provided) = PROVIDED.lock().unwrap().as_ref() {
        return provided.resolver;
    }
    #[cfg(unix)]
    return parse_resolv_conf(&std::fs::read_to_string("/etc/resolv.conf").ok()?);
    #[cfg(windows)]
    return adapter_resolver();
    #[cfg(not(any(unix, windows)))]
    None
}

#[cfg(windows)]
fn adapter_resolver() -> Option<Ipv4Addr> {
    use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_SUCCESS};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST, GAA_FLAG_SKIP_UNICAST,
        GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::Networking::WinSock::{AF_INET, SOCKADDR_IN};

    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_UNICAST;
    let mut size: u32 = 16 * 1024;
    // u64 elements keep the buffer aligned for the structures written to it.
    let mut buffer: Vec<u64> = Vec::new();
    for _ in 0..4 {
        buffer.resize((size as usize).div_ceil(8), 0);
        // SAFETY: `buffer` holds at least `size` writable bytes, suitably
        // aligned, and `size` is a valid in/out pointer.
        let status = unsafe {
            GetAdaptersAddresses(
                u32::from(AF_INET),
                flags,
                std::ptr::null(),
                buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
                &mut size,
            )
        };
        if status == ERROR_BUFFER_OVERFLOW {
            continue;
        }
        if status != ERROR_SUCCESS {
            return None;
        }
        let mut adapter = buffer.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        while !adapter.is_null() {
            // SAFETY: a node of the list the system wrote into `buffer`,
            // which is alive and unmodified.
            let a = unsafe { &*adapter };
            let mut server = if a.OperStatus == IfOperStatusUp {
                a.FirstDnsServerAddress
            } else {
                std::ptr::null_mut()
            };
            while !server.is_null() {
                // SAFETY: as above; the node lies inside `buffer`.
                let s = unsafe { &*server };
                let sockaddr = s.Address.lpSockaddr;
                if !sockaddr.is_null()
                    && s.Address.iSockaddrLength as usize >= size_of::<SOCKADDR_IN>()
                    // SAFETY: non-null and at least a `sockaddr` long.
                    && unsafe { (*sockaddr).sa_family } == AF_INET
                {
                    // SAFETY: an AF_INET address of sufficient length;
                    // every view of the address union has the same size.
                    let raw = unsafe { (*sockaddr.cast::<SOCKADDR_IN>()).sin_addr.S_un.S_addr };
                    let address = Ipv4Addr::from(u32::from_be(raw));
                    // The loopback stub of a local forwarder is no use to
                    // a process that may not reach this host's services.
                    if !address.is_loopback() && !address.is_unspecified() {
                        return Some(address);
                    }
                }
                server = s.Next;
            }
            adapter = a.Next;
        }
        return None;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The host running the tests has a network, and with it a resolver.
    #[test]
    #[cfg(windows)]
    fn a_connected_host_names_its_resolver() {
        let resolver = system_resolver();
        eprintln!("resolver: {resolver:?}");
        assert!(resolver.is_some_and(|ip| !ip.is_loopback()));
    }

    #[test]
    fn a_description_survives_the_trip() {
        let provided =
            parse_description("10.0.0.2;127.0.0.0/255.0.0.0,192.168.1.7/255.255.255.0\n").unwrap();
        assert_eq!(provided.resolver, Some(Ipv4Addr::new(10, 0, 0, 2)));
        assert_eq!(provided.networks.len(), 2);
        assert_eq!(provided.networks[1].1, 0xffff_ff00);
        let none = parse_description("-;").unwrap();
        assert!(none.resolver.is_none() && none.networks.is_empty());
        assert!(parse_description("nonsense").is_none());
        assert!(parse_description("-;1.2.3.4").is_none());
        // What this host says of itself parses.
        assert!(parse_description(&describe()).is_some());
    }

    #[test]
    fn loopback_is_local_and_documentation_is_not() {
        let mut local = LocalNetworks::default();
        assert!(local.contains(Ipv4Addr::LOCALHOST));
        assert!(!local.contains(Ipv4Addr::new(203, 0, 113, 7)));
    }

    #[test]
    fn short_prefixes_count_as_the_address_alone() {
        assert_eq!(widen(0x0102_0304, 0), (0x0102_0304, u32::MAX));
        assert_eq!(widen(0x0102_0304, 0xff00_0000), (0x0102_0304, 0xff00_0000));
    }

    #[test]
    fn reads_the_first_ipv4_nameserver() {
        let text = "# comment\nsearch lan\nnameserver fe80::1\nnameserver 192.168.1.1\nnameserver 8.8.8.8\n";
        assert_eq!(parse_resolv_conf(text), Some(Ipv4Addr::new(192, 168, 1, 1)));
        assert_eq!(parse_resolv_conf("options edns0\n"), None);
    }
}
