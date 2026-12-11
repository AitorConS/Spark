# The user-mode network

`spark usernet` is the other end of a guest's network card when the VM has
no external switch: a router, a resolver and a NAT made only of ordinary
host sockets. It needs no privileges and runs on macOS, Linux and Windows.
It replaces libslirp, which the first Spark linked.

It is a separate process and never sees guest memory. The VMM starts it and
gives it two pipes: Ethernet frames from the guest on standard input, frames
to the guest on standard output, each as a `u32` big-endian length followed
by the frame (14 to 65536 bytes). A length outside that range ends the
process with an error. End of input ends it normally. Logs go to standard
error; the final counters are logged at exit.

Before any frame, standard output carries one start report, whose first
four bytes are a length no frame has: `0` once the configuration is read,
every listener is open and the process is confined; or `0xffffffff`, a
`u32` big-endian length and at most 4096 bytes of UTF-8 saying why it could
not start (a configuration that does not validate, a published port that
cannot be bound), after which the process exits with an error, its
listeners closed. The VMM runs no guest before the report: a failure, an
exit without one or 30 s of silence fails the VM's start with that reason
(state `Failed` under the API, a nonzero exit without it), and the helper
is ended and waited for.

    spark usernet --config <file> [--stats <file>]

With `--stats`, the counters are also written to that file (replaced in one
step) whenever they change, at most once a second.

Under `spark`, the process confines itself once it has bound its listeners:
network only, no files (see `security.md`).

## Configuration

JSON; unknown keys are rejected.

| Key | Type | Meaning |
|---|---|---|
| `mac` | `"xx:xx:xx:xx:xx:xx"` | the guest's MAC; nonzero, unicast |
| `mtu` | integer, 576–9000, default 1500 | link MTU |
| `guest_ip` | IPv4 | the guest's address; packets from any other source are dropped |
| `prefix` | integer, 8–30 | subnet prefix length |
| `gateway` | IPv4 | the router the guest sees |
| `dns_ip` | IPv4 | where the guest finds DNS |
| `dns_aliases` | up to 8 IPv4, default none | more addresses that serve DNS; they must be outside the subnet |
| `forwards` | up to 64, default none | published ports |
| `policy` | object, default `{}` | what the guest may reach |

`guest_ip`, `gateway` and `dns_ip` must be three different hosts of the same
subnet.

A forward is `{"protocol": "tcp"|"udp", "host_addr", "host_port",
"guest_addr", "guest_port"}`. `guest_addr` must be `guest_ip`, ports are
nonzero, `host_addr` is a unicast address or `0.0.0.0`, and
`(protocol, host_addr, host_port)` may appear once. Two UDP forwards cannot
share a guest port. Every forward must be a declared listener of the policy
(below) unless the mode is `development`.

The policy:

| Key | Default | Meaning |
|---|---|---|
| `mode` | `"hardened"` | `"development"` enforces nothing |
| `public_egress` | `false` | TCP and UDP to every public IPv4 address |
| `egress` | `[]` | up to 64 exact `{"protocol", "address", "port"}` destinations |
| `dns` | none | `{"address", "port"}`: the resolver queries go to |
| `listeners` | `[]` | up to 64 `{"protocol", "address", "port"}` the forwards may bind |

Endpoints need a concrete unicast address (first octet 1–223) and a nonzero
port; `0.0.0.0` is accepted only in `listeners`, where it is a bind address
of its own and does not stand for every concrete address. Duplicates are
rejected. `development` cannot be combined with `egress`, `listeners`, `dns`
or `public_egress`, so that a list is never taken for something enforced.

Example, as `spark` generates it for the daemon's default network:

```json
{"mac":"02:00:00:00:00:01","mtu":1500,
 "guest_ip":"10.0.2.15","prefix":24,"gateway":"10.0.2.2","dns_ip":"10.0.2.3",
 "forwards":[{"protocol":"tcp","host_addr":"127.0.0.1","host_port":8080,
              "guest_addr":"10.0.2.15","guest_port":80}],
 "policy":{"mode":"hardened","public_egress":true,
           "listeners":[{"protocol":"tcp","address":"127.0.0.1","port":8080}]}}
```

## What the guest can reach

Every destination is first translated to where it really is on the host,
then checked against the policy, and only then is a host socket opened.

| Guest destination | Becomes |
|---|---|
| `dns_ip` or an alias, port 53 | the resolver (see DNS); any other port leads nowhere |
| `gateway`, any port | the host's loopback, same port |
| another address of the subnet, `0.x`, multicast and above | nowhere |
| anything else | itself |

The policy then allows a destination when any of these holds:

1. the mode is `development`;
2. it is exactly the `dns` endpoint (either protocol);
3. `public_egress` is set, the address is public, and it is not one of this
   host's own addresses nor on the subnet of one of its interfaces;
4. it matches an `egress` rule exactly (protocol, address, port).

So the default policy (`{}`) allows nothing, and reaching a service on the
host's loopback through `gateway` takes an explicit `egress` rule for
`127.0.0.1` and its port.

"Public" excludes: `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`,
`127.0.0.0/8`, `169.254.0.0/16` (link-local and cloud metadata),
`172.16.0.0/12`, `192.168.0.0/16`, `192.0.0.0/24`, `192.0.2.0/24`,
`192.88.99.0/24`, `198.18.0.0/15`, `198.51.100.0/24`, `203.0.113.0/24` and
`224.0.0.0/3`. The host's interface list is re-read at most once a second;
if it cannot be read, every address counts as the host's (nothing is granted
by `public_egress`). An interface that reports a prefix shorter than /8
counts as its address alone.

A refused TCP connection is answered with a reset; a refused UDP datagram is
dropped. Both are counted (`drop_policy_tcp`, `drop_policy_udp`).

## Protocols

- **ARP**: answered for `gateway` and `dns_ip` only.
- **ICMP**: echo to `gateway` and `dns_ip` is answered. Nothing is sent to
  the outside: there is no ping beyond the router.
- **TCP**: each connection of the guest is terminated here and carried by a
  host `TcpStream`; the guest's SYN is answered once the host connection
  exists, so a refused or unreachable destination resets the guest. Data is
  relayed with back-pressure in both directions, half-close is carried
  through in both directions, and Nagle is off on the guest side.
- **UDP**: one host socket per guest source port, remembering up to 32
  remote endpoints; replies are accepted from endpoints the guest has
  written to.
- **DNS**: queries to `dns_ip` or an alias go to `policy.dns` when set;
  otherwise, when the mode is `development`, to the host's first IPv4
  resolver in `/etc/resolv.conf`, or (where there is no such file, as on
  Windows) they are answered from the host's own name lookup, A records
  only. In `hardened` mode without `policy.dns` the guest has no resolver.
  The answer comes back from the address that was asked.
- **Forwards**: a host listener per forward; an accepted TCP connection or
  a received datagram enters the guest at `guest_ip:guest_port`. A peer on
  the host's loopback appears to the guest as `gateway`.
- **IPv4 only.** IPv6, IP fragments and every other EtherType are dropped
  and counted. There is no DHCP server: Jerboa guests are configured
  statically.

## Limits

| Limit | Value |
|---|---|
| TCP flows at once, including those connecting | 512 |
| host connections not yet established | 128 |
| buffer per TCP flow and direction | 128 KiB |
| UDP flows (guest source ports), besides forwards | 256 |
| remote endpoints remembered per UDP flow | 32 |
| output queued for the guest | 4 MiB |
| frames of the guest waiting for the stack | 4096 |
| name lookups in flight | 64 |
| host connect timeout | 30 s |
| idle established TCP flow | 2 h |
| idle TCP flow that is closing | 4 min |
| idle UDP flow | 60 s |

Beyond a limit, new flows are refused and counted (`drop_flow_limit`), input
and output are dropped and counted (`drop_input_overflow`,
`drop_output_overflow`). Nothing grows with what the guest sends.

## Counters

`guest_frames_in`, `guest_bytes_in`, `guest_frames_out`, `guest_bytes_out`,
`tcp_flows_active`, `tcp_flows_opened`, `tcp_flows_inbound`,
`tcp_bytes_to_host`, `tcp_bytes_to_guest`, `udp_flows_active`,
`udp_datagrams_to_host`, `udp_datagrams_to_guest`, `dns_queries`,
`drop_malformed`, `drop_spoofed_source`, `drop_unsupported`,
`drop_fragment`, `drop_policy_tcp`, `drop_policy_udp`, `drop_flow_limit`,
`drop_input_overflow`, `drop_output_overflow`, `drop_host_busy`,
`tcp_connect_failed`, `tcp_timeouts`.

## Differences from libslirp as the first Spark used it

- No DHCP, no TFTP, no SMB, no built-in DNS proxy at a fixed `10.0.2.3`
  beyond what `dns_ip` configures; no IPv6.
- No outbound ICMP.
- The policy is checked here, in the process that opens the sockets; the
  first Spark needed a second "socket gate" process for that because
  libslirp opened sockets itself.
- TCP connections are established on the host before the guest's SYN is
  answered, so the guest sees a refusal as a reset instead of a connection
  that opens and then closes.
- Frames carry no virtio-net header: checksums and segmentation are the
  device's work in the VMM.
- The interface, the configuration and the counters are Spark's own.

## Tests

`cargo test -p spark-usernet`: 18 unit tests (policy, framing and start
reports, packet parsing, resolver file) and 14 integration tests that drive
the engine and the real binary with a scripted guest: policy allow and
deny, host refusal and reset, large transfers in both directions, UDP relay
and filtering, DNS under both addresses, TCP and UDP forwards, ARP and
ping, floods and malformed frames, a bad frame length, a published port
already taken failing the start with nothing left listening. They run on
macOS. On Linux ARM64 the helper has run as part of `tests/nested-kvm` (a
published TCP port, confined and not), but not this suite; on Windows the
crate has only been type-checked.
