# Connect hosts by virtual IP

[简体中文](overlay.zh-CN.md) · [Device pairing](device.md) · [Protocol](protocol.md) · [Metrics](metrics.md)

This guide covers the offline `role network` mode introduced in 0.4.
For live enrollment, group access and expiring membership, see
[self-hosted device networks](control.md).

Offline plans connect 2–32 trusted hosts at layer three.
Each host runs one `role network` process with a Linux TUN or macOS utun
interface. Applications can use TCP, UDP, ICMP and ICMPv6 on the assigned
addresses. Existing port tunnels can run separately.

**Choose the trust boundary first.** Every pair in a generated network is
authorized to communicate. Peers can reach any service your host firewall
allows on the virtual address, including wildcard listeners. To restrict
ports or users, configure the host firewall or use [numbered services](ports.md).
This example configures host routes only. To add subnets, source-specific exits
or internal DNS, follow the [gateway guide](gateways.md). For UDP registration
and fixed chains, see [relay plans](relay-plan.md). Ethernet broadcast is outside
the scope of this layer-three interface.

## Generate private node directories

Check for `network: true` and `device_tls: true` in `flayer version --json`
on both hosts. On a trusted provisioning machine, try the following offline.
The underlay IPs come from documentation ranges. Before deploying, replace
them with mutually reachable addresses assigned to the two machines. Choose
virtual ranges that do not overlap other networks you use. Start in an empty
private directory. The subshell stops if `hosts.plan` already exists.

```sh
(
set -eC
umask 077
cat > hosts.plan <<'EOF'
ipv4 100.80.0.0/24
ipv6 fd42:1234::/64
mtu 1280
transport udp
path-mtu 1280
mode best
node east 192.0.2.1:21000 1
node west 192.0.2.2:22000 2
EOF
flayer network init hosts.plan hosts
flayer check hosts/east
flayer check hosts/west
flayer network show hosts/east
flayer network show hosts/west --json
flayer network route hosts/east 100.80.0.2
flayer network route hosts/west fd42:1234::1
)
```

| Node | Virtual IPv4 | Virtual IPv6 | UDP listener port |
| --- | --- | --- | --- |
| east | `100.80.0.1` | `fd42:1234::1` | 21001 |
| west | `100.80.0.2` | `fd42:1234::2` | 22000 |

Each `init` generates a fresh random network ID and two independent private
keys for each pair. It validates the complete directory before publishing
and refuses to replace an existing destination. Keep the original directories
to preserve identity. Transfer only `hosts/east` to east and `hosts/west` to
west over a trusted channel. Protect all copies on the provisioning machine.
Directories use mode 0700 and files 0600. Each node directory includes a
`.gitignore` to prevent accidental staging. Keep plans, node directories,
permit state and logs out of public repositories.

In the east directory, `flayer.local.conf` assigns the local addresses and
lists peers. `west.conf` contains paths and the pinned key for west.
`west.key` is **east's private key** for that pairing. Compare
`flayer device-id hosts/east/west.conf` on east with
`flayer device-id hosts/west/east.conf` on west over a trusted channel.
Peer files support inspection and permit issuance. Run the whole node directory.

## Bring up the host link

Run `flayer doctor hosts/east` or `flayer doctor hosts/west` on the relevant
host. It checks configuration, device keys and local underlay addresses
offline, without binding ports or installing routes. Limit the actual
underlay ports to expected sources and review the firewall on the new interface.

- Linux needs `/dev/net/tun`, kernel TUN support and `CAP_NET_ADMIN` in the
  target network namespace. The default is a free `flayerN` interface.
  For a fixed name set `interface flayer7` in the top-level config.
- macOS uses the system utun control socket and requires permission to create
  the interface and configure addresses and routes. Use `auto` or an unused
  `utunN`. macOS testing covers compilation and the unprivileged adapter.
  Privileged utun creation and cleanup remain unverified.
- Use a trusted installed executable and protected configuration directory.
  The consoles and user service helper do not grant these permissions.
  Keep network administration privileges away from the GUI and interpreters.

In appropriately authorized environments run `flayer run hosts/east` and
`flayer run hosts/west` on their respective machines. `ready` indicates local
startup. After both peers pair and report `path-up`, try `ping 100.80.0.2`
from east or `ping -6 fd42:1234::2` on Linux. Applications can now connect
to those addresses. Stop with Ctrl+C or SIGTERM. The OS removes routes
attached to the nonpersistent interface when it closes.

By default, each configured host gets an IPv4 `/32` or IPv6 `/128`. Startup rejects
occupied interface names, assigned addresses and conflicting host routes.
These specific routes can still take precedence over a broader VPN, LAN or
carrier route. Pick nonoverlapping ranges. The process leaves default routes,
DNS, system IP forwarding and firewall settings alone. A revoked peer's
host route remains in place and packets to that peer are dropped. After
shutdown the original system routing table determines where traffic goes.

## Address and path settings

| Directive | Behavior |
| --- | --- |
| `ipv4 CIDR`, `ipv6 CIDR` | Specify at least one aligned RFC 1918, shared `100.64.0.0/10` or IPv6 ULA subnet. Longest prefixes are /30 and /126. These are allocation pools only. |
| `node NAME IP:BASE [SLOT]` | Primary path 1. Names are 1–40 ASCII letters, digits, underscores or hyphens and must remain unique ignoring case. Use `[IP]:BASE` for IPv6. |
| `link NAME ID IP:BASE` | Extra paths 2–32. Each node needs the same IDs and matching underlay family per ID. |
| `transport udp\|tcp` | UDP by default. Each listener uses the local base plus the remote slot minus one. With TCP the earlier name in ASCII order dials from an ephemeral port. |
| `mtu N`, `path-mtu N` | Inner IP packet size 1280–1500, default 1280. UDP has a separate outer budget, default 1280, minimum 576. Remove `path-mtu` when switching to TCP. Larger inner packets use [transport fragmentation](transport.md). |
| `mode MODE` | Defaults to `best`. All ten scheduling policies are available. Each direction of a pair makes independent decisions. `auto` observes the aggregate traffic for that direction. |
| Optional path settings | Endpoint semantics for `standby`, `weight`, `capacity`, `cost`, `limit`, `probe-ms`, `idle-probe-ms`, `rekey-seconds` and encrypted `cipher` choices. Each peer and path has a separate `limit` counter. |

Slots 1–254 are decimal offsets shared by both families. They must fit the
pool and avoid the IPv4 broadcast address. Explicit slots are reserved first.
Remaining names in ASCII order fill the lowest free slots. Reordering plan
lines preserves addresses. Pin slots to preserve assignments when membership
changes. Reinitializing with the same slots still replaces all keys and the network ID.

For a second link add `link east 2 198.51.100.1:23000` and
`link west 2 198.51.100.2:24000` before provisioning. Replace `mode best`
with `mode duplicate` to send redundant copies at extra cost. Each direction
has a separate replay window. Packets arriving without a usable path are dropped.
An existing TCP connection may survive path loss if both endpoints and the
applications remain up and the surviving path recovers before timeout.

## Authorization, changes and status

- The handshake binds the network ID, virtual addresses at both ends and MTU.
  In a host-only plan, egress requires a local source and an assigned destination. Ingress checks
  the authenticated peer's source and a local destination after decryption.
  With gateway settings, both addresses must match the peer's authorized resources.
  Use plain IPv4 headers and IPv6 base headers, optionally with an IPv6
  Fragment header directly preceding TCP, UDP or ICMPv6. IPv4 options,
  IPv6 routing headers and other unsupported extensions are rejected.
- `network show` and `network route` inspect files. `allowed` is a bitmask,
  so 3 means paths 1 and 2. Live paths need health and budget too.
  Endpoints may choose different strategies. Traffic requires a path allowed
  on both sides. Individual peer files support local `quota` and
  [signed permits](device.md).
- Atomically replace peer files and send `SIGUSR2`. Set `peer-key revoked`,
  replace a verified public key or change `ip-policy best all` to
  `ip-policy adaptive 1,2`. The node checks all peers and reserves required
  permit locks before installing changes. New identities must pair again.
  Restart for changes to the network ID, membership, host assignments, MTU,
  local key, path addresses or transport. Revoke a lost device on every peer.
- `SIGHUP` reloads grants independently. Unchanged valid grants are no-ops.
  One peer's error does not block another peer's withdrawal. Check each
  `network-permit` result. Revision floors persist per device pair.
  Separate files do not form a filesystem transaction. Inspect all revisions
  after storage errors.
- `SIGUSR1` reports each peer's `live` and `enabled` masks and key state.
  In `summary`, `tx_packets` counts inner packets with every fragment accepted
  by a transport. `rx_packets` counts successful writes to the interface.
  Both exclude extra outer copies. `dropped` counts IP rejections, unavailable
  paths and interface write failures, excluding driver drops and network loss.
  [Metrics](metrics.md) omit host names and IPs.

## Test without privileges

For paired throughput, CPU and memory measurements, use the
[virtual network benchmark](overlay-performance.md).

`flayer run NODE --tun-fd N` accepts an inherited endpoint of an anonymous,
connected `AF_UNIX SOCK_DGRAM` socket pair (descriptor 3 or above). Each
message carries one raw IP packet without a family prefix. This adapter
opens no system interface and installs no routes. Try local loopback checks with

```sh
ctest --test-dir build -R '^(tun_io|overlay_)' --output-on-failure
python3 tests/overlay_scale.py build/flayer --nodes 32 --transport udp
python3 tests/overlay_scale.py build/flayer --nodes 32 --transport tcp
```

For site-to-site coverage, add `--gateways` to the scale command. Each node
imports every other LAN, exports its own IPv4 and IPv6 LAN to each peer and
checks A and AAAA answers on loopback. At 32 nodes this exercises 124 entries
per node. Add `--idle-seconds 10` to sample the sum of endpoint CPU time after
traffic settles and verify that packets still flow afterwards. Set
`--idle-probe-ms 75` and then `--idle-probe-ms 1000` in separate runs to
compare `economy` at the same active interval. CPU is expressed as a percentage
of one core for all processes together. Peak RSS is per process over its
lifetime. The tests use socketpairs and leave host interfaces alone.

The baseline `overlay_linux` test changes only two fresh network namespaces. It requires
Python 3.12+, iproute2, iputils-ping, TUN, veth and suitable privileges.
It skips if prerequisites are absent. In a disposable Linux VM use
`FLAYER_TEST_REQUIRE_TUN=1 ctest --test-dir build -R '^overlay_linux$' --no-tests=error --output-on-failure`
to require execution.

For a longer transfer in the same type of disposable Linux VM, each run
interrupts and restores the two private links six times in total. It checks
32 MiB per direction on one TCP connection and counts missing and duplicate
1200-byte UDP datagrams on the other address family during key rotation.
Each run uses a fresh pair of network namespaces. Results describe this
topology only.

```sh
python3 tests/overlay_transfer.py build/flayer --transport udp
python3 tests/overlay_transfer.py build/flayer --transport tcp
```

To exercise several real TUN devices on the same disposable Linux VM,
also enable kernel bridge support. The optional test uses a private namespace
per host plus one for two switches. It checks 1500-byte inner packets for
every ordered pair on IPv4 and IPv6, takes one switch down, repeats the
checks on the surviving link and restores both links before a final pass.

```sh
python3 tests/overlay_scale_linux.py build/flayer --nodes 4 --transport udp
python3 tests/overlay_scale_linux.py build/flayer --nodes 4 --transport tcp
```

The range is 2–32 nodes. This single-kernel fixture can need
`2 × N × (N − 1)` IPv4 neighbor entries. At 32 nodes that is 1,984
entries. If the guest reports ARP table overflow, use fewer nodes or a
test VM with sufficient neighbor capacity. The script never changes
system limits. A full set of successful transfers after path convergence
does not measure the interruption itself.
