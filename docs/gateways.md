# Subnets, exit nodes and internal DNS

[简体中文](gateways.zh-CN.md) · [Offline setup](overlay.md) · [Managed grants and upgrades](control-routes.md) · [Relay plans](relay-plan.md)

Start with two working virtual hosts. The examples use `hosts/east` and `hosts/west`
from the offline guide. East has `100.80.0.1` and `fd42:1234::1`. West uses slot 2.
Substitute your own node directories on managed networks. Keep only the local
node directory and credentials on each machine.

## Connect one subnet

West can reach `10.27.8.0/24` and east needs `10.27.8.10`. Check both virtual pools,
the underlay, the LANs and your management network for overlaps. Arrange return
routing or scoped NAT on the west side. For instance, to preserve source addresses
the LAN must know how to reach east's virtual IP via west. Configure forwarding
and firewall policy on the host. Flayer leaves these settings alone. A gateway can
speak for its entire authorized prefix. Grant this authority only to a trusted peer.

The following blocks create new files. If a file exists, back it up and merge the
relevant lines. Each side describes its own direction.

On east, run

```sh
(
set -eC
umask 077
cat > hosts/east/network.local.conf <<'EOF'
route west 10.27.8.0/24
dns 127.0.0.1:15353
EOF
flayer check hosts/east
flayer network show hosts/east --json
flayer network route hosts/east 10.27.8.10
)
```

On west, run

```sh
(
set -eC
umask 077
cat > hosts/west/network.local.conf <<'EOF'
export east 10.27.8.0/24
EOF
flayer check hosts/west
flayer network show hosts/west --json
)
```

Managed networks also need [matching owner grants](control-routes.md). Sync both
devices before checking the route. Look for `requested`, `granted` and `effective`
on both sides. They reflect the local choice, resource authorization and the
result with peer policy applied. Expect `peer=west` on east. These commands read
local files only. They cannot establish connectivity.

Run `flayer doctor hosts/west` and `flayer doctor hosts/east` on the corresponding
nodes. With the [required interface privileges](overlay.md), start
`flayer run hosts/west` first and then `flayer run hosts/east`. Also run the sync
helper for managed nodes. Wait for `path-up` on both machines. On Linux, check
`ip route get 10.27.8.10` on east, then test a permitted service on the LAN.

## Site-to-site traffic and exits

Append the relevant rows to each file and check both sides.

| Goal | east | west |
| --- | --- | --- |
| Let west reach east's LAN as well | `export west 10.31.9.0/24` | `route east 10.31.9.0/24` |
| Reach west's IPv6 LAN from east | `route west fd27:8::/64` | `export east fd27:8::/64` |
| Reach east's IPv6 LAN from west | `export west fd31:9::/64` | `route east fd31:9::/64` |
| Reach external addresses from east through west | `exit west both` | `serve-exit east both` |

- When each site imports the other's LAN, traffic can cross between those LANs.
  Arrange routes to the remote LAN at both sites. Checks authorize addresses
  and peers in both directions. Use a stateful firewall to restrict ports or
  allow only replies to established flows.
- `route` and `export` take aligned, canonical CIDRs in RFC 1918, `100.64.0.0/10`
  or IPv6 ULA. IPv4 excludes the network and directed broadcast addresses except
  on `/31` and `/32`. Imports cannot overlap other imports, exports, virtual hosts
  or underlay addresses. A gateway can share one LAN with several peers. The
  local limit is 128 entries per node. Dual-stack exits count as two. Managed
  networks also limit the owner to 128 signed grants across the network.
- Choose `ipv4`, `ipv6` or `both` explicitly. A client can have one exit per family
  and cannot also serve that family. An exit serves the peer's virtual host
  address only. Private destinations need separate grants. IPv6 is limited to
  `2000::/3`. IPv4 excludes private and shared space, `0/8`, loopback, link-local
  and `224.0.0.0/3`. Address eligibility does not guarantee reachability.
- **Linux automatic exit routing matches the local virtual source address only.**
  A separate routing table and a policy rule at priority 32000 with protocol
  241 preserve the main default route. Bind applications to the virtual IP.
  Inspect `ip rule show`, `ip route get 192.0.2.80 from 100.80.0.1` and
  `ip -6 route get 2001:db8::80 from fd42:1234::1`. These documentation
  destinations are for lookups only. If policy conflicts, inspect rule order
  and ownership. Leave other services' rules in place.
- To manage additional routes yourself, add a line containing `external-routes`.
  Flayer still installs virtual host routes. You install and remove subnet and
  exit routes. Preserve independent paths to the underlay, controller and
  management services before applying system-wide policies. macOS exit clients
  require this option. Privileged native utun operation still needs field testing.

## Resolve device names

`dns 127.0.0.1:15353` serves UDP and TCP on the same loopback port.
Use `dns [::1]:15353 lab.internal` to choose another internal zone. The default
zone is `flayer.internal`. The limit is 212 characters per zone and 63 per label.
Enable the listener on each machine that needs local resolution.

```sh
dig @127.0.0.1 -p 15353 west.flayer.internal A +short
dig @127.0.0.1 -p 15353 west.flayer.internal AAAA +tcp +short
dig @127.0.0.1 -p 15353 -x 100.80.0.2 +short
```

Expect `100.80.0.2`, `fd42:1234::2` and `west.flayer.internal.` respectively.
The listener answers A, AAAA, PTR and ANY with TTL zero. Its directory covers
the local device and authorized virtual peers. Visibility does not imply a
healthy path. Hidden names in the zone yield NXDOMAIN, unknown reverse
lookups and external zones yield REFUSED, and local lease expiry gives
SERVFAIL for queries under its authority. Authorization is checked per query.
Queries are limited to 4096 bytes with at most 32 TCP clients and a five-second
deadline per frame. Other local users may query loopback. Route only the
relevant internal zone to this listener. It performs no recursion, does not
change your system resolver and does not publish hosts behind a gateway.

## Reduce idle work

Set `idle-probe-ms 1000` once on both machines. It applies to all local peers,
including future additions. The normal interval on managed nodes is 250 ms.
The idle interval must be at least the active interval and at most 60000 ms.
On offline nodes this overrides the plan's idle interval. Omit it to preserve
the original settings. Paired paths can slow their probes after warmup when
there are no flows. To slow probes on quiet open sessions, choose `economy`,
`auto`, `game` or `cost`. Check for `probe-mode idle` after traffic and pending
feedback settle, then `probe-mode active` when traffic returns.
Registration and lease timers continue independently.

A longer idle interval can delay the first probe after a silent failure. Once a
live path misses its RTT-based reply window, the node retries that path at its
normal cadence until a fresh reply arrives or the path goes down. Other healthy
paths retain their idle schedule. Retries count against the byte budget.
Run `ctest --test-dir build -R '^overlay_idle$'` to exercise a single missed
reply, sustained loss, standby delivery and recovery. Measure application
recovery separately on your own links.

## Set up the underlay

These directives apply to existing path IDs for one peer on this machine.
Use a [relay plan](relay-plan.md) to generate matching settings and independent
registration keys.

| Directive | Effect |
| --- | --- |
| `relay PEER ID ENDPOINT` | Fixed chain of one to six hops. TCP listeners expect the adjacent relay's source IP with port zero |
| `punch PEER ID SERVER KEYFILE SCOPE [MS]` | Register over UDP and try a direct candidate within the allowed prefix |
| `via PEER ID SERVER KEYFILE [MS]` | Both ends initiate contact with a restricted UDP relay. Both registration modes allow 250–30000 ms refresh periods |
| `standby PEER ID` and `domain PEER ID NAME` | Fallback and failure domain |
| `cost PEER ID N` and `weight PEER ID N` | Relative cost 0–1000000 and weight 1–1000, used according to scheduling mode |
| `capacity PEER ID N` | Estimated capacity 1–1000000000 kbit/s |
| `limit PEER ID N` | Cumulative transmitted byte limit for this process on this path |
| `quota PEER IDS FILE` | Bind comma-separated path IDs or `all` to an existing quota file |

Use file names inside the node directory for registration keys and quotas.
Choose one connection method per path. A resource fixed by a path permit
cannot be redirected. Virtual networks use fixed chains. Dynamic `mesh-file`
discovery remains available for service forwarding.

## Update, diagnose and roll back

1. Use private regular files owned by the node account, preferably mode `0600`.
   Symlinks and multiple hard links are rejected. Limit the plan to 256 KiB and
   each line to 4096 bytes. `#` starts a comment. Back up privately, replace
   atomically and run `check`. Restart after local plan changes. Managed refresh
   continues using the local plan read at startup.
2. Check signed revisions and expiry on both sides before `network show`.
   If only `requested` is true, inspect grants. If only `granted` is true, check
   the local opt-in. Take a [live snapshot](metrics.md) with `SIGUSR1`. Check
   `live`, `paused`, `peer_paused`, `exhausted` and `tx_payload_bytes` to distinguish
   path failure, quota pauses and routing problems. If traffic reaches the
   gateway but no reply returns, inspect forwarding, firewalls, NAT and return routes.
3. Each managed node enforces withdrawal when it accepts the update. An offline
   node stops at lease expiry. Requested routes remain in place while the process
   drops unauthorized traffic. Data already sent or handed to the kernel cannot be
   recalled. Block traffic at a controlled boundary for immediate containment.
   After shutdown the system's other routes apply. Process exit is no kill switch.
4. To roll back, withdraw extra grants, verify synchronization, stop the node,
   restore the prior local file, check it and restart. Review system rules and
   retire extra forwarding, resolver and routing settings you installed. Preserve
   revision records. Check for residual rules after a forced stop on Linux.
   A restart with the same configuration checks existing rules before reuse.
