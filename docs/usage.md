# Using FlayerConnect

[Quick start](../README.md) · [Simplified Chinese](../README.zh-CN.md)

For host access, choose [managed enrollment and group rules](control.md)
or [offline provisioning](overlay.md). For routed sites, exits and internal DNS,
see [gateways](gateways.md). For NAT and relay options, see [relay plans](relay-plan.md).
The service forwarding examples below only expose the configured ports.

This is a **research prototype** for trusted endpoints. Bind the entry to a specific
local IP and restrict its source CIDRs. The exit connects only to its configured
targets. The encrypted portion runs between entry and exit. Losing either endpoint,
the target application or all paths can still interrupt service. If one endpoint
restarts with the original configuration, the pair recovers automatically for
new connections. Applications must reconnect interrupted TCP streams.
During initial pairing, an idle TCP transport retries with increasing delays
when the listener starts late. The configured idle interval caps the delay.
After pairing, an overdue idle probe on a live path triggers confirmation
at the normal cadence on that path. These probes still use the path's byte
budget. Other healthy paths retain their configured idle schedule.

Some detailed configuration guides are available in Simplified Chinese.

## Optional features and tests

Run `./build/flayer hardware` to inspect the selected CPU profile, SIMD path selector
and cache-dependent packet pool. See the [hardware guide](hardware.zh-CN.md)
for Xeon and EPYC builds, optional Linux CPU affinity and local benchmarks.

For HTTPS updates, use libcurl 7.61+ (on Debian, `libcurl4-openssl-dev`).
`flayer hardware` reports `pool_https=1` on capable builds. Linux builds can
also embed optional eBPF programs when libbpf 1.1+ and a Clang with the BPF
target are available. Check `flayer kernel` and the [Linux guide](kernel.zh-CN.md).
These features are opt-in at runtime. A portable build can explicitly set
`-DFLAYER_BPF=OFF -DFLAYER_HTTPS=OFF`.

Tests use loopback or isolated Linux network namespaces. Kernel tests that
need additional privileges have dedicated opt-in checks described in the
Linux guide. For a sanitizer build, use a new build directory with
`-DCMAKE_BUILD_TYPE=Debug -DFLAYER_SANITIZE=ON`.

## Choose how endpoints authenticate

A standard pair shares a pre-shared key. To use [independent device keys](device.md),
build with OpenSSL 3.0+ and verify `device_tls=1` in `flayer hardware`.
Add `auth device` to the input for `flayer pair`, `flayer protect` or
`flayer pool init`. Set `rekey-seconds` to a value from 5 to 86400 if the
one-hour default does not fit. Each endpoint pins its peer. Validate the
pair with `flayer device-id` on both directories before deployment.
Existing PSK tunnels keep their original wire format. Device tunnels
require both ends to upgrade and never fall back to a PSK.

## Configure the transport

Upgraded endpoints enable adaptive TCP windows and UDP payloads up to 1500
bytes automatically. The [transport guide](transport.md) explains `tcp-window`,
`path-mtu`, QUIC applications and mixed-version behavior. Use the
[loopback benchmark](transport-bench.md) to compare a fixed window and the
default under the same delay and rate limits.

## Start in a terminal or a browser

```sh
./build/flayer
./build/flayer menu --demo
./build/flayer gui
./build/flayer gui --demo
```

Run one command at a time. Running `flayer` in an interactive terminal opens the
[text menu](terminal.zh-CN.md) without an HTTP server. The [graphical
console](panel.zh-CN.md) uses a loopback-only browser window. Both start
with the encrypted tunnel wizard. Press Enter in an idle terminal or use
the first page in the browser. Enter the listening and destination ports to
try a local tunnel. For two machines, set the entry and exit interface IPs
and select the option to generate files only. Keep each machine's private
directory with its key.

Use the language menu at the top right to switch between English and
Simplified Chinese. Switching preserves drafts and running connections.
The browser remembers your choice for the same local address and port.
To reuse the address across restarts, run `./build/flayer gui --port 8765`.
A new address defaults to the browser language. The terminal menu is in Chinese.

Both consoles share saved tunnels and plain port mappings, show topology,
and manage their own child processes. The [IP pool guide](ip-pool.zh-CN.md)
covers `flayer ips`, `flayer pair`, preferred addresses, pinning and failover.
With `--demo` they run a private two-path experiment with a real TCP echo stream.
Keep the browser URL private. Ctrl+C stops the managed processes.

Use `cmake --install build --prefix "$HOME/.local"` to install the executable
and its matching `share/flayer` resources.

For a node that should keep running after you close the terminal, use
[`flayer service`](service.md) with systemd or launchd. Register one node
per name. Stop its foreground copy first. The consoles manage only the
processes they start.

## Share one tunnel across services

Select **Use IDs for live service changes** in the browser, enter a range such as
`18080-18082` mapped to `8080-8082`, or type `m` at the terminal menu's
first listening port prompt. Each port gets its own ID. With both ends
running under one console you can add, edit and remove numbered services.
Plan a coordinated restart to convert an older unnumbered tunnel.

For scripts, use a [manifest](ports.md) with `pair`, `protect` or `pool init`.
Choose source networks, path IDs and a mode for each service. A single
pair carries one application protocol. For a target behind a firewall,
a manual `reverse-path` lets the exit initiate the TCP transport to the
entry. Check that the entry is reachable from the exit.

- Set [upload and download limits](rates.md) per service. You can also
  limit uploads per source IP. TCP waits for credit. UDP drops excess
  datagrams. Transfer plans meter tunnel traffic separately.
- Configure [TCP backups](backend.md) when several targets can accept a
  new connection. A successful connection stays on its original target.
- Use [UDP health records](udp-backend.md) to admit new mappings. A
  withdrawn target loses its mappings. The next datagram can select
  another target. No previously delivered request is replayed.

Both backend options also work on direct mappings. Reverse paths and UDP
health pools use configuration files. Protect private files and treat
backend readiness, tunnel health and application state separately.

## Compare recovery strategies offline

Run `./build/flayer lab tcp` or `./build/flayer lab udp` with Python 3.10+.
Press lowercase `l` in the main menu or select **Path lab** in the GUI
to run the same [loopback comparison](economy.zh-CN.md).
Two temporary encrypted endpoints use emulated 30 ms and 300 ms round trips.
Compare stable latency, backup bytes, a single dropped packet and an outage
lasting 1.9 seconds. A full comparison takes about 27 seconds. The test
uses no public network or saved credentials.

For an unexpected backup cost, run `flayer lab udp --mode economy --json`.
Compare the median `rtt_ms` with `steady_max_rtt_ms` for replies to records
sent in the steady window. `steady_max_send_lag_ms` measures how late the
local client started a send relative to its schedule. The largest datagram
received by the backup relay in that window, `steady_backup_max_frame_bytes`,
includes framing and may be a probe. A spike alone cannot identify its cause.

## Check a network before sending traffic

`flayer net` lists local interface counters, flags, MTUs and address counts.
Use `flayer net --sample-ms 2000` for deltas and byte rates, press `n` in
the menu or choose **Local network** in the console for a live view. The monitor
uses local OS counters for all applications and sends no external probes.

Run `flayer drill CONFIG SOURCE_IP [SERVICE_ID]` to see what would happen
if a path, a shared failure domain or a transfer allowance went away. This
offline check assumes healthy paths and available credit. During a session
use `d` or **Diagnostics** for a [diagnosis and failure drill](diagnostics.zh-CN.md)
based on observed paths, trends, active sessions and remaining allowances.

## Keep the same client port as the pool changes

Use the [pool walkthrough](pool.zh-CN.md) or press `p` in the terminal.
An owner creates per-node directories, deploys the new relays, then publishes
a signed topology at a stable HTTPS URL. Keep the signing key private. Only
`public/latest.pool` goes to the update site.

```sh
./build/flayer pool install ./entry home
./build/flayer menu
```

Install the private `entry` directory from a trusted owner once. You can also
install it with `p`, then `1` in the menu, or **Subscriptions → Install…** in the
graphical console. Open the installed profile with `p`, then `2`, or **Open**. Applications
connect to the configured loopback port. Each running process checks for
updates every five minutes by default. It keeps the last verified topology
until it expires. Keep both socket endpoints running and at least one
authorized path reachable during a staged change.

## Forward a port on one machine

```sh
./build/flayer forward both 127.0.0.1:18080 127.0.0.1:8080
```

This command accepts TCP and UDP on the same port. Use `tcp` or `udp` to enable
only one. A non-loopback listener requires explicit allowed source CIDRs as
the last argument. This mode connects directly to the configured destination
and adds no encryption. Use `role forward` in a file for [multiple mappings and
live changes](guide.zh-CN.md).

For a block of ports, give the two inclusive ranges in the same order.
This example maps 18080 to 8080, 18081 to 8081 and 18082 to 8082.

```sh
./build/flayer forward both 127.0.0.1:18080-18082 127.0.0.1:8080-8082
```

In a `role forward` file, use `map both 127.0.0.1:18080-18082 127.0.0.1:8080-8082`.
Ranges must have the same length, use 1–256 ports per rule and stay disjoint
on the same IP. Each protocol opens a socket per listening port. Use brackets
around an IPv6 address, for example `[::1]:8080-8082`. If a new port is busy
during a reload, the process keeps the previous configuration.

## Try encrypted paths locally

With a service already running on `127.0.0.1:8080`, forward another local port
through two independent relay processes.

```sh
python3 examples/loopback.py tcp 18080 8080
```

Connect a client to `127.0.0.1:18080`. While it stays connected, enter `1` to
stop the first relay, `1` again to bring it back, then `2` to stop the other.
Enter `s` for per-path health and traffic counters, or `q` to stop the demo and
remove its temporary key and configurations. Use `udp` with a UDP service.
The [TCP test](../tests/integration.py) also checks a single 2 MiB stream across
relay changes without requiring a separate application.

## Keep application sockets across gateway failures

`flayer protect MANIFEST NEW_DIRECTORY` creates private per-process configurations
and keys. An access process and an origin process retain the application sockets
while two or more independent ingress/egress pairs carry the encrypted session.
See the [deployment guide](protect.zh-CN.md) for a loopback example,
replacement steps and the failure boundaries of the two persistent processes.

## Clientless access

Give users of a service you operate a hostname and a port, such as
`play.edge.example:443`. Configure the same service on each entry. The user's
existing TCP or UDP app can connect with its usual DNS resolver. Secure the
application link and enforce source permissions at the entry.

Optionally use the [PowerDNS authoritative pipe backend](dns.zh-CN.md) for a
dedicated subdomain. `flayer dns health CHECKS STATUS` publishes an atomic,
expiring health snapshot from explicit TCP connect or TCP/UDP echo checks.
The helper requires Python 3.10+ on the monitoring host and runs once unless
given `--interval`. The native lookup backend reads files without launching
probes. See the [deployment example](edge.zh-CN.md).

```sh
flayer dns health checks.conf ingress.status
flayer dns check edge.conf
flayer dns lookup edge.conf play.edge.example A 198.51.100.0/24
```

A DNS decision applies when a client resolves the name. Its view of the caller
may be limited to the resolver or a truncated prefix. Cached answers can outlive
a withdrawal. Moving an established TCP connection to a new entry requires
cooperation beyond DNS. Internal relay changes can preserve the connection
while the entry and exit remain up.

## Choosing paths

| Mode | Behavior |
| --- | --- |
| `auto` | Default in the tunnel, gateway and pool wizards. Favor responsiveness at startup, throughput on sustained transfers, then responsiveness again after idle. |
| `game` | Prioritize low jitter and delay. Add a copy when loss rises and an independent path is available. |
| `bandwidth` | Favor throughput and distribute bytes across eligible independent paths. |
| `stable` | Duplicate across independent paths when possible, at extra traffic cost. |
| `cost` | Prefer the lowest configured relative cost, then delay. Repair gaps as needed. |
| `economy` | Send once, repair recent gaps and switch on missing feedback. |
| `best` | Pick one healthy path using smoothed probe RTT, probe loss and a configured penalty. |
| `duplicate` | Send two copies when two eligible failure domains are available. Deduplicate at the receiver. |
| `adaptive` | Add a copy for the first second after selection or a primary change, and while probe loss is elevated. |
| `stripe` | Split one flow over healthy paths by byte weight. Use `weight 1 3` and `weight 2 1` on each endpoint for a 3:1 target. |

Upgrade both endpoints before selecting a new mode. Set an entry rule such
as `rule 127.0.0.1/32 auto 1,2`. Each direction observes original read sizes
and timing. It cannot separate applications multiplexed inside one flow.
Set `capacity 2 80000` for an 80 Mbit/s reference on path 2, or omit the hint
to learn from delivery feedback. `cost 2 10` adds a relative cost. It does
not impose a billing limit. Update hints per sending endpoint. Check
`class`, `main_path`, `goodput_kbps` and `tx_payload_bytes` with `SIGUSR1`.
See [automatic routing](automatic.zh-CN.md) for tuning and limits.

Try `--mode economy` on two ordinary paths. Both endpoints must support
[selective recovery](economy.zh-CN.md). Existing configurations keep
their selected policy. Add `--standby 2` when the second path must carry no
application traffic while an ordinary path remains eligible. This can delay
handover beyond the UDP repair window. Control traffic still counts. Each
endpoint can limit encrypted bytes sent per path and probe less often
when idle, including quiet open sessions using `auto`, `game`, `cost` or `economy`.

A delayed receipt can make a healthy fast link look unavailable. For a
single-copy send on a healthy primary, `economy`, `cost` and `auto` can wait
up to 50 ms longer when the reserve RTT is much higher. This reduces
unnecessary moves to a distant path and can add up to 50 ms to the initial
receipt deadline during a real outage. `game` keeps the shorter deadline.
The extra wait sends no traffic. A gap report still requests selective repair.

[Persistent transfer allowances](traffic.zh-CN.md) can group paths and
processes on one machine, stop an entire group at a threshold and resume it
after a top-up or a monthly reset. Choose tunnel bytes or an OS interface
counter, set a billing direction and reserve headroom. The local meter can
differ from a provider's invoice. In the demo, use **Data plans** under **Path settings**
or press `b` in the terminal. For scripts, use `flayer quota create`, `show`
and `update`.

Numbered ports can share one set of encrypted paths and one probe schedule.
Entry rules select a pool and mode by service ID and source CIDR. Send `SIGUSR2`
to reload port mappings, source rules and path costs on a running endpoint.
Without a permit, you can also replace a relay address while the other path
carries the existing flows. Optional signed permits
let a locally trusted issuer narrow or revoke access to paths without an
online lookup. With a [local topology](mesh.zh-CN.md), `flayer plan routes.mesh`
lists candidate chains. Entrances and exits probe them independently. A relay
with a pinned public key can register a new address within its assigned network.
Manual paths can also use an [owner-operated UDP rendezvous](nat.zh-CN.md)
to establish a direct path across NAT. An optional metered relay handles paths
where both sides must initiate contact. The rendezvous uses a separate key.
The [guide](guide.zh-CN.md) covers configuration, counter semantics,
offline authorization and the protocol's limits.

## Project history

Planning began around September 2026. The first prototype entered version
control on 14 December 2026.
