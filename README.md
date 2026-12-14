<img src="assets/icon.svg" width="64" height="64" alt="">

# FlayerConnect

[纯终端入门](docs/terminal.zh-CN.md) · [图形控制台](docs/panel.zh-CN.md) · [客户订阅与逐段选路](docs/pool.zh-CN.md) · [省流与恢复](docs/economy.zh-CN.md) · [本机网络与故障预演](docs/diagnostics.zh-CN.md) · [Linux eBPF 与 XDP](docs/kernel.zh-CN.md) · [多 IP 自动选路](docs/ip-pool.zh-CN.md) · [服务器流量包](docs/traffic.zh-CN.md) · [配置与运行](docs/guide.zh-CN.md) · [自动组网与多跳](docs/mesh.zh-CN.md) · [NAT 与中继](docs/nat.zh-CN.md) · [Relay outage experiment](docs/relay-test.md)

FlayerConnect builds private networks, measures individual hops and routes TCP or UDP
services over a pool of paths. Local monitoring and failure drills also work
without opening a forwarded port. Tunnels use
[XChaCha20-Poly1305 by default](docs/guide.zh-CN.md#流量保护).
An entry and an exit keep the application sockets open while relays fail, recover
or trade places. Each endpoint measures and selects paths locally. A fixed relay
has two peers and no service key. Clients behind NAT can register at a pool of
first hops. Relays and clients can follow signed changes to the ingress,
intermediate and egress pools without a central controller in the forwarding loop.

Planning began around September 2026. The first prototype entered version
control on 14 December 2026.

This is a **research prototype** for trusted endpoints. Bind the entry to a specific
local IP and restrict its source CIDRs. The exit connects only to its configured
target. The encrypted portion runs between entry and exit. Losing either endpoint,
the target application or all paths can still interrupt service. If one endpoint
restarts with the original configuration, the pair recovers automatically for
new connections. Applications must reconnect interrupted TCP streams.

## Build and test

Use CMake 3.22+, Ninja, C11 and C++23 compilers, standalone Asio, pkg-config and
libsodium 1.0.18+. The tests and interactive consoles use Python 3.10+ with its
standard library. The native forwarding commands work without Python.

- On Debian 13, install `g++ cmake ninja-build pkg-config libasio-dev libsodium-dev python3`.
- On macOS, use the Xcode command line tools and `brew install cmake ninja pkgconf asio libsodium python`.

```sh
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
```

Run `./build/flayer hardware` to inspect the selected CPU profile, SIMD path selector
and cache-dependent packet pool. See the [hardware guide](docs/hardware.zh-CN.md)
for Xeon and EPYC builds, optional Linux CPU affinity and local benchmarks.

For HTTPS updates, use libcurl 7.61+ (on Debian, `libcurl4-openssl-dev`).
`flayer hardware` reports `pool_https=1` on capable builds. Linux builds can
also embed optional eBPF programs when libbpf 1.1+ and a Clang with the BPF
target are available. Check `flayer kernel` and the [Linux guide](docs/kernel.zh-CN.md).
These features are opt-in at runtime. A portable build can explicitly set
`-DFLAYER_BPF=OFF -DFLAYER_HTTPS=OFF`.

Tests use loopback or isolated Linux network namespaces. Kernel tests that
need additional privileges have dedicated opt-in checks described in the
Linux guide. For a sanitizer build, use a new build directory with
`-DCMAKE_BUILD_TYPE=Debug -DFLAYER_SANITIZE=ON`.

## Start in a terminal or a browser

```sh
./build/flayer
./build/flayer menu --demo
./build/flayer gui
./build/flayer gui --demo
```

Choose one command. Running `flayer` in an interactive terminal opens the
[text menu](docs/terminal.zh-CN.md) without an HTTP server. The [graphical
console](docs/panel.zh-CN.md) uses a loopback-only browser window. Both start
with the encrypted tunnel wizard. Press Enter in an idle terminal or use
the first page in the browser. Enter the listening and destination ports to
try a local tunnel. For two machines, set the entry and exit interface IPs
and select the option to generate files only. Keep each machine's private
directory with its key.

Both consoles share saved tunnels and plain port mappings, show topology,
and manage their own child processes. The [IP pool guide](docs/ip-pool.zh-CN.md)
covers `flayer ips`, `flayer pair`, preferred addresses, pinning and failover.
With `--demo` they run a private two-path experiment with a real TCP echo stream.
Keep the browser URL private. Ctrl+C stops the managed processes.

Use `cmake --install build --prefix "$HOME/.local"` to install the executable
and its matching `share/flayer` resources.

## Compare recovery strategies offline

Run `./build/flayer lab tcp` or `./build/flayer lab udp` with Python 3.10+.
Press lowercase `l` in the main menu or select **双线路实验** in the GUI
to run the same [loopback comparison](docs/economy.zh-CN.md#自己做一次双线路实验).
Two temporary encrypted endpoints use emulated 30 ms and 300 ms round trips.
Compare stable latency, backup bytes, a single dropped packet and an outage
lasting 1.9 seconds. A full comparison takes about 27 seconds. The test
uses no public network or saved credentials.

## Check a network before sending traffic

`flayer net` lists local interface counters, flags, MTUs and address counts.
Use `flayer net --sample-ms 2000` for deltas and byte rates, press `n` in
the menu or choose **本机网络** in the console for a live view. The monitor
uses local OS counters for all applications and sends no external probes.

Run `flayer drill CONFIG SOURCE_IP [SERVICE_ID]` to see what would happen
if a path, a shared failure domain or a transfer allowance went away. This
offline check assumes healthy paths and available credit. During a session
use `d` or **运行诊断** for a [diagnosis and failure drill](docs/diagnostics.zh-CN.md)
based on observed paths, trends, active sessions and remaining allowances.

## Keep the same client port as the pool changes

Use the [pool walkthrough](docs/pool.zh-CN.md) or press `p` in the terminal.
An owner creates per-node directories, deploys the new relays, then publishes
a signed topology at a stable HTTPS URL. Keep the signing key private. Only
`public/latest.pool` goes to the update site.

```sh
./build/flayer pool install ./entry home
./build/flayer menu
```

Install the private `entry` directory from a trusted owner once. You can also
install it with `p`, then `1` in the menu, or **节点池订阅 → 安装订阅** in the
graphical console. Open the installed profile with `p`, then `2`, or **打开**. Applications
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
live changes](docs/guide.zh-CN.md).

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
The [TCP test](tests/integration.py) also checks a single 2 MiB stream across
relay changes without requiring a separate application.

## Keep application sockets across gateway failures

`flayer protect MANIFEST NEW_DIRECTORY` creates private per-process configurations
and keys. An access process and an origin process retain the application sockets
while two or more independent ingress/egress pairs carry the encrypted session.
See the [deployment guide](docs/protect.zh-CN.md) for a loopback example,
replacement steps and the failure boundaries of the two persistent processes.

## Choosing paths

| Mode | Behavior |
| --- | --- |
| `economy` | Send once, repair recent gaps and switch on missing feedback. The default for new tunnel, gateway and pool wizards. |
| `best` | Pick one healthy path using smoothed probe RTT, probe loss and a configured penalty. |
| `duplicate` | Send two copies when two eligible failure domains are available. Deduplicate at the receiver. |
| `adaptive` | Add a copy for the first second after selection or a primary change, and while probe loss is elevated. |
| `stripe` | Split one flow over healthy paths by byte weight. Use `weight 1 3` and `weight 2 1` on each endpoint for a 3:1 target. |

Try `--mode economy` on two ordinary paths. Both endpoints must support
[selective recovery](docs/economy.zh-CN.md). Existing configurations keep
their selected policy. Add `--standby 2` when the second path must carry no
application traffic while an ordinary path remains eligible. This can delay
handover beyond the UDP repair window. Control traffic still counts. Each
endpoint can limit encrypted bytes sent per path and probe less often
when idle, including quiet open sessions in economy mode.

[Persistent transfer allowances](docs/traffic.zh-CN.md) can group paths and
processes on one machine, stop an entire group at a threshold and resume it
after a top-up or a monthly reset. Choose tunnel bytes or an OS interface
counter, set a billing direction and reserve headroom. The local meter can
differ from a provider's invoice. In the demo, use **流量包** under **线路设置**
or press `b` in the terminal. For scripts, use `flayer quota create`, `show`
and `update`.

Numbered ports can share one set of encrypted paths and one probe schedule.
Entry rules select a pool and mode by service ID and source CIDR. Send `SIGUSR2`
to reload port mappings, source rules and path costs on a running endpoint.
Without a permit, you can also replace a relay address while the other path
carries the existing flows. Optional signed permits
let a locally trusted issuer narrow or revoke access to paths without an
online lookup. With a [local topology](docs/mesh.zh-CN.md), `flayer plan routes.mesh`
lists candidate chains. Entrances and exits probe them independently. A relay
with a pinned public key can register a new address within its assigned network.
Manual paths can also use an [owner-operated UDP rendezvous](docs/nat.zh-CN.md)
to establish a direct path across NAT. An optional metered relay handles paths
where both sides must initiate contact. The rendezvous uses a separate key.
The [guide](docs/guide.zh-CN.md) covers configuration, counter semantics,
offline authorization and the protocol's limits.
