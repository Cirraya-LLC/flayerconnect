<img src="assets/icon.svg" width="64" height="64" alt="">

# FlayerConnect

[纯终端入门](docs/terminal.zh-CN.md) · [图形控制台](docs/panel.zh-CN.md) · [多 IP 自动选路](docs/ip-pool.zh-CN.md) · [服务器流量包](docs/traffic.zh-CN.md) · [配置与运行](docs/guide.zh-CN.md) · [自动组网与多跳](docs/mesh.zh-CN.md) · [NAT 与中继](docs/nat.zh-CN.md) · [Relay outage experiment](docs/relay-test.md)

FlayerConnect forwards TCP or UDP ports over a pool of paths. Tunnels use
[XChaCha20-Poly1305 by default](docs/guide.zh-CN.md#流量保护).
An entry and an exit keep the application sockets open while relays fail, recover
or trade places. Each endpoint measures and selects paths locally. A relay has
two fixed peers and no service key. No online controller is required.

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

All CTest scenarios use loopback. For an instrumented debug build, use a new
build directory with `-DCMAKE_BUILD_TYPE=Debug -DFLAYER_SANITIZE=ON`.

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
| `best` | Pick one healthy path using smoothed probe RTT, probe loss and a configured penalty. |
| `duplicate` | Send two copies when two eligible failure domains are available. Deduplicate at the receiver. |
| `adaptive` | Add a copy for the first second after selection or a primary change, and while probe loss is elevated. |
| `stripe` | Split one flow over healthy paths by byte weight. Use `weight 1 3` and `weight 2 1` on each endpoint for a 3:1 target. |

Try `--mode adaptive` or `--standby 2` with the demo. A standby path carries
only probes while any permitted ordinary path is healthy. This saves traffic
at the cost of a detection window. UDP packets sent during that window can
be lost. Each endpoint can also limit encrypted bytes sent per path and
probe less often when no flows are open.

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
