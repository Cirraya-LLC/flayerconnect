<img src="assets/icon.svg" width="48" height="48" alt="">

# FlayerConnect

English · [Simplified Chinese](README.zh-CN.md) · [Apache-2.0](LICENSE)

FlayerConnect connects trusted hosts and forwards TCP and UDP services on
Linux and macOS. Choose virtual IP addresses for host access or map individual
ports. Endpoints choose paths locally and can switch relays while keeping
an application connection open.

- **Match the traffic.** New tunnels favor low delay for interactive flows and throughput for sustained transfers.
- **Connect without installing a client.** Publish a service address with optional [health-aware DNS](docs/usage.md#clientless-access).
- **Control data use.** Repair missing packets on demand and switch paths as a server approaches its transfer limit.
- **Share a tunnel.** Give each port its own sources, paths, rate limits and backup targets.
- **Update a running network.** Publish signed changes to relay pools without changing the client port.

**New in 0.6.0** · [Connect subnets, select an exit and resolve device names](docs/gateways.md).
Opt in on each node. Managed networks also require [matching owner grants](docs/control-routes.md).
Linux automatic exits match the virtual source address. Host forwarding, return
routes, NAT and firewall policy stay under your control. Use a [relay plan](docs/relay-plan.md)
for UDP registration, fallback or a fixed chain of up to six relays.

[Manage your own device network](docs/control.md).
Invite one host at a time, verify the device key and preview which pairs a
group policy would connect or isolate. New networks deny access by default.
Signed changes reach running nodes on sync. During a controller outage,
nodes can keep forwarding until the verified lease expires.

[Connect hosts offline by virtual IP](docs/overlay.md).
Generate private node directories with `flayer network init`. Each node uses
one TUN interface, exact IPv4 and IPv6 host routes and a pinned identity per
peer. Native startup needs network administration permissions. The Linux TUN
test runs in isolated namespaces. Privileged macOS utun operation is unverified.

[Device pairing and automatic session keys](docs/device.md).
Set `auth device` on a pair, protected gateway plan or signed pool profile.
Each endpoint keeps its own private key. Existing tunnels retain their pre-shared keys.

[Adaptive TCP windows and UDP datagrams up to 1500 bytes](docs/transport.md)
support larger transfers and QUIC applications. [Run the comparison on loopback](docs/transport-bench.md).

## Build

Use CMake 3.22+, Ninja, C11 and C++23 compilers, standalone Asio, pkg-config,
libsodium 1.0.18+ and OpenSSL 3.0+. The consoles, helper commands and tests also need Python 3.10+.

- **Debian 13** — `sudo apt install g++ cmake ninja-build pkg-config libasio-dev libsodium-dev libssl-dev libcurl4-openssl-dev python3`
- **macOS** — Install the Xcode command line tools and run `brew install cmake ninja pkgconf asio libsodium openssl@3 python`.
  In the same shell, run `export OPENSSL_ROOT_DIR="$(brew --prefix openssl@3)"` before configuring CMake.

```sh
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel 2
ctest --test-dir build -L smoke --output-on-failure
```

For a CLI with pre-shared key tunnels only, add `-DFLAYER_DEVICE_TLS=OFF`.
The standalone routing library does not use OpenSSL.

<details>
<summary>Build the native command without Python</summary>

Omit Python from the packages above and skip the test suite and standalone
library. The native forwarding commands, configuration checks and
`doctor` work on their own. The consoles, `service`, `metrics`, `lab`, `dns health` and
[device management commands](docs/control.md) need Python. Native `run`
can use an unexpired signed cache independently.

```sh
cmake -S . -B out/native -G Ninja -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF -DFLAYER_BUILD_SDK=OFF
cmake --build out/native --parallel 2
./out/native/flayer doctor
```

Use `./out/native/flayer` in place of `./build/flayer` in the examples.

</details>

## Try failover locally

```sh
./build/flayer gui --demo
```

Choose English or Simplified Chinese in the top-right menu. The demo sends a
TCP echo stream over two local paths. Select **Stop entry A** and watch the
other path take over in the topology and traffic counters. Press Ctrl+C in
the terminal to stop the demo.

For a terminal-only setup, follow the [first encrypted tunnel](docs/quickstart.md)
walkthrough. It uses the native command and a shell.

| Task | Command |
| --- | --- |
| Create an encrypted tunnel | `./build/flayer gui` |
| Open the terminal menu (Chinese) | `./build/flayer menu` |
| [Enroll devices and preview access](docs/control.md) | `./build/flayer control --help` |
| Compare recovery strategies | `./build/flayer lab tcp` |
| Check local capabilities | `./build/flayer doctor --json` |
| Forward ports directly, without encryption | `./build/flayer forward both 127.0.0.1:18080-18082 127.0.0.1:8080-8082` |
| Install for your account | `cmake --install build --prefix "$HOME/.local"` |

## Deployment limits

This research prototype assumes trusted endpoints.
Tunnels use XChaCha20-Poly1305 between entry and exit by default. Protect the
application links separately. Losing an endpoint or all paths can interrupt
a session. DNS steers new lookups. It cannot move an established TCP connection.

## Documentation

- [Multiple ports and reverse paths](docs/ports.md) · [Rate limits](docs/rates.md) · [TCP failover](docs/backend.md) · [UDP health pools](docs/udp-backend.md)
- [Virtual network throughput, CPU and memory](docs/overlay-performance.md) · [Managed gateway upgrades](docs/control-routes.md)
- [Background services](docs/service.md) · [Relay endurance test](docs/soak.md)
- [Configuration](docs/usage.md) · [Preflight checks](docs/doctor.md) · [JSON and Prometheus](docs/metrics.md)
- [Standalone C routing library](docs/route-api.md) · [Tunnel protocol](docs/protocol.md) · [Relay tests](docs/relay-test.md)
- [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [Changes](CHANGELOG.md) · [Roadmap](docs/roadmap.md) · [Source releases](docs/releasing.md)
