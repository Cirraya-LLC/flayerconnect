<img src="assets/icon.svg" width="48" height="48" alt="">

# FlayerConnect

English · [Simplified Chinese](README.zh-CN.md)

FlayerConnect routes TCP and UDP services over multiple paths. Applications
connect to one address and port. The two endpoints can switch relays while
keeping the application connection open.

- **Match the traffic.** New tunnels favor low delay for interactive flows and throughput for sustained transfers.
- **Connect without installing a client.** Publish a service address with optional [health-aware DNS](docs/usage.md#clientless-access).
- **Control data use.** Repair missing packets on demand and switch paths as a server approaches its transfer limit.
- **Update a running network.** Publish signed changes to relay pools without changing the client port.

## Build

Use CMake 3.22+, Ninja, C11 and C++23 compilers, standalone Asio, pkg-config
and libsodium 1.0.18+. The consoles and tests also need Python 3.10+.

- **Debian 13** — `sudo apt install g++ cmake ninja-build pkg-config libasio-dev libsodium-dev libcurl4-openssl-dev python3`
- **macOS** — Install the Xcode command line tools and run `brew install cmake ninja pkgconf asio libsodium python`.

```sh
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
```

## Try failover locally

```sh
./build/flayer gui --demo
```

Choose English or Simplified Chinese in the top-right menu. The demo sends a
TCP echo stream over two local paths. Select **Stop entry A** and watch the
other path take over in the topology and traffic counters. Press Ctrl+C in
the terminal to stop the demo.

| Task | Command |
| --- | --- |
| Create an encrypted tunnel | `./build/flayer gui` |
| Open the terminal menu (Chinese) | `./build/flayer menu` |
| Compare recovery strategies | `./build/flayer lab tcp` |
| Forward TCP and UDP directly, without encryption | `./build/flayer forward both 127.0.0.1:18080 127.0.0.1:8080` |
| Run the tests | `ctest --test-dir build --output-on-failure` |

## Deployment limits

This research prototype assumes trusted endpoints.
Tunnels use XChaCha20-Poly1305 between entry and exit by default. Protect the
application links separately. Losing an endpoint or all paths can interrupt
a session.

[Usage and configuration](docs/usage.md) · [Relay failure tests](docs/relay-test.md) · [All guides in Chinese](README.zh-CN.md)
