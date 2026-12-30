# Contributing to FlayerConnect

A useful first change is a small regression test, a clearer example or a
translation that keeps the same commands and limits. Issues and pull requests
are welcome in English or Simplified Chinese.

Please keep discussions focused on observable behavior. Be specific and
respectful, credit other people's work and respect their privacy. Use the
[security policy](SECURITY.md) for sensitive reports.

## Start locally

Install the [build dependencies](README.md#build) and use an unprivileged
account. The following commands run a short, local selection of tests.

```sh
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel 2
ctest --test-dir build -L smoke --output-on-failure --no-tests=error
```

For Python changes, run `ruff check --no-cache .` and `ruff format --check .`
from the project root. [ruff.toml](ruff.toml) lists the Python import roots
explicitly because several native modules under `src/` share their names.
Keep each script runnable from the installed layout as well as from source.

For a change to path selection, start with the
[shared routing logic](src/routing/routing.cpp), [demand estimator](src/routing/demand.cpp)
and [C interface](include/flayer/route.h). Fixed mappings use
[directives.cpp](src/config/directives.cpp) and [direct.cpp](src/transport/direct.cpp). Both consoles
share [session handling](panel/sessions.py) and the native command.
The [protocol guide](docs/protocol.md) and its
[test vectors](tests/wire_vectors.cpp) describe the endpoint format.
The [maintainer guide in Chinese](docs/maintaining.zh-CN.md) traces a
request through these modules and lists focused regression tests.

## Find the code to change

Use the [build entry point](CMakeLists.txt) to locate the native core, command,
route SDK, tests and installation manifests in `cmake/`. Keep `src/main.cpp`
as the composition point. Put command parsing in `src/cli`. Core headers must
stay independent of the CLI. The [boundary test](tests/module_boundaries.py)
also checks include cycles and the standalone SDK's local dependencies.

| If changing | Start here | Check |
| --- | --- | --- |
| Owner policy or signed updates | [Grant storage](tools/control_routes.py), [verification](src/control/managed.cpp), [adoption](src/control/managed_watch.cpp) | A failed addition must still revoke lost access. Run `control_routes` and `managed_routes` |
| Virtual packet routing | [Local plan](src/overlay/local.cpp), [constraints](src/overlay/routes.cpp), [lookup](src/overlay/lookup.cpp), [I/O](src/overlay/service.cpp) | Run `overlay_lookup`, `overlay_routing` and `overlay_withdraw` for both directions and grant changes |
| Host integration | [Interface](src/tun/tun.cpp), [Linux](src/tun/linux.cpp), [macOS](src/tun/macos.cpp), [DNS](src/overlay/dns.cpp) | Run `tun_io` and `overlay_dns`. Use an isolated Linux VM for `overlay_gateway_linux` |
| Underlay selection | [Overrides](src/overlay/links.cpp), [transport](src/transport/transport.cpp), [scheduling](src/transport/selection.cpp), [accounting](src/transport/accounting.cpp) | Exercise `overlay_relays`, `overlay_punch` and isolated `overlay_nat_linux` |
| Operations | [Service management](tools/service.py), [path metrics](tools/metrics_network.py), [console layout](panel/README.md) | Verify old snapshots and both consoles, then check the installed prefix with [installed.py](tests/installed.py) |

Build indexes on membership or policy changes. Keep filesystem reads, DNS name
normalization and topology calculations out of the packet loop. Bound queues,
receives per event and retry work. Report matched baseline and candidate samples,
including drops, resource use and test conditions. Time-sensitive tests share
the loopback interface. Run them serially and keep benchmarks separate.

## Keep a change easy to follow

- Give each rule one owner. Both consoles should use the same action and
  agree with native validation on valid, invalid and boundary inputs.
- Make resource ownership visible. For a socket, timer, buffer or quota,
  explain who releases it on cancellation, reload and shutdown.
- Keep work bounded. Describe what happens when queues fill, feedback
  stops or every permitted path is unavailable.
- Prefer the smallest interface that a caller needs. When you add a public
  behavior, document its entry point, failure behavior and recovery steps
  in the [feature inventory](docs/features.zh-CN.md) and relevant guides.

## Make a change

1. Include a failing case for a bug, or explain how to reproduce it using
   loopback and synthetic data. Exercise failure and recovery as well as
   the successful case. Avoid live services and machine-specific paths.
2. Preserve permissions, per-path budgets, standby behavior and encrypted
   defaults. For wire or configuration changes describe older-peer behavior,
   upgrades and rollback. Update both language versions of affected guides.
3. Format changed C/C++ files with the project's `.clang-format`. Run Ruff on
   changed Python files and Prettier on changed browser files. Keep the core
   usable without a Python runtime. List any new dependency and its license.
4. Run the affected tests. Before proposing a release, run the serial suite
   and check a private install. Include failures, skips and untested systems
   in your report.

```sh
ctest --test-dir build -R '^(direct|quickstart|doctor)$' --output-on-failure
ctest --test-dir build --parallel 1 --output-on-failure --no-tests=error
cmake --install build --prefix "$PWD/out/install"
python3 tests/installed.py out/install
git diff --check
```

Timing-sensitive tests share the local network stack. Keep other benchmarks
idle while running them. Some Linux network-namespace tests skip without
additional privileges. See the [Linux guide](docs/kernel.zh-CN.md) for
separate opt-in tests. A sanitizer build uses a fresh directory with
`-DCMAKE_BUILD_TYPE=Debug -DFLAYER_SANITIZE=ON`.

## Submit a pull request

Describe the problem, behavior change, compatibility and verification. Link
an existing issue when relevant. For performance claims, provide the protocol,
payload sizes, duration, CPU, failure schedule, overhead and comparison setup.
Use synthetic addresses and remove credentials from output before sharing it.

Submit only work you have the right to contribute. Contributions are made
under the project's [Apache License 2.0](LICENSE) unless explicitly agreed
otherwise. See [third-party notices](THIRD_PARTY.md) and the
[source release checklist](docs/releasing.md).
