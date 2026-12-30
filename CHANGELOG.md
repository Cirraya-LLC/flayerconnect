# Changelog

## Unreleased

The development version is 0.6.0. No release date has been set.

### Gateways and virtual network paths in 0.6.0

- [Connect private sites, use an exit and resolve names](docs/gateways.md).
  Each node opts in locally. Linux can route by virtual source. The internal
  DNS listener serves visible devices on loopback over UDP and TCP.
- [Upgrade the registry and issue route grants](docs/control-routes.md).
  Existing host pairs can stay in place. Upgrade participating devices and
  sync helpers before granting routes. Withdrawal preserves requested routes
  while stopping unauthorized traffic. Host firewalls remain essential.
- [Generate paired relay plans](docs/relay-plan.md) for UDP registration,
  relay fallback and fixed chains. Inspect path cost, capacity, quota state,
  counters and queued bytes through [metrics](docs/metrics.md).
- Tune `idle-probe-ms` locally, including on managed nodes. Recheck a live
  path with an overdue idle reply at the normal cadence without increasing
  the probe frequency on healthy standby paths. Measure idle
  CPU and peak RSS with `tests/overlay_scale.py --gateways --idle-seconds 10`.
- Index virtual hosts, prefixes and DNS records on configuration changes.
  Limit each TUN and overlay UDP read burst to eight packets. Split native,
  terminal, metrics, service and build modules by responsibility. The C API
  is unchanged. Use `find_package(FlayerRoute 0.6 CONFIG REQUIRED)`.

### Self-hosted device networks in 0.5.0

- [Create a controller](docs/control.md) for one organization and network.
  Register devices over pinned HTTPS with single-use invitations. Verify
  pending public keys, approve or revoke locally and inspect recent events.
  Device private keys stay on their own hosts.
- New managed networks default to isolation. Export, preview and publish
  symmetric device-group rules, explain access and block individual pairs.
  The registry checks the network and revision before applying a policy.
- `join`, `sync`, `status` and `up` use Python 3.10+ with TLS and SQLite.
  Native `run` verifies signed membership offline. Changes can add peers,
  withdraw trust or adjust outbound mode without reissuing existing keys.
  Offline authority ends at lease expiry. [Metrics](docs/metrics.md) expose
  verified revisions and update failures without identities.
- Run `tests/upgrade.py` with `--control-upgrade` against a 0.4 baseline
  to check both directions of offline host communication. Managed directories
  require 0.5 on all hosts and fresh enrollment. No changes to existing
  record formats or the C API. Use `find_package(FlayerRoute 0.5 CONFIG REQUIRED)`
  with the new SDK.

### Virtual host networking in 0.4.0

- Use [`network init`](docs/overlay.md) to assign private virtual addresses
  and provision independent pinned pairs for 2–32 nodes. Inspect a node with
  `network show` and an assigned destination with `network route`.
- `role network` uses a Linux TUN or macOS utun interface with explicit
  IPv4 and IPv6 host routes. Both endpoints need a 0.4 build with device TLS.
  The handshake binds the network and host assignments. Existing service
  protocols retain their previous handshake inputs.
- Each direction chooses paths independently and uses the datagram engine
  for fragmentation, duplicate suppression and feedback. Reload peer pins
  with `SIGUSR2`, reload signed grants independently with `SIGHUP` and
  inspect anonymized per-peer counters with `metrics`.
- The CLI requires OS privileges to manage native interfaces. Linux tests
  use private network namespaces. macOS native setup remains unverified.
  The C API is unchanged. Use `find_package(FlayerRoute 0.4 CONFIG REQUIRED)`
  with this release's installation.

### Device identity and key management in 0.3.0

- [Device mode](docs/device.md) pairs two independently keyed endpoints.
  Use `device-keygen`, `device-public` and `device-id`, or set `auth device`
  in a `pair`, `protect` or `pool init` plan. Both endpoints must support it.
  A full TLS 1.3 exchange derives a fresh traffic key at startup and on
  rotation. Existing pre-shared key (PSK) configurations remain the default.
- Revoke a peer locally with `peer-key revoked` and `SIGUSR2`. Replacing a
  pin also drops existing flows. A scheduled rekey retains application
  sockets. If it cannot finish within the grace period, the endpoints stop
  using the expired key and require new flows.
- The consoles can provision a device pair. Snapshots and [metrics](docs/metrics.md)
  expose key state, successful rotations, expiry, retries and handshake bytes.
- The default CLI build requires OpenSSL 3.0+. Use `-DFLAYER_DEVICE_TLS=OFF`
  for a PSK-only CLI. The routing C API is unchanged. Update CMake consumers
  with an explicit minor version to `find_package(FlayerRoute 0.3 CONFIG REQUIRED)`.

### Transport changes in 0.2.0

- [TCP windows](docs/transport.md) start at 16 records and grow with
  acknowledgements up to a per-direction ceiling (1024 by default).
  An endpoint paces batches and limits shared reorder and send buffers.
- Tunnel endpoints split UDP application datagrams of up to 1500 bytes
  into at most four authenticated records. Use `path-mtu` to constrain
  outgoing UDP encapsulation. Direct single-host forwarding is unchanged.
- An authenticated peer probe enables the new features. With an older peer
  the sender keeps the 16-record window and the single-record UDP limit.
  Remove the new settings before rolling a configuration back to 0.1.
- Snapshots and [metrics](docs/metrics.md) report transport capabilities,
  active limits and transmitted fragments. The [loopback benchmark](docs/transport-bench.md)
  measures verified TCP uploads. An optional HTTP/3 test exercises relay failover.
- The routing C ABI is unchanged. Update CMake consumers requesting an
  explicit minor version to `find_package(FlayerRoute 0.2 CONFIG REQUIRED)`.

### Using FlayerConnect

- Direct TCP, UDP and dual-protocol mappings accept equal-length port ranges
  in the command, configuration file and both consoles. Reloading a range
  keeps the existing configuration if any new port cannot be bound.
- Encrypted tunnels support multiple services, source-specific rules,
  health-aware routing, signed relay pool updates and local traffic budgets.
  The terminal and browser share saved sessions.
- Both consoles create and edit [numbered services](docs/ports.md).
  `pair`, `protect` and `pool init` expand encrypted port ranges into IDs.
  A manual `reverse-path` lets the exit dial the entry over TCP.
- [TCP backups](docs/backend.md) handle failed connection attempts.
  [UDP health pools](docs/udp-backend.md) withdraw unhealthy mappings.
  Neither operation transfers backend application state.
- UDP startup queues retain requests for unaffected services across reloads.
  An exit drops a queued request if its target changes or loses eligibility.
  Late copies cannot deliver the discarded request after recovery.
- Saved tunnel edits check both configuration sizes before writing.
  Fixed local pool deployments reject primary and backup destinations
  pointing back to another service listener.
- [Payload limits](docs/rates.md) control both directions per tunnel service
  and uploads per source IP. Snapshots and metrics report waits, drops
  and backend selection without adding a monitoring port.
- [`flayer service`](docs/service.md) manages individual nodes with the
  current user's systemd or launchd instance. It can restore the last
  accepted configuration while stopped. If a reload cannot be confirmed,
  it keeps both the live file and the last accepted copy for review.
- Probes sent before a path first responds no longer inflate its loss
  estimate when the endpoints start at different times.
- A late receipt on a healthy fast path can get up to 50 ms of additional
  time before a switch to a much slower reserve. See the
  [recovery trade-off](docs/usage.md#choosing-paths).
- `flayer doctor` checks a host or a local configuration offline.
  `flayer --version` and `flayer version --json` identify the build.
- `flayer metrics` exports complete process snapshots as JSON or Prometheus
  text. Generate a fresh snapshot after upgrading. Earlier logs lack the
  required version header.

### Developing and distributing

- Added an experimental [C routing API](docs/route-api.md), a standalone
  example and a CMake package. Library-only builds skip CLI dependencies.
- Added the [tunnel record specification](docs/protocol.md) and known-answer
  tests. The public test nonces and keys are for fixtures only.
- Added an optional [upgrade check](docs/releasing.md#check-upgrades-and-rollback)
  for mixed builds, relay replacement, persisted quota state and signed
  subscription updates. A bounded [endurance test](docs/soak.md) repeats
  relay outages and replacements on one application session.
- Added an Apache-2.0 [license](LICENSE), [dependency notices](THIRD_PARTY.md),
  [contribution guide](CONTRIBUTING.md), [security policy](SECURITY.md),
  CI, installation checks and [source packaging](docs/releasing.md).

### Upgrade notes

Start new features on peers with compatible versions. Upgrade both ends
before choosing a new mode or cipher. When converting an unnumbered tunnel,
restart both endpoints with matching service IDs. Changing the direction
of a manual TCP path also requires a restart. Older versions may reject
new configuration directives. Preserve
local quota and authorization state when replacing binaries. Restarting
an endpoint can interrupt existing application connections.
