# Changelog

## Unreleased

The development version is 0.1.0. No release date has been set.

### Using FlayerConnect

- Direct TCP, UDP and dual-protocol mappings accept equal-length port ranges
  in the command, configuration file and both consoles. Reloading a range
  keeps the existing configuration if any new port cannot be bound.
- Encrypted tunnels support multiple services, source-specific rules,
  health-aware routing, signed relay pool updates and local traffic budgets.
  The terminal and browser share saved sessions.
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
  for mixed builds, relay replacement and persisted quota state.
- Added an Apache-2.0 [license](LICENSE), [dependency notices](THIRD_PARTY.md),
  [contribution guide](CONTRIBUTING.md), [security policy](SECURITY.md),
  CI, installation checks and [source packaging](docs/releasing.md).

### Upgrade notes

Start new features on peers with compatible versions. Upgrade both ends
before choosing a new mode or cipher. Range syntax applies to direct
mappings. Encrypted tunnel services keep individual service IDs. Preserve
local quota and authorization state when replacing binaries. Restarting
an endpoint can interrupt existing application connections.
