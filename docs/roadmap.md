# Project scope and roadmap

[English guide](usage.md) · [中文指南](../README.zh-CN.md) · [功能清单](features.zh-CN.md) · [Contributing](../CONTRIBUTING.md)

FlayerConnect helps operators route TCP and UDP services through paths they
control. Each endpoint keeps making local forwarding decisions when an
optional publisher or dashboard is unavailable. Permissions, signed
configuration expiry and local traffic budgets still apply.

## Available in the development tree

| Goal | Try it | Current boundary |
| --- | --- | --- |
| Run one service | [Local encrypted tunnel](quickstart.md) | The endpoints must remain available. |
| Forward multiple ports | [Direct mappings](usage.md#forward-a-port-on-one-machine) | One-to-one mappings, up to 256 ports per rule. Direct mode adds no encryption. |
| Share encrypted paths | [Numbered services and reverse TCP paths](ports.md) · [Payload limits](rates.md) | One application protocol per pair. Limits apply on the sending endpoint. |
| Rotate traffic keys | [Device pairing and local revocation](device.md) | Two upgraded endpoints, one locally pinned peer each. No central device registry or revocation feed. |
| Tune tunnel transport | [TCP windows, path MTU and QUIC](transport.md) · [Reproducible benchmark](transport-bench.md) | UDP payloads up to 1500 bytes with upgraded endpoints. The MTU budget is configured locally. |
| Choose backup targets | [TCP](backend.md) · [UDP](udp-backend.md) | New TCP connections or fresh UDP mappings. Application state stays with its owner. |
| Run a node in the background | [User services](service.md) | Requires a user session manager. Recovery starts a new process. |
| Change paths during a flow | [Mode selection](usage.md#choosing-paths) | Recovery depends on the surviving paths, queues and feedback. |
| Select an entry without installing a client | [DNS integration](usage.md#clientless-access) | Resolver caches affect new connections. |
| Diagnose before and after starting | [Doctor](doctor.md) · [Metrics](metrics.md) | Local checks and explicit snapshots. No hosted telemetry service. |
| Integrate a scheduler | [C API](route-api.md) | Caller-managed measurements, admission and transport. |

## Priorities before a stable release

1. **Make upgrades reproducible.** Run the [mixed-build checks](releasing.md#check-upgrades-and-rollback)
   in both directions, including `--signed-pool` when supported. Verify
   rejections of incompatible modes and damaged caches. Publish the build options,
   checksums and compatibility results for each release.
2. **Make failure behavior measurable.** Start with [repeated relay changes](soak.md).
   Reproduce high jitter, asymmetric
   loss, outages, queue pressure and route changes using synthetic topologies.
   Report application-level missing and duplicate records, latency
   distributions and extra bytes. Distinguish relay loss from losing the
   endpoint that owns an application socket.
3. **Make deployment easier to maintain.** Expand platform testing on Linux
   and macOS, including x86-64 and arm64, distribution packages, user login
   and reboot behavior. Require a clean install, upgrade and rollback test for each
   packaging format before advertising support.
4. **Stabilize integrations.** Test the C interface and snapshot schemas
   against external consumers, document compatibility changes and publish
   migration examples. Expand English coverage of the operational guides.

## Next milestone

The proposed 0.4 milestone adds an opt-in layer-three network with TUN
interfaces and virtual addresses. The 0.3 CLI still forwards configured
services. Address assignment, route isolation and platform permissions
need their own design and tests before enabling network-wide forwarding.

## Longer-term work

Explore scoped peer delegation and independent verification after the core
service, upgrade path and diagnostic interfaces are stable. Any design must
retain the owner's authority to withdraw access and keep forwarding decisions
local. Dates, new platform support and uninterrupted recovery across endpoint
crashes remain open questions.

A proposal is easiest to evaluate with a small topology, a measurable outcome,
one failure case and its traffic or CPU cost. See the [contribution guide](../CONTRIBUTING.md).
