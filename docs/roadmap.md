# Project scope and roadmap

[English guide](usage.md) · [中文指南](../README.zh-CN.md) · [功能清单](features.zh-CN.md) · [Contributing](../CONTRIBUTING.md)

FlayerConnect connects hosts and routes TCP and UDP services over paths the operator controls. Each endpoint keeps making local forwarding decisions when an
optional publisher or dashboard is unavailable. Permissions, signed
configuration expiry and local traffic budgets still apply.

## Available in the development tree

| Goal | Try it | Current boundary |
| --- | --- | --- |
| Manage devices and groups | [Self-hosted enrollment and policy](control.md) | One controller and one network per owner directory. Device-level two-way grants, previews and bounded offline operation. |
| Connect trusted hosts | [Virtual IP networks](overlay.md) | Opt-in TUN, 2–32 hosts, exact IPv4 and IPv6 routes. Privileged macOS utun needs field verification. |
| Link sites or select an exit | [Node settings](gateways.md) · [Signed grants](control-routes.md) | Opt-in routing. Operators provide forwarding, firewall policy and return paths. DNS listens on loopback. |
| Connect hosts through relays | [Relay plans](relay-plan.md) | UDP registration with fallback, or fixed chains of up to six relays. |
| Run one service | [Local encrypted tunnel](quickstart.md) | The endpoints must remain available. |
| Forward multiple ports | [Direct mappings](usage.md#forward-a-port-on-one-machine) | One-to-one mappings, up to 256 ports per rule. Direct mode adds no encryption. |
| Share encrypted paths | [Numbered services and reverse TCP paths](ports.md) · [Payload limits](rates.md) | One application protocol per pair. Limits apply on the sending endpoint. |
| Rotate traffic keys | [Device pairing and local revocation](device.md) | Standalone pairs pin one peer locally. Managed networks distribute signed peer pins and withdrawals. |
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

The 0.6 tree supports a self-hosted registry with device-group access and
a single local administrator. The next identity milestone should distinguish
people from devices, scope administrator roles to resources and support
temporary access with an attributable audit trail. Test recovery after a
controller restore and rotation of trust roots before widening deployment.
Preserve local path selection and bounded offline operation.

Validate gateway rollouts and rollback on more platforms, starting with
privileged macOS utun. Windows and OpenWrt adapters should share the native
routing and authorization code. Measure CPU, memory and tail latency on
real links before extending the 32-device limit or adding dynamic topologies
to host networks.

## Longer-term work

Explore scoped peer delegation and independent verification after the core
service, upgrade path and diagnostic interfaces are stable. Any design must
retain the owner's authority to withdraw access and keep forwarding decisions
local. Dates, new platform support and uninterrupted recovery across endpoint
crashes remain open questions.

A proposal is easiest to evaluate with a small topology, a measurable outcome,
one failure case and its traffic or CPU cost. See the [contribution guide](../CONTRIBUTING.md).
