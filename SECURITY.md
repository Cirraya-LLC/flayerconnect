# Security policy

FlayerConnect is an experimental networking project. Security fixes target
the current `main` branch. There are no maintained release branches yet.

## Report a concern privately

If private reporting is available, choose **Report a vulnerability** on
[GitHub Security](https://github.com/Cirraya-LLC/flayerconnect/security).
If the button is absent, open a public issue containing only a request
for a private contact method. Wait for the maintainer to establish a private
channel before sending details. GitHub describes the [reporting process](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability).

Include the affected commit or version, platform, impact, assumptions and a
minimal reproduction using systems you control. Use loopback addresses,
temporary keys and synthetic traffic. Keep sensitive reports private until
a fix and disclosure plan have been coordinated.

Never post live credentials, private keys, signed grants, subscription URLs,
console URLs, packet captures, customer addresses or raw configurations and
logs. If private material was exposed, revoke or rotate it immediately.
Check all shared output manually, including screenshots.

## Trust boundaries

- Restrict the entry to a specific local IP and explicit source ranges.
  Bind direct forwarding to loopback unless remote access is intended.
  The exit connects to a configured target. Keep control of both endpoint hosts.
- The default tunnel encrypts and authenticates entry-to-exit records.
  Endpoints share a long-lived secret. Its compromise can expose past records.
  Timing, sizes and network addresses remain observable. Use application TLS
  when you need protection all the way to the service.
- In [device mode](docs/device.md), verify both public keys independently.
  Use a different private key for each endpoint and pairing. Protect any
  provisioning host that can access both. If a device is lost, revoke it on
  every peer, replace its key and check the new pin before restoring traffic.
  Refreshing a session key leaves the pinned identities unchanged. A signed
  pool update changes paths only. This integration has no independent audit.
- In [network mode](docs/overlay.md), a trusted peer can reach services
  bound to the virtual address, including wildcard listeners. Restrict
  them with a host firewall. Protect the provisioning host, plan, node
  directories and permission state. Run only a trusted binary and trusted
  configurations with interface management privileges. A virtual host
  route overrides broader routes. Check for overlap before starting.
- In [managed networks](docs/control.md), trust the owner to authorize
  device keys and host routes. The controller keeps an online signing key.
  Use a separate identity per device and network. Transfer invitations
  confidentially, check pending device keys over an independent channel
  and protect the controller database, certificate, keys and node caches.
  Access rules cover entire devices. A block hides traffic, while published
  addresses and host names remain visible to members.
- A withdrawn device can retain an unexpired local lease until it syncs.
  Verify enforcement on the remaining peers. Use independent host firewall
  controls for urgent containment. Protect clocks and both signed local
  records against rollback. A registry backup must preserve the latest
  policy and revocation state. Management events are local and bounded.
- Direct mappings preserve the application's original protocol. The optional
  tunnel setting `cipher none` authenticates readable payloads. Keep
  confidentiality requirements explicit when configuring either mode.
- Protect session directories, keys, issuer pins, local permit and signed-pool
  state, and quota files. Treat rollback or deletion of trusted local state
  as a loss of its protections. Keep publishing keys off relay hosts.
- Keep the browser console on loopback and its URL private. Use an ordinary
  account for local demos and sockets. Test optional privileged Linux kernel
  integrations in a disposable environment.
- DNS choices, access rules and signed updates do different jobs. A selected
  address or healthy path does not authenticate an application user.

Read the [record format](docs/protocol.md), [preflight guide](docs/doctor.md)
and [deployment limits](README.md#deployment-limits) before exposing a service.
