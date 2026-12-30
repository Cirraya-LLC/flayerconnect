# Check a host before starting FlayerConnect

English · [简体中文](doctor.zh-CN.md)

Run `doctor` as the account that will run the service, in the same network
namespace and with the same file descriptor limits. The command is part of
the native binary. It needs no Python runtime.

```sh
flayer doctor
flayer doctor entry.conf
flayer doctor --json ./client-bundle
```

Without a configuration, the report covers local address inventory, the
open file limit, AES-256-GCM availability and optional BPF and HTTPS support.
For a file or a directory containing `flayer.local.conf`, it checks the
configured role and only the relevant optional features. A warning about
an unused host capability can disappear when a configuration is supplied.

For [virtual networks](overlay.md) pass the full node directory. The check
validates all active peer keys and grants, inspects underlay binds and warns
about virtual addresses already present. `tun_interface` flags a name for the
wrong operating system. `fd_network` means the TUN and listeners cannot fit
in the descriptor limit. `fd_network_capacity` warns when simultaneous TCP
streams would exceed it. These estimates are lower bounds.
`tun_permissions` is a reminder
that native interface creation, route conflicts and privileges are checked
only at startup. No test interface is created.

For [gateways](gateways.md), `route_inactive` calls out a requested route
without effective permission. Compare `network show NODE --json` on both
devices. `gateway_forwarding` and `external_routes` flag host responsibilities.
`exit_source` reminds Linux users to select the virtual source. `exit_platform`
requires manual routes on other platforms. `network_dns` confirms local
configuration only. Budget for two listeners and up to 32 TCP clients.
Verify both protocols after startup.

## Read the result

Exit status **0** means no errors were found. Warnings are allowed.
**1** means a check failed. **2** means invalid arguments. In JSON mode,
read `schema_version` (currently 1), `ok`, `role`, `fd_limit` and `checks`.
The role is null until a configuration loads. The soft descriptor limit
is null if unlimited or unavailable.

Each check has a stable `code`, a `level` (`ok`, `warning` or `error`) and a
short `message`. Match codes and levels in scripts. This example reports
reduced redundancy while at least one local path is still available.

```json
{"level":"warning","code":"partial_paths","message":"Some eligible local addresses or devices are absent. Check flayer ips and fallback coverage."}
```

| Code | What to check |
| --- | --- |
| `config_file`, `config_invalid` | Supply a regular file or bundle. Run `flayer check CONFIG` privately for detailed parser errors. |
| `endpoint_credentials` | Check the PSK or the local device file and peer pin. Check file permissions and the signed permit's expiry, pairing ID and saved revision. |
| `peer_revoked` | The configured peer is revoked. `check` accepts this intentional state. `doctor` reports that the endpoint cannot forward. Restoring a verified pin needs a fresh handshake. |
| `no_eligible_paths` | Inspect pool membership, a pin, permit, planned mesh routes and the union of entry rules. A signed revocation can pass `flayer check` and intentionally leave no usable path. |
| `local_address_missing`, `no_local_paths` | Compare required local listeners, target source and path bindings with `flayer ips`. Remote peers and exit targets need no local address. |
| `partial_paths`, `rule_paths_unavailable` | Some eligible paths lack their address or device, or a rule has no local candidate while another rule still does. |
| `fd_listeners`, `fd_capacity` | Reduce map ranges or `max-flows`, or raise the service's soft descriptor limit. |
| `direct_plaintext`, `authenticated_plaintext` | Direct forwarding adds no encryption. Tunnel `cipher none` authenticates readable payloads. Check application protection. |
| `aes256gcm_unavailable`, `bpf_unavailable`, `xdp_address` | Check selected cipher, build options and the XDP interface. Required features fail. Automatic fallback produces a warning. |
| `pool_expired`, `pool_https_unavailable`, `pool_ca_missing` | Refresh an expired signed pool or check the build and local CA file used for future HTTPS updates. |

## Boundaries

- Use trusted local configuration and referenced files. Both output formats
  omit hostnames, interface names, addresses, paths, key material and raw
  exception text. The command reads local files without installing permits,
  updating signed pools or changing quota counters. Existing quota files
  require read/write access for validation, as in `flayer check`.
- The check does not bind sockets, resolve names, contact peers, download
  updates, run other commands or attach kernel programs. It cannot establish
  port availability, runtime privileges, driver support, TLS trust or
  end-to-end reachability.
- The interface check compares selected local addresses against the current
  inventory of up interfaces. Wildcards need no exact match. Unlisted local
  aliases may work on some systems. Scoped and link-local IPv6 addresses
  require separate verification. Path checks cover possible local choices
  before carrier policy, source matching, discovery, quotas and live probes.
- For direct forwarding each expanded TCP or UDP map needs one listener.
  Each active TCP flow adds two sockets and each UDP mapping adds one.
  The peak estimate assumes all flows can use TCP when a TCP map exists.
  The lower bounds exclude inherited descriptors, the event loop and
  temporary sockets during reload. Leave headroom above them.
