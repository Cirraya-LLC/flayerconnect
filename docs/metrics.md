# Export process metrics

English · [简体中文](metrics.zh-CN.md)

`flayer metrics` reads one process's standard output and writes one snapshot.
It needs Python 3.10+ with the standard library. It opens no listener, sends
no signals and exits after reading the file or reaching EOF on stdin.

## Try it offline

```sh
printf '%s\n' 'snapshot version=1 role=relay' 'summary bytes=42 active=1' | flayer metrics -
```

```json
{"schema_version":1,"role":"relay","summary":{"bytes":42,"active":1},"paths":[]}
```

## Use a running process

Keep the original log private. Capture stdout from a single `flayer run` or
`flayer forward` process in a separate file, without timestamps or prefixes.
Once it prints `ready`, sending `SIGUSR1` to that process requests a snapshot.
Normal shutdown also writes a final report. Wait for the `summary` line to
finish before collecting a fresh sample.

```sh
flayer metrics entry.log
flayer metrics --format json <entry.log
flayer metrics --format prometheus entry.log
```

To publish a Prometheus textfile, write to a temporary file and rename it
on success. Use a directory owned by the collector or the operator.

```sh
tmp=$(mktemp ./entry.prom.XXXXXX) || exit 1
flayer metrics --format prometheus entry.log >"$tmp" && mv "$tmp" entry.prom || {
    rm -f "$tmp"
    exit 1
}
```

The last complete report can be old. Track collection failures and the time
of the last requested report separately. A successful export alone cannot
confirm that the process is still running.

## Schema version 1

| Field | Meaning |
| --- | --- |
| `role` | `entry`, `exit`, `forward`, `relay`, `transit`, `rendezvous` or `network` |
| `summary` | Numeric process totals and gauges from the native summary. Fields depend on the role and relay transport. |
| `peers` | [Network nodes](overlay.md) only. `peer_index` is a local ordinal starting at 1 in name order. Each row has `online`, `live_mask`, `enabled_mask`, duplicate, retry, rejection and key counters. Aliases, addresses and keys are omitted. |
| `paths` | Entry and exit health and traffic samples ordered by numeric slot `id` (1–32). Empty for roles without endpoint paths. |
| `membership` | [Managed nodes](control.md) only. `revision` is the last fully applied configuration, `seen` is the latest verified revision and `expires` is the applied lease deadline in Unix seconds. `active`, `revoked`, `restricted` and `update_error` are flags. A first node can have zero peers. |
| `paths[].usable` | 1 when enabled, available and live with no exhausted limit, local quota pause or peer pause. A standby can be usable even if a particular service never selects it. |
| `transport` | Optional [peer capability and transmit limits](transport.md). Includes `peer_transport`, `record_payload` and, where applicable, `tcp_window_limit` and `path_mtu`. |
| `paths[].tx_fragments` | Transmitted UDP fragments on this path, including repairs and copies. Older snapshots omit this counter. |
| `backends` | Optional [TCP target samples](backend.md). Each row uses a numeric `service` on an exit or a local `listener_index` on a forwarder, plus `slot` (1–8). |
| `udp_backends` | Optional [UDP target samples](udp-backend.md), with the same numeric labels as TCP. Includes pools with only one health-checked target. |
| `rates` | Optional payload limits and admission counts by numeric `service` at the sending endpoint. |

JSON retains millisecond units, 0/1 flags and integer counters up to
`2^64 - 1`. Use an integer-aware JSON reader for exact byte counts. The
probe loss estimate is a ratio between 0 and 1. Counters can reset on
restart. A path ID identifies a slot whose peer can change on reload.

Optional arrays appear only when the process reports those rows.
Service 0 denotes an unnumbered service. All Prometheus samples carry the
`role` label. Keep processes of the same role on separate scrape targets to
avoid duplicate series.

Transport gauges use `flayer_transport_peer_version`, `flayer_transport_record_payload_bytes`,
`flayer_transport_path_mtu_bytes` and `flayer_transport_tcp_window_limit`.
The per-path counter is `flayer_path_tx_fragments_total`.

Prometheus names start with `flayer_` for summaries or `flayer_path_` for
paths, with a `path_id` label on paths. Counters end in `_total`.
State flags, current connection counts,
map counts, queue size, batch peak, relay limit and timing samples are
gauges. Milliseconds become seconds (`rtt_ms` → `rtt_seconds`, for example).
`loss` becomes `loss_ratio` and `relay_limit` becomes `relay_limit_bytes`.

```text
# TYPE flayer_path_rtt_seconds gauge
flayer_path_rtt_seconds{role="entry",path_id="1"} 0.0075
# TYPE flayer_path_tx_bytes_total counter
flayer_path_tx_bytes_total{role="entry",path_id="1"} 1024
```

### TCP and UDP targets and payload limits

- `flayer_backend_` and `flayer_udp_backend_` samples use `service_id` or
  `listener_index`, plus `slot`. Slot 1 is the primary. The listener index
  starts at 1 and counts distinct listening addresses and ports in backend
  report order. The two protocols of a shared listener use the same index.
  Both positions describe the **current snapshot**. A reload can move a target
  to another slot or change a listener's index. The exporter omits addresses,
  port numbers, health filenames and target names.
- TCP `state` codes are 0 unknown, 1 last handshake successful,
  2 cooling down, 3 eligible to retry and 4 testing recovery. The other
  gauges are `cooldown_ms`, `pending` and `active`. Counts include `connected`,
  `failures`, `timeouts` (a subset of failures) and `skipped`. A successful
  TCP handshake gives no assurance about the application response.
- UDP `eligible` is 1 while local health allows new mappings to this target.
  `active` counts current mappings. `opened` counts mappings created and
  `withdrawn` counts mappings closed when eligibility was lost. Measure
  actual application deliveries separately.
- `flayer_rate_` samples use `service_id`. JSON `send_kib_s` is the configured
  service limit for uploads on entry and downloads on exit. `source_kib_s`
  is the entry's per-source limit. Zero means that limit is disabled.
  Prometheus converts these gauges to `send_bytes_per_second` and
  `source_bytes_per_second` by multiplying by 1024. Measure actual throughput
  separately.
- `waits` counts TCP waits, `dropped` and `dropped_bytes` count UDP admission
  drops, and `source_overflow` counts exhausted source-bucket capacity. No
  per-client labels are emitted.

```text
# TYPE flayer_backend_active gauge
flayer_backend_active{role="exit",service_id="7",slot="2"} 1
# TYPE flayer_rate_send_bytes_per_second gauge
flayer_rate_send_bytes_per_second{role="exit",service_id="7"} 65536
```

## Endpoint session keys

The optional `session_keys` object in schema version 1 contains fixed state
names and numbers. It excludes public keys, private keys and files. Older
snapshots without this object still parse. Use `SIGUSR1` on the endpoint,
or run `flayer service metrics NAME` for a registered node.

| JSON | Meaning |
| --- | --- |
| `mode`, `state` | `psk` uses `static`. A `device` is `pending`, `active`, `rotating` or `revoked`. Check path usability separately. |
| `generation`, `rotations` | Keys installed by this process and same-peer rotations. A peer restart can increase generation without a rotation. Both are zero for PSK. |
| `rekey_seconds` | Configured while pending, then the shorter negotiated interval. Omitted for PSK and revoked peers. |
| `expirations` | Times the active key expired after the rekey grace period. |
| `handshake_retries`, `handshake_failures` | Repeated flights and timed-out or failed exchanges. These count events before per-path copies. |
| `paths[].tx_handshake_bytes`, `paths[].rx_handshake_bytes` | Per-path control traffic, including retransmissions and framing. Already included in path byte totals. |

Prometheus uses `flayer_session_keys_device` (1 for device, 0 for PSK)
and `flayer_session_keys_state` (0 static, 1 pending, 2 active, 3 rotating,
4 revoked). The other session fields have the same prefix. Generation and
interval are gauges. Counters end in `_total`, including
`flayer_path_tx_handshake_bytes_total` and `flayer_path_rx_handshake_bytes_total`.
Counters reset on process restart. See the [key lifecycle](device.md).

## Managed membership

For a [managed node](control.md), compare `membership.seen` with
`membership.revision`. A larger value with `restricted=1` can mean that the
node already withdrew peer trust while a new route or port is still pending.
`active=0` closes the traffic gate even if an older revision is still listed.
`update_error` covers local adoption errors. Check the sync helper separately
for controller reachability. Prometheus uses gauges prefixed with
`flayer_membership_` and `flayer_membership_expires_timestamp_seconds`
for the lease deadline. No node names, credentials or network IDs are exported.

## Paths to a virtual peer

In 0.6 a raw `network_peer` line is followed by one `network_path` line
per configured path. Treat raw logs as private. JSON keeps
`schema_version=1` and adds `network_paths` only when path records exist.
Join rows by numeric `peer_index` within this snapshot and `id` within that
peer. Peer order can change with membership. The exporter omits names,
addresses and file paths. Older snapshots remain readable.

- Check `enabled`, `live` and `standby` before comparing `tx_payload_bytes`.
  A healthy standby may carry only probes. `paused` and `peer_paused`
  distinguish local and remote quota pauses. `exhausted` refers to the
  per-process transmit limit. Check both ends after replenishing a quota.
- `tx_bytes` and `rx_bytes` cover path traffic. Registration and handshake
  counters identify overhead. Copies and repairs can increase path bytes
  without more application data. `queued_bytes` measures the current
  user-space queue. The path counters do not measure an ISP invoice.
- Prometheus exports `flayer_network_path_` with `peer_index` and `path_id`
  labels. The `kind` gauge maps direct including fixed hops, punch and via to
  0, 1 and 2. The `transport` gauge maps UDP and TCP to 0 and 1. JSON
  `capacity_kbps` becomes `capacity_bits_per_second` after multiplying by 1000.

## Investigate virtual network drops

The network `summary` splits `dropped` into three counters.

- `invalid_ip` includes unsupported IP formats and addresses outside the
  current routing policy. A dual-stack Linux interface may emit IPv6 multicast
  membership reports (MLDv2) during startup. Filtering these local reports
  also increments the counter because the overlay carries authorized unicast.
- `unavailable` includes expired local membership, lack of a usable path
  and packets the tunnel could not accept.
- `tun_errors` counts failed writes to the local virtual interface.

Record a quiet startup baseline and compare increments between snapshots
of the same process. Check delivery using application sequences, bytes and
echoes. Avoid subtracting a fixed startup allowance.

## Input and failure handling

- Each report starts with `snapshot version=1 role=…` and ends with a
  newline-terminated `summary`. Earlier unframed logs need a fresh report
  from a compatible binary. Never interleave processes in the same input.
- An unfinished report leaves the preceding complete one available.
  A new `ready` or `cipher=` startup line clears earlier reports. A malformed
  completed report fails validation. Examples include duplicate path or
  rate IDs, mismatched health and traffic rows, missing backend slots
  and out-of-range values.
- The reader scans up to the last 16 MiB of a regular file. Stdin is
  limited to 16 MiB. Each line can occupy up to 16 KiB including its newline.
- Exit status 0 indicates success, 1 an input or I/O error and 2 invalid
  arguments. Diagnostics omit raw input and filenames. Only known numeric
  fields are exported. Session identifiers, addresses, credentials, file
  paths and user-defined names stay out of both formats.
