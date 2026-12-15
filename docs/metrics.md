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
| `role` | `entry`, `exit`, `forward`, `relay`, `transit` or `rendezvous` |
| `summary` | Numeric process totals and gauges from the native summary. Fields depend on the role and relay transport. |
| `paths` | Entry and exit health and traffic samples ordered by numeric slot `id` (1–32). Empty for roles without endpoint paths. |
| `paths[].usable` | 1 when enabled, available and live with no exhausted limit, local quota pause or peer pause. A standby can be usable even if a particular service never selects it. |

JSON retains millisecond units, 0/1 flags and integer counters up to
`2^64 - 1`. Use an integer-aware JSON reader for exact byte counts. The
probe loss estimate is a ratio between 0 and 1. Counters can reset on
restart. A path ID identifies a slot whose peer can change on reload.

Prometheus names start with `flayer_` for summaries or `flayer_path_` for
paths. Counters end in `_total`. State flags, current connection counts,
map counts, queue size, batch peak, relay limit and timing samples are
gauges. Milliseconds become seconds (`rtt_ms` → `rtt_seconds`, for example).
`loss` becomes `loss_ratio` and `relay_limit` becomes `relay_limit_bytes`.
The only labels are `role` and, for paths, `path_id`. Keep processes of
the same role on separate scrape targets to avoid duplicate series.

```text
# TYPE flayer_path_rtt_seconds gauge
flayer_path_rtt_seconds{role="entry",path_id="1"} 0.0075
# TYPE flayer_path_tx_bytes_total counter
flayer_path_tx_bytes_total{role="entry",path_id="1"} 1024
```

## Input and failure handling

- Each report starts with `snapshot version=1 role=…` and ends with a
  newline-terminated `summary`. Earlier unframed logs need a fresh report
  from a compatible binary. Never interleave processes in the same input.
- An unfinished report leaves the preceding complete one available.
  A new `ready` or `cipher=` startup line clears earlier reports. A malformed
  completed report fails validation, including duplicate path IDs or
  mismatched health and traffic rows.
- The reader scans up to the last 16 MiB of a regular file. Stdin is
  limited to 16 MiB. Each line can occupy up to 16 KiB including its newline.
- Exit status 0 indicates success, 1 an input or I/O error and 2 invalid
  arguments. Diagnostics omit raw input and filenames. Only known numeric
  fields are exported. Session identifiers, addresses, credentials, file
  paths and user-defined names stay out of both formats.
