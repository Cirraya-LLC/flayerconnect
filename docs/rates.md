# Limit tunnel payload rates

[简体中文](rates.zh-CN.md) · [Multiple services](ports.md) · [First tunnel](quickstart.md)

An entry controls uploads. An exit controls downloads. Both count the
original application payload once, before encryption, path replication
and repair. A provider can charge for much more. Keep separate [traffic
quotas](traffic.zh-CN.md) for the actual metered paths.

## Set the limits

Add the following lines to a `pair`, `protect` or `pool init` manifest containing
services 20 and 21. Service 20 allows 512 KiB/s of upload in total and
1024 KiB/s of download. Service 21 has a separate download allowance.
Each source IP can send up to 128 KiB/s on each service.

```text
rate 20 512 1024
rate 21 0 1024
source-rate 20-21 128
```

- `rate [ID] UP DOWN` uses integer KiB/s. Zero leaves that direction
  unlimited. At least one direction must have a positive limit.
- `source-rate [ID] UP` is optional, entry-only and positive. It groups
  connections by service ID and source IP, regardless of source port.
  Clients sharing an address behind NAT share this allowance.
- The largest positive value is 1,000,000,000 KiB/s. Omit the ID for a
  legacy unnumbered tunnel. Rates are disabled by default. Neither
  directive applies to plain `forward` mappings.
- The manifest expands ID ranges into separate rules. For existing node
  configurations use individual IDs. Set `rate` on both ends, since each
  process enforces only its sending direction. Put `source-rate` on the
  entry only. Check both files before a live reload. Changes take effect
  independently. Remove the corresponding lines and reload to lift a cap.

## What the application sees

TCP pauses new reads and keeps up to one already-read buffer per active
flow. Waiting reads get first claim on the exhausted service or source
bucket. If a rate reduction leaves a larger read in flight, the sender
releases it in smaller pieces at the new rate. A rate increase or removal wakes
queued traffic. A peer or path outage can still end the connection.

UDP drops whole over-limit datagrams immediately. A dropped first packet
does not allocate a mapping. Both protocols start with 50 ms of credit.
UDP can accumulate at least 1500 bytes, enough for one maximum-size datagram. A [fragmented datagram](transport.md) consumes payload credit once. Path budgets also cover headers, copies and repairs.
A process retains at most 4096 service and source IP combinations. When
full, it reuses replenished buckets and refuses new sources if none are
available. A restart resets all rate credit. This is local pacing and
cannot enforce a shared cap across machines.

A `SIGUSR1` snapshot prints `rate` rows. `send_kib_s` and `source_kib_s`
are local limits. `waits` counts TCP checks that lacked credit, including
rechecks of the same read. `dropped` and `dropped_bytes` count UDP
admission drops. `source_overflow` records a full source table.
Removing a rate also removes its counters. Reproduce the tests with
`ctest --test-dir build -R '^(core|service_rates)$' --output-on-failure`.
