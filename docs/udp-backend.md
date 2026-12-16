# UDP backend failover

[简体中文](udp-backend.zh-CN.md) · [TCP failover](backend.md) · [Metrics](metrics.md)

Use `udp-pool` when the service owner can publish which backends are ready.
It works on a single-host forwarder and on a UDP tunnel's exit, including
UDP applications carried over TCP. Without this directive the existing UDP
mapping continues to use its configured target.

**A new mapping uses the first eligible target.** It stays there through a
primary recovery. When the target is withdrawn, FlayerConnect closes the
connected UDP socket. A later datagram can open a new mapping. The forwarder
sends no health probes to the application and never retries the same datagram
against another target. Use interchangeable backends and allow clients to
reconnect if application state belongs to one server.

## Try a local forwarder

Save this example as `ports.local.conf` in a private directory. The primary
address comes from `map`. The health file supplies the status of `east` and
`west`. Only the configuration supplies addresses.

```text
role forward
map udp 127.0.0.1:18080 127.0.0.1:8080 127.0.0.1/32
udp-pool 127.0.0.1:18080 origin.status east west=127.0.0.1:8081
```

To exercise a local service, publish a one-minute test status beside the
configuration. It declares both targets available. Use this only for testing.

```sh
umask 077
until_time=$(($(date +%s) + 60))
printf 'east up %s\nwest up %s\n' "$until_time" "$until_time" > origin.new
mv origin.new origin.status
flayer check ports.local.conf
flayer run ports.local.conf
```

With UDP test services on ports 8080 and 8081, send requests to port 18080.
Replace the file from another terminal using the same commands with
`east down` and a fresh timestamp. After the next health poll, new traffic
goes to 8081. Restore `east up` and use a new client source port to see 8080
selected again. Stop publishing and both leases expire.

Use one directive per exact UDP listener, even within a mapped range.
For `map both`, TCP and UDP can have independent `backend` and `udp-pool`
settings. Source restrictions, idle cleanup and flow limits still apply.
A single-host forwarder adds no encryption.

## Use a tunnel

For a [pair manifest](quickstart.md), the same example looks like this.

```text
protocol udp
service 7 127.0.0.1:18080 127.0.0.1:8080
udp-pool 7 origin.status east west=127.0.0.1:8081
rule 7 127.0.0.1/32 best 1
path 1 local 127.0.0.1:24000 127.0.0.1:24001
```

Run `flayer pair pair.conf my-tunnel` and publish the status beside the
generated `exit` configuration. With [protect](protect.zh-CN.md), publish
beside `origin`. For an existing tunnel, add only the `udp-pool` line to its
UDP exit. An unnumbered service uses `udp-pool origin.status east west=127.0.0.1:8081`.
To gate a single target, omit every `NAME=TARGET` field.

- Use at most eight distinct names and addresses per pool, including the
  primary. Targets use numeric unicast IPs with nonzero ports, such as
  `[::1]:8081`. An exit's `target-source` must match every address family.
- Names are case-sensitive, 1–64 ASCII letters, digits, underscores or hyphens.
  The name `all` is reserved. Within a status file, use one destination per name.
- Absolute paths and paths relative to the node configuration are supported.
  Omit spaces, `#`, colons and control bytes. Prefix a numeric filename with
  `./`. Each process supports up to 256 pools and 16 distinct status files.

### Requests during startup

While the two directions finish pairing, the entry and exit can each hold
up to 64 datagrams for at most one second. The exit records the request
serial and the eligible destination before waiting. It opens the application
socket only after confirming a return path to the same entry process.

Editing another service's pool leaves the request queued. If the destination
changes, loses eligibility or has no valid health record, the exit discards
the request. A late copy of a discarded request cannot deliver it after
recovery. This applies to datagrams the exit has already seen. A packet
that first arrives after a change uses the current configuration.

## Publish health

The [DNS health format](dns.zh-CN.md) uses one record per line.

```text
NAME up|down UNTIL_UNIX_SECONDS [AVAILABLE_KBPS [LOAD_PERCENT [BUDGET]]]
```

An eligible record says `up` and expires in the next 1–3600 seconds.
Available bandwidth must be positive (maximum 1,000,000,000), load below
100% and budget 1. Omitted fields default to the maximum bandwidth, zero
load and budget 1. Bandwidth and load only control eligibility. Target order
comes from the configuration. Keep the publisher and reader clocks in sync.

A trusted application can publish directly. An alternative is
`flayer dns health` with Python 3.10+ and explicitly authorized readiness
ports. For example, if each application exposes its own TCP readiness
listener, save this as `checks.conf`.

```text
east tcp 127.0.0.1 9080
west tcp 127.0.0.1 9081
```

```sh
flayer dns health checks.conf origin.status --interval 5 --valid-for 20
```

This tests TCP connection acceptance on the designated readiness ports.
Only use `udp-echo` on a dedicated, authorized echo responder. Ordinary UDP
silence and a successful UDP send cannot establish application health.

- Keep files on a trusted local filesystem. Only the trusted publisher should
  have write access to the file and its directory. Write a complete temporary
  file with mode 0600 or 0640 in that directory and atomically rename it.
  Use one path per file. The reader rejects symlinks, multiple hard links,
  nonregular files and group or other write access.
- Each file is limited to 64 KiB and each line to 4096 bytes. A missing,
  unreadable or malformed file, including duplicate names, withdraws all
  targets using it. Additional valid rows are allowed. An absent, expired
  or disabled row withdraws only that name.
- The process checks each file at startup, on reload and about once per second.
  It checks cached expiry during forwarding. Renew early enough for the next
  poll to observe the change. A renewal first seen after expiry closes the
  old mappings before admitting new ones. When no target is eligible, it
  drops the datagram. Recovery only affects fresh traffic. An observed withdrawal
  stops late replies on the retired socket. Packets already sent may still arrive,
  and UDP ports can be reused. Include application request IDs when needed.
  Changes between polls can go unobserved. No zero-loss guarantee applies.

## Observe and reload

Send `SIGUSR1` to the forwarder or exit for one row per configured slot.

```text
udp-backend service=7 slot=1 eligible=0 active=0 opened=8 withdrawn=2
```

Slot 1 is the primary. A forwarder shows `listen` in place of `service`.
`eligible` describes the cached health decision. `active` and `opened` count
current and cumulative mappings. `withdrawn` counts mappings closed when a
target loses eligibility. The [metrics exporter](metrics.md) omits addresses.

Use `flayer check` to validate the configuration even before publication.
Back up the file, replace it atomically and send `SIGUSR2` to reload.
Look for `reloaded` or `reload-rejected`. A retained target keeps its mappings
and counters through reordering. Adding or removing a pool closes the affected
mappings. Use a new name whenever an address changes, including across
restarts. Reload rejects changing an existing name's destination within
the same file. Restore the previous configuration and reload to roll back.
Removing the directive restores unconditional forwarding to the primary.

Run `python3 tests/udp_backend.py build/flayer` for backend tests and
`python3 tests/udp_startup.py build/flayer` for pairing and delayed delivery.
Both use loopback.
