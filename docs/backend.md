# TCP backend failover

[简体中文](backend.zh-CN.md) · [Usage](usage.md) · [First tunnel](quickstart.md)

Give one TCP service up to **eight distinct targets**, including its primary.
FlayerConnect tries them in order when opening a connection. Use targets
that can serve the same clients and application state. Each listener or
service ID keeps its own failure history, even when two use the same address.

**Once a TCP connection succeeds, it stays on that backend.** A later reset,
application error or failed TLS handshake goes back to the application.
FlayerConnect never replays the stream on a different server. A payment or
other operation could already have taken effect before an interruption.

## Forward on one host

Save this as `ports.local.conf`. Each `backend LISTEN TARGET` adds one backup
to the TCP map with that exact listener. Use one address and port per line,
including when selecting a single port within a mapped range.

```text
role forward
map tcp 127.0.0.1:18080 127.0.0.1:8080 127.0.0.1/32
backend 127.0.0.1:18080 127.0.0.1:8081
connect-ms 2000
backend-cooldown-ms 5000
```

```sh
./build/flayer check ports.local.conf
./build/flayer run ports.local.conf
```

The listener still checks the client's source and the process flow limit
before contacting any target. With `map both`, `backend` applies only to TCP.
UDP uses the primary by default and can have its own [`udp-pool`](udp-backend.md).
A UDP-only map rejects `backend`. Single-host forwarding adds no encryption.

## Use an encrypted tunnel

For a new tunnel, save this [pair manifest](quickstart.md) as `pair.conf`.

```text
protocol tcp
service 7 127.0.0.1:18080 127.0.0.1:8080
backend 7 127.0.0.1:8081
rule 7 127.0.0.1/32 best 1
path 1 local 127.0.0.1:0 127.0.0.1:24001
connect-ms 2000
backend-cooldown-ms 5000
```

Run `./build/flayer pair pair.conf my-tunnel` in a private workspace.
Keep the generated key private. Start `./build/flayer run my-tunnel/exit`
first, then `./build/flayer run my-tunnel/entry` in a separate terminal.
Stop the single-host example before using the same listener.

For an existing tunnel, add `backend 7 127.0.0.1:8081` to the exit's configuration
for service 7. For a service without an ID, use `backend 127.0.0.1:8081`.
Repeat for further backups. Only the exit needs the targets. With
[`protect`](protect.zh-CN.md), the generated `origin` owns them.
In a `pair`, `protect` or `pool init` manifest, `backend 7 127.0.0.1:8081-8083` assigns
one backup each to services 7, 8 and 9. Use individual lines in running
node configurations.

Use numeric unicast addresses and nonzero ports, such as `[::1]:8081`.
An exit's optional `target-source` must match the address family of every
target. A failed source bind stops the connection. Check for loops across
processes and machines yourself. The parser can only validate the mappings
and addresses visible in its own configuration.

## What happens during an outage

1. The first eligible target gets a share of the remaining `connect-ms`
   budget, divided equally among eligible targets still to try. With the
   sample settings a silent primary gets one second. A quick refusal leaves
   most of the two seconds for the backup. Each target gets at most one
   attempt per incoming connection. Client data stays queued until success.
2. A failed TCP handshake puts that target in cooldown. If no eligible
   targets remain, FlayerConnect closes the incoming connection. Once the
   cooldown expires, one new connection may try that target again. Other
   arrivals skip it during the attempt. Success restores its priority.
3. Health comes from real TCP handshakes. There are no background backend
   probes or synthetic application requests. A listening server may still
   return application errors. Tunnel path probes test a separate connection.
   These rules also apply to TCP services using UDP transport.

| Setting | Range in milliseconds | Default |
| --- | --- | --- |
| `connect-ms` on `forward` | 50–60000 | 10000 |
| `connect-ms` on a TCP `exit` | 50–30000 | 10000 when any service has backups, otherwise 30000 |
| `backend-cooldown-ms` | 50–600000 | 5000, requires at least one backup |

Settings apply across the process. Single-target services keep trying on
every new connection. Leave time for the tunnel handshake and application
timeouts. The dial budget covers only the local attempt to reach a backend.

## Observe, reload and roll back

Send `SIGUSR1` to the forwarding or exit process. For each service with
backups, `backend` rows identify the listener or service (`0` for unnumbered)
and one-based `slot`. Slot 1 is the primary. A sample row looks like this.

```text
backend service=7 slot=1 state=cooldown cooldown_ms=4200 pending=0 active=0 connected=0 failures=1 timeouts=1 skipped=2
```

- `unknown` has no completed handshake yet. `ready` records a successful
  handshake. `cooldown`, `retry` and `probing` mean waiting, eligible for
  retry and testing recovery respectively. `cooldown_ms` is the time left.
- `pending` counts unfinished dials and `active` counts established streams.
  `connected`, `failures`, `timeouts` (included in failures) and `skipped`
  are cumulative. Counts stay with each retained address on reload and
  reset on process restart. The older `map target` field names the primary.

Keep the previous file. Check the revised configuration with `flayer check`,
replace it atomically and send `SIGUSR2` to that process. A `forward` process
also accepts `SIGHUP`. Look for `reloaded` or `reload-rejected`. A target-list
change cancels unfinished dials for that service. Established connections
stay on their original sockets, even if that address leaves the list.
Removing the service or revoking access closes affected flows. Restore the
previous file and reload to roll back. Before running an older binary, remove
the new directives and any exit-only `connect-ms` setting.

Run `python3 tests/backend_pool.py build/flayer` for isolated loopback tests
of recovery, delivery, policy checks, cancellation, and server resets.
