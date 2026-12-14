# Relay outage experiment

Both application endpoints stay up during the field experiment. Separate
loopback tests exercise endpoint restarts. None of these tests move a public
IP address or replace an application server transparently.

## Reproduce on loopback

From the project root after building, run

```sh
ctest --test-dir build -V
```

By default these tests use ephemeral loopback ports and temporary service
keys. They do not change host routes or firewall rules. The optional Linux
network and kernel tests require an isolated environment. Follow the
[kernel test instructions](kernel.zh-CN.md#隔离验证) before enabling them.

- `udp` sends 121 requests, including an empty datagram and maximum-sized
  records. It kills relay A, restarts it, then kills relay B. It checks the
  original target socket, every reply, duplicate counters and oversize rejection.
- `rotation_udp` exchanges one initial datagram and 1,200 numbered requests
  using duplicate delivery. During the exchange, the endpoints move to six
  new relay ports, one path at a time. The test checks the original UDP
  mapping, application payloads in both directions and delivery counts.
- `tcp` sends 2 MiB, checks SHA-256 and the reverse stream, shuts down one
  direction and sends more data in the other. It verifies that the destination
  accepts only one connection while relays are killed and replaced.
- `blackhole` suspends a relay without closing its connection. The selected
  path stops acknowledging data. The sender must retransmit outstanding segments
  through the surviving path.
- `policy` removes the only permitted relay while a second healthy route exists.
  It expects no delivery.
- `quota` checks the exact transmit counter when a path runs out of credit and
  verifies that the record that crossed the boundary arrives on the other path.
- `standby` keeps the otherwise best-scoring relay out of the ordinary
  pool. It samples both endpoints' live byte counters before the outage,
  during failover and after recovery. Only the outage adds flow bytes on the
  standby path.
- `idle_tcp` and `idle_udp` wake from a 10-second idle probe schedule with
  one relay already stalled or gone. They check fast detection on wake and
  continuity through the remaining relay. In both cases the mode is adaptive.
- `latency` delays one loopback path by 85 ms each way in a Python fixture.
  Both relays remain available. The endpoints must change primary from 1 to
  2 and back to 1, and return to a single path after each overlap.
- `permit` changes the allowed paths of a live TCP stream and then revokes
  the remaining one. It checks tampering, service binding, old and conflicting
  revisions across restarts, and a damaged state file. `expiry` tests expiry
  and renewal with UDP.
- `concurrent` exercises 12 simultaneous TCP streams, including independent
  half-closes, while one relay disappears.
- `services_tcp` and `services_udp` check port isolation, source rules and
  different path choices while several services use the same tunnel.
- `reconfigure_tcp` and `reconfigure_udp` change live services, rules, standby
  flags and budgets. They check rollback after a failed bind or key change,
  then redirect one path to a new relay port. The original session must still
  work after both original relays have stopped.
- `restart_tcp` and `restart_udp` kill and restart one endpoint at a time.
  The surviving process must recover for new sessions. The TCP case combines a
  direct path with a relay. A local UDP fixture replays old probes and data
  after a restart, including when both current paths are down.
- `direct` tests plain port mappings, shared TCP and UDP listeners, source
  restrictions, limits, reloads and half-close behavior without a tunnel.
- `users` uses three Linux loopback addresses on one entry. It checks independent
  route sets, default denial, and the surviving client's original target socket.
- `metered_loopback` runs the small field-test fixture below on the local machine.
  The field fixture, `restart_udp` and `latency` use Python relays.
- `path_cost` uses two local Python delay queues between real encrypted
  endpoints. Run `python3 tests/path_cost.py build/flayer --mode all` for the
  [four-policy comparison](economy.zh-CN.md#从源码复测). `flayer lab tcp` and
  `flayer lab udp` run the same workload on an installed system.
- `subscriptions` checks the client and publisher consoles. Removing one
  ingress from a 2 × 2 × 2 pool leaves four usable paths, two through each
  remaining middle and egress member.

## Sustained duplex transfer

For a longer local check, run `python3 tests/duplex.py build/flayer`. This
opt-in test sends 32 MiB in **each direction** over a single TCP connection
per policy. Two senders run concurrently. A control thread kills and restarts
the two relays alternately, six times, during the transfer. The test requires
matching SHA-256 digests, EOF in both directions and a single connection at
the target. Use `--mode` with `best`, `duplicate`, `adaptive`, `stripe` or
`economy` to try one policy. All sockets use loopback and the senders
deliberately pace the transfer to exercise continuity during failures.

Run `python3 tests/duplex.py build/flayer --replace` to rotate the relay
processes and their listening ports six times during the same transfer.
Each change starts a fresh relay, reloads the entry, waits for both endpoints
to verify the new path and then retires the previous relay. On loopback all
relays share a source IP, so the exit's peer rule stays unchanged.

Run `python3 tests/duplex.py build/flayer --quota` to exhaust and refill
the preferred path's allowance six times while the same connection stays
open. The standby path carries the stream during each pause. Use this flag
separately from `--replace`.

## Small field test on 2026-12-14

The runtime came from commit `27abdfd`, before the optional standby policy,
idle probe schedule, endpoint budgets and signed permits were added. A single
Linux host ran the C++ entry and exit in separate processes. Two remote hosts
ran temporary Python datagram relays with fixed peer tuples and no service key.
Each packet travelled from the endpoint host to a remote relay and back. The
two legs shared the endpoint host and its network. No assumption of physical
path independence was tested.

Both relays initially passed copies. Relay A then silently dropped traffic after
forwarding six data frames. Three numbered requests went through before the cut,
three during failure detection, and two after both endpoints marked the path
down. Each request carried 16 bytes. The test observed one UDP flow, eight unique
requests and eight matching replies. Both endpoints removed three duplicates.
Neither endpoint reported an invalid frame or a failed application send.

The relays counted 4,982 and 11,306 bytes of combined ingress and egress including
estimated IPv4 and UDP headers. This 16,288-byte figure excludes SSH administration,
link-layer headers and provider-specific billing. It does not measure throughput or
predict a loss rate. Each fixture limits forwarding to a 64 KiB budget and exits
within 12 seconds. The endpoint test has a 9-second deadline.

This is one controlled observation. If both copies are lost, native UDP cannot
recover the missing datagram. A slower surviving path can introduce a pause or
reordering even when every datagram eventually arrives.
