# Relay outage experiment

This is a narrow continuity test. Both application endpoints stay up. It does not
test recovery of a crashed endpoint, moving a public IP address or replacing an
application server.

## Reproduce on loopback

From the project root after building, run

```sh
ctest --test-dir build -R '^(udp|tcp|blackhole|policy|metered_loopback)$' -V
```

The tests use ephemeral loopback ports, temporary service keys and ordinary
unprivileged processes. They do not change host routes or firewall rules.

- `udp` sends 121 requests, including an empty datagram and maximum-sized
  records. It kills relay A, restarts it, then kills relay B. It checks the
  original target socket, every reply, duplicate counters and oversize rejection.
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
- `concurrent` exercises 12 simultaneous TCP streams, including independent
  half-closes, while one relay disappears.
- `users` uses three Linux loopback addresses on one entry. It checks independent
  route sets, default denial, and the surviving client's original target socket.
- `metered_loopback` runs the small field-test fixture below on the local machine.
  The other tests use the C++ relay.

## Small field test on 2026-12-14

The runtime came from commit `27abdfd`. A single Linux host ran the C++ entry
and exit in separate processes. Two remote hosts ran temporary Python datagram
relays with fixed peer tuples and no service key. Each packet travelled from the
endpoint host to a remote relay and back. The two legs shared the endpoint host
and its network. No assumption of physical path independence was tested.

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
