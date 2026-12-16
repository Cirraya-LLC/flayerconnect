# Repeat relay failures on loopback

English · [简体中文](soak.zh-CN.md) · [Other relay experiments](relay-test.md)

Run the [optional exercise](../tests/soak.py) from the checkout after
[building](../README.md#build). Use Python 3.10+ on Linux or macOS. Run it
separately from other traffic tests, especially interface quota tests.

```sh
python3 -B tests/soak.py build/flayer --quick
python3 -B tests/soak.py build/flayer
python3 -B tests/soak.py build/flayer --protocol udp --cycles 30
```

The default runs TCP then UDP, four cycles each. `--quick` uses one cycle.
Choose `--cycles 1` through `--cycles 120` instead to set your own bound.
`--protocol` accepts `tcp`, `udp` or `both`. Each cycle takes a few seconds
on a quiet machine. The script uses temporary loopback ports and a private
directory for keys, configs and logs. Ctrl+C stops the run and cleans up.

## What one cycle does

The client keeps one session through an encrypted `economy` tunnel with
two relays. The entry, exit and application stay up throughout each protocol.

1. Pause application traffic until both endpoints enter 1,000 ms idle probing.
   Send another request and check both return to 75 ms active probing.
2. Kill one relay. Wait for both endpoints to declare its path down, complete
   an exchange on the survivor, then restart the relay and wait for both ends
   to verify it.
3. Start a replacement for the other relay on a new port. Reload the entry
   and, for UDP, the exit. Retire the old process only after recovery. Swap
   the roles of the paths on the next cycle.

One request is outstanding at a time. The script sends numbered 64, 512
and 1,024 byte records during changes, pacing them with 25 ms pauses. It
checks the bytes at both ends, rejects extra deliveries and connections,
and verifies one backend TCP socket or the same UDP source mapping throughout.
Endpoint byte counters must match, as must UDP delivery counts. Failure
exits nonzero and reports the stage without printing process logs.

## Read the results

Each successful protocol prints one JSON line. `roundtrips` counts completed
request and echo pairs. `rtt_ms` gives nearest-rank percentiles across all
exchanges, including recovery delays. `p100` is the maximum. Intentional
pauses are excluded from latency and included in `seconds`.

- `app_bytes` counts requests and echoes. `tx_bytes` sums both endpoints'
  transmit counters across both paths. `extra_bytes` is their difference.
  This includes framing, probes and recovery. Relay forwarding, IP and
  transport headers and kernel retransmissions are outside this count.
- `tx_probe_bytes` and `repair_bytes` are parts of `tx_bytes`.
  `filtered_duplicates` counts copies discarded by the endpoints. `unsent`
  counts failed frame sends. Application delivery is checked independently.

This measures one local session, including Python and OS scheduling delays.
The test leaves endpoint failures, backend replacement, concurrent clients
and real links untested. Short runs can have identical p99 and maximum.
