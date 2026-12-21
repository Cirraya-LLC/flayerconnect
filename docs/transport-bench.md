# Measure TCP goodput on loopback

English · [简体中文](transport-bench.zh-CN.md) · [Relay failure tests](soak.md)

Use the [benchmark](../tests/transport_bench.py) after [building the CLI](../README.md#build).
Run it from the checkout on Linux or macOS with Python 3.10 or later. It uses
the standard library, the local test helpers and the supplied executable.
Only loopback sockets are used. Keys, configuration and process logs stay in
a private temporary directory. Run this separately from other load tests,
especially tests that meter traffic on the loopback interface.

```sh
python3 -B tests/transport_bench.py build/flayer --smoke
mkdir -p out
python3 -B tests/transport_bench.py build/flayer > out/candidate.jsonl
```

The default runs eight cases. The application always sends a TCP stream.
The encrypted tunnel carries it over UDP or TCP. Each transport runs with
one path using `best`, then two equal-weight paths using `stripe`. The first
four cases add delay alone. The last four also limit **each direction of
each path** to 16 Mbps. This lets you distinguish a single stream's speed
at a given delay from its ability to use two independently limited paths.

| Setting | Default | `--smoke` |
| --- | ---: | ---: |
| Added round-trip delay per path | 38 ms | 8 ms |
| Bytes per stream per round | 2 MiB | 128 KiB |
| Rounds per case | 3 | 1 |
| Application socket timeout | 180 s | 8 s |

The smoke check validates delivery and path use. It has no minimum throughput
or speedup requirement. Explicit options override those defaults.

## Choose a workload

```sh
# Four parallel TCP streams sharing a single UDP path, without a rate cap
python3 -B tests/transport_bench.py build/flayer --transport udp --mode best --rate-mbps 0 --streams 4

# Two separate bottlenecks. Compare one and two paths on a longer upload
python3 -B tests/transport_bench.py build/flayer --transport tcp --rate-mbps 16 --size-kib 32768 --rounds 5

# Different delays and rates on a pair of UDP paths
python3 -B tests/transport_bench.py build/flayer --transport udp --mode stripe --rtt-ms 25,65 --rate-mbps 16,32
```

- `--transport` accepts `tcp`, `udp` or `both`. `--mode` accepts `best`,
  `stripe` or `both`. Both default to `both`.
- `--rtt-ms` accepts 0–500. `--rate-mbps` selects one rate profile for the
  run. Use 0 to remove the cap or 1–10000 for decimal Mbps. Both options
  accept a single value for every path or two comma-separated values in
  path order. Single-path cases use the first value.
- `--streams` opens 1–16 TCP connections, one by default. `--rounds` accepts
  1–100. `--size-kib` sets at least 64 KiB per stream, up to 128 MiB
  combined per round. Increase `--timeout` (1–3600 seconds) if a large
  transfer can exceed the socket timeout.

For v0.2 and later, compare two window settings on the same executable.
Each command starts both endpoints with identical settings. The first
limits the sender to 16 records. The second uses the default window.
The third reduces the MTU with the default window.

```sh
python3 -B tests/transport_bench.py build/flayer --transport udp --mode best --rate-mbps 0 --tcp-window 16
python3 -B tests/transport_bench.py build/flayer --transport udp --mode best --rate-mbps 0
python3 -B tests/transport_bench.py build/flayer --transport udp --mode best --rate-mbps 0 --path-mtu 1000
```

`--tcp-window` caps outstanding records per stream per direction at 16–4096.
`--path-mtu` requires explicit `--transport udp` and accepts 576–65535 bytes.
The payload ceiling is `min(1100, path-mtu - 168)` bytes per record. This
sets endpoint behavior and leaves interface MTU unchanged. Omit both options
for compatibility with v0.1.

To compare builds, use the same checkout's script, inputs and host for
both binaries. Change only the executable argument. Repeat in reverse order
and compare the application RTT samples along with throughput. A warm machine,
concurrent builds and timer scheduling can change the result. Keep the compiler
options and CPU model with the JSON files.

## Read a result

Each successful case writes one JSON line with a schema version, executable
SHA-256, platform, Python version and case settings. A null `tcp_window` or
`path_mtu` leaves that setting at its executable default. `upload_seconds`
and `goodput_mbps` are paired per-round arrays. `app_rtt_ms` is a separate
sample series after warm-up. All other metrics, including path totals,
cover the case as a whole. An error exits nonzero.
A partially written set of cases is incomplete.

- Each case starts fresh endpoints and keeps the same connections across rounds.
  After one warm-up exchange on each stream, `app_rtt_ms` records five sequential
  48-byte echoes on the first stream before the upload. `median_app_rtt_ms`
  includes tunnel and scheduling delays.
- `upload_seconds` runs from submitting writes through reading the last upload
  byte. `goodput_mbps` counts all streams together in each round.
  `median_goodput_mbps` is the median over those rounds. The script generates
  random data before timing, compares every byte afterwards and checks both
  half-closes for extra bytes or connections.
- `app_bytes` sums timed uploads across rounds. `tx_bytes` sums both endpoints'
  transmit counter changes between snapshots taken after the echoes and after
  the half-closes. `extra_bytes` subtracts `app_bytes`, leaving framing, ACKs,
  probes, close traffic and repairs. The endpoints take snapshots in sequence.
  Relay forwarding, IP and transport headers and kernel retransmissions are
  outside this count.
- `paths` includes the configured delay and rate plus per-endpoint changes.
  `entry_tx_payload_bytes` shows the upload split and can include retries.
  Each configured path must carry upload data. `repairs` and `repair_bytes`
  count accepted repair transmissions. `retries` counts retry attempts and
  `unsent` counts failed frame sends.
- `endpoint_cpu_seconds` sums user and system CPU time of the two endpoint
  processes, including startup, warm-up and shutdown. It excludes key generation
  and the Python relay and clients. `case_seconds` is elapsed time for the case.

Each relay queues bytes independently in each direction at the configured
rate, then adds half the selected RTT. The queue is bounded at 16 MiB per
path. The relay injects no losses. Scheduling delays and socket buffers can
still introduce stalls or drops. With TCP transport the relay delays byte
blocks between **local** sockets. Kernel TCP acknowledgments stay local.
The results describe this fixture, with no physical network or provider
billing measurement.
