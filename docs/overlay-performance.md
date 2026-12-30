# Measure virtual network performance

[简体中文](overlay-performance.zh-CN.md) · [Host setup](overlay.md) · [Gateway setup](gateways.md) · [TCP service benchmark](transport-bench.md)

Use the [paired benchmark](../tests/overlay_bench.py) to compare two builds on
one Linux or macOS machine. The [scale test](../tests/overlay_scale.py) checks
all ordered pairs and can measure quiet CPU use with routing and DNS enabled.
Run one experiment at a time, away from builds, load tests and suites that meter
loopback. Keep stdout files under `out` or outside the checkout.

## Measure the packet loop

Build both versions with the same Release settings and device TLS enabled.
Keep each executable with its own resources. From the candidate tree, replace
the two paths below with the installed executables. Use Python 3.10 or newer.
The [native driver](../tests/overlay_bench_native.cpp) needs no installation.
It uses one worker thread per direction. Omitting `--native` uses Python, which
can limit the rate. Use the same driver for both versions.

```sh
mkdir -p out
cmake --build build --target flayer_overlay_driver
base=/path/to/0.5/install/bin/flayer
new=/path/to/0.6/install/bin/flayer
python3 tests/overlay_bench.py "$base" "$new" --native build/flayer_overlay_driver \
  --transport udp --rounds 8 --packets 40000 --window 16 --json > out/burst.json
python3 tests/overlay_bench.py "$base" "$new" --native build/flayer_overlay_driver \
  --transport udp --rounds 6 --packets 20000 --window 1 --json > out/single.json
python3 tests/overlay_bench.py "$base" "$new" --native build/flayer_overlay_driver \
  --transport tcp --rounds 6 --packets 30000 --window 16 --json > out/tcp.json
```

- Each sample starts two native processes on IPv4 loopback with pinned
  device identities. The default policy is `best`, with one path, 100 ms
  probes, 1500-byte inner MTU and a 1500-byte outer budget for UDP.
  Connected Unix datagram socketpairs stand in for TUNs. No privileges or
  changes to system interfaces are needed.
- The script warms up and measures each packet size separately. The defaults
  exercise 1280-byte and 96-byte inner IPv4 packets carrying UDP. Each
  direction has its own in-flight window. A window of one includes the cost
  of more wakeups. It does not measure round-trip latency.
- The two builds alternate order each round. Keep the JSON with binary and
  driver digests, settings, per-direction counts, endpoint snapshots and
  exclusions. Read `summary` together with `runs`. Totals include all trials.
  Medians include only pairs in which both samples passed.

| Field | Interpretation |
| --- | --- |
| `valid`, `lost`, `duplicates`, `invalid`, `late` | Unique valid deliveries, missing packets, duplicates, malformed packets and valid deliveries after timing |
| `pps` and `inner_mbps` | Timely valid packets and decimal megabits per second, summed across both directions including inner headers |
| `cpu_ns_per_packet` | Both endpoints' CPU time divided by timely deliveries. Driver CPU is separate |
| `a.peak_rss_bytes` and `b.peak_rss_bytes` | Per-process peak resident memory over the run. Linux reads `VmHWM` before exit. macOS uses `wait4` |
| `clean_rounds` | Usable pairs. With none, throughput, CPU and memory medians are omitted |

Anomalous deliveries, blocked sends, expired in-flight slots, endpoint drops or
counter mismatches exclude that pair. `driver_limit` flags a worker at 85% of one
core or a packet rate at 80% of the direct socketpair reference. The companion
sample can carry `other_build_excluded`. Inspect the reasons before repeating a
run. A saturated driver cannot establish endpoint capacity.

## Measure the cost of idle paths

After the preceding setup, compare two `economy` settings. Alternate their order
across repetitions. Keep the last JSON line of each run.

```sh
for period in 75 1000; do
  python3 tests/overlay_scale.py "$new" --nodes 32 --transport udp --gateways \
    --idle-seconds 10 --idle-probe-ms "$period"
done
```

Each of the 32 processes imports 31 remote IPv4 and IPv6 LANs and exports its
own two LANs to every peer. The test sends 1500-byte packets between hosts
and between sites, checks every peer's A and AAAA records and reads the path
metrics. It waits for quiet before sampling CPU. One additional packet per
node must get through after that interval. `idle.cpu_pct_one_core` is the
combined CPU use of all node processes, with one logical CPU equal to 100%.
`median_peak_rss_bytes` is the median of individual process peaks across the run.
Do not sum RSS to estimate physical memory because processes can share pages.

A longer idle interval can delay failure detection. Also test recovery in your
deployment. These measurements isolate the local software path. For real TUN
traffic, gateway interruption, double NAT and withdrawals, follow the
[isolated Linux checks](releasing.md#managed-network-checks). Physical NICs,
WAN latency, provider billing and sustained production load require separate tests.
