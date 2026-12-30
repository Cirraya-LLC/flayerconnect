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

## 0.6.0 loopback observations

These samples compare `ead4829` (0.5.0) with `115a012` (0.6.0) on one
Apple M3 Pro. macOS arm64 used Apple Clang 21. A Debian 13 arm64 guest
used five vCPUs, GCC 14.2 and no external network interface. Each build
used `-O3 -DNDEBUG` and the native driver, packet sizes, rounds and windows
above. The two systems ran their experiments separately.

All 80 pairs qualified. The two builds delivered 9,920,000 of 9,920,000 packets
on time. Each cell gives the medians for **0.5 → 0.6**. Windows are per
direction. Rates and CPU include both endpoints. RSS uses the larger of
the two median per-process peaks.

| System | Transport × window | Bytes | Pairs | Mbit/s | CPU µs/packet | RSS MiB |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| macOS | UDP × 16 | 96 | 8/8 | 112.82 → 138.29 | 13.56 → 11.09 | 11.38 → 11.51 |
| macOS | UDP × 16 | 1280 | 8/8 | 657.42 → 718.47 | 29.45 → 27.31 | 11.39 → 11.52 |
| macOS | UDP × 1 | 96 | 6/6 | 43.75 → 43.05 | 16.97 → 17.45 | 11.40 → 11.49 |
| macOS | UDP × 1 | 1280 | 6/6 | 372.17 → 499.43 | 33.90 → 33.95 | 11.42 → 11.55 |
| macOS | TCP × 16 | 96 | 6/6 | 66.04 → 65.03 | 13.74 → 13.99 | 11.43 → 11.62 |
| macOS | TCP × 16 | 1280 | 6/6 | 383.28 → 381.91 | 28.96 → 29.30 | 11.51 → 11.65 |
| Linux VM | UDP × 16 | 96 | 8/8 | 222.69 → 346.99 | 6.83 → 4.40 | 15.40 → 15.58 |
| Linux VM | UDP × 16 | 1280 | 8/8 | 1426.44 → 1652.08 | 14.18 → 12.36 | 15.39 → 15.57 |
| Linux VM | UDP × 1 | 96 | 6/6 | 32.33 → 32.28 | 17.86 → 18.22 | 15.36 → 15.59 |
| Linux VM | UDP × 1 | 1280 | 6/6 | 414.26 → 368.86 | 25.46 → 26.22 | 15.39 → 15.57 |
| Linux VM | TCP × 16 | 96 | 6/6 | 190.75 → 202.22 | 7.88 → 7.49 | 15.38 → 15.60 |
| Linux VM | TCP × 16 | 1280 | 6/6 | 1173.41 → 1173.00 | 17.42 → 17.44 | 15.39 → 15.65 |

With one packet in flight, scheduling and wakeups can offset the gains from
reading in bursts. An independent repeat used `--transport udp --window 1 --rounds 12 --packets 30000`. At 96 / 1280 bytes the changes in median
throughput were -3.9% / +34.0% on macOS and -1.4% / -8.3% in the Linux guest.
The repeat used 47 of 48 pairs. In round 5 at 1280 bytes on macOS, the
0.6 run hit the driver's 50 ms receive timeout (`expired_credits=2`).
Each build delivered all 60,000 packets in time. The driver had already
relaxed the window, so the comparison excludes both runs and uses the
remaining 11 pairs for that case. These repeats are separate from the table.

The 32-node idle checks ran four times for ten seconds at each interval.
Changing the idle interval from 75 ms to 1000 ms gave the following median
CPU percentages across all processes, relative to one logical CPU. macOS
measured 104.54% → 18.04% and the Linux guest measured 54.13% → 14.16%. All 32 nodes
passed the resume check in every run. The longer interval can delay the
first probe after a failure. These loopback and socketpair measurements
cannot establish WAN throughput or production capacity.
