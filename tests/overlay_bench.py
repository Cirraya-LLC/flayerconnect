"""Compare full-duplex IPv4 overlays on loopback without a privileged TUN.

python3 tests/overlay_bench.py BASELINE CANDIDATE --rounds 4 --packets 20000
Add --json for raw samples and medians. Counts and the window are per direction.
Build the two-thread driver with cmake --build build --target flayer_overlay_driver
and pass --native build/flayer_overlay_driver to the benchmark.
Rates count complete, distinct inner IP packets in both directions. They do not
measure wire rate, real TUN performance or the speed of a remote network.

CPU is the sum for the two endpoints during the transfer. Peak RSS comes from
Linux VmHWM before exit or Darwin wait4 during exit. Totals include all trials.
Performance medians use matched clean rounds only. The driver-limit heuristics
(85% on one driver thread or 80% of direct socketpair rate) flag saturation.
"""

import argparse
import hashlib
import json
import os
import platform
import statistics
import subprocess
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path

from integration import LOCAL, check
from mesh import reserve
from overlay_bench_support import cpu_reader, exchange, stop_and_measure
from overlay_tools import Node, active, buffered_pair

NAMES = ("a", "b")
DIRECTIONS = ("a_to_b", "b_to_a")
COUNTERS = (
    "tx_packets",
    "rx_packets",
    "dropped",
    "invalid_ip",
    "tun_errors",
    "unavailable",
)
TOTALS = (
    "sent",
    "valid",
    "lost",
    "duplicates",
    "invalid",
    "late",
    "blocked_sends",
    "expired_credits",
)


def setup(binary, directory, transport):
    # Use a dedicated plan. The correctness suite intentionally fragments
    # larger packets with path-mtu 576, which changes the work per IP packet.
    plan = directory / "plan"
    root = directory / "network"
    ports = reserve(2, 2, [])
    lines = ["ipv4 100.80.0.0/24", "mtu 1500", f"transport {transport}", "probe-ms 100"]
    if transport == "udp":
        lines.append("path-mtu 1500")
    for index, name in enumerate(NAMES):
        lines.append(f"node {name} {LOCAL}:{ports[index]} {index + 1}")
    plan.write_text("\n".join(lines) + "\n")
    subprocess.run(
        [binary, "network", "init", plan, root],
        stdout=subprocess.DEVNULL,
        timeout=10,
        check=True,
    )
    return root


def reference_rate(size, args):
    """Exercise the selected sender and verifier over a direct socketpair."""
    left, right = buffered_pair()
    with left, right:
        count = min(args.packets, 8192)
        sample = exchange(
            {"a": left, "b": right}, size, count, args.window, [], native=args.native
        )
        check(
            all(
                sample[k]["valid"] == count and not sample[k]["late"]
                for k in DIRECTIONS
            ),
            "direct socketpair stalled, reduce --window",
        )
        return count * 2e9 / sample["elapsed_ns"]


def measure(binary, size, args):
    with (
        tempfile.TemporaryDirectory(prefix="flayer-overlay-bench-") as folder,
        ExitStack() as stack,
    ):
        root = setup(binary, Path(folder), args.transport)
        nodes, links = {}, {}
        for name in NAMES:
            link, peer = buffered_pair()
            links[name] = stack.enter_context(link)
            with peer:
                node = Node(binary, root / name, tun_fd=peer.fileno())
                stack.callback(node.stop)
                nodes[name] = node
        for node in nodes.values():
            node.wait("ready")
        active(nodes)
        clocks = [cpu_reader(nodes[name].process.pid) for name in NAMES]
        warm = exchange(
            links, size, args.warmup, args.window, [], native=args.native, warmup=True
        )
        check(
            all(warm[k]["valid"] == args.warmup for k in DIRECTIONS),
            "warmup lost data, reduce --window",
        )
        before = [nodes[name].snapshot()[0] for name in NAMES]
        sample = exchange(
            links, size, args.packets, args.window, clocks, native=args.native
        )
        after = [nodes[name].snapshot()[0] for name in NAMES]
        cpu = sample.pop("endpoint_cpu_ns")
        for i, name in enumerate(NAMES):
            delta = {key: after[i][key] - before[i][key] for key in COUNTERS}
            sample[name] = {
                **delta,
                "cpu_ns": cpu[i],
                "peak_rss_bytes": stop_and_measure(nodes[name].process),
            }
    sample.update({k: sum(sample[d][k] for d in DIRECTIONS) for k in TOTALS})
    sample["cpu_ns"] = sum(cpu)
    timed = sample["valid"] - sample["late"]
    sample["cpu_ns_per_packet"] = sum(cpu) / timed if timed else None
    sample["pps"] = timed * 1e9 / sample["elapsed_ns"]
    sample["inner_mbps"] = sample["pps"] * size * 8 / 1e6
    return sample


def warnings(sample, rate):
    reasons = [key for key in TOTALS[2:] if sample[key]]
    if any(sample[n]["tun_errors"] or sample[n]["dropped"] for n in NAMES):
        reasons.append("endpoint_drops")
    if any(
        sample[src]["tx_packets"] != sample[key]["sent"]
        or sample[dst]["rx_packets"] != sample[key]["valid"]
        for (src, dst), key in zip(("ab", "ba"), DIRECTIONS, strict=True)
    ):
        reasons.append("counter_mismatch")
    if sample["driver_peak_thread_pct"] >= 85 or sample["pps"] >= rate * 0.8:
        reasons.append("driver_limit")
    return reasons


def summarize(runs):
    clean = [r for r in runs if not r["warnings"]]
    result = {
        "build": runs[0]["build"],
        "size": runs[0]["size"],
        "clean_rounds": len(clean),
        "rounds": len(runs),
        **{k: sum(r[k] for r in runs) for k in TOTALS},
    }
    if clean:
        for key in (
            "inner_mbps",
            "pps",
            "cpu_ns",
            "cpu_ns_per_packet",
            "driver_cpu_pct",
            "driver_peak_thread_pct",
        ):
            result[key] = statistics.median(r[key] for r in clean)
        for name in NAMES:
            result[name] = {
                "peak_rss_bytes": statistics.median(
                    r[name]["peak_rss_bytes"] for r in clean
                )
            }
    return result


def report(row):
    if "warnings" in row:
        phase = f"round={row['round']} order={row['position']}"
    else:
        metric = "median" if row["clean_rounds"] else "no_median"
        phase = f"{metric} clean={row['clean_rounds']}/{row['rounds']}"
    counts = " ".join(f"{k}={row[k]}" for k in TOTALS[:6])
    text = f"{phase} {row['build']} size={row['size']} {counts}"
    if row.get("cpu_ns_per_packet") is not None:
        text += (
            f" inner_Mbps={row['inner_mbps']:.2f} pps={row['pps']:.0f}"
            f" cpu_ms={row['cpu_ns'] / 1e6:.2f} cpu_ns_per_packet={row['cpu_ns_per_packet']:.0f}"
            f" peak_rss_MiB_a={row['a']['peak_rss_bytes'] / 2**20:.2f}"
            f" peak_rss_MiB_b={row['b']['peak_rss_bytes'] / 2**20:.2f}"
            f" driver_cpu_pct={row['driver_cpu_pct']:.1f}"
            f" busiest_thread_pct={row['driver_peak_thread_pct']:.1f}"
        )
    if row.get("warnings"):
        text += " excluded=" + ",".join(row["warnings"])
    print(text, flush=True)


def run(args):
    read_cpu = cpu_reader(os.getpid())
    check(
        abs(read_cpu() - time.process_time_ns()) < 5_000_000,
        "process clock units mismatch",
    )
    builds = {"baseline": args.baseline}
    if args.candidate:
        builds["candidate"] = args.candidate
    output = {
        "schema_version": 1,
        "system": platform.system(),
        "machine": platform.machine(),
        "python": platform.python_version(),
        "driver": "native" if args.native else "python",
        "rss_source": "wait4" if platform.system() == "Darwin" else "VmHWM",
        "transport": args.transport,
        "inner_mtu": 1500,
        "path_mtu": 1500 if args.transport == "udp" else None,
        "probe_ms": 100,
        "packets_per_direction": args.packets,
        "warmup_per_direction": args.warmup,
        "window_per_direction": args.window,
        "builds": {},
        "runs": [],
        "summary": [],
    }
    if args.native:
        output["driver_sha256"] = hashlib.sha256(args.native.read_bytes()).hexdigest()
    if not args.json:
        print(
            f"driver={output['driver']} rss_source={output['rss_source']}", flush=True
        )
    for name, binary in builds.items():
        version = subprocess.check_output(
            [binary, "--version"], text=True, timeout=5
        ).strip()
        digest = hashlib.sha256(binary.read_bytes()).hexdigest()
        output["builds"][name] = {"version": version, "sha256": digest}
        if not args.json:
            print(f"{name}={version} sha256={digest[:12]}", flush=True)
    for size in args.sizes or [1280, 96]:
        rate = reference_rate(size, args)
        if not args.json:
            print(f"size={size} direct_socketpair_pps={rate:.0f}", flush=True)
        by_build = {name: [] for name in builds}
        for i in range(args.rounds):
            order = list(builds) if i % 2 == 0 else list(reversed(builds))
            pair = []
            for position, name in enumerate(order, 1):
                sample = measure(builds[name], size, args)
                sample.update(
                    build=name,
                    round=i + 1,
                    position=position,
                    size=size,
                    direct_socketpair_pps=rate,
                    warnings=warnings(sample, rate),
                )
                pair.append(sample)
                by_build[name].append(sample)
            # Removing just the slower or lossy side would bias the medians.
            if any(sample["warnings"] for sample in pair):
                for sample in pair:
                    if not sample["warnings"]:
                        sample["warnings"].append("other_build_excluded")
            output["runs"].extend(pair)
            if not args.json:
                for sample in pair:
                    report(sample)
        for runs in by_build.values():
            row = summarize(runs)
            output["summary"].append(row)
            if not args.json:
                report(row)
    for name, binary in builds.items():
        check(
            hashlib.sha256(binary.read_bytes()).hexdigest()
            == output["builds"][name]["sha256"],
            f"{name} binary changed during measurement",
        )
    if args.native:
        check(
            hashlib.sha256(args.native.read_bytes()).hexdigest()
            == output["driver_sha256"],
            "native driver changed during measurement",
        )
    if args.json:
        print(json.dumps(output, allow_nan=False))


def options():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path, nargs="?")
    parser.add_argument(
        "--native", type=Path, metavar="PATH", help="path to the C++ driver executable"
    )
    parser.add_argument("--transport", choices=("udp", "tcp"), default="udp")
    parser.add_argument(
        "--size",
        action="append",
        dest="sizes",
        type=int,
        help="inner IPv4 size in bytes, repeatable (default 1280 and 96)",
    )
    parser.add_argument("--packets", type=int, default=20000, help="per direction")
    parser.add_argument("--warmup", type=int, default=512, help="per direction")
    parser.add_argument("--rounds", type=int, default=4, help="alternate AB then BA")
    parser.add_argument(
        "--window", type=int, default=16, help="in-flight packets per direction"
    )
    parser.add_argument("--json", action="store_true", help="only emit JSON on stdout")
    args = parser.parse_args()
    args.baseline = args.baseline.resolve()
    if args.candidate:
        args.candidate = args.candidate.resolve()
    if args.native:
        args.native = args.native.resolve()
    for key, maximum in (
        ("rounds", 100),
        ("window", 64),
        ("packets", 1000000),
        ("warmup", 100000),
    ):
        if not 1 <= getattr(args, key) <= maximum:
            parser.error(f"--{key} must be in [1, {maximum}]")
    if any(not 40 <= size <= 1500 for size in args.sizes or []):
        parser.error("--size must be in [40, 1500]")
    return args


if __name__ == "__main__":
    run(options())
