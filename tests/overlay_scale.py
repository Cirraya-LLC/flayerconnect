"""Optional all-pairs loopback, site and idle-cost checks with native processes."""

import argparse
import contextlib
import ipaddress
import itertools
import json
import resource
import socket
import statistics
import subprocess
import time
from pathlib import Path

from integration import LOCAL, check
from mesh import reserve
from overlay_bench_support import cpu_reader, stop_and_measure
from overlay_dns import lookup
from overlay_tools import active, bundle, replace

from overlay import packet, quiet, start


def ip(slot, v6):
    return f"fd42:1234::{slot:x}" if v6 else f"100.80.0.{slot}"


def lan(slot, v6):
    return f"fd77:{slot:x}::a" if v6 else f"10.77.{slot}.10"


def networks(slot):
    return (f"10.77.{slot}.0/24", f"fd77:{slot:x}::/64")


def configure_sites(root, names, ports, idle_probe_ms):
    # The port after the last possible peer slot is reserved by the fixture.
    # 31 peers x 2 directions x 2 families = 124 local records at full scale.
    for i, name in enumerate(names, 1):
        lines = [f"dns {LOCAL}:{ports[i - 1] + len(names)}"]
        if idle_probe_ms:
            lines.append(f"idle-probe-ms {idle_probe_ms}")
        for j, peer in enumerate(names, 1):
            if i != j:
                lines.extend(f"route {peer} {net}" for net in networks(j))
                lines.extend(f"export {peer} {net}" for net in networks(i))
        replace(root / name / "network.local.conf", "\n".join(lines) + "\n")


def check_dns(names, ports):
    for name, port in zip(names, ports, strict=True):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.settimeout(3)
            client.connect((LOCAL, port + len(names)))
            for slot, peer in enumerate(names, 1):
                if peer == name:
                    continue
                for v6, kind in ((False, 1), (True, 28)):
                    expected = ipaddress.ip_address(ip(slot, v6)).packed
                    answer = lookup(client, f"{peer}.flayer.internal", kind)
                    check(answer == [(kind, expected)], "wrong virtual host record")


def idle_cost(nodes, fds, seconds):
    clocks = [cpu_reader(node.process.pid) for node in nodes.values()]
    before = [read() for read in clocks]
    start_ns = time.monotonic_ns()
    quiet(fds, seconds)
    elapsed = time.monotonic_ns() - start_ns
    cpu = [read() - old for read, old in zip(clocks, before, strict=True)]
    return {
        "elapsed_ns": elapsed,
        "cpu_ns": sum(cpu),
        "cpu_pct_one_core": 100 * sum(cpu) / elapsed,
        "max_node_cpu_pct_one_core": 100 * max(cpu) / elapsed,
    }


def verify_stats(binary, nodes, expected, gateways):
    for node in nodes.values():
        stats, _ = node.snapshot()
        check(
            stats["online"] == len(nodes) - 1
            and stats["tx_packets"] == stats["rx_packets"] == expected
            and stats["tx_bytes"] == stats["rx_bytes"] == expected * 1500
            and stats["dropped"] == 0,
            "wrong peer, packet or byte count",
        )
        report = subprocess.check_output([binary, "metrics", node.log])
        check(all(name.encode() not in report for name in nodes), "exported node name")
        parsed = json.loads(report)
        check(
            parsed["summary"] == stats and len(parsed["peers"]) == len(nodes) - 1,
            "incorrect metrics export",
        )
        if gateways:
            check(len(parsed["network_paths"]) == len(nodes) - 1, "missing path rows")


def test(binary, count, transport, gateways, idle_seconds, idle_probe_ms):
    # The fixture briefly reserves a full port range for both transports.
    needed = count * (count + 1) * 2 + 16
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    if soft != resource.RLIM_INFINITY and needed > soft:
        if hard != resource.RLIM_INFINITY and hard < needed:
            raise ValueError(f"port reservation needs a descriptor limit of {needed}")
        resource.setrlimit(resource.RLIMIT_NOFILE, (needed, hard))
    names = [f"node{i:02d}" for i in range(1, count + 1)]
    ports = reserve(count, count, [])
    links = [
        f"node {name} {LOCAL}:{port} {slot}"
        for slot, (name, port) in enumerate(zip(names, ports, strict=True), 1)
    ]
    settings = ["mode economy"] if idle_probe_ms else []
    if idle_probe_ms and not gateways:
        settings.append(f"idle-probe-ms {idle_probe_ms}")
    with (
        bundle(
            binary, names, transport=transport, links=links, settings=settings
        ) as root,
        contextlib.ExitStack() as stack,
    ):
        if gateways:
            configure_sites(root, names, ports, idle_probe_ms)
        nodes, fds = start(stack, binary, root, names)
        active(nodes, timeout=30)
        if gateways:
            check_dns(names, ports)
        for i, j in itertools.permutations(range(count), 2):
            for address in (ip, lan) if gateways else (ip,):
                for v6 in (False, True):
                    data = packet(address(i + 1, v6), address(j + 1, v6), 1500, v6)
                    fds[names[i]].send(data)
                    check(fds[names[j]].recv(2048) == data, "wrong host or payload")
        quiet(fds)
        expected = (4 if gateways else 2) * (count - 1)
        result = {
            "nodes": count,
            "transport": transport,
            "pairs": count * (count - 1) // 2,
            "verified_packets": count * expected,
            "inner_bytes": count * expected * 1500,
        }
        if gateways:
            result.update(
                routes_per_node=4 * (count - 1),
                dns_answers=count * (count - 1) * 2,
            )
        if idle_seconds:
            # Let repair receipts settle and pass the quiet threshold before
            # reading process clocks. CPU excludes status collection and DNS.
            quiet(fds, 2.0)
            active(nodes)
            if idle_probe_ms and idle_probe_ms > 75:
                for node in nodes.values():
                    node.wait(
                        f"probe-mode idle interval_ms={idle_probe_ms}",
                        count - 1,
                        timeout=5,
                    )
            result["idle"] = idle_cost(nodes, fds, idle_seconds)
            result.update(
                mode="economy" if idle_probe_ms else "best",
                probe_ms=75,
                idle_probe_ms=idle_probe_ms or 75,
            )
            # After the sample use each process as both sender and receiver.
            for i, name in enumerate(names):
                j = (i + 1) % count
                data = packet(ip(i + 1, True), ip(j + 1, True), 1500, True)
                fds[name].send(data)
                check(fds[names[j]].recv(2048) == data, "traffic did not resume")
            quiet(fds)
            result["resume_packets"] = count
            expected += 1
        verify_stats(binary, nodes, expected, gateways)
        if idle_seconds:
            peaks = [stop_and_measure(n.process) for n in nodes.values()]
            result.update(
                median_peak_rss_bytes=statistics.median(peaks),
                max_peak_rss_bytes=max(peaks),
            )
    print(json.dumps(result))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--nodes", type=int, default=8)
    parser.add_argument("--transport", choices=("udp", "tcp"), default="udp")
    parser.add_argument(
        "--gateways",
        action="store_true",
        help="verify all LAN pairs and A/AAAA answers",
    )
    parser.add_argument(
        "--idle-seconds", type=int, default=0, help="sample quiet CPU and peak RSS"
    )
    parser.add_argument(
        "--idle-probe-ms",
        type=int,
        help="use economy with this quiet interval (75–60000 ms)",
    )
    args = parser.parse_args()
    if not 2 <= args.nodes <= 32:
        parser.error("expected 2..32 nodes")
    if not 0 <= args.idle_seconds <= 3600:
        parser.error("expected an idle measurement of 0..3600 seconds")
    if args.idle_probe_ms is not None and (
        not args.idle_seconds or not 75 <= args.idle_probe_ms <= 60000
    ):
        parser.error("--idle-probe-ms needs 75..60000 and a positive --idle-seconds")
    test(
        args.binary.resolve(),
        args.nodes,
        args.transport,
        args.gateways,
        args.idle_seconds,
        args.idle_probe_ms,
    )
