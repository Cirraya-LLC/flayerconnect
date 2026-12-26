"""Two independent virtual switches and a full dual-stack Linux host mesh.

Run only in a disposable Linux VM. Requires Python 3.12+, TUN, veth, bridge, iproute2 and
network namespace privileges. No device on the parent network is changed.
"""

import argparse
import contextlib
import itertools
import json
import os
import select
import socket
import subprocess
import tempfile
from pathlib import Path

from integration import check
from ip_events import ip
from ip_network import enter, new_network
from overlay_linux import unreachable
from overlay_scale import ip as virtual
from overlay_tools import Node, active


def run(args):
    binary = args.binary.resolve(strict=True)
    slots = range(1, args.nodes + 1)
    # Linux shares neighbor table capacity across the test namespaces.
    # This experiment never changes system limits.
    limit = Path("/proc/sys/net/ipv4/neigh/default/gc_thresh3")
    need = 2 * args.nodes * (args.nodes - 1)
    if limit.is_file() and int(limit.read_text()) < need:
        print(
            f"Warning: two links need {need} IPv4 neighbors. Check the guest ARP limit.",
            flush=True,
        )

    def name(i):
        return f"node{i:02d}"

    with contextlib.ExitStack() as outer:
        switch = new_network(outer)
        hosts = {i: new_network(outer) for i in slots}
        work = Path(outer.enter_context(tempfile.TemporaryDirectory()))
        root = work / "hosts"
        plan = work / "hosts.plan"
        lines = [
            "ipv4 100.80.0.0/24",
            "ipv6 fd42:1234::/64",
            "mtu 1500",
            "mode duplicate",
            "probe-ms 500",
            f"transport {args.transport}",
        ]
        for path, subnet in enumerate(("192.0.2", "198.51.100"), 1):
            enter(switch)
            wire = f"wire{path}"
            ip("link", "add", wire, "type", "bridge")
            ip("link", "set", wire, "up")
            for i in slots:
                enter(switch)
                port, nic = f"p{path}h{i}", f"nic{path}"
                ip("link", "add", port, "type", "veth", "peer", "name", nic)
                ip("link", "set", port, "master", wire)
                ip("link", "set", port, "up")
                ip("link", "set", nic, "netns", f"/proc/{os.getpid()}/fd/{hosts[i]}")
                enter(hosts[i])
                ip("addr", "add", f"{subnet}.{i}/24", "dev", nic)
                ip("link", "set", nic, "up")
                if path == 1:
                    lines.append(f"node {name(i)} {subnet}.{i}:21000 {i}")
                else:
                    lines.append(f"link {name(i)} 2 {subnet}.{i}:22000")
        plan.write_text("\n".join(lines) + "\n")
        subprocess.run([binary, "network", "init", plan, root], check=True, timeout=60)

        with contextlib.ExitStack() as stack:
            nodes = {}
            for i, ns in hosts.items():
                enter(ns)
                node = stack.enter_context(Node(binary, root / name(i), tun_fd=None))
                node.wait("ready", timeout=15)
                nodes[name(i)] = node

            active(nodes, 3, timeout=45)
            sockets = {}
            for i, ns in hosts.items():
                enter(ns)
                check(socket.if_nametoindex("flayer0") > 0, "TUN missing")
                for v6 in (False, True):
                    family = socket.AF_INET6 if v6 else socket.AF_INET
                    sock = stack.enter_context(socket.socket(family, socket.SOCK_DGRAM))
                    sock.settimeout(3)
                    sock.bind((virtual(i, v6), 35000))
                    sockets[i, v6] = sock

            def exchange(stage):
                verified = 0
                for i, j in itertools.permutations(slots, 2):
                    for v6 in (False, True):
                        source, target = sockets[i, v6], sockets[j, v6]
                        size = 1452 if v6 else 1472
                        packet = (bytes([stage, i, j, int(v6)]) * 368)[:size]
                        check(
                            source.sendto(packet, target.getsockname()) == size,
                            "short send",
                        )
                        data, remote = target.recvfrom(4096)
                        check(
                            data == packet and remote[:2] == source.getsockname()[:2],
                            "payload or sender mismatch",
                        )
                        verified += 1
                check(
                    not select.select(list(sockets.values()), [], [], 0.25)[0],
                    "extra delivery",
                )
                print(f"stage {stage} verified {verified}", flush=True)
                return verified

            counts = [exchange(1)]
            enter(switch)
            ip("link", "set", "wire1", "down")
            active(nodes, 2, timeout=45)
            counts.append(exchange(2))
            ip("link", "set", "wire1", "up")
            active(nodes, 3, timeout=45)
            counts.append(exchange(3))
            expected = 6 * (len(slots) - 1)
            for node in nodes.values():
                summary, peers = node.snapshot()
                check(
                    summary["tx_packets"] == summary["rx_packets"] == expected,
                    "packet totals",
                )
                check(
                    summary["tx_bytes"] == summary["rx_bytes"] == 1500 * expected,
                    "byte totals",
                )
                check(summary["dropped"] == 0, "local drops")
                check(len(peers) == len(slots) - 1, "peer totals")
        for i, ns in hosts.items():
            enter(ns)
            check(
                not any(dev.startswith("flayer") for _, dev in socket.if_nameindex()),
                "TUN leak",
            )
            for v6 in (False, True):
                unreachable(virtual(i % len(slots) + 1, v6))
    print(
        json.dumps(
            {
                "transport": args.transport,
                "real_tun_nodes": args.nodes,
                "paired_sessions": args.nodes * (args.nodes - 1) // 2,
                "paths_per_pair": 2,
                "live_masks": [3, 2, 3],
                "verified_each_phase": counts,
                "total_inner_bytes": 1500 * sum(counts),
                "extra_packets": 0,
                "interfaces_removed": True,
            }
        )
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--transport", choices=("udp", "tcp"), default="udp")
    parser.add_argument("--nodes", type=int, default=4)
    args = parser.parse_args()
    if not 2 <= args.nodes <= 32:
        parser.error("use 2 through 32 nodes")
    run(args)
