"""Optional all-pairs loopback check. Uses one process and one socketpair per node."""

import argparse
import contextlib
import itertools
import json
import resource
import subprocess
from pathlib import Path

from integration import check
from overlay import packet, quiet, start
from overlay_tools import active, bundle


def ip(slot, v6):
    return f"fd42:1234::{slot:x}" if v6 else f"100.80.0.{slot}"


def test(binary, count, transport):
    # The fixture briefly reserves a full port range for both transports.
    needed = count * (count + 1) * 2 + 16
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    if soft != resource.RLIM_INFINITY and needed > soft:
        if hard != resource.RLIM_INFINITY and hard < needed:
            raise ValueError(f"port reservation needs a descriptor limit of {needed}")
        resource.setrlimit(resource.RLIMIT_NOFILE, (needed, hard))
    names = [f"node{i:02d}" for i in range(1, count + 1)]
    with (
        bundle(binary, names, transport=transport) as root,
        contextlib.ExitStack() as stack,
    ):
        nodes, fds = start(stack, binary, root, names)
        active(nodes)
        for i, j in itertools.permutations(range(count), 2):
            for v6 in (False, True):
                data = packet(ip(i + 1, v6), ip(j + 1, v6), 1500, v6)
                fds[names[i]].send(data)
                check(fds[names[j]].recv(2048) == data, "wrong host or payload")
        quiet(fds)
        expected = 2 * (count - 1)
        for node in nodes.values():
            stats, _ = node.snapshot()
            check(
                stats["tx_packets"] == stats["rx_packets"] == expected
                and stats["tx_bytes"] == stats["rx_bytes"] == expected * 1500
                and stats["dropped"] == 0,
                "wrong packet or byte count",
            )
            report = subprocess.check_output([binary, "metrics", node.log])
            check(
                all(name.encode() not in report for name in names), "exported node name"
            )
            parsed = json.loads(report)
            check(
                parsed["summary"] == stats and len(parsed["peers"]) == count - 1,
                "incorrect metrics export",
            )
    print(
        json.dumps(
            {
                "nodes": count,
                "transport": transport,
                "pairs": count * (count - 1) // 2,
                "verified_packets": count * expected,
                "inner_bytes": count * expected * 1500,
            }
        )
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--nodes", type=int, default=8)
    parser.add_argument("--transport", choices=("udp", "tcp"), default="udp")
    args = parser.parse_args()
    if not 2 <= args.nodes <= 32:
        parser.error("expected 2..32 nodes")
    test(args.binary.resolve(), args.nodes, args.transport)
