"""Keep every circuit up while slowing one hop at a time in a new Linux netns."""

import contextlib
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time

from integration import LOCAL, Child, Lab, check, udp_roundtrip
from ip_events import isolate
from mesh import reserve
from reconfigure import exchange, pair
from services import backend

REQUIRE = os.environ.get("FLAYER_TEST_REQUIRE_NETEM") == "1"


def tc(*args):
    subprocess.run(["tc", *args], check=True, timeout=5)


def delay(a, b):
    tc(
        "filter",
        "add",
        "dev",
        "lo",
        "protocol",
        "ip",
        "parent",
        "1:",
        "prio",
        "1",
        "u32",
        "match",
        "ip",
        "src",
        a + "/32",
        "match",
        "ip",
        "dst",
        b + "/32",
        "flowid",
        "1:3",
    )


def restore():
    tc("filter", "del", "dev", "lo", "protocol", "ip", "parent", "1:", "prio", "1")


def setup():
    # No traffic shaping command runs until isolation and the empty namespace
    # have both been checked. The kernel disposes of the private qdisc on exit.
    isolate()
    try:
        if not shutil.which("tc"):
            raise FileNotFoundError("tc")
        tc(
            "qdisc",
            "add",
            "dev",
            "lo",
            "root",
            "handle",
            "1:",
            "prio",
            "bands",
            "3",
            "priomap",
            *(["0"] * 16),
        )
        tc(
            "qdisc",
            "add",
            "dev",
            "lo",
            "parent",
            "1:3",
            "handle",
            "30:",
            "netem",
            "delay",
            "70ms",
        )
        delay(LOCAL, "127.0.0.2")
        restore()
    except (FileNotFoundError, subprocess.CalledProcessError) as e:
        if REQUIRE:
            raise
        print("private netem unavailable", e)
        sys.exit(77)


def snapshot(node):
    node.traffic(1)
    latest = node.log.read_text().split("summary ")[-2]
    result = {}
    hops = {}
    for line in latest.splitlines():
        kind, _, rest = line.partition(" ")
        if kind not in ("segment", "health", "traffic"):
            continue
        row = dict(word.split("=", 1) for word in rest.split())
        path = int(row["id"])
        if kind == "segment":
            if path == 1 and row["known"] == "1":
                hops[int(row["hop"])] = float(row["rtt_ms"])
        elif kind == "health":
            check(row["live"] == "1", f"circuit {path} went offline")
        else:
            result[path] = int(row["tx_payload_bytes"])
    check(len(result) == 8, "incomplete snapshot")
    return result, hops


def experiment(lab, stack):
    target = backend(stack, lab, lab.origin)
    owner = lab.root / "owner"
    profile = lab.root / "profile"
    profile.write_text(f"""group edge
protocol {lab.protocol}
service {LOCAL}:{lab.app} {LOCAL}:{lab.origin}
rule {LOCAL}/32 best all
pool-source local
probe-ms 125
measure-ms 250
""")
    ips = [f"127.0.0.{i}" for i in range(1, 9)]
    ports = reserve(8, 8, [lab.app, lab.origin])
    graph = lab.root / "graph.mesh"
    graph.write_text(f"""client 0.0.0.0:{ports[0]}
exit {ips[7]}:{ports[7]}
layers 2 2 2
member 1 1 inA {ips[1]}:{ports[1]} ingress1
member 1 2 inB {ips[2]}:{ports[2]} ingress2 36
member 2 1 midA {ips[3]}:{ports[3]} core1
member 2 2 midB {ips[4]}:{ports[4]} core2 24
member 3 1 outA {ips[5]}:{ports[5]} egress1
member 3 2 outB {ips[6]}:{ports[6]} egress2 12
""")
    subprocess.run(
        [lab.binary, "pool", "init", profile, graph, owner], check=True, timeout=8
    )

    def start(name):
        ch = Child(
            lab.binary, lab.root, name, "", command=["run", str(owner / "v1" / name)]
        )
        lab.children.append(ch)
        ch.wait("ready")
        return ch

    for node in ("inA", "inB", "midA", "midB", "outA", "outB"):
        start("node-" + node)
    lab.exit = start("exit")
    lab.entry = start("entry")
    for ch in (lab.entry, lab.exit):
        for path in range(1, 9):
            ch.wait(f"path-up id={path} ")
    if lab.protocol == "tcp":
        stream = pair(stack, target, lab.app)

        def send(record):
            exchange(stream, record)
    else:
        client = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
        client.settimeout(3)
        client.connect((LOCAL, lab.app))
        initial = udp_roundtrip(client, target, b"begin")

        def send(record):
            check(
                udp_roundtrip(client, target, record) == initial,
                "changed target socket",
            )

    seq = 0

    def expect(expected, hop=0):
        nonlocal seq
        until = time.monotonic() + 9
        previous, _ = snapshot(lab.entry)
        consecutive = 0
        while time.monotonic() < until:
            seq += 1
            send(seq.to_bytes(4, "big") + os.urandom(256))
            current, hops = snapshot(lab.entry)
            selected = [k for k in current if current[k] > previous[k]]
            previous = current
            measured = len(hops) == 4 and (
                not hop or (hops[hop] >= 32 and max(hops, key=hops.get) == hop)
            )
            consecutive = consecutive + 1 if selected == [expected] and measured else 0
            if consecutive >= 3:
                print(
                    lab.protocol,
                    "selected",
                    expected,
                    "delayed hop",
                    hop,
                    "RTT ms",
                    hops,
                )
                return
            time.sleep(0.12)
        raise AssertionError(
            f"expected path {expected} for hop {hop}, got {selected}, RTT {hops}"
        )

    # Only the indicated directed edge is delayed. Prefer changing the
    # cheapest one of its endpoints while preserving all other choices.
    expect(1)
    for index, (start_ip, end_ip, preferred) in enumerate(
        [(0, 1, 5), (1, 3, 3), (3, 5, 2), (5, 7, 2)], 1
    ):
        delay(ips[start_ip], ips[end_ip])
        try:
            expect(preferred, index)
        finally:
            restore()
        expect(1)
    for ch in (lab.entry, lab.exit):
        check("path-down" not in ch.log.read_text(), "test observed an outage")
    for metrics in lab.finish():
        check(metrics["opened"] == 1, "application reconnected")
    print(lab.protocol, seq, "records, 8 paths online for all 4 delay changes")


if __name__ == "__main__":
    setup()
    for protocol in ("tcp", "udp"):
        with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as stack:
            lab = Lab(tmp, protocol, sys.argv[1])
            try:
                experiment(lab, stack)
            finally:
                lab.cleanup(False)
