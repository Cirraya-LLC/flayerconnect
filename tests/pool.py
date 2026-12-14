"""Signed topology subscription and rollback tests on private loopback paths."""

import contextlib
import os
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from integration import LOCAL, Lab, check, udp_roundtrip
from mesh import reserve
from reconfigure import exchange, pair
from services import backend


def scenario(lab, stack):
    def run(*args, ok=True):
        result = subprocess.run(
            [lab.binary, *args], capture_output=True, text=True, timeout=5, check=False
        )
        check((result.returncode == 0) == ok, f"{args[0]}: {result.stderr}")
        return result.stdout.strip()

    src, dst, a, b, c = reserve(5, 3, [lab.app, lab.origin])
    server = backend(stack, lab, lab.origin)
    folder = lab.root
    key = folder / "publisher.key"
    issuer = run("signer", key)
    other = run("signer", folder / "second.key")
    end = int(time.time()) + 300
    common = f"entry {LOCAL}:{src}\nexit {LOCAL}:{dst}\nslots 3\n"

    def topology(replacement=False, remove=False):
        text = common
        for name, port, cost in [("a", a, 1), ("b", b, 2), ("c", c, 3)]:
            if name == "a" and remove or name == "c" and not replacement:
                continue
            text += f"node {name} {LOCAL}:{port} group-{name}\nedge entry {name} {cost}\nedge {name} exit 0\n"
        return text

    raw = folder / "graph.mesh"
    feed = folder / "source.pool"

    def sign(rev, data, expires=end, path=feed, ok=True):
        raw.write_text(data)
        run("pool", "sign", key, "demo", str(rev), str(expires), raw, path, ok=ok)

    sign(1, topology())
    seed = feed.read_bytes()
    sign(1, topology(True), ok=False)
    sign(2, topology().replace("slots 3", "slots 2"), ok=False)
    sign(2, topology(), expires=1, ok=False)
    check(feed.read_bytes() == seed, "invalid release overwrote the original")
    check(
        "routes=2" in run("pool", "inspect", "demo", issuer, feed),
        "initial route count",
    )
    run("pool", "inspect", "other", issuer, feed, ok=False)
    run("pool", "inspect", "demo", other, feed, ok=False)

    def launch(name, role, initial):
        (folder / f"{name}.pool").write_bytes(initial)
        return lab.child(
            name,
            f"{role}\nmesh-file {name}.pool\npool-trust demo {issuer}\npool-source unavailable.pool\npool-source source.pool\npool-interval 1",
        )

    old = launch("a", "role transit\nself a", seed)
    common_node = launch("b", "role transit\nself b", seed)
    lab.exit = launch(
        "exit",
        f"role exit\nservice {LOCAL}:{lab.origin}\nprobe-ms 70\nkey-file test.key",
        seed,
    )
    lab.entry = launch(
        "entry",
        f"role entry\nservice {LOCAL}:{lab.app}\nrule {LOCAL}/32 duplicate all\nprobe-ms 70\nkey-file test.key",
        seed,
    )
    lab.wait_paths()
    # A finished local read must not look busy for the remaining interval
    # before the mesh timer picks up the result.
    deadline = time.monotonic() + 2.5
    while time.monotonic() < deadline:
        lab.entry.traffic(1)
        reports = [
            s
            for s in lab.entry.log.read_text().splitlines()
            if s.startswith("pool ") and "result_ready=1" in s
        ]
        if reports:
            check(
                all("pending=0 " in line for line in reports),
                "finished download reported as pending",
            )
            break
        time.sleep(0.025)
    else:
        raise AssertionError("missing completed subscription snapshot")
    if lab.protocol == "tcp":
        stream = pair(stack, server, lab.app)

        def test():
            exchange(stream, os.urandom(16384))
    else:
        s = stack.enter_context(socket.socket(socket.AF_INET, lab.kind))
        s.connect((LOCAL, lab.app))
        s.settimeout(3)
        initial = udp_roundtrip(s, server, b"first")

        def test():
            check(
                udp_roundtrip(s, server, os.urandom(1000)) == initial,
                "origin mapping changed",
            )

    test()

    def publish(data):
        temp = folder / "temp"
        temp.write_bytes(data)
        temp.replace(feed)

    publish(seed.replace(b"group-b", b"group-z"))
    lab.entry.wait("pool-rejected")
    test()
    publish(seed)
    sign(2, topology(True))
    v2 = feed.read_bytes()
    new = launch("c", "role transit\nself c", v2)
    for node in (lab.entry, lab.exit, common_node, old):
        node.wait("pool-updated revision=2")
    for node in (lab.entry, lab.exit):
        node.wait("path-up id=3 ")
    test()
    publish(seed)
    lab.entry.wait("pool-rejected", 2)
    test()
    check("revision=2 " in run("pool", "status", lab.entry.path), "rollback on restart")
    publish(v2)
    feed.rename(folder / "gone")
    lab.entry.process.send_signal(signal.SIGHUP)
    lab.entry.wait("pool-refresh")
    lab.entry.wait("pool-rejected", 3)
    test()
    (folder / "gone").rename(feed)
    sign(3, topology(True, True))
    old.wait("pool-retired revision=3")
    for node in (lab.entry, lab.exit, common_node, new):
        node.wait("pool-updated revision=3")
    for node in (lab.entry, lab.exit):
        node.wait("path-up id=1 ", 2)
        node.wait("path-up id=2 ", 2)
    test()
    old.stop()
    common_node.stop(crash=True)
    lab.entry.wait("path-down id=1", 2)
    test()
    check(
        lab.entry.traffic(2)["tx_payload_bytes"] > 0, "no payload through replacement"
    )
    bad = folder / "bad.conf"
    bad.write_text(
        lab.entry.path.read_text().replace("source.pool", "http://invalid.local/")
    )
    run("check", bad, ok=False)
    for metrics in lab.finish():
        check(metrics["opened"] == 1, "application reconnected")
    print(
        "signed pool rejected tampering, rollback and outage, kept session through live replacement"
    )


def main():
    with tempfile.TemporaryDirectory() as d, contextlib.ExitStack() as stack:
        lab = Lab(Path(d), sys.argv[2], sys.argv[1])
        failed = True
        try:
            scenario(lab, stack)
            failed = False
        finally:
            lab.cleanup(failed)


if __name__ == "__main__":
    main()
