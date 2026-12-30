"""Use all eight combinations and replace intermediate nodes under live traffic."""

import contextlib
import os
import socket
import subprocess
import sys
import tempfile
import time

from integration import LOCAL, Lab, check, udp_roundtrip
from mesh import reserve
from reconfigure import exchange, pair
from services import backend


def run(lab, stack, roaming=False, mode="best"):
    def cli(*args, ok=True):
        r = subprocess.run(
            [lab.binary, *args],
            cwd=lab.root,
            timeout=5,
            check=False,
            text=True,
            capture_output=True,
        )
        check((r.returncode == 0) == ok, r.stderr or "unexpected success")
        return r.stdout.strip()

    target = backend(stack, lab, lab.origin)
    client, origin, *nodes = reserve(11, 8, [lab.app, lab.origin])
    issuer = cli("signer", "admin.key")
    cli("keygen", "metrics.key")
    deadline = str(int(time.time()) + 180)
    names = ["inA", "inB", "midA", "midB", "outA", "outB"]
    header = f"entry {LOCAL}:{client}\nexit {LOCAL}:{origin}\nlayers 2 2 2\n"

    keys = {}
    if roaming:
        header = header.replace("entry " + LOCAL, "client 0.0.0.0")
        cli("keygen", "client.key")
        for i, name in ((0, "inA"), (1, "inB"), (6, "nextinA")):
            keys[name] = name + ".key"
            cli("pool", "ingress-key", "client.key", f"{LOCAL}:{nodes[i]}", keys[name])
        check(
            len({(lab.root / file).read_bytes() for file in keys.values()}) == 3,
            "ingress key reuse",
        )

    def graph(replace=False, omit=()):
        text = header
        for i, name in enumerate(names):
            if i in omit:
                continue
            pos = i
            if replace and i % 2 == 0:
                name = "next" + name
                pos = 6 + i // 2
            # Keep all regular paths on one egress for the recovery test.
            reserve_only = " standby" if mode == "economy" and name == "outB" else ""
            text += f"member {1 + i // 2} {1 + i % 2} {name} {LOCAL}:{nodes[pos]} dc-{name} {15 * (i % 2)}{reserve_only}\n"
        return text

    file = lab.root / "network.mesh"

    def plan(txt, ok=True):
        file.write_text(txt)
        return cli("plan", file, ok=ok)

    def sign(rev):
        cli(
            "pool",
            "sign",
            "admin.key",
            "layered",
            str(rev),
            deadline,
            file,
            "latest.pool",
        )

    plan(graph().replace("2 2 2", "6 6 2"), False)
    plan(graph().replace("member 1 2", "member 1 1"), False)
    plan(graph() + "edge entry inA 0\n", False)
    if roaming:
        plan(graph().replace("client 0.0.0.0", "entry 0.0.0.0"), False)
        plan(graph() + f"client-source 1 {LOCAL}\n", False)
    plan(graph(omit=(2, 3)), False)
    partial = plan(graph(omit=(2,)))
    check(
        "id=1 " not in partial and "id=3 chain=entry>inA>midB>outA>exit" in partial,
        "slot holes collapsed",
    )
    check(len(plan(graph()).splitlines()) == 8, "missing combinations")
    sign(1)

    def create(name, role, others, wrong=False):
        (lab.root / (name + ".pool")).write_bytes(
            (lab.root / "latest.pool").read_bytes()
        )
        base = f"role {role}\nmesh-file {name}.pool\npool-trust layered {issuer}\npool-source latest.pool\npool-interval 1\nmeasure-key metrics.key\nmeasure-ms 250\n"
        if roaming and (name in keys or role == "entry"):
            key = "client.key" if role == "entry" else keys["inA" if wrong else name]
            base += f"access-key {key}\n"
        return lab.child(name, base + others)

    members = {n: create(n, "transit", "self " + n) for n in names}
    tail = "key-file test.key\nprobe-ms 75\n"
    lab.exit = create("origin", "exit", tail + f"service {LOCAL}:{lab.origin}")
    dev = "lo0" if sys.platform == "darwin" else "lo"
    lab.entry = create(
        "client",
        "entry",
        tail
        + f"service {LOCAL}:{lab.app}\nrule {LOCAL}/32 {mode} all\nuplink 1,2,3,4 {dev} {LOCAL}",
    )
    ends = (lab.entry, lab.exit)
    for ch in ends:
        for i in range(1, 9):
            ch.wait(f"path-up id={i} ")
    if lab.protocol == "tcp":
        conn = pair(stack, target, lab.app)

        def transfer():
            exchange(conn, os.urandom(16384))
    else:
        s = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        s.settimeout(4)
        s.connect((LOCAL, lab.app))
        original = udp_roundtrip(s, target, b"first")

        def transfer():
            check(
                udp_roundtrip(s, target, os.urandom(880)) == original,
                "UDP mapping changed",
            )

    def verify(path):
        count = lab.entry.traffic(path)["tx_payload_bytes"]
        transfer()
        check(
            lab.entry.traffic(path)["tx_payload_bytes"] > count,
            f"path {path} not selected",
        )

    def verify_segments(ch):
        # The first four circuits share one pinned source. A single
        # successful measurement on the first circuit is insufficient.
        expected = {
            (f"id={path}", f"hop={hop}") for path in range(1, 9) for hop in range(1, 5)
        }
        missing = expected
        timeout = time.monotonic() + 7
        while time.monotonic() < timeout:
            ch.traffic(1)
            snapshot = ch.log.read_text().split("summary ")[-2]
            known = {
                tuple(line.split()[1:3])
                for line in snapshot.splitlines()
                if line.startswith("segment ") and "known=1 " in line
            }
            missing = expected - known
            if not missing:
                return
            time.sleep(0.15)
        raise AssertionError(
            f"{ch.name}: missing per-hop observations {sorted(missing)}"
        )

    verify(1)
    for ch in ends:
        verify_segments(ch)
    if mode == "economy":
        latest = lab.entry.log.read_text().split("summary ")[-2]
        check(
            any(
                "main_path=1 " in row
                and "reserve_path=7 " in row
                and "independent=0 shared_domains=1" in row
                for row in latest.splitlines()
                if row.startswith("session ")
            ),
            "preferred reserve should avoid shared ingress and middle without activating standby",
        )
    for name, previous, path in [("midA", 1, 3), ("inA", 3, 7), ("outA", 7, 8)]:
        members[name].stop(crash=True)
        for ch in ends:
            ch.wait(f"path-down id={previous}")
        verify(path)
    plan(graph(True))
    sign(2)
    for n in ("nextinA", "nextmidA", "nextoutA"):
        members[n] = create(n, "transit", "self " + n, wrong=roaming and n == "nextinA")
    if roaming:
        for ch in ends:
            ch.wait("pool-updated revision=2")
        time.sleep(1.2)
        check(
            "access-ready" not in members["nextinA"].log.read_text(),
            "retired ingress key accepted",
        )
        transfer()
        members["nextinA"].stop()
        members["nextinA"] = create("nextinA", "transit", "self nextinA")
    for ch in ends:
        ch.wait("pool-updated revision=2")
        ch.wait("path-up id=1 ", 2)
        check(
            "path-down id=8" not in ch.log.read_text(),
            "untouched combination interrupted",
        )
    for ch in ends:
        verify_segments(ch)
    # Warm-up and hysteresis can span different update ticks at each node.
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        before = lab.entry.traffic(1)["tx_payload_bytes"]
        transfer()
        if lab.entry.traffic(1)["tx_payload_bytes"] > before:
            break
        time.sleep(0.15)
    else:
        raise AssertionError("new first path was never selected")
    verify(1)
    for m in lab.finish():
        check(m["opened"] == 1, "multiple application sessions")
        if mode == "economy":
            check(m["duplicated"] == 0, "unexpected full copies during pool change")
    print(
        lab.protocol,
        "8 circuits, measured all hops, 1 to 3 to 7 to 8 to 1, same application flow",
    )


def main():
    with tempfile.TemporaryDirectory() as d, contextlib.ExitStack() as stack:
        lab = Lab(d, sys.argv[2], sys.argv[1])
        failed = True
        try:
            mode = "economy" if "--economy" in sys.argv[3:] else "best"
            run(lab, stack, "roaming" in sys.argv[3:], mode)
            failed = False
        finally:
            lab.cleanup(failed)


if __name__ == "__main__":
    main()
