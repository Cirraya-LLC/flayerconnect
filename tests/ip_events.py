"""Linux only. Change real IP assignments inside a fresh, disposable network namespace."""

import contextlib
import os
import shutil
import socket
import subprocess
import sys
import tempfile

from integration import LOCAL, Lab, check, udp_roundtrip
from ip_pool import catalog, snapshot, start
from reconfigure import exchange, pair
from services import backend


def ip(*args):
    subprocess.run(["ip", *args], check=True)


def isolate():
    if (
        not hasattr(os, "unshare")
        or not hasattr(os, "CLONE_NEWNET")
        or not shutil.which("ip")
    ):
        sys.exit(77)
    original = os.stat("/proc/self/ns/net")
    try:
        os.unshare(os.CLONE_NEWNET)
    except PermissionError:
        sys.exit(77)
    check(
        not os.path.samestat(original, os.stat("/proc/self/ns/net")),
        "network namespace unchanged",
    )
    check(
        [name for _, name in socket.if_nameindex()] == ["lo"], "namespace is not empty"
    )
    ip("link", "set", "lo", "up")


def run(lab, stack):
    a, b = "192.0.2.11", "192.0.2.12"
    tcp = lab.protocol == "tcp"
    target = backend(stack, lab, lab.origin)
    v = lab.links
    manifest = lab.root / "pool.conf"
    manifest.write_text(f"""protocol {lab.protocol}
service {LOCAL}:{lab.app} {LOCAL}:{lab.origin}
rule {LOCAL}/32 best all
path 1 always {LOCAL}:{0 if tcp else v[0]} {LOCAL}:{v[1]}
path 2 mobile {a}:{0 if tcp else v[2]} {b}:{v[3]}
weight 2 8
probe-ms 60
idle-probe-ms 10000
""")
    root = lab.root / "bundle"
    subprocess.run([lab.binary, "pair", manifest, root], check=True)
    start(lab, root, both=False)
    nodes = (lab.entry, lab.exit)
    for n in nodes:
        check(snapshot(n)[2]["available"] == "0", "absent address was enabled")
    if tcp:
        stream = pair(stack, target, lab.app)

        def send():
            exchange(stream, b"ip reassignment" * 900)
    else:
        s = stack.enter_context(socket.socket(type=lab.kind))
        s.settimeout(4)
        s.connect((LOCAL, lab.app))
        original = udp_roundtrip(s, target, b"start")

        def send():
            check(
                udp_roundtrip(s, target, b"same mapping") == original,
                "UDP mapping changed",
            )

    def verify(id, count):
        for n in nodes:
            n.wait(f"primary={id} ", count)
        before = [n.traffic(id)["tx_payload_bytes"] for n in nodes]
        send()
        for n, prev in zip(nodes, before):
            check(n.traffic(id)["tx_payload_bytes"] > prev, "wrong address in use")

    verify(1, 1)
    for addr in (a, b):
        ip("addr", "add", addr + "/32", "dev", "lo")
    check({a, b} <= catalog(lab.binary), "new local addresses not discovered")
    for n in nodes:
        n.wait("ip-found id=2")
    verify(2, 1)
    for count, (addr, affected) in enumerate(zip((a, b), nodes), 2):
        ip("addr", "del", addr + "/32", "dev", "lo")
        affected.wait("ip-missing id=2")
        check(snapshot(affected)[2]["available"] == "0", "removed IP still eligible")
        verify(1, count)
        ip("addr", "add", addr + "/32", "dev", "lo")
        affected.wait("ip-found id=2", 2)
        verify(2, count)
    for stats in lab.finish():
        check(stats["opened"] == 1, "IP reassignment opened another target socket")
    for addr in (a, b):
        ip("addr", "del", addr + "/32", "dev", "lo")
    print(lab.protocol, "1 > 2 > 1 > 2 > 1 > 2, one association")


if __name__ == "__main__":
    isolate()
    for protocol in ("tcp", "udp"):
        with (
            tempfile.TemporaryDirectory(prefix="flayer-ip-events-") as root,
            contextlib.ExitStack() as stack,
        ):
            lab = Lab(root, protocol, sys.argv[1])
            failed = True
            try:
                run(lab, stack)
                failed = False
            finally:
                lab.cleanup(failed)
