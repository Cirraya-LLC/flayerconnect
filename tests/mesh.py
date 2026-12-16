"""Compile, activate, grow and repair a network of actual loopback processes."""

import contextlib
import os
import random
import signal
import socket
import subprocess
import sys
import tempfile

from integration import LOCAL, Lab, check, expect_quiet, udp_roundtrip
from reconfigure import exchange, pair
from services import backend


def relay_bases(count, slots):
    # The bind checks finish before the topology starts. Outgoing connections
    # must not take a port meant for a relay that joins later.
    first, last = 32768, 65535
    if sys.platform == "linux":
        with (
            contextlib.suppress(OSError, ValueError),
            open("/proc/sys/net/ipv4/ip_local_port_range", encoding="ascii") as f,
        ):
            first, last = map(int, f.read().split())
    for low, high in ((18000, first - 1), (last + 1, 65535), (1024, first - 1)):
        if high - low + 1 >= count * (slots + 1):
            return low, high - slots
    # An unusually wide ephemeral range can cover all unprivileged ports.
    # In that case retain the ordinary per-port bind checks.
    return 18000, 32767 - slots


def reserve(count, slots, excluded):
    low, high = relay_bases(count, slots)
    with contextlib.ExitStack() as stack:
        result = []
        for _ in range(400):
            base = random.randint(low, high)
            if any(base <= port <= base + slots for port in excluded):
                continue
            with contextlib.ExitStack() as current:
                try:
                    for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
                        for p in range(base, base + slots + 1):
                            s = current.enter_context(
                                socket.socket(socket.AF_INET, kind)
                            )
                            s.bind((LOCAL, p))
                except OSError:
                    continue
                stack.enter_context(current.pop_all())
                result.append(base)
                if len(result) == count:
                    return result
        raise RuntimeError("cannot reserve contiguous relay ports")


def run(lab, stack):
    server = backend(stack, lab, lab.origin)
    src, dst, a, b, c, d = reserve(6, 5, [lab.app, lab.origin])
    path = lab.root / "routes.mesh"
    original = f"""entry {LOCAL}:{src}
exit {LOCAL}:{dst}
slots 5
max-relays 3
discovery-ms 250
node west {LOCAL}:{a} transit-a
node east {LOCAL}:{b} transit-b
edge entry west 1
edge west east 1
edge east exit 1
edge east west 0
edge west exit 30
edge entry exit 100
"""
    path.write_text(original)
    plan = subprocess.check_output([lab.binary, "plan", path], text=True)
    check("id=1 chain=entry>west>east>exit penalty_ms=3" in plan, "two-hop route")
    check(
        "id=2 chain=entry>west>exit" in plan and "id=3 chain=entry>exit" in plan,
        "other routes",
    )
    check(len(plan.splitlines()) == 3, "cyclic route admitted")
    base = "mesh-file routes.mesh\n"
    west = lab.child("west", base + "role transit\nself west")
    east = lab.child("east", base + "role transit\nself east")
    head = base + "key-file test.key\nprobe-ms 75\n"
    lab.exit = lab.child("exit", head + f"role exit\nservice {LOCAL}:{lab.origin}")
    lab.entry = lab.child(
        "entry",
        head + f"role entry\nservice {LOCAL}:{lab.app}\nrule {LOCAL}/32 duplicate all",
    )
    nodes = (lab.entry, lab.exit)
    for child in nodes:
        for i in (1, 2, 3):
            child.wait(f"path-up id={i} ")
        check("path-up id=4 " not in child.log.read_text(), "unassigned path active")
    if lab.protocol == "tcp":
        stream = pair(stack, server, lab.app)

        def send():
            exchange(stream, os.urandom(8192))
    else:
        client = stack.enter_context(socket.socket(socket.AF_INET, lab.kind))
        client.connect((LOCAL, lab.app))
        client.settimeout(3)
        first = udp_roundtrip(client, server, b"hello")

        def send():
            check(
                udp_roundtrip(client, server, os.urandom(1100)) == first,
                "UDP mapping changed",
            )

    send()
    for child in nodes:
        child.wait("primary=1 secondary=3")
        check(child.traffic(1)["tx_payload_bytes"] > 0, "unused two-hop path")
        check(child.traffic(2)["tx_flow_bytes"] == 0, "duplicate shares a relay")
    for child in (west, east):
        child.process.send_signal(signal.SIGUSR1)
        child.wait("transit id=1 active=1 bytes=")

    def publish(data):
        new = path.with_suffix(".new")
        new.write_text(data)
        new.replace(path)

    publish(original + "edge entry unknown 1\n")
    for child in (*nodes, west, east):
        child.wait("mesh-rejected")
    send()
    key = lab.root / "mobile.key"
    pub = subprocess.check_output([lab.binary, "signer", key], text=True).strip()
    new = (
        original
        + f"discover mobile {LOCAL}/32 access {pub}\nedge entry mobile 100\nedge mobile exit 100\n"
    )
    publish(new)
    for child in (*nodes, west, east):
        child.wait("mesh-updated")
    send()
    mobile = base + "role transit\nself mobile\nidentity-file mobile.key\n"
    other = lab.root / "wrong.key"
    subprocess.run([lab.binary, "signer", other], check=True, stdout=subprocess.DEVNULL)
    invalid = lab.root / "wrong.conf"
    invalid.write_text(
        f"protocol {lab.protocol}\n"
        + mobile.replace("mobile.key", "wrong.key")
        + f"listen {LOCAL}:{c}\n"
    )
    bad = subprocess.run(
        [lab.binary, "check", invalid], capture_output=True, timeout=3, check=False
    )
    check(
        bad.returncode != 0 and b"wrong discovery identity" in bad.stderr,
        "wrong key admitted",
    )
    old = lab.child("mobile", mobile + f"listen {LOCAL}:{c}")
    for child in nodes:
        child.wait("node-up name=mobile")
        child.wait("path-up id=4 ")
    east.stop(crash=True)
    for child in nodes:
        child.wait("path-down id=1")
    send()
    west.stop(crash=True)
    for child in nodes:
        child.wait("path-down id=2")
    send()
    old.stop(crash=True)
    for child in nodes:
        child.wait("node-down name=mobile")
    send()
    lab.child("moved", mobile + f"listen {LOCAL}:{d}")
    for child in nodes:
        child.wait("node-up name=mobile", 2)
        child.wait("path-up id=4 ", 2)
        child.replace_config(child.path.read_text() + "limit 3 0\n")
        child.wait("budget-exhausted id=3")
    send()
    for child in nodes:
        check(child.traffic(4)["tx_payload_bytes"] > 0, "new relay unreachable")
    expect_quiet(server)
    for stats in lab.finish():
        check(
            stats["opened"] == 1 and stats["unsent"] == 0, "session continuity failed"
        )


def main(binary, protocol):
    with (
        tempfile.TemporaryDirectory(prefix="flayer-mesh-") as root,
        contextlib.ExitStack() as stack,
    ):
        lab = Lab(root, protocol, binary)
        failed = True
        try:
            run(lab, stack)
            failed = False
        finally:
            lab.cleanup(failed)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
