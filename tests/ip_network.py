"""Two isolated Linux hosts with two links. Never touch the caller's network."""

import contextlib
import os
import socket
import subprocess
import sys
import tempfile
import time

from integration import LOCAL, Child, Lab, check, expect_quiet, udp_roundtrip
from ip_events import ip, isolate
from ip_pool import catalog, snapshot
from reconfigure import exchange, pair
from services import backend


def new_network(stack):
    isolate()
    fd = os.open("/proc/self/ns/net", os.O_RDONLY)
    stack.callback(os.close, fd)
    return fd


def enter(fd):
    os.setns(fd, os.CLONE_NEWNET)
    check(
        os.path.samestat(os.fstat(fd), os.stat("/proc/self/ns/net")),
        "unexpected network namespace",
    )


def connect(left, right):
    # Keep both namespace handles alive. Moving a virtual device to the open
    # handle avoids a PID lookup that could point to an unrelated process.
    target = f"/proc/{os.getpid()}/fd/{right}"
    for index, subnet in enumerate(("192.0.2.", "198.51.100."), start=1):
        a, b = f"client{index}", f"server{index}"
        enter(left)
        proc = subprocess.run(
            ["ip", "link", "add", a, "type", "veth", "peer", "name", b],
            capture_output=True,
            check=False,
        )
        if proc.returncode and index == 1 and not os.getenv("FLAYER_TEST_REQUIRE_VETH"):
            print("no virtual Ethernet support in the private namespace")
            sys.exit(77)
        proc.check_returncode()
        ip("link", "set", b, "netns", target)
        ip("addr", "add", subnet + "1/30", "dev", a)
        ip("link", "set", a, "up")
        enter(right)
        ip("addr", "add", subnet + "2/30", "dev", b)
        ip("link", "set", b, "up")


def run(lab, stack, left, right):
    # The quota CLI fixture reads argv. Namespace helpers must remain safe to import.
    from quotas import quota

    tcp = lab.protocol == "tcp"
    manifest = lab.root / "pair.conf"
    manifest.write_text(f"""protocol {lab.protocol}
service {LOCAL}:{lab.app} {LOCAL}:{lab.origin}
rule {LOCAL}/32 duplicate all
path 1 first 192.0.2.1:{0 if tcp else 24002} 192.0.2.2:24001
path 2 second 198.51.100.1:{0 if tcp else 24004} 198.51.100.2:24003
ip-pool 1,2
weight 1 8
probe-ms 60
""")
    root = lab.root / "bundle"
    subprocess.run([lab.binary, "pair", manifest, root], check=True)

    def open_side(role):
        side = root / role
        cfg = (side / "flayer.local.conf").read_text()
        if role == "entry":
            cfg += "\nuplink 1 client1 192.0.2.1\nuplink 2 client2 198.51.100.1\n"
        child = Child(lab.binary, side, "flayer.local", cfg)
        lab.children.append(child)
        child.wait("ready")
        child.wait("cipher=xchacha20-poly1305")
        return child

    enter(right)
    check("192.0.2.1" not in catalog(lab.binary), "shared addresses across hosts")
    target = backend(stack, lab, lab.origin)
    lab.exit = open_side("exit")
    enter(left)
    check("192.0.2.2" not in catalog(lab.binary), "shared addresses across hosts")
    lab.entry = open_side("entry")
    lab.wait_paths()
    nodes = lab.entry, lab.exit
    if tcp:
        stream = pair(stack, target, lab.app)
    else:
        client = stack.enter_context(socket.socket(type=lab.kind))
        client.settimeout(4)
        client.connect((LOCAL, lab.app))
        peer = udp_roundtrip(client, target, b"first")

    serial = 0

    def transfer(count, pace=0):
        nonlocal serial
        for _ in range(count):
            serial += 1
            message = serial.to_bytes(4, "big") * 256
            if tcp:
                exchange(stream, message)
            else:
                check(
                    udp_roundtrip(client, target, message) == peer, "UDP source changed"
                )
            if pace:
                time.sleep(pace)

    def check_payload(ids):
        before = {
            (n, i): n.traffic(i)["tx_payload_bytes"] for n in nodes for i in (1, 2)
        }
        transfer(24)
        for (n, i), prior in before.items():
            used = n.traffic(i)["tx_payload_bytes"] > prior
            check(used == (i in ids), f"{n.name} path {i} unexpected traffic")

    check_payload({1, 2})
    # Send immediately through the transition, before the failure detector fires.
    ip("link", "set", "client1", "down")
    transfer(320, 0.004)
    lab.entry.wait("ip-missing id=1")
    for node in nodes:
        node.wait("path-down id=1")
    check_payload({2})
    ip("link", "set", "client1", "up")
    lab.entry.wait("ip-found id=1")
    for node in nodes:
        node.wait("path-up id=1 ", 2)
    check_payload({1, 2})

    # Next withdraw only the address at the opposite end of the second path.
    enter(right)
    ip("addr", "del", "198.51.100.2/30", "dev", "server2")
    transfer(320, 0.004)
    lab.exit.wait("ip-missing id=2")
    for node in nodes:
        node.wait("path-down id=2")
    check_payload({1})
    ip("addr", "add", "198.51.100.2/30", "dev", "server2")
    lab.exit.wait("ip-found id=2")
    for node in nodes:
        node.wait("path-up id=2 ", 2)
        check(all(row["live"] == "1" for row in snapshot(node).values()), "no recovery")
    check_payload({1, 2})
    # The exit owns the limited interface. The entry has no local cap.
    # Let the kernel meter real frames on one veth, then verify that the
    # other veth alone carries both directions of the original association.
    meter = lab.exit.path.parent / "server.quota"
    quota(
        "create",
        meter,
        "40KB",
        "--reserve",
        "5KB",
        "--interface",
        "server1",
        "--direction",
        "tx",
    )
    original = lab.exit.path.read_text()
    lab.exit.replace_config(original + "quota 1 server.quota\n")
    transfer(64, 0.003)
    lab.exit.wait("quota-paused id=1")
    lab.entry.wait("peer-quota paths=1")
    check_payload({2})
    readings = quota("show", meter)
    check(
        30000 <= int(readings["used"]) < 65000 and readings["blocked"] == "1",
        "veth meter did not stop",
    )
    quota("update", meter, "--limit", "10MB")
    lab.exit.wait("quota-restored id=1")
    lab.entry.wait("peer-quota paths=0")
    for node in nodes:
        node.wait("path-up id=1 ", 3)
    check_payload({1, 2})

    # Missing counters must not silently switch to local byte estimates.
    ip("link", "add", "meter0", "type", "veth", "peer", "name", "meter1")
    quota("update", meter, "--interface", "meter0")
    ip("link", "del", "meter0")
    lab.exit.wait("quota-paused id=1", 2)
    lab.entry.wait("peer-quota paths=1", 2)
    check(quota("show", meter)["unavailable"] == "1", "missing interface not reported")
    check_payload({2})
    ip("link", "add", "meter0", "type", "veth", "peer", "name", "meter1")
    lab.exit.wait("quota-restored id=1", 2)
    lab.entry.wait("peer-quota paths=0", 2)
    for node in nodes:
        node.wait("path-up id=1 ", 4)
    check_payload({1, 2})
    lab.exit.replace_config(original)
    ip("link", "del", "meter0")
    print(
        lab.protocol,
        "veth cutoff at",
        readings["used"],
        "bytes; standby and recovery checked",
    )
    expect_quiet(target)
    if not tcp:
        expect_quiet(client)
    for stats in lab.finish():
        check(stats["opened"] == 1, "replaced the application session")
        check(stats["duplicated"] and stats["duplicates"], "no redundant delivery")
        if not tcp:
            check(stats["delivered"] == serial + 1, "missing or extra datagrams")
    print(lab.protocol, serial, "numbered round trips, one association")


if __name__ == "__main__":
    if not hasattr(os, "setns"):
        sys.exit(77)
    with contextlib.ExitStack() as networks:
        left, right = new_network(networks), new_network(networks)
        connect(left, right)
        for protocol in ("tcp", "udp"):
            enter(left)
            with (
                tempfile.TemporaryDirectory(prefix="flayer-ip-network-") as root,
                contextlib.ExitStack() as stack,
            ):
                lab = Lab(root, protocol, sys.argv[1])
                failed = True
                try:
                    run(lab, stack, left, right)
                    failed = False
                finally:
                    lab.cleanup(failed)
