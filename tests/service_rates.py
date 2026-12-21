"""Payload pacing, shared source limits and UDP admission on local tunnels."""

import contextlib
import select
import socket
import sys
import tempfile
import time

from direct import ep, free_range
from integration import LOCAL, Lab, check, expect_quiet, read_exact, udp_roundtrip
from ip_pool import start
from reconfigure import exchange, pair
from service_ranges import deploy
from services import backend


def setup(lab, stack):
    base = free_range(8)
    tcp = lab.protocol == "tcp"
    first, second = (0, 0) if tcp else (base + 4, base + 5)
    rates = "rate 7 96 64\nsource-rate 7 64" if tcp else "rate 7 1 1\nsource-rate 7 1"
    manifest = f"""protocol {lab.protocol}
service 7 {ep(base)}-{base + 1} {ep(base + 2)}-{base + 3}
rule 7-8 {LOCAL}/32 duplicate 1,2
{rates}
path 1 local {ep(first)} {ep(base + 6)}
path 2 other {ep(second)} {ep(base + 7)}
probe-ms 75
"""
    for bad in (
        "rate 7 1 1",
        "rate 9 0 1",
        "source-rate 7 100",
        "source-rate 8 0",
        "rate 8 0 0",
        "rate 8 1000000001 0",
        "rate 8 -1 4",
        "rate 1 2",
        "source-rate 10 100",
    ):
        deploy(lab, manifest + bad + "\n", valid=False)
    root = deploy(lab, manifest)
    targets = [backend(stack, lab, base + 2 + i) for i in range(2)]
    start(lab, root)
    check("source-rate" not in lab.exit.path.read_text(), "exit received a source cap")
    return base, targets


def rate_row(node):
    node.traffic(1)
    row = next(
        line
        for line in reversed(node.log.read_text().splitlines())
        if line.startswith("rate service=7 ")
    )
    return {k: int(v) for k, v in (s.split("=") for s in row.split()[1:])}


def unlimited(node):
    text = "".join(
        line
        for line in node.path.read_text().splitlines(True)
        if not line.startswith(("rate ", "source-rate "))
    )
    node.replace_config(text)


def shrink_pending_read(entry, connection):
    # An unlimited read is waiting on this socket. The new burst applies
    # before any part of the old read can reach the target. Both buckets
    # must refill during a single wait, even while the limits keep changing.
    local, remote = connection
    original = entry.path.read_text()

    def limit(kib):
        entry.replace_config(original + f"rate 8 {kib} 0\nsource-rate 8 {kib}\n")

    limit(1)
    payload = bytes(range(256)) * 64
    begin = time.monotonic()
    local.sendall(payload)
    local.shutdown(socket.SHUT_WR)
    received = bytearray()
    for kib in (2, 1, 2, 1):
        received.extend(read_exact(remote, 153))
        check(received == payload[: len(received)], "split read lost or repeated bytes")
        limit(kib)
    # No setting above allows over 2 KiB/s, with at most 50 ms of burst.
    check(time.monotonic() - begin >= 0.22, "old read bypassed the reduced rate")
    entry.replace_config(original)
    received.extend(read_exact(remote, len(payload) - len(received)))
    check(received == payload, "lifting a cap changed the held read")
    check(not remote.recv(1), "split read lost its half-close")
    remote.sendall(b"done")
    check(read_exact(local, 4) == b"done", "reverse direction blocked by cap")


def tcp(lab, stack):
    base, (slow, other) = setup(lab, stack)
    clients = [pair(stack, slow, base) for _ in range(2)]
    unmetered = pair(stack, other, base + 1)
    payload = bytes(range(256)) * 192
    # Two different ephemeral ports from one IP share the 64 KiB/s upload
    # rate. A separate service must make progress during the wait.
    begin = time.monotonic()
    for i, (local, _) in enumerate(clients):
        local.sendall(payload + bytes([i]))
    exchange(unmetered, b"other service")
    for i, (_, remote) in enumerate(clients):
        check(
            read_exact(remote, len(payload) + 1) == payload + bytes([i]),
            "upload changed",
        )
    elapsed = time.monotonic() - begin
    check(elapsed >= 1.08, f"source cap bypassed in {elapsed}s")
    settings = rate_row(lab.entry)
    check(settings["waits"] and not settings["dropped"], "no TCP pacing")
    check(settings["send_kib_s"] == 96 and settings["source_kib_s"] == 64, "bad rate")
    # Download is shared by the exit, independent of the entry's source rule.
    begin = time.monotonic()
    for _, remote in clients:
        remote.sendall(payload)
    for local, _ in clients:
        check(read_exact(local, len(payload)) == payload, "download changed")
    check(time.monotonic() - begin >= 1.08, "download cap bypassed")
    check(rate_row(lab.exit)["waits"] > 0, "no exit pacing")

    # While throttled, reject a malformed edit and then lift the cap without
    # abandoning the held read, repeating bytes or losing the half-close.
    local, remote = clients[0]
    before = rate_row(lab.entry)["waits"]
    local.sendall(payload * 2)
    local.shutdown(socket.SHUT_WR)
    deadline = time.monotonic() + 3
    while rate_row(lab.entry)["waits"] == before:
        check(time.monotonic() < deadline, "no pending read")
    original = lab.entry.path.read_text()
    lab.entry.replace_config(original + "rate 7 1 1\n", "reload-rejected")
    lab.entry.replace_config(original)
    unlimited(lab.entry)
    check(read_exact(remote, len(payload) * 2) == payload * 2, "lost held data")
    check(not remote.recv(1), "half-close lost")
    remote.sendall(b"tail")
    remote.shutdown(socket.SHUT_WR)
    check(read_exact(local, 4) == b"tail" and not local.recv(1), "reverse half-close")
    exchange(clients[1], b"still live")
    expect_quiet(slow)

    shrink_pending_read(lab.entry, unmetered)

    # Small writes from a sibling connection cannot continually steal the
    # credit of a larger, earlier read from the same IP.
    cfg = lab.entry.path.read_text()
    lab.entry.replace_config(cfg + "source-rate 7 1\n")
    first, one = pair(stack, slow, base)
    second, two = pair(stack, slow, base)
    before = rate_row(lab.entry)["waits"]
    first.sendall(bytes(102))
    check(read_exact(one, 51) == bytes(51), "initial burst")
    deadline = time.monotonic() + 2
    while rate_row(lab.entry)["waits"] == before:
        check(time.monotonic() < deadline, "source cap not applied")
    second.sendall(b"b")
    ready, _, _ = select.select([one, two], [], [], 2)
    check(one in ready, "later small upload bypassed an older read from this IP")
    check(read_exact(one, 51) == bytes(51) and two.recv(1) == b"b", "delayed data")


def udp(lab, stack):
    base, (slow, other) = setup(lab, stack)

    def client(port):
        sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        sock.settimeout(3)
        sock.connect((LOCAL, port))
        return sock

    original = client(base)
    peer = udp_roundtrip(original, slow, bytes(1500))
    second = client(base)
    second.send(bytes(1500))
    slow.sendto(bytes(1500), peer)
    udp_roundtrip(client(base + 1), other, b"unaffected")
    expect_quiet(slow)
    expect_quiet(original)
    for node in (lab.entry, lab.exit):
        row = rate_row(node)
        check(row["dropped"] == 1 and row["dropped_bytes"] == 1500, "UDP drop count")
        check(row["waits"] == 0, "queued a datagram")
        node.wait("service id=7 active=1 opened=1 ")
        unlimited(node)
    check(udp_roundtrip(original, slow, b"after") == peer, "lost mapping")
    udp_roundtrip(second, slow, b"second")
    expect_quiet(slow)


if __name__ == "__main__":
    for test in (tcp, udp):
        with tempfile.TemporaryDirectory() as root, contextlib.ExitStack() as stack:
            lab = Lab(root, test.__name__, sys.argv[1])
            try:
                test(lab, stack)
                lab.finish()
            finally:
                lab.cleanup(sys.exc_info()[0] is not None)
