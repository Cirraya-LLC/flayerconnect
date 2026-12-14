"""Split one flow by byte weight, then withdraw a leg without reopening it."""

import contextlib
import os
import socket
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor

from integration import LOCAL, Lab, check, expect_quiet, read_exact, udp_roundtrip
from reconfigure import pair
from services import backend


def payload(child):
    return [child.traffic(i)["tx_payload_bytes"] for i in (1, 2)]


def run(lab, stack):
    target = backend(stack, lab, lab.origin)
    lab.start(f"rule {LOCAL}/32 stripe 1,2")
    nodes = (lab.entry, lab.exit)
    for child in nodes:
        child.replace_config(child.path.read_text() + "weight 1 3\nweight 2 1\n")
    tcp = lab.protocol == "tcp"
    if tcp:
        stream = pair(stack, target, lab.app)
        pool = stack.enter_context(ThreadPoolExecutor(max_workers=1))

        def transfer(n):
            for i in (0, 1):
                data = os.urandom(n)
                writer = pool.submit(stream[i].sendall, data)
                check(read_exact(stream[1 - i], n) == data, "TCP bytes changed")
                writer.result()
    else:
        client = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        client.connect((LOCAL, lab.app))
        client.settimeout(3)
        peers = set()

        def transfer(n):
            for _ in range(n // 1024):
                peers.add(udp_roundtrip(client, target, os.urandom(1024)))
            check(len(peers) == 1, "client mapping changed")

    size = 2**21 if tcp else 96 * 1024
    transfer(size)
    for child in nodes:
        a, b = payload(child)
        print(child.name, "payload split", a, b)
        check(a + b == size, "payload duplicated or lost during normal striping")
        check(abs(a - size * 0.75) <= (32768 if tcp else 0), "byte weight ignored")
        child.replace_config(child.path.read_text() + "standby 1\n")
    before = [payload(child) for child in nodes]
    transfer(65536)
    for child, (a, b) in zip(nodes, before):
        check(payload(child) == [a, b + 65536], "standby received data")
    lab.b.stop(crash=True)
    for child in nodes:
        child.wait("path-down id=2")
    transfer(65536)
    for child, (a, b) in zip(nodes, before):
        check(payload(child) == [a + 65536, b + 65536], "failover missed data")
    expect_quiet(target)
    for stats in lab.finish():
        check(stats["opened"] == 1 and stats["duplicated"] == 0, "flow or copy count")


def main(binary, protocol):
    with (
        tempfile.TemporaryDirectory(prefix="flayer-stripe-") as root,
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
