"""Measure one TCP upload over two independently paced loopback legs."""

import contextlib
import os
import socket
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor

from integration import LOCAL, Lab, check, paced_wait, read_exact
from reconfigure import pair
from services import backend

RATE = 2 * 1024 * 1024
SIZE = 4 * 1024 * 1024


def copy(source, target, paced):
    try:
        while data := source.recv(16384):
            if paced:
                paced_wait(len(data) / RATE)
            target.sendall(data)
    except (BrokenPipeError, ConnectionResetError):
        pass
    with contextlib.suppress(OSError):
        target.shutdown(socket.SHUT_WR)


def relay(listener, port):
    with (
        listener.accept()[0] as left,
        socket.create_connection((LOCAL, port), timeout=8) as right,
        ThreadPoolExecutor(max_workers=1) as pool,
    ):
        for side in (left, right):
            side.settimeout(8)
            side.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        reverse = pool.submit(copy, right, left, False)
        copy(left, right, True)
        reverse.result()


def exercise(binary, mode):
    with (
        tempfile.TemporaryDirectory(prefix="flayer-capacity-") as root,
        contextlib.ExitStack() as stack,
        ThreadPoolExecutor(max_workers=3) as pool,
    ):
        lab = Lab(root, "tcp", binary)
        failed = True
        try:
            target = backend(stack, lab, lab.origin)
            relays = [
                pool.submit(relay, backend(stack, lab, lab.links[i]), lab.links[i + 1])
                for i in (1, 4)
            ]
            # A free choice of two paths can switch mid-test as queues grow.
            # Pin the baseline so it measures exactly one leg.
            paths = "1" if mode == "best" else "1,2"
            lab.start(
                f"rule {LOCAL}/32 {mode} {paths}", external_a=True, external_b=True
            )
            client, origin = pair(stack, target, lab.app)
            for side in (client, origin):
                side.settimeout(10)
            data = os.urandom(SIZE)
            start = time.monotonic()
            sent = pool.submit(client.sendall, data)
            received = read_exact(origin, SIZE)
            elapsed = time.monotonic() - start
            sent.result()
            check(data == received, "wrong stream contents")
            usage = [lab.entry.traffic(i)["tx_payload_bytes"] for i in (1, 2)]
            check(
                bool(usage[0] and usage[1]) == (mode == "stripe"),
                "wrong path allocation",
            )
            lab.finish()
            for future in relays:
                future.result()
            failed = False
            print(f"{mode}  {SIZE / elapsed / 2**20:.2f} MiB/s  path payloads {usage}")
        finally:
            lab.cleanup(failed)


if __name__ == "__main__":
    for policy in ("best", "stripe"):
        exercise(sys.argv[1], policy)
