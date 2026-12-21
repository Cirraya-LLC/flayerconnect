"""Learn the faster download path from real loopback traffic without rate hints."""

import contextlib
import socket
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor

from auto_routing import Snapshot, delta, prefer_first
from capacity import copy
from integration import LOCAL, Lab, check, expect_quiet, paced_wait, read_exact
from reconfigure import exchange, pair
from services import backend


def relay(listener, port, rate):
    with (
        listener.accept()[0] as left,
        socket.create_connection((LOCAL, port), timeout=8) as right,
        ThreadPoolExecutor(max_workers=1) as pool,
    ):
        for side in (left, right):
            side.settimeout(8)
            side.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        reverse = pool.submit(copy, left, right, False)
        try:
            while data := right.recv(16384):
                paced_wait(len(data) / rate)
                left.sendall(data)
        except (BrokenPipeError, ConnectionResetError):
            pass
        reverse.result()


def exercise(lab, stack):
    target = backend(stack, lab, lab.origin)
    pool = stack.enter_context(ThreadPoolExecutor(max_workers=2))
    relays = [
        pool.submit(relay, backend(stack, lab, lab.links[i]), lab.links[i + 1], rate)
        for i, rate in ((1, 768 * 1024), (4, 5 * 1024 * 1024))
    ]
    lab.start(f"rule {LOCAL}/32 auto 1,2", external_a=True, external_b=True)
    # Prefer the first leg for startup. The endpoints know neither rate.
    prefer_first(lab, 40)
    client, origin = pair(stack, target, lab.app)
    exchange((client, origin), b"hello")
    first = Snapshot(lab.exit)
    check(first.payload == (5, 0), "wrong startup path")
    check(
        all(row["capacity_kbps"] == "0" for row in first.health.values()), first.health
    )

    # Bound the sender's backlog. A deep FIFO on the slow relay would also
    # delay probes and could trigger ordinary outage recovery instead.
    for i in range(192):
        if i == 128:
            trained = Snapshot(lab.exit)
        record = i.to_bytes(4, "big") * 4096
        origin.sendall(record)
        check(read_exact(client, len(record)) == record, "stream changed")
    final = Snapshot(lab.exit)
    rates = [int(final.health[i]["goodput_kbps"]) for i in (1, 2)]
    a, b = delta(trained.payload, final.payload)
    print("learned kbps", rates, "final MiB payloads", a, b)
    check(0 < rates[0] < rates[1], "no measured goodput advantage")
    check(b > a and b >= 768 * 1024, "faster path did not carry the download")
    check(a + b < 1152 * 1024, "excess application traffic on the final MiB")
    check(final.sessions[1]["main_path"] == "2", "wrong primary after training")
    check(final.sessions[1]["class"] == "bulk", final.sessions)
    check(all(row["live"] == "1" for row in final.health.values()), "link down")
    for child in (lab.entry, lab.exit):
        check("path-down id=" not in child.log.read_text(), "unexpected outage")
    expect_quiet(target)
    expect_quiet(client)
    for stats in lab.finish():
        check(stats["opened"] == 1, "new backend connection")
    for task in relays:
        task.result()


def main(binary):
    with (
        tempfile.TemporaryDirectory(prefix="flayer-auto-capacity-") as root,
        contextlib.ExitStack() as stack,
    ):
        lab = Lab(root, "tcp", binary)
        failed = True
        try:
            exercise(lab, stack)
            failed = False
        finally:
            lab.cleanup(failed)


if __name__ == "__main__":
    main(sys.argv[1])
