"""Optional local-only comparison of two UDP relay builds, with byte checks."""

import contextlib
import resource
import socket
import statistics
import sys
import tempfile
import time
from pathlib import Path

from integration import LOCAL, Child, check


def cpu():
    used = resource.getrusage(resource.RUSAGE_CHILDREN)
    return used.ru_stime + used.ru_utime


def trial(binary, root, burst, rounds):
    payloads = [i.to_bytes(4, "big") + b"z" * 252 for i in range(burst)]
    with contextlib.ExitStack() as stack:

        def bound():
            s = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
            s.bind((LOCAL, 0))
            s.settimeout(3)
            return s

        send, recv, reserved = bound(), bound(), bound()
        relay = reserved.getsockname()
        reserved.close()
        started = cpu()
        p = Child(
            binary,
            root,
            "relay",
            f"""role relay
protocol udp
listen {LOCAL}:{relay[1]}
left {LOCAL}:{send.getsockname()[1]}
right {LOCAL}:{recv.getsockname()[1]}
""",
        )
        count = burst * rounds
        try:
            p.wait("ready")
            send.connect(relay)
            recv.connect(relay)
            elapsed = []
            for _ in range(rounds):
                before = time.monotonic_ns()
                for packet in payloads:
                    send.send(packet)
                for packet in payloads:
                    check(
                        recv.recv(512) == packet, "out of order or corrupted datagram"
                    )
                elapsed.append(time.monotonic_ns() - before)
        finally:
            p.stop()
        used = cpu() - started
        stats = p.stats()
        check(
            stats["relayed"] == count
            and stats["bytes"] == count * 256
            and not stats["errors"],
            "unexpected relay metrics",
        )
        return (
            round(count * 1e9 / sum(elapsed)),
            round(used * 1e9 / count),
            round(statistics.median(elapsed) / 1000, 2),
            round(count / stats["batches"], 2) if stats["batches"] else 1,
        )


if __name__ == "__main__":
    if not 2 <= len(sys.argv) <= 3:
        sys.exit("usage: python3 tests/relay_bench.py FLAYER [SECOND_FLAYER]")
    binaries = [Path(arg).resolve() for arg in sys.argv[1:]]
    with tempfile.TemporaryDirectory(prefix="flayer-relay-bench-") as folder:
        for burst, rounds in ((1, 4000), (32, 2000)):
            trials = [[] for _ in binaries]
            for i in range(3):
                order = list(range(len(binaries)))
                for j in order if i % 2 == 0 else reversed(order):
                    trials[j].append(trial(binaries[j], Path(folder), burst, rounds))
            for j, runs in enumerate(trials):
                pps, ns, latency, batch = map(
                    statistics.median, zip(*runs, strict=True)
                )
                print(
                    f"build={j + 1} burst={burst} pps={pps} relay_cpu_ns_per_packet={ns} burst_us={latency} mean_batch={batch}"
                )
