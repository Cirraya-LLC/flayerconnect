"""Exercise queued bidirectional UDP bursts on private loopback sockets."""

import contextlib
import os
import signal
import socket
import subprocess
import sys
import tempfile
from pathlib import Path

from integration import Child, check


def verify(binary, family, ip):
    with (
        tempfile.TemporaryDirectory(prefix="flayer-relay-") as root,
        contextlib.ExitStack() as stack,
    ):

        def local():
            s = stack.enter_context(socket.socket(family, socket.SOCK_DGRAM))
            s.bind((ip, 0))
            s.settimeout(3)
            return s

        def fmt(addr):
            return (
                f"[{ip}]:{addr[1]}" if family == socket.AF_INET6 else f"{ip}:{addr[1]}"
            )

        a, b, stranger, reserved = (local() for _ in range(4))
        address = reserved.getsockname()
        reserved.close()
        relay = Child(
            binary,
            Path(root),
            "relay",
            f"""role relay
protocol udp
listen {fmt(address)}
left {fmt(a.getsockname())}
right {fmt(b.getsockname())}
""",
        )
        stack.callback(relay.stop)
        relay.wait("ready")
        total = 0
        lengths = [94, 95, 1194, 128, 256, 1100, 96, 99, 112, 318, 201, 940]
        for burst in range(4):
            expected = {a: [], b: []}
            relay.process.send_signal(signal.SIGSTOP)
            try:
                _, state = os.waitpid(relay.process.pid, os.WUNTRACED)
                check(os.WIFSTOPPED(state), "could not pause relay")
                stranger.sendto(os.urandom(100), address)
                a.sendto(os.urandom(93), address)
                b.sendto(os.urandom(1195), address)
                for index, n in enumerate(lengths):
                    source, target = (b, a) if index % 2 else (a, b)
                    packet = bytes([burst, index]) + os.urandom(n - 2)
                    source.sendto(packet, address)
                    expected[target].append(packet)
                    total += len(packet)
            finally:
                relay.process.send_signal(signal.SIGCONT)
            for peer, packets in expected.items():
                for packet in packets:
                    got, source = peer.recvfrom(2048)
                    check(
                        source[:2] == address[:2] and got == packet,
                        "relay changed a burst or accepted an invalid packet",
                    )
        relay.process.send_signal(signal.SIGUSR1)
        relay.wait("summary ")
        stats = relay.stats()
        check(
            stats["bytes"] == total and stats["relayed"] == len(lengths) * 4,
            "wrong burst accounting",
        )
        check(
            stats["rejected"] == 12 and stats["errors"] == 0,
            "failed source or length check",
        )
        hardware = subprocess.check_output([binary, "hardware"], text=True)
        limit = int(dict(w.split("=") for w in hardware.split())["udp_relay_batch"])
        if stats["batches"]:
            check(1 < stats["batch_peak"] <= limit, "queued traffic was not batched")
        if os.getenv("FLAYER_TEST_REQUIRE_BATCH"):
            check(stats["batches"] > 0, "missing batch implementation")
        print(
            f"{ip} limit={limit} peak={stats['batch_peak']} forwarded={total} rejected={stats['rejected']}"
        )


if __name__ == "__main__":
    binary = Path(sys.argv[1]).resolve()
    verify(binary, socket.AF_INET, "127.0.0.1")
    if socket.has_ipv6:
        verify(binary, socket.AF_INET6, "::1")
