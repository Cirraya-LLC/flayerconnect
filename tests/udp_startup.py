"""Allow the inbound direction to finish pairing first. Verify both bounded queues."""

import contextlib
import select
import socket
import sys
import tempfile
import time

from integration import LOCAL, Lab, check
from services import backend


def verify(binary, scenario):
    with (
        tempfile.TemporaryDirectory(prefix="flayer-handshake-") as root,
        contextlib.ExitStack() as stack,
    ):
        lab = Lab(root, "udp", binary)
        failed = True
        try:
            left, middle, right = lab.links[:3]
            proxy = backend(stack, lab, middle)
            target = backend(stack, lab, lab.origin)
            s = stack.enter_context(socket.socket(type=lab.kind))
            s.connect((LOCAL, lab.app))
            s.settimeout(2)
            # Authentication-only mode lets this test relay identify the ping
            # kind. It never learns a key, changes frames, or forges a reply.
            base = "cipher none\nkey-file test.key\nprobe-ms 60\nip-pool all\n"
            lab.entry = lab.child(
                "entry",
                base
                + f"""role entry
service {LOCAL}:{lab.app}
rule {LOCAL}/32 best all
path 1 loop {LOCAL}:{left} {LOCAL}:{middle}""",
            )
            initial = scenario == "early client"
            if initial:
                for i in range(68):
                    s.send(bytes([i]))
            lab.exit = lab.child(
                "exit",
                base
                + f"""role exit
service {LOCAL}:{lab.origin}
path 1 loop {LOCAL}:{right} {LOCAL}:{middle}""",
            )

            captured = 0

            def pump(until, block=True, timeout=3):
                nonlocal captured
                deadline = time.monotonic() + timeout
                while not until():
                    check(time.monotonic() < deadline, "test relay timeout")
                    if not select.select([proxy], [], [], 0.005)[0]:
                        continue
                    packet, source = proxy.recvfrom(2048)
                    if source == (LOCAL, right):
                        if block and packet[24] == 1:
                            continue
                        dest = left
                    else:
                        check(source == (LOCAL, left), "unexpected peer")
                        if packet[24] == 3:
                            captured += 1
                        dest = right
                    proxy.sendto(packet, (LOCAL, dest))

            def quiet(block):
                # Keep forwarding probes while verifying silence. Freezing
                # this relay twice for 150 ms would create a second outage.
                end = time.monotonic() + 0.15
                pump(lambda: time.monotonic() >= end, block)
                check(not select.select([target], [], [], 0)[0], "unexpected delivery")

            pump(lambda: "path-up id=1 " in lab.entry.log.read_text())
            if not initial:
                for i in range(68):
                    s.send(bytes([i]))
                    pump(lambda i=i: captured >= i + 1)
            else:
                pump(lambda: captured >= 64)
            check("path-up" not in lab.exit.log.read_text(), "exit was paired too soon")
            quiet(True)
            if scenario == "expired":
                end = time.monotonic() + 1.03
                pump(lambda: time.monotonic() >= end)
            pump(lambda: "path-up id=1 " in lab.exit.log.read_text(), block=False)
            if scenario == "expired":
                quiet(False)
            else:
                received = []
                for _ in range(64):
                    packet, _ = target.recvfrom(128)
                    received.append(packet)
                check(
                    received == [bytes([i]) for i in range(64)],
                    "malformed or reordered first burst",
                )
                quiet(False)
            s.send(b"now")
            pump(lambda: bool(select.select([target], [], [], 0)[0]), block=False)
            msg, peer = target.recvfrom(32)
            check(msg == b"now", "old data escaped the hold limit")
            target.sendto(b"ok", peer)
            pump(lambda: bool(select.select([s], [], [], 0)[0]), block=False)
            check(s.recv(32) == b"ok", "post-handshake echo failed")
            check(
                "path-down" not in lab.entry.log.read_text(),
                "the test relay interrupted the healthy direction",
            )
            a, b = lab.finish()
            check(
                a["rejected"] + b["rejected"] == (68 if scenario == "expired" else 4),
                "unexpected queue accounting",
            )
            failed = False
        finally:
            lab.cleanup(failed)


if __name__ == "__main__":
    for case in ("early client", "early entry", "expired"):
        verify(sys.argv[1], case)
