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
        # Reserve the client's ephemeral port before allocating the path
        # ports. The exit does not bind its own socket until much later.
        s = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
        s.bind((LOCAL, 0))
        lab = Lab(root, "udp", binary, extra=2, path_count=1)
        failed = True
        try:
            left, middle, right = lab.links[:3]
            proxy = backend(stack, lab, middle)
            target = backend(stack, lab, lab.origin)
            s.connect((LOCAL, lab.app))
            s.settimeout(2)
            # Authentication-only mode lets this test relay identify the ping
            # kind. It never learns a key, changes frames, or forges a reply.
            base = "cipher none\nkey-file test.key\nprobe-ms 60\nip-pool all\n"
            retry = scenario in (
                "retargeted repair",
                "expired repair",
                "unavailable",
                "withdrawn",
                "restored",
                "renewed",
            )
            reconfigure = retry or scenario in (
                "other rate",
                "other pool",
                "revoked",
                "retargeted",
            )
            restart = scenario == "new entry"
            burst = 1 if retry or restart else 68
            entry = f"service {LOCAL}:{lab.app}\nrule {LOCAL}/32 best all"
            exit_config = f"service {LOCAL}:{lab.origin}"

            def publish(active):
                status = lab.root / "status"
                expires = int(time.time()) + 60
                updated = status.with_suffix(".new")
                updated.write_text(f"primary {active} {expires}\nspare up {expires}\n")
                updated.chmod(0o600)
                updated.replace(status)

            if reconfigure:
                spare = backend(stack, lab, lab.extra[1])
                entry = f"""service 7 {LOCAL}:{lab.app}
service 8 {LOCAL}:{lab.extra[0]}
rule 7 {LOCAL}/32 {"economy" if retry else "best"} all
rule 8 {LOCAL}/32 best all"""
                exit_config = (
                    f"service 7 {LOCAL}:{lab.origin}\nservice 8 {LOCAL}:{lab.extra[1]}"
                )
                if scenario == "unavailable":
                    exit_config += "\nudp-pool 7 status primary"
                if scenario in ("withdrawn", "restored", "renewed"):
                    publish("up")
                    exit_config += (
                        f"\nudp-pool 7 status primary spare={LOCAL}:{lab.extra[1]}"
                    )
            entry_config = (
                base
                + f"role entry\n{entry}\npath 1 loop {LOCAL}:{left} {LOCAL}:{middle}"
            )
            lab.entry = lab.child("entry", entry_config)
            initial = scenario == "early client" or reconfigure
            if initial:
                for i in range(burst):
                    s.send(bytes([i]))
            if reconfigure:
                # A signal may be handled before the client's first read.
                # Observe the entire burst before changing the configuration.
                deadline = time.monotonic() + 2
                while True:
                    lab.entry.traffic(1)
                    if (
                        f"service id=7 active=1 opened=1 input_bytes={burst} "
                        in lab.entry.log.read_text()
                    ):
                        break
                    check(time.monotonic() < deadline, "entry missed the initial burst")
                before = lab.entry.path.read_text()
                if scenario == "revoked":
                    # Restoring access must not revive datagrams already denied.
                    lab.entry.replace_config(
                        before.replace(f"rule 7 {LOCAL}", "rule 7 192.0.2.1")
                    )
                    lab.entry.replace_config(before)
                elif scenario == "other rate":
                    lab.entry.replace_config(before + "rate 8 1 1\n")
            lab.exit = lab.child(
                "exit",
                base
                + f"role exit\n{exit_config}\npath 1 loop {LOCAL}:{right} {LOCAL}:{middle}",
            )

            captured = 0
            delayed = []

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
                            if retry and captured == 2:
                                # Deliver the sender's own repair only after
                                # the reload and return-path confirmation.
                                delayed.append(packet)
                                continue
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
                for i in range(burst):
                    s.send(bytes([i]))
                    pump(lambda i=i: captured >= i + 1)
            elif retry:
                pump(lambda: bool(delayed))
            elif scenario != "revoked":
                pump(lambda: captured >= 64)
            check("path-up" not in lab.exit.log.read_text(), "exit was paired too soon")
            quiet(True)
            prior_rejections = 0
            if restart:
                # Both processes send serial 1 before the exit can confirm
                # a return path. Only the second process completes pairing.
                lab.entry.stop()
                lab.entry = lab.child("second-entry", entry_config)
                pump(lambda: "path-up id=1 " in lab.entry.log.read_text())
                # The reused socket can receive a late probe reply addressed
                # to the first process. Account for it before sending data.
                lab.entry.traffic(1)
                prior_rejections = lab.entry.stats()["rejected"]
                s.send(b"new")
                pump(lambda: captured >= 2)
                quiet(True)
            if scenario == "other rate":
                lab.exit.replace_config(lab.exit.path.read_text() + "rate 8 1 1\n")
            if scenario == "other pool":
                lab.exit.replace_config(
                    lab.exit.path.read_text() + "udp-pool 8 status other\n"
                )
            if scenario in ("withdrawn", "restored"):
                publish("down")
                lab.exit.replace_config(lab.exit.path.read_text())
            if scenario in ("unavailable", "restored", "renewed"):
                publish("up")
                lab.exit.replace_config(lab.exit.path.read_text())
            if scenario.startswith("retargeted"):
                before = lab.exit.path.read_text()
                lab.exit.replace_config(
                    before.replace(f":{lab.origin}\n", f":{lab.extra[1]}\n")
                )
            if scenario.startswith("expired"):
                end = time.monotonic() + 1.03
                pump(lambda: time.monotonic() >= end)
            pump(lambda: "path-up id=1 " in lab.exit.log.read_text(), block=False)
            for packet in delayed:
                proxy.sendto(packet, (LOCAL, right))
            expected = [bytes([i]) for i in range(min(burst, 64))]
            if restart:
                expected = [b"new"]
            elif (retry and scenario != "renewed") or scenario in (
                "expired",
                "revoked",
                "retargeted",
            ):
                expected = []
            for packet in expected:
                check(target.recv(128) == packet, "wrong or reordered startup packet")
            quiet(False)
            if scenario.startswith("retargeted") or scenario == "withdrawn":
                target = spare
                check(
                    not select.select([target], [], [], 0)[0],
                    "old request reached replacement",
                )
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
            entry_drops = max(0, burst - 64) if initial else 0
            if scenario == "revoked":
                entry_drops = burst
            check(
                a["rejected"] == prior_rejections + entry_drops and a["delivered"] == 1,
                "unexpected entry accounting",
            )
            check(
                b["rejected"] == burst + int(restart) - entry_drops - len(expected)
                and b["delivered"] == len(expected) + 1,
                "unexpected exit accounting",
            )
            if retry:
                check(b["duplicates"] == 1, "a delayed repair escaped deduplication")
            failed = False
        finally:
            lab.cleanup(failed)


if __name__ == "__main__":
    for case in (
        "early client",
        "early entry",
        "new entry",
        "expired",
        "other rate",
        "other pool",
        "revoked",
        "retargeted",
        "retargeted repair",
        "expired repair",
        "unavailable",
        "withdrawn",
        "restored",
        "renewed",
    ):
        verify(sys.argv[1], case)
