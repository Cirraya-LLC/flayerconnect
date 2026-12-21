"""Check the authenticated relay wrapper, replay filtering and combined cap."""

import contextlib
import os
import select
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

from integration import LOCAL, Lab, check, expect_quiet, paced_wait, udp_roundtrip
from services import backend


def run(lab, stack):
    target = backend(stack, lab, lab.origin)
    client = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
    mirror = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
    private, middle, opposite, left, proxy, right = lab.links
    mirror.bind((LOCAL, proxy))
    server = (LOCAL, middle)
    stop = threading.Event()
    injected = []
    error = []

    def exercise():
        try:
            while not stop.is_set():
                if not select.select([mirror], [], [], 0.03)[0]:
                    continue
                data, source = mirror.recvfrom(2048)
                if source == server:
                    mirror.sendto(data, (LOCAL, private))
                    continue
                check(source == (LOCAL, private), "unknown source")
                if len(data) > 120 and len(injected) < 6:
                    # This copy has the original sequence but a bad MAC, and
                    # must not move the receiver's replay window.
                    mirror.sendto(data[:-1] + bytes([data[-1] ^ 1]), server)
                    mirror.sendto(data, server)
                    injected.append(len(data))
                mirror.sendto(data, server)
        except (OSError, AssertionError) as exc:
            error.append(exc)

    thread = threading.Thread(target=exercise)
    thread.start()

    def finish():
        stop.set()
        thread.join(timeout=2)
        check(not thread.is_alive() and not error, "mirror failed")

    stack.callback(finish)

    subprocess.run([lab.binary, "keygen", str(lab.root / "via.key")], check=True)
    relay = lab.child(
        "relay",
        f"""role rendezvous
listen {LOCAL}:{middle}
key-file via.key
relay-paths 1
relay-limit 32000""",
    )

    def endpoint(role, app, local, via, direct, peer, rule=""):
        return lab.child(
            role,
            f"""role {role}
service {LOCAL}:{app}
key-file test.key
path 1 metered {LOCAL}:{local} {LOCAL}:{via}
via 1 via.key 250
path 2 ordinary {LOCAL}:{direct} {LOCAL}:{peer}
probe-ms 75
{rule}""",
        )

    lab.entry = endpoint(
        "entry", lab.app, private, proxy, left, right, f"rule {LOCAL}/32 duplicate all"
    )
    lab.exit = endpoint("exit", lab.origin, opposite, middle, right, left)
    lab.wait_paths()
    client.connect((LOCAL, lab.app))
    client.settimeout(3)
    for i in range(24):
        udp_roundtrip(client, target, os.urandom(1100))
        if i == 7:
            # The direct copy can finish all eight round trips before the
            # mirror thread drains. Check the relay's own progress, keeping
            # the application idle until the pre-cap snapshot is complete.
            deadline = time.monotonic() + 2
            while True:
                count = relay.log.read_text().count("summary ")
                relay.process.send_signal(signal.SIGUSR1)
                relay.wait("summary ", count + 1)
                early = relay.stats()
                check(not early["relay_exhausted"], "relay exhausted before check")
                if len(injected) == 6 and early["rejected"] >= 12:
                    break
                check(time.monotonic() < deadline, "missing pre-cap relay rejections")
                paced_wait(0.01)
    relay.wait("relay-budget-exhausted")
    for node in (lab.entry, lab.exit):
        node.wait("path-down id=1")
        traffic = node.traffic(1)
        check(traffic["tx_flow_bytes"] % 1220 == 0, "relay overhead not included")
        check(traffic["tx_payload_bytes"] > 0, "missing payload")
    check(injected == [1220] * 6, "wrong relay packet length")
    udp_roundtrip(client, target, b"direct still available")
    expect_quiet(target)
    lab.finish()
    report = relay.stats()
    check(
        0 < report["relay_bytes"] <= 32000 and report["relay_exhausted"], "relay budget"
    )
    check(
        report["rejected"] >= 2 * len(injected),
        "relay did not reject altered/replayed copies",
    )
    check(lab.exit.stats()["duplicates"] > 0, "no genuine duplicate delivered to exit")


def main(binary):
    with (
        tempfile.TemporaryDirectory(prefix="flayer-via-") as root,
        contextlib.ExitStack() as stack,
    ):
        lab = Lab(root, "udp", binary)
        failed = True
        try:
            run(lab, stack)
            failed = False
        finally:
            lab.cleanup(failed)


if __name__ == "__main__":
    main(sys.argv[1])
