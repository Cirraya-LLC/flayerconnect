"""Idle an open stream, lose its fast path, then deliver the first new record."""

import contextlib
import socket
import sys
import tempfile
import time

from integration import LOCAL, Lab, check, expect_quiet, udp_roundtrip
from path_cost import tunnel
from reconfigure import exchange, pair
from services import backend


def quiet(protocol):
    with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as stack:
        lab = Lab(tmp, protocol, sys.argv[1])
        failed = True
        try:
            target, fast, slow = tunnel(
                stack, lab, "economy", 60, "idle-probe-ms 10000\n"
            )
            if protocol == "tcp":
                client, origin = pair(stack, target, lab.app)

                def send(data):
                    exchange((client, origin), data)
            else:
                client = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
                client.settimeout(3)
                client.connect((LOCAL, lab.app))
                origin = target
                peer = udp_roundtrip(client, target, b"ready")

                def send(data):
                    check(udp_roundtrip(client, target, data) == peer, "UDP remapped")

            nodes = lab.entry, lab.exit
            for _ in range(40):
                send(b"busy")
            saved = [node.traffic(1)["probes_saved"] for node in nodes]
            check(all(saved), "active confirmations did not lower probe traffic")
            idle = "probe-mode idle interval_ms=10000"
            counts = [node.log.read_text().count(idle) for node in nodes]
            for node, previous in zip(nodes, counts):
                node.wait(idle, previous + 1)
            # Let the last legitimate standby pong finish its round trip.
            time.sleep(0.38)
            before = len(fast.events), len(slow.events)
            time.sleep(1.15)
            after = len(fast.events), len(slow.events)
            check(before == after, "a quiet open session kept sending")
            # Traffic counters span the process lifetime. A delayed receipt
            # during warmup can already have caused a repair on the slow path.
            outbound, returning = [node.traffic(2) for node in nodes]
            for node in nodes:
                s = node.stats()
                check(s["idle_probe"] == 1 and s["idle_ticks"] > 5, "not sleeping")
            handoffs = lab.exit.stats()["peer_handoffs"]
            wakes = [node.log.read_text().count("probe-mode active") for node in nodes]
            payload = b"first after idle"
            fast.dark = True
            t = time.monotonic()
            send(payload)
            dt = time.monotonic() - t
            check(dt < 1.6, "waiting for the next idle probe")
            for node, previous in zip(nodes, wakes):
                node.wait("probe-mode active", previous + 1)
            expect_quiet(origin)
            expect_quiet(client)
            lab.exit.wait("reason=peer-feedback")
            wake = lab.entry.traffic(2)
            reply = lab.exit.traffic(2)
            check(
                wake["repairs"] == outbound["repairs"] + 1,
                "first record was not repaired once on the slow path",
            )
            check(
                reply["repairs"] == returning["repairs"],
                "return path waited for a second timeout",
            )
            returned = reply["tx_payload_bytes"] - returning["tx_payload_bytes"]
            check(returned == len(payload), "unexpected return bytes on the slow path")
            check(
                lab.exit.stats()["peer_handoffs"] == handoffs + 1,
                "missing return leg handoff",
            )
            for node in nodes:
                node.wait("path-down id=1")
            fast.dark = False
            for node in nodes:
                node.wait("path-up id=1 ", 2)
            send(b"still open")
            stats = lab.finish()
            check(all(s["opened"] == 1 for s in stats), "recreated flow")
            print(
                f"QUIET {protocol} idle_records=0 wake_ms={dt * 1000:.1f} saved={saved}"
            )
            failed = False
        finally:
            lab.cleanup(failed)


def mixed():
    with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as stack:
        lab = Lab(tmp, "udp", sys.argv[1], extra=2)
        failed = True
        try:
            second, another = lab.extra
            targets = [backend(stack, lab, port) for port in (lab.origin, another)]
            lab.start(
                f"rule 7 {LOCAL}/32 economy all\nrule 8 {LOCAL}/32 best all",
                idle=10000,
                entry_services=f"service 7 {LOCAL}:{lab.app}\nservice 8 {LOCAL}:{second}",
                exit_services=f"service 7 {LOCAL}:{lab.origin}\nservice 8 {LOCAL}:{another}",
            )
            for port, target in zip([lab.app, second], targets):
                client = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
                client.connect((LOCAL, port))
                client.settimeout(3)
                udp_roundtrip(client, target, b"shared")
            time.sleep(0.25)
            old = lab.entry.traffic(2)
            time.sleep(1.5)
            new = lab.entry.traffic(2)
            check(old["probes_saved"] == new["probes_saved"], "changed shared cadence")
            check(
                new["tx_probe_bytes"] - old["tx_probe_bytes"] > 20 * 94, "legacy slowed"
            )
            check(lab.entry.stats()["idle_probe"] == 0, "idled a legacy mapping")
            lab.finish()
            failed = False
        finally:
            lab.cleanup(failed)


if __name__ == "__main__":
    for proto in ("tcp", "udp"):
        quiet(proto)
    mixed()
