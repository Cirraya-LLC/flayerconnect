"""Apply port, policy and budget changes while a tunnel is active."""

import contextlib
import os
import socket
import sys
import tempfile

from integration import LOCAL, Lab, check, expect_quiet, read_exact, udp_roundtrip
from services import backend


def pair(stack, server, port):
    client = stack.enter_context(socket.create_connection((LOCAL, port), timeout=3))
    origin = stack.enter_context(server.accept()[0])
    origin.settimeout(3)
    return client, origin


def exchange(pair, record):
    client, origin = pair
    client.sendall(record)
    check(read_exact(origin, len(record)) == record, "TCP upload changed")
    origin.sendall(record)
    check(read_exact(client, len(record)) == record, "TCP download changed")


def adjust_limit(original, limit):
    lines = original.splitlines()
    paths = [line for line in lines if line.startswith("path ")]
    first, second = paths
    return (
        "\n".join(
            [line for line in lines if line not in paths] + [second, f"{first} {limit}"]
        )
        + "\n"
    )


def switch_relay(lab, original_flow, conflict):
    tcp = lab.protocol == "tcp"
    client, old, server = lab.links[:3]
    port = lab.extra[-1]
    entry, out = lab.entry, lab.exit
    old_peer = f"{LOCAL}:{old}"
    peer = f"{LOCAL}:{port}"

    def updated(child):
        return (
            child.path.read_text()
            .replace(old_peer, peer)
            .replace("path 1 dc-0", "path 1 replacement")
        )

    new_entry, new_exit = updated(entry), updated(out)
    entry.replace_config(
        new_entry.replace("replacement 127.0.0.1:", "replacement 0.0.0.0:"),
        "reload-rejected path IDs and local binds",
    )
    # An invalid port update must not change any path's destination either.
    entry.replace_config(
        new_entry + f"service 33 {LOCAL}:{conflict}\n",
        "reload-rejected cannot bind service",
    )
    check("path-replaced" not in entry.log.read_text(), "partial path change")
    original_flow()
    previous = entry.traffic(1)["tx_flow_bytes"]
    up = "path-up id=1 "
    counts = [child.log.read_text().count(up) for child in (entry, out)]
    # The old relay is still running. Traffic must use the other path during
    # the cut, even before a replacement process starts listening.
    entry.replace_config(new_entry)
    entry.wait("path-replaced id=1")
    # A delayed copy can still trigger a TCP ACK on the old relay between
    # the first snapshot and the reload. Start the no-send check at the cut.
    cut = entry.traffic(1)["tx_flow_bytes"]
    check(cut >= previous > 0, "relay replacement reset traffic history")
    original_flow()
    out.replace_config(new_exit)
    if not tcp:
        out.wait("path-replaced id=1")
    original_flow()
    check(
        entry.traffic(1)["tx_flow_bytes"] == cut,
        "flow traffic changed while replacement relay was unavailable",
    )
    check(entry.log.read_text().count(up) == counts[0], "unverified relay became live")
    lab.child(
        "replacement",
        f"role relay\nlisten {peer}\nleft {LOCAL}:{0 if tcp else client}\n"
        f"right {LOCAL}:{server}",
    )
    for child, count in zip((entry, out), counts):
        child.wait(up, count + 1)
    lab.a.stop()
    if not tcp:
        # Packets from the old address must be dropped before decoding.
        # Lab.finish checks the endpoint's invalid-frame counters.
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as retired:
            retired.bind((LOCAL, old))
            for destination in (client, server):
                retired.sendto(b"x" * 128, (LOCAL, destination))
    lab.b.stop(crash=True)
    for child in (entry, out):
        child.wait("path-down id=2")
    ready = entry.traffic(1)["tx_flow_bytes"]
    check(ready >= cut, "relay activation reset traffic history")
    original_flow()
    check(
        entry.traffic(1)["tx_flow_bytes"] > ready,
        "new relay did not carry the existing flow",
    )


def main(binary, protocol):
    with (
        tempfile.TemporaryDirectory(prefix="flayer-reload-") as root,
        contextlib.ExitStack() as stack,
    ):
        lab = Lab(root, protocol, binary, extra=5)
        failed = True
        try:
            tcp = protocol == "tcp"
            second, port, alternate, conflict, _ = lab.extra
            one, two, three, _ = [
                backend(stack, lab, p) for p in (lab.origin, port, alternate, conflict)
            ]
            lab.start(
                f"rule 7 {LOCAL}/32 duplicate 1,2",
                entry_services=f"service 7 {LOCAL}:{lab.app}",
                exit_services=f"service 7 {LOCAL}:{lab.origin}",
            )
            entry, out = lab.entry, lab.exit
            initial, original = entry.path.read_text(), out.path.read_text()
            if tcp:
                stream = pair(stack, one, lab.app)

                def original_flow():
                    exchange(stream, b"uninterrupted")
            else:
                client = stack.enter_context(socket.socket(socket.AF_INET, lab.kind))
                client.settimeout(3)
                client.connect((LOCAL, lab.app))
                addr = udp_roundtrip(client, one, b"original")

                def original_flow():
                    check(
                        udp_roundtrip(client, one, b"uninterrupted") == addr,
                        "UDP association changed",
                    )

            original_flow()

            # A failed replacement must leave both the current binding and
            # its in-flight sessions untouched. No new port may leak out.
            new = initial + f"service 22 {LOCAL}:{second}\nrule 22 {LOCAL}/32 best 2\n"
            new_out = original + f"service 22 {LOCAL}:{port}\n"
            entry.replace_config(
                new + f"service 33 {LOCAL}:{conflict}\n",
                "reload-rejected cannot bind service",
            )
            with socket.socket(socket.AF_INET, lab.kind) as check_free:
                check_free.bind((LOCAL, second))
            entry.replace_config(
                initial.replace("probe-ms 75", "probe-ms 100"),
                "reload-rejected tunnel identity",
            )
            key = lab.root / "test.key"
            saved = key.read_bytes()
            try:
                key.write_bytes(os.urandom(len(saved)))
                entry.replace_config(new, "reload-rejected service key changed")
                original_flow()
            finally:
                key.write_bytes(saved)
            original_flow()
            out.replace_config(new_out)
            entry.replace_config(new)
            if tcp:
                live = pair(stack, two, second)
                exchange(live, b"new port")
            else:
                second_client = stack.enter_context(
                    socket.socket(socket.AF_INET, lab.kind)
                )
                second_client.settimeout(3)
                second_client.connect((LOCAL, second))
                peer = udp_roundtrip(second_client, two, b"new port")
            entry.traffic(1)
            entry.wait(
                "service id=22 active=1 opened=1 input_bytes=8 delivered_bytes=8"
            )
            original_flow()
            out.replace_config(original + f"service 22 {LOCAL}:{alternate}\n")
            if tcp:
                exchange(live, b"old target")
                replacement = pair(stack, three, second)
                exchange(replacement, b"new target")
            else:
                udp_roundtrip(second_client, three, b"new target")
                two.sendto(b"stale response", peer)
                expect_quiet(second_client)
            original_flow()
            entry.replace_config(
                new.replace(f"rule 22 {LOCAL}/32", "rule 22 127.0.0.2/32")
            )
            if tcp:
                for s in [*live, *replacement]:
                    check(not s.recv(1), "revoked port still active")
            else:
                second_client.send(b"blocked")
                expect_quiet(three)
            entry.replace_config(initial)
            out.replace_config(original)
            original_flow()

            # Lower path 1 below bytes already sent. Reversed path order must
            # not move or clear the counters. Restoring credit re-enables probes.
            before = entry.traffic(1)
            entry.replace_config(adjust_limit(initial, 1))
            entry.wait("budget-exhausted id=1")
            entry.wait("primary=2 secondary=0 service=7")
            stopped = entry.traffic(1)
            check(stopped["tx_bytes"] >= before["tx_bytes"] > 1, "budget history lost")
            check(stopped["exhausted"] == 1, "lowered limit not applied")
            original_flow()
            check(
                entry.traffic(1)["tx_bytes"] == stopped["tx_bytes"],
                "capped path still sending",
            )
            entry.replace_config(adjust_limit(initial, 1000000) + "standby 1\n")
            entry.wait("path-up id=1 ", 2)
            restored = entry.traffic(1)
            check(restored["tx_bytes"] > stopped["tx_bytes"], "probes did not resume")
            original_flow()
            check(
                entry.traffic(1)["tx_flow_bytes"] == restored["tx_flow_bytes"],
                "standby leaked data",
            )
            entry.replace_config(initial)
            original_flow()
            switch_relay(lab, original_flow, conflict)
            expect_quiet(one)
            lab.finish()
            failed = False
        finally:
            lab.cleanup(failed)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
