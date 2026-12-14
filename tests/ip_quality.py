"""Switch between IPv4 and IPv6 based on live RTT without closing either path."""

import contextlib
import socket
import sys
import tempfile

from integration import LOCAL, Lab, check, delayed_path, udp_roundtrip
from services import backend


def run(lab, stack):
    target = backend(stack, lab, lab.origin)
    client = stack.enter_context(socket.socket(type=lab.kind))
    client.settimeout(3)
    with (
        socket.socket(socket.AF_INET6, lab.kind) as a,
        socket.socket(socket.AF_INET6, lab.kind) as b,
    ):
        a.bind(("::1", 0))
        b.bind(("::1", 0))
        left, right = [f"[::1]:{s.getsockname()[1]}" for s in (a, b)]
    entry, relay, exit = lab.links[:3]
    common = "ip-pool all\nweight 1 4\nkey-file test.key\nprobe-ms 90\n"
    with delayed_path(lab) as slow:
        lab.exit = lab.child(
            "exit",
            f"""role exit
service {LOCAL}:{lab.origin}
path 1 v4 {LOCAL}:{exit} {LOCAL}:{relay}
path 2 v6 {right} {left}
{common}""",
        )
        lab.entry = lab.child(
            "entry",
            f"""role entry
service {LOCAL}:{lab.app}
path 1 v4 {LOCAL}:{entry} {LOCAL}:{relay}
path 2 v6 {left} {right}
rule {LOCAL}/32 best all
{common}""",
        )
        lab.wait_paths()
        client.connect((LOCAL, lab.app))
        first = udp_roundtrip(client, target, b"v4")
        for n in (lab.entry, lab.exit):
            n.wait("primary=1 ")
        slow.set()
        for n in (lab.entry, lab.exit):
            n.wait("primary=2 ")
        check(
            udp_roundtrip(client, target, b"v6") == first,
            "RTT switch reset the association",
        )
        slow.clear()
        for n in (lab.entry, lab.exit):
            n.wait("primary=1 ", 2)
        check(
            udp_roundtrip(client, target, b"v4 again") == first,
            "recovery reset the association",
        )
        lab.finish()
    for n in (lab.entry, lab.exit):
        check(
            "path-down" not in n.log.read_text(),
            "test caused an outage instead of a quality change",
        )


if __name__ == "__main__":
    with (
        tempfile.TemporaryDirectory(prefix="flayer-ip-rtt-") as root,
        contextlib.ExitStack() as stack,
    ):
        lab = Lab(root, "udp", sys.argv[1])
        failed = True
        try:
            run(lab, stack)
            failed = False
        finally:
            lab.cleanup(failed)
