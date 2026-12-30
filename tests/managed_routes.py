"""Reject a partially staged managed membership, then retry without a restart."""

import contextlib
import errno
import itertools
import socket
import sys

from control_helpers import connected, control, revoked, until
from integration import LOCAL, check
from overlay_tools import active, replace

from overlay import deliver, packet, quiet, start

SECOND = 16  # Second path in each device's reserved 32-port range.


@contextlib.contextmanager
def occupied(kind, port):
    with socket.socket(socket.AF_INET, kind) as conflict:
        conflict.bind((LOCAL, port))
        if kind == socket.SOCK_STREAM:
            conflict.listen()
        yield


def released(kind, port):
    with socket.socket(socket.AF_INET, kind) as sock:
        try:
            sock.bind((LOCAL, port))
        except OSError as exc:
            if exc.errno == errno.EADDRINUSE:
                return False
            raise
    return True


def blocked_addition(binary, transport):
    kind = socket.SOCK_STREAM if transport == "tcp" else socket.SOCK_DGRAM
    with (
        control(binary, transport=transport) as lab,
        contextlib.ExitStack() as stack,
    ):

        def enroll(name):
            lab.enroll(name, links=[f"{LOCAL}:{lab.bases[name] + SECOND}"])

        # D listens for A, B and C with either transport. Add two peers in
        # one roster. Both B paths bind, then C's second path fails. Neither
        # a complete nor a partial staged peer should leave callbacks behind.
        enroll("a")
        enroll("d")
        lab.sync("a")
        nodes, fds = start(stack, lab.binary, lab.root, "ad")
        active(nodes, 3)
        deliver(fds, "a", "d", 1280)
        deliver(fds, "d", "a", 1280, True)
        base = lab.bases["d"]
        with occupied(kind, base + SECOND + 2):
            enroll("b")
            enroll("c")
            lab.sync("b")
            lab.sync("d")
            for i in range(3):
                nodes["d"].reload("reload-rejected")
                active(nodes, 3)
                deliver(fds, "a", "d", 128 + i)
                deliver(fds, "d", "a", 128 + i, True)
            quiet(fds)
            for offset in (1, SECOND + 1, 2):
                until(
                    lambda port=base + offset: released(kind, port),
                    "staged socket leaked after rejection",
                    timeout=2,
                )

        # No extra sync or signal at D. The same on-disk roster should be
        # retried by the already running process after the conflict clears.
        until(
            lambda: nodes["d"].snapshot()[0]["peers"] == 3,
            "active roster not retried after bind failure",
        )
        lab.sync("a")
        until(
            lambda: nodes["a"].snapshot()[0]["peers"] == 3,
            "second host did not apply the new roster",
        )
        extra, links = start(stack, lab.binary, lab.root, "bc")
        nodes.update(extra)
        fds.update(links)
        active(nodes, 3)
        for src, dst in itertools.permutations(fds, 2):
            for v6 in (False, True):
                deliver(fds, src, dst, 1280, v6)
        quiet(fds)
        check(
            all(nodes[name].snapshot()[0]["tx_packets"] == 10 for name in "ad"),
            "old process counters were reset during expansion",
        )


def simultaneous_revocation(binary, transport):
    kind = socket.SOCK_STREAM if transport == "tcp" else socket.SOCK_DGRAM
    with control(binary, transport=transport) as lab, contextlib.ExitStack() as stack:
        for name in "abd":
            lab.enroll(name)
        for name in "ab":
            lab.sync(name)
        nodes, fds = start(stack, lab.binary, lab.root, "abd")
        active(nodes)
        target = nodes["d"]
        generation = target.snapshot()[1]["a"]["generation"]
        deliver(fds, "b", "d")
        deliver(fds, "d", "b", v6=True)

        # D receives both changes together. B keeps its original valid lease
        # throughout, so only D can enforce the loss of trust in this pair.
        with occupied(kind, lab.bases["d"] + 2):
            lab.owner("revoke", "b")
            lab.enroll("c")
            lab.sync("d")
            revoked(target, "b")
            target.reload("reload-rejected")
            check(set(target.snapshot()[1]) == {"a", "b"}, "partial addition")
            for src, dst in ("bd", "db"):
                for v6 in (False, True):
                    fds[src].send(packet(src, dst, v6=v6))
            quiet(fds, 0.25)
            deliver(fds, "a", "d")
            deliver(fds, "d", "a", v6=True)

        until(lambda: "c" in target.snapshot()[1], "restricted update not retried")
        more, links = start(stack, lab.binary, lab.root, "c")
        fds.update(links)
        for node in (target, more["c"]):
            revoked(node, "b")
        until(lambda: target.snapshot()[1]["c"]["online"] == "1", "D cannot reach C")
        until(lambda: more["c"].snapshot()[1]["d"]["online"] == "1", "C cannot reach D")
        for src, dst in ("dc", "cd", "ad", "da"):
            deliver(fds, src, dst)
        check(
            target.snapshot()[1]["a"]["generation"] == generation,
            "unrelated session restarted",
        )
        quiet(fds)


def idle_adoption(binary):
    """A quiet interval on the first member also applies to later additions."""
    with control(binary) as lab, contextlib.ExitStack() as stack:
        lab.enroll("a")
        first = lab.root / "a" / "network.local.conf"
        replace(first, "idle-probe-ms 249\n")
        lab.run("check", first.parent, success=False)
        plan = "idle-probe-ms 1250\n"
        replace(first, plan)
        lab.owner("mode", "a", "economy")
        lab.sync("a")
        nodes, fds = start(stack, binary, lab.root, "a")
        # A membership refresh must retain the accepted local configuration.
        replace(first, "idle-probe-ms 5000\n")
        lab.enroll("b")
        lab.owner("mode", "b", "economy")
        lab.sync("b")
        replace(lab.root / "b" / "network.local.conf", plan)
        peers, ends = start(stack, binary, lab.root, "b")
        nodes.update(peers)
        fds.update(ends)
        lab.sync("a")
        connected(nodes)
        for node in nodes.values():
            node.wait("probe-mode idle interval_ms=1250", timeout=6)
        for src, dst in ("ab", "ba"):
            deliver(fds, src, dst, 1280)
        for node in nodes.values():
            node.wait("probe-mode active interval_ms=250", timeout=3)
            node.wait("probe-mode idle interval_ms=1250", 2, timeout=6)
        deliver(fds, "b", "a", 1280, True)
        quiet(fds)


if __name__ == "__main__":
    idle_adoption(sys.argv[1])
    for protocol in ("udp", "tcp"):
        blocked_addition(sys.argv[1], protocol)
        simultaneous_revocation(sys.argv[1], protocol)
