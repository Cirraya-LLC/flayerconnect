"""Per-direction path selection and independently signed grants on local peers."""

import contextlib
import fcntl
import signal
import subprocess
import sys
import time
from pathlib import Path

from integration import check, paced_wait
from overlay import deliver, packet, quiet, start
from overlay_tools import active, bundle, replace, setting


def blocked(fds, first, second):
    fds[first].send(packet(first, second, 1500))
    fds[second].send(packet(second, first, 1500, True))
    quiet(fds)


def policies(binary, transport):
    with (
        bundle(binary, transport=transport, dual_path=True) as root,
        contextlib.ExitStack() as stack,
    ):
        nodes, fds = start(stack, binary, root, "ab")
        allowed = {"a": 3, "b": 3}

        def update(local, mode, mask):
            remote = "b" if local == "a" else "a"
            config = root / local / (remote + ".conf")
            policy = f"{mode} {'all' if mask == 3 else mask}"
            replace(config, setting(config.read_text(), "ip-policy", policy))
            nodes[local].reload()
            allowed[local] = mask
            shared = allowed["a"] & allowed["b"]
            deadline = time.monotonic() + 8
            # Each direction keeps its own configured mask. A disabled path
            # can take several missed probes to disappear at the other end.
            for name, peer in ("ab", "ba"):
                while True:
                    stats, peers = nodes[name].snapshot()
                    info = peers[peer]
                    check(
                        int(info["enabled"]) == allowed[name],
                        "policy widened on reload",
                    )
                    if int(info["live"]) == shared and stats["online"] == bool(shared):
                        break
                    check(
                        time.monotonic() < deadline,
                        f"{name}: expected live={shared}, got {info}",
                    )
                    paced_wait(0.05)

        def exchange():
            deliver(fds, "a", "b", 1500)
            deliver(fds, "b", "a", 96, True)
            deliver(fds, "b", "a", 1500, True)
            deliver(fds, "a", "b", 96)
            quiet(fds)

        def feedback(src, dst):
            # No return traffic. A missing standalone receipt on a single
            # permitted path would cause every datagram to be retried.
            def retries():
                return int(nodes[src].snapshot()[1][dst]["retries"])

            before = retries()
            for i in range(12):
                deliver(fds, src, dst, 256 + i, i % 2 != 0)
            quiet(fds, 0.25)
            check(retries() - before < 12, "no usable receipts for asymmetric policies")

        active(nodes, 3)
        exchange()
        # Exercise both paths under every policy, including a transition
        # from multi-path striping back to controlled duplication.
        for mode in (
            "bandwidth",
            "stable",
            "auto",
            "game",
            "cost",
            "economy",
            "best",
            "adaptive",
            "stripe",
            "duplicate",
        ):
            update("a", mode, 3)
            exchange()
        update("a", "duplicate", 1)
        exchange()
        update("b", "game", 2)
        blocked(fds, "a", "b")
        update("a", "best", 3)
        quiet(fds)  # no delayed delivery of traffic from the disjoint interval
        exchange()
        feedback("b", "a")

        # Change mode without changing the path mask, then reverse which peer
        # needs feedback. The two directions keep independent receipt histories.
        update("a", "auto", 3)
        exchange()
        update("b", "stable", 2)
        exchange()
        update("a", "economy", 1)
        blocked(fds, "a", "b")
        update("b", "adaptive", 3)
        quiet(fds)
        exchange()
        feedback("a", "b")
        update("b", "cost", 1)
        exchange()
        feedback("a", "b")
        feedback("b", "a")
        update("a", "stripe", 1)
        # Policy reloads must leave the original device session able to rotate.
        for node in nodes.values():
            node.wait("device-session generation=2", timeout=10)
            _, peers = node.snapshot()
            check(
                int(next(iter(peers.values()))["rotations"]) > 0, "lost device session"
            )
        active(nodes, 1)
        exchange()
        feedback("b", "a")
        update("b", "best", 1)
        exchange()


def permits(binary):
    def command(*args):
        return subprocess.check_output(
            [binary, *map(str, args)], text=True, timeout=10
        ).strip()

    with bundle(binary, "abc") as root, contextlib.ExitStack() as stack:
        key = root.parent / "signer.key"
        issuer = command("signer", key)
        directory = root / "a"
        identities = {}

        def publish(peer, revision, paths):
            grant = command(
                "grant", key, identities[peer], revision, int(time.time()) + 120, paths
            )
            replace(directory / f"{peer}.permit", grant + "\n")
            return grant

        def state(peer):
            return directory / f"{peer}.conf.permit-state.{identities[peer]}"

        for name in ("b", "c"):
            config = directory / f"{name}.conf"
            identities[name] = command("device-id", config)
            publish(name, 1, "1")
            replace(config, config.read_text() + f"permit {issuer} {name}.permit\n")

        nodes, fds = start(stack, binary, root, "abc")
        active(nodes)
        a = nodes["a"]

        def hup(b, c, enabled):
            def event(peer, status):
                return f"network-permit peer={peer} status={status}"

            rejected = "rejected" in (b, c)
            start_at = len(a.log.read_text())
            a.request(signal.SIGHUP, "reload-rejected" if rejected else event("c", c))
            _, peers = a.snapshot()
            log = a.log.read_text()[start_at:]
            check(
                event("b", b) in log and event("c", c) in log,
                "missing per-peer permit status",
            )
            check(
                ("reload-rejected" in log) == rejected, "wrong aggregate permit result"
            )
            check(
                {p for p, row in peers.items() if int(row["enabled"])} == set(enabled),
                "wrong grants",
            )

        # An unchanged record at C must not keep B's withdrawn paths alive.
        hup("unchanged", "unchanged", "bc")
        publish("b", 2, "none")
        hup("applied", "unchanged", "c")
        blocked(fds, "a", "b")
        deliver(fds, "a", "c")
        previous = publish("b", 3, "1")
        hup("applied", "unchanged", "bc")
        active(nodes)
        deliver(fds, "b", "a", v6=True)

        # The second state lock is busy. The first successful revocation
        # must be effective in memory and on disk before reporting failure.
        withdrawn = publish("b", 4, "none")
        prior_c = state("c").read_text()
        publish("c", 2, "none")
        with Path(str(state("c")) + ".lock").open("r+") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            hup("applied", "rejected", "c")
            check(state("b").read_text().strip() == withdrawn, "lost accepted revision")
            check(state("c").read_text() == prior_c, "wrote a locked permit record")
            blocked(fds, "a", "b")
            deliver(fds, "c", "a")
        hup("unchanged", "applied", "")
        blocked(fds, "a", "b")
        blocked(fds, "a", "c")
        deliver(fds, "b", "c", v6=True)

        # Same revision is a no-op only when the signed statement is identical.
        publish("b", 4, "1")
        hup("rejected", "unchanged", "")
        check(
            state("b").read_text().strip() == withdrawn, "replaced conflicting revision"
        )
        blocked(fds, "a", "b")

        # Rejection at the first peer cannot block a later independent update.
        replace(directory / "b.permit", previous + "\n")
        publish("c", 3, "1")
        hup("rejected", "applied", "c")
        blocked(fds, "a", "b")
        publish("b", 5, "1")
        hup("applied", "unchanged", "bc")
        active(nodes)
        quiet(fds)
        deliver(fds, "a", "b", 1500, True)
        deliver(fds, "c", "a", 1500)

        # A coordinated change of peer pins uses SIGUSR2. A later lock
        # failure must leave *all* new identity floors and live peers alone.
        for name in "bc":
            config = directory / f"{name}.conf"
            pin = command("device-keygen", root.parent / f"new-{name}.key")
            replace(config, setting(config.read_text(), "peer-key", pin))
            identities[name] = command("device-id", config)
            publish(name, 10, "1")
        with Path(str(state("c")) + ".lock").open("w+") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            a.reload("reload-rejected")
            check(not any(state(n).exists() for n in "bc"), "partial revision update")
            deliver(fds, "b", "a", v6=True)
            deliver(fds, "a", "c")
        a.reload()
        for name in "bc":
            check(
                state(name).read_bytes()
                == (directory / f"{name}.permit").read_bytes().strip(),
                "new pair floor missing",
            )
            blocked(fds, "a", name)


if __name__ == "__main__":
    executable = Path(sys.argv[1]).resolve()
    if sys.argv[2:] == ["permits"]:
        permits(executable)
    elif len(sys.argv) == 2:
        for protocol in ("udp", "tcp"):
            policies(executable, protocol)
    else:
        raise SystemExit("usage: overlay_policy.py BINARY [permits]")
