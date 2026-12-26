"""Exercise the owner, HTTPS client and running native overlay as separate processes."""

import contextlib
import itertools
import json
import socket
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from control_helpers import connected, control, revoked, until
from integration import check
from overlay import deliver, packet, quiet, start, start_node
from overlay_tools import Node, address, replace


def blocked(fds, pairs):
    for src, dst in pairs:
        for v6 in (False, True):
            fds[src].send(packet(src, dst, v6=v6))
    quiet(fds, 0.25)


def denied_up(lab, name):
    # Supply a valid adapter so an unrelated TUN/privilege failure cannot pass.
    link, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    with link, child:
        result = subprocess.run(
            [lab.binary, "up", lab.root / name, "--tun-fd", str(child.fileno())],
            pass_fds=(child.fileno(),),
            capture_output=True,
            check=False,
            text=True,
            timeout=12,
        )
    lab.public(result.stdout + result.stderr)
    check(
        result.returncode > 0 and "no active membership" in result.stderr,
        f"expected inactive membership to prevent startup of {name}",
    )


@contextlib.contextmanager
def transferring(fds):
    """Keep exchanging distinct packets in both directions during an owner mutation."""
    done = threading.Event()
    started = threading.Event()

    def worker():
        i = 0
        while not done.is_set():
            for src, dst in ("ab", "ba"):
                deliver(fds, src, dst, 128 + i % 1000, v6=bool(i % 2))
            i += 1
            started.set()
            done.wait(0.025)
        return i

    with ThreadPoolExecutor(1) as pool:
        test = pool.submit(worker)
        try:
            check(started.wait(4), "failed to start application traffic")
            yield
        finally:
            done.set()
            check(test.result(timeout=8) > 1, "no traffic during the change")


def membership(binary):
    with control(binary) as lab, contextlib.ExitStack() as stack:
        lab.enroll("a")
        nodes, fds = start(stack, binary, lab.root, "a")
        check(not nodes["a"].snapshot()[1], "first member should be alone")
        lab.enroll("b", auto=False)
        b = lab.root / "b"
        lab.sync("b")
        check(lab.status("b")["status"] == "pending", "missing explicit approval")
        lab.run("check", b, success=False)
        denied_up(lab, "b")
        lab.sync("a")
        check(not lab.show("a")["peers"], "pending peer admitted")
        public = lab.run("device-public", b / "device.key").strip()
        check(lab.record("b")["key"] == public, "approval key mismatch")
        lab.owner("approve", "b", "--key", public)
        for name in "ab":
            lab.sync(name)
        nodes["b"], fds["b"] = start_node(stack, binary, b)
        nodes["b"].wait("ready")
        connected(nodes)
        original = {name: lab.record(name) for name in "ab"}
        generations = {
            name: nodes[name].snapshot()[1][other]["generation"]
            for name, other in ("ab", "ba")
        }
        with transferring(fds):
            lab.enroll("c")
            nodes["c"], fds["c"] = start_node(stack, binary, lab.root / "c")
            nodes["c"].wait("ready")
            for name in "ab":
                lab.sync(name)
            connected(nodes)
            lab.owner("mode", "a", "game")
            lab.sync("a")
            check(
                [peer["mode"] for peer in lab.show("a")["peers"]] == ["game", "game"],
                "device policy missing",
            )
            check(
                all(peer["mode"] == "best" for peer in lab.show("b")["peers"]),
                "another device's policy changed",
            )
        for src, dst in itertools.permutations("abc", 2):
            for v6 in (False, True):
                deliver(fds, src, dst, 1280, v6)
        quiet(fds)

        lab.owner("block", "a", "c")
        for src, dst in ("ac", "ca"):
            check(lab.record(src)["peers"] == ["b"], "wrong effective access")
            lab.sync(src)
            revoked(nodes[src], dst)
            lab.run("network", "route", lab.root / src, address(dst), success=False)
        blocked(fds, ("ac", "ca"))
        deliver(fds, "c", "b")
        deliver(fds, "a", "b", v6=True)
        lab.owner("allow", "a", "c")
        for name in "ac":
            lab.sync(name)
        connected(nodes)
        deliver(fds, "a", "c", v6=True)

        # C has not synchronized since revocation. A and B must enforce it
        # even when the removed device continues to use its still-valid cache.
        with transferring(fds):
            lab.owner("revoke", "c")
            for name in "ab":
                lab.sync(name)
                revoked(nodes[name], "c")
        check(lab.status("c")["status"] == "active", "C lost its cached lease early")
        blocked(fds, ("ca", "ac", "cb", "bc"))
        lab.sync("c")
        nodes["c"].wait("membership-revoked")
        check(lab.status("c")["status"] == "revoked", "no signed self-revocation")
        lab.run("check", lab.root / "c", success=False)
        denied_up(lab, "c")
        for name, other in ("ab", "ba"):
            deliver(fds, name, other)
            _, peers = nodes[name].snapshot()
            check(
                peers[other]["generation"] == generations[name],
                "unrelated session restarted",
            )
            current = lab.record(name)
            for key in ("key", "addresses", "slot", "links"):
                check(current[key] == original[name][key], f"{name} changed {key}")
        for node in nodes.values():
            lab.public(node.log.read_text())
        lab.owner("events", "--json")


def trust(binary):
    with control(binary, transport="tcp") as lab:
        invite = lab.invite("a")
        original = invite.read_text()
        other = lab.directory / "untrusted.invite"
        with control(binary) as stranger:
            wrong = json.loads(original)
            wrong["ca"] = json.loads(stranger.invite("a").read_text())["ca"]
            replace(other, json.dumps(wrong))
            lab.run("join", other, lab.root / "untrusted", success=False)
        check(lab.record("a")["status"] == "invited", "failed TLS consumed a ticket")
        lab.join("a", invite, stdin=True)
        replace(other, original)
        lab.run("join", other, lab.root / "reuse", success=False)
        check(not (lab.root / "reuse").exists(), "denied join retained credentials")
        a, b = lab.root / "a", lab.root / "b"
        cache = a / "membership.signed"
        old = cache.read_text()
        lab.enroll("b")
        lab.sync("a")
        good = cache.read_text()
        check(old != good, "membership did not advance")
        for name in "ab":
            lab.public((lab.root / name / "membership.signed").read_text())
        credentials = a / "client.json"
        auth = credentials.read_text()
        mismatch = json.loads(auth)
        mismatch["secret"] = json.loads((b / "client.json").read_text())["secret"]
        replace(credentials, json.dumps(mismatch))
        lab.sync("a", success=False)
        check(cache.read_text() == good, "failed sync replaced membership")
        replace(credentials, auth)
        changed = good.replace(" best\n", " game\n")
        check(changed != good, "test failed to modify the signed settings")
        with contextlib.ExitStack() as stack:
            nodes, fds = start(stack, binary, lab.root, "ab")
            connected(nodes)
            for invalid in (changed, (b / "membership.signed").read_text(), old):
                replace(cache, invalid)
                lab.run("check", a, success=False)
                nodes["a"].reload("reload-rejected")
                deliver(fds, "a", "b")
                deliver(fds, "b", "a", v6=True)
            replace(cache, good)
        # Reading an old, unexpired but valid signature must still fail after
        # process exit. A newer accepted generation is stored independently.
        replace(cache, old)
        lab.run("check", a, success=False)
        replace(cache, good)
        lab.run("check", a)
        replace_device(lab)


def replace_device(lab):
    old = lab.record("b")
    with contextlib.ExitStack() as stack:
        nodes, fds = start(stack, lab.binary, lab.root, "a")
        lab.owner("revoke", "b")
        lab.sync("a")
        nodes["a"].reload()
        revoked(nodes["a"], "b")
        # Reissuing a published slot preserves the address and bindings.
        # The old secret must no longer fetch this slot's membership.
        (lab.root / "b").rename(lab.root / "retired")
        lab.enroll("b")
        lab.sync("retired", success=False)
        new = lab.record("b")
        check(old["key"] != new["key"], "re-enrollment kept the old device key")
        for key in ("slot", "addresses", "links"):
            check(old[key] == new[key], f"re-enrollment changed {key}")
        lab.sync("a")
        nodes["a"].reload()
        nodes["b"], fds["b"] = start_node(stack, lab.binary, lab.root / "b")
        nodes["b"].wait("ready")
        connected(nodes)
        deliver(fds, "a", "b")
        deliver(fds, "b", "a", v6=True)


class Automatic(Node):
    """Launch the public command with its built-in refresh worker."""

    def __init__(self, lab, name, fd):
        self.name = name
        self.log = lab.directory / f"{name}.log"
        with self.log.open("w") as output:
            self.process = subprocess.Popen(
                [
                    lab.binary,
                    "up",
                    lab.root / name,
                    "--tun-fd",
                    str(fd),
                    "--interval",
                    "1",
                ],
                pass_fds=(fd,),
                stdout=output,
                stderr=subprocess.STDOUT,
            )


def expiry(binary):
    lease = 10
    with control(binary, lease=lease) as lab, contextlib.ExitStack() as stack:
        nodes, fds = {}, {}
        for name in "ab":
            lab.enroll(name)
        for name in "ab":
            link, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
            fds[name] = stack.enter_context(link)
            link.settimeout(3)
            with child:
                nodes[name] = stack.enter_context(Automatic(lab, name, child.fileno()))
            nodes[name].wait("ready", timeout=12)
        connected(nodes)
        deliver(fds, "a", "b")
        cache = lab.root / "a" / "membership.signed"
        previous = cache.read_text()
        first = lab.status("a")
        until(
            lambda: cache.read_text() != previous,
            "watcher did not renew the same revision",
            timeout=lease + 3,
        )
        updated = lab.status("a")
        check(
            updated["revision"] == first["revision"]
            and updated["expires"] > first["expires"],
            "expected a longer lease at the same revision",
        )
        lab.stop()
        # Renewals reuse a policy revision. Replaying its shorter, still
        # unexpired lease must fail just like replaying an old revision.
        renewed = cache.read_text()
        check(renewed != previous and time.time() < first["expires"], "renewal window")
        replace(cache, previous)
        lab.run("check", lab.root / "a", success=False)
        replace(cache, renewed)
        lab.sync("a", success=False)
        check(lab.status("a")["expires"] > time.time(), "cached lease already lost")
        deliver(fds, "b", "a", v6=True)
        for name, node in nodes.items():
            node.wait("membership-expired", timeout=lease + 6)
            check(lab.status(name)["status"] == "expired", "lease still active")
            lab.run("check", lab.root / name, success=False)
        denied_up(lab, "b")
        blocked(fds, ("ab", "ba"))
        lab.start()
        until(
            lambda: all(lab.status(n)["status"] == "active" for n in "ab"),
            "fresh leases not installed",
            timeout=15,
        )
        connected(nodes)
        deliver(fds, "a", "b", v6=True)
        deliver(fds, "b", "a")
        quiet(fds)
        lab.owner("revoke", "b")
        revoked(nodes["a"], "b")
        until(lambda: lab.status("b")["status"] == "revoked", "B missed revocation")
        nodes["b"].wait("membership-revoked")
        blocked(fds, ("ab", "ba"))
        for node in nodes.values():
            lab.public(node.log.read_text())


if __name__ == "__main__":
    scenarios = {"membership": membership, "trust": trust, "expiry": expiry}
    for scenario in sys.argv[2:] or scenarios:
        scenarios[scenario](sys.argv[1])
        print(f"managed network {scenario} passed")
