"""No-probe UDP backend rotation on direct and encrypted loopback services."""

import contextlib
import os
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from direct import TCP, UDP, ep, free_ports
from integration import LOCAL, Child, Lab, expect_quiet, udp_roundtrip
from reconfigure import exchange, pair


def snapshot(child, key):
    before = child.log.read_text().count("summary ")
    child.process.send_signal(signal.SIGUSR1)
    child.wait("summary ", before + 1)
    report = child.log.read_text().rsplit("snapshot version=", 1)[1]
    return [
        {k: int(v) for k, v in (part.split("=") for part in line.split()[2:])}
        for line in report.splitlines()
        if line.startswith(f"udp-backend {key} ")
    ]


def wait_pool(child, key, eligible, active):
    deadline = time.monotonic() + 5
    while True:
        rows = snapshot(child, key)
        if [r["eligible"] for r in rows] == eligible and [
            r["active"] for r in rows
        ] == active:
            return rows
        if time.monotonic() >= deadline:
            raise AssertionError(f"expected {key} {eligible=} {active=}, got {rows}")
        time.sleep(0.09)


class UdpPoolTests(unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(
            self.stack.enter_context(tempfile.TemporaryDirectory(prefix="flayer-udp-"))
        )
        self.status = self.root / "status"

    def publish(self, text, path=None):
        path = path or self.status
        temp = path.with_suffix(".new")
        temp.write_text(text.replace("@", str(int(time.time()) + 60)))
        temp.chmod(0o600)
        temp.replace(path)

    def direct(self, config):
        child = Child(BINARY, self.root, "forward", config)
        self.stack.callback(child.stop)
        child.wait("ready")
        return child

    def tunnel(self, extra):
        lab = Lab(self.root, "udp", BINARY, extra=extra)
        self.stack.callback(lab.cleanup, False)
        return lab

    def sock(self, port=None, kind=UDP):
        result = self.stack.enter_context(socket.socket(socket.AF_INET, kind))
        result.settimeout(4)
        if port:
            result.bind((LOCAL, port))
            if kind == TCP:
                result.listen()
        return result

    def client(self, port):
        result = self.sock()
        result.connect((LOCAL, port))
        return result

    def test_config_checks(self):
        self.tunnel(0)
        cfg = self.root / "checks"

        def validate(text, ok):
            cfg.write_text(text)
            result = subprocess.run(
                [BINARY, "check", cfg],
                timeout=6,
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(result.returncode == 0, ok, (text, result.stderr))

        direct = f"role forward\nmap udp {ep(1)} {ep(2)}\n"
        pool = f"udp-pool {ep(1)} status Primary_0"
        full = pool + "".join(f" b{i}={ep(i)}" for i in range(3, 10))
        validate(full + "\n" + direct, True)
        validate(direct + pool, True)
        validate(direct.replace("udp", "tcp") + pool, False)
        for bad in (
            "udp-pool",
            "udp-pool status p",
            f"udp-pool {ep(9)} status p",
            f"udp-pool {ep(1)} https://example.invalid/file p",
            f"udp-pool {ep(1)} broken\0path p",
            f"udp-pool {ep(1)} . p",
            f"udp-pool {ep(1)} status all",
            f"udp-pool {ep(1)} status " + "x" * 65,
            pool + " bad",
            pool + f" bad.name={ep(3)}",
            pool + f" Primary_0={ep(3)}",
            pool + f" backup={ep(2)}",
            pool + f" backup={ep(1)}",
            pool + f" a={ep(3)} b={ep(3)}",
            pool + " b=0.0.0.0:4",
            pool + " b=[::1%1]:4",
            pool + " b=[::ffff:127.0.0.1]:4",
            pool + f" b={ep(0)}",
            full + f" b10={ep(10)}",
            pool + "\n" + pool,
            pool + "\nbackend-cooldown-ms 300",
            pool + f" b={ep(3)}\nmap udp {ep(3)} {ep(1)}",
            pool + f"\nmap udp {ep(3)} {ep(4)}\nudp-pool {ep(3)} ./status Primary_0",
        ):
            validate(direct + bad + "\n", False)
        many = "role forward\n" + "".join(
            f"map udp {ep(i)} {ep(50)}\nudp-pool {ep(i)} status{i} p\n"
            for i in range(1, 18)
        )
        validate(many, False)
        maximum = "role forward\n" + "".join(
            f"map udp {ep(i)} {ep(300)}\nudp-pool {ep(i)} status{i % 16} p\n"
            for i in range(1, 257)
        )
        validate(maximum, True)
        validate(
            maximum + f"map udp {ep(257)} {ep(300)}\nudp-pool {ep(257)} status0 p\n",
            False,
        )
        head = f"role exit\nprotocol udp\nkey-file test.key\nservice 7 {ep(1)}\n"
        path = f"path 1 a {ep(2)} {ep(3)}\n"
        ok = f"udp-pool 7 status p b={ep(4)}\n"
        validate(head + path + ok, True)
        validate(head.replace("7 ", "") + path + ok.replace("7 ", ""), True)
        for bad in (
            ok.replace("7 ", ""),
            ok.replace("7 ", "8 "),
            ok.replace("7 ", "0 "),
            ok.replace(ep(4), ep(2)),
            ok + ok,
            ok + f"backend 7 {ep(5)}",
            ok.replace(ep(4), "[::1]:4") + f"target-source {LOCAL}",
        ):
            validate(head + path + bad, False)
        validate(
            head.replace("exit", "entry") + path + ok + f"rule {LOCAL}/32 best 1", False
        )
        validate(head.replace("udp", "tcp") + path.replace(ep(3), ep(0)) + ok, False)
        (self.root / "routes.mesh").write_text(
            f"entry {ep(10)}\nexit {ep(20)}\nslots 2\nedge entry exit 1\n"
        )
        validate(head + "mesh-file routes.mesh\n" + ok, True)
        validate(head + "mesh-file routes.mesh\n" + ok.replace(ep(4), ep(12)), False)

    def test_direct_both(self):
        app, first, second, third = free_ports(4)
        primary, backup = self.sock(first), self.sock(second)
        tcp = self.sock(first, TCP)
        config = (
            f"role forward\nmap both {ep(app)} {ep(first)}\n"
            f"backend {ep(app)} {ep(third)}\n"
        )
        policy = f"udp-pool {ep(app)} status p b={ep(second)}\n"
        child = self.direct(config + policy)
        key = f"listen={ep(app)}"
        stream = pair(self.stack, tcp, app)
        exchange(stream, b"TCP with missing UDP health")
        client = self.client(app)
        client.send(b"missing")
        wait_pool(child, key, [0, 0], [0, 0])
        self.publish("p up @\nb up @\n")
        wait_pool(child, key, [1, 1], [0, 0])
        expect_quiet(primary)
        expect_quiet(backup)
        peer = udp_roundtrip(client, primary, b"")
        self.publish("p down @\nb up @\n")
        rows = wait_pool(child, key, [0, 1], [0, 0])
        self.assertEqual(rows[0]["withdrawn"], 1)
        expect_quiet(backup)
        pinned = udp_roundtrip(client, backup, b"fresh only")
        primary.sendto(b"old reply", peer)
        expect_quiet(client)
        self.publish("p up @\nb up @\n")
        wait_pool(child, key, [1, 1], [0, 1])
        self.assertEqual(udp_roundtrip(client, backup, b"stay"), pinned)
        new = self.client(app)
        udp_roundtrip(new, primary, b"prefer recovered")
        child.replace_config(
            config + policy.replace(ep(second), ep(third)), "reload-rejected"
        )
        self.assertEqual(udp_roundtrip(client, backup, b"rollback"), pinned)
        child.replace_config(config + policy, signum=signal.SIGHUP)
        self.assertEqual(udp_roundtrip(client, backup, b"same backend"), pinned)
        rows = wait_pool(child, key, [1, 1], [1, 1])
        self.assertEqual([r["opened"] for r in rows], [2, 1])
        exchange(stream, b"TCP survived rotation")
        child.replace_config(config)
        backup.sendto(b"retired", pinned)
        expect_quiet(client)
        udp_roundtrip(client, primary, b"ungated")
        child.replace_config(config + policy.replace("status", "missing"))
        client.send(b"old unrestricted flow")
        expect_quiet(primary)
        expect_quiet(backup)
        exchange(stream, b"TCP survived policy change")

    def test_status_alias_on_reload(self):
        app, first, second, other = free_ports(4)
        target = self.sock(first)
        config = (
            f"role forward\nmap udp {ep(app)} {ep(first)}\n"
            f"udp-pool {ep(app)} status primary\n"
        )
        self.publish("primary up @\n")
        relative = Path(os.path.relpath(self.root))
        child = Child(BINARY, relative, "alias", config)
        self.stack.callback(child.stop)
        child.wait("ready")
        client = self.client(app)
        peer = udp_roundtrip(client, target, b"initial")
        (self.root / "same").symlink_to(self.root, target_is_directory=True)
        paths = ["same/status"]
        alias = self.root / "STATUS"
        if alias.exists() and alias.samefile(self.status):
            paths.append(alias.name)
        if not any(c.isspace() for c in str(self.status)):
            paths.append(str(self.status))
        for name in paths:
            changed = config.replace("status", name).replace(ep(first), ep(second))
            child.replace_config(changed, "reload-rejected")
            self.assertEqual(udp_roundtrip(client, target, b"still here"), peer)

        if alias.name in paths:
            # Both spellings can also be configured before a file exists.
            # Publishing it later must not authorize two different addresses.
            self.status.unlink()
            both = config + (
                f"map udp {ep(other)} {ep(second)}\n"
                f"udp-pool {ep(other)} {alias.name} primary\n"
            )
            child.replace_config(both)
            self.publish("primary up @\n")
            child.replace_config(both)
            for port in (app, other):
                wait_pool(child, f"listen={ep(port)}", [0], [0])

    def test_renewal_after_gap(self):
        app, first = free_ports(2)
        target = self.sock(first)
        config = f"role forward\nmap udp {ep(app)} {ep(first)}\nudp-pool {ep(app)} status one\n"
        self.publish("one up @\n")
        child = self.direct(config)
        client = self.client(app)
        peer = udp_roundtrip(client, target, b"leased")
        until = int(time.time()) + 2
        self.publish(f"one up {until}\n")
        child.replace_config(config)
        self.assertEqual(udp_roundtrip(client, target, b"renewed in time"), peer)

        # A suspended process cannot run the normal expiry timer. Renew only
        # after the old lease ended and force the next poll to see a valid row.
        child.process.send_signal(signal.SIGSTOP)
        try:
            time.sleep(max(0, until + 0.04 - time.time()))
            self.publish("one up @\n")
            child.process.send_signal(signal.SIGUSR2)
        finally:
            child.process.send_signal(signal.SIGCONT)
        child.wait("reloaded", 2)
        (row,) = snapshot(child, f"listen={ep(app)}")
        self.assertEqual((row["eligible"], row["active"], row["withdrawn"]), (1, 0, 1))
        target.sendto(b"stale", peer)
        expect_quiet(client)
        udp_roundtrip(client, target, b"new lease")

    def test_expired_and_unsafe(self):
        app, first = free_ports(2)
        target = self.sock(first)
        config = f"role forward\nmap udp {ep(app)} {ep(first)}\nudp-pool {ep(app)} status one\n"
        key = f"listen={ep(app)}"
        self.publish(f"one up {int(time.time()) + 3}\n")
        child = self.direct(config)
        client = self.client(app)
        peer = udp_roundtrip(client, target, b"leased")
        rows = wait_pool(child, key, [0], [0])
        self.assertEqual(rows[0]["withdrawn"], 1)
        target.sendto(b"late", peer)
        expect_quiet(client)
        self.publish("one up @\n")
        child.replace_config(config)
        udp_roundtrip(client, target, b"valid again")
        # A broken atomic replacement must withdraw the last good snapshot.
        self.publish("one up @\ninvalid row\n")
        rows = wait_pool(child, key, [0], [0])
        self.assertEqual(rows[0]["withdrawn"], 2)
        for bad in (
            "one up @ 0\n",
            "one up @ 10 100\n",
            "one up @ 10 40 0\n",
            "one up 18446744073709551615\n",
            "one up @\none up @\n",
            "one up @\n#\0\n",
            "other up @\n",
            "one up @\n" + "#\n" * 32768,
        ):
            self.publish(bad)
            child.replace_config(config)
            wait_pool(child, key, [0], [0])
            client.send(b"blocked")
        valid = self.root / "another"
        self.publish("one up @\n", valid)
        self.publish("one up @\n")
        self.status.chmod(0o666)
        child.replace_config(config)
        wait_pool(child, key, [0], [0])
        self.status.unlink()
        self.status.symlink_to(valid)
        child.replace_config(config)
        wait_pool(child, key, [0], [0])
        self.status.unlink()
        self.status.hardlink_to(valid)
        child.replace_config(config)
        wait_pool(child, key, [0], [0])
        self.status.unlink()
        os.mkfifo(self.status, 0o600)
        child.replace_config(config)
        wait_pool(child, key, [0], [0])
        expect_quiet(target)
        self.publish("one up @ 10 99 1\n")
        wait_pool(child, key, [1], [0])
        udp_roundtrip(client, target, b"recovered")
        child.replace_config(
            config.replace(f"{ep(first)}\n", f"{ep(first)} 127.0.0.2/32\n")
        )
        wait_pool(child, key, [1], [0])
        client.send(b"revoked")
        expect_quiet(target)

    def test_encrypted_services(self):
        lab = self.tunnel(5)
        second, another, other, denied, unused = lab.extra
        primary, backup, independent = (
            self.sock(lab.origin),
            self.sock(second),
            self.sock(other),
        )
        self.publish("a up @\nb up @\n")
        self.publish("a up @\n", self.root / "independent")
        source = "127.0.0.3" if sys.platform.startswith("linux") else LOCAL
        lab.start(
            f"rule 7 {LOCAL}/32 duplicate 1,2\nrule 8 {LOCAL}/32 best 1\nrule 9 127.0.0.2/32 best 1",
            entry_services=f"service 7 {ep(lab.app)}\nservice 8 {ep(another)}\nservice 9 {ep(denied)}",
            exit_services=(
                f"service 7 {ep(lab.origin)}\nudp-pool 7 status a b={ep(second)}\n"
                f"service 8 {ep(other)}\nudp-pool 8 independent a\n"
                f"service 9 {ep(lab.origin)}\nudp-pool 9 status a b={ep(second)}\n"
                f"target-source {source}"
            ),
        )
        key = "service=7"
        client, extra = self.client(lab.app), self.client(another)
        initial = udp_roundtrip(client, primary, b"initial")
        self.assertEqual(initial[0], source)
        unchanged = udp_roundtrip(extra, independent, b"independent")
        self.client(denied).send(b"denied")
        expect_quiet(primary)
        expect_quiet(backup)
        self.assertEqual([r["opened"] for r in snapshot(lab.exit, "service=9")], [0, 0])
        self.publish("a down @\nb up @\n")
        wait_pool(lab.exit, key, [0, 1], [0, 0])
        pinned = udp_roundtrip(client, backup, b"only once")
        self.assertEqual(pinned[0], source)
        primary.sendto(b"late", initial)
        expect_quiet(client)
        expect_quiet(backup)
        self.publish("a up @\nb up @\n")
        wait_pool(lab.exit, key, [1, 1], [0, 1])
        self.assertEqual(udp_roundtrip(client, backup, b"still on backup"), pinned)
        udp_roundtrip(self.client(lab.app), primary, b"new mapping")
        original = lab.exit.path.read_text()
        lab.exit.replace_config(
            original.replace(ep(second), ep(unused)), "reload-rejected"
        )
        reordered = original.replace(
            f"service 7 {ep(lab.origin)}\nudp-pool 7 status a b={ep(second)}",
            f"service 7 {ep(second)}\nudp-pool 7 status b a={ep(lab.origin)}",
        )
        lab.exit.replace_config(reordered)
        self.assertEqual(udp_roundtrip(client, backup, b"reordered"), pinned)
        rows = wait_pool(lab.exit, key, [1, 1], [1, 1])
        self.assertEqual([r["opened"] for r in rows], [1, 2])
        self.status.unlink()
        wait_pool(lab.exit, key, [0, 0], [0, 0])
        client.send(b"missing status")
        self.assertEqual(udp_roundtrip(extra, independent, b"same socket"), unchanged)
        expect_quiet(primary)
        expect_quiet(backup)
        self.publish("a up @\n")
        wait_pool(lab.exit, key, [0, 1], [0, 0])
        udp_roundtrip(client, primary, b"recovered")
        expect_quiet(primary)
        expect_quiet(independent)
        _, stats = lab.finish()
        self.assertGreater(stats["duplicates"], 0)
        self.assertGreater(stats["rejected"], 0)

    def test_unavailable_at_admission(self):
        # Feedback-mode repair attempts use the original serial. Restoring
        # eligibility must never make a previously refused datagram deliverable.
        lab = self.tunnel(0)
        primary = self.sock(lab.origin)
        lab.start(
            f"rule {LOCAL}/32 economy 1",
            exit_services=f"service {ep(lab.origin)}\nudp-pool status p",
        )
        client = self.client(lab.app)
        client.send(b"rejected")
        deadline = time.monotonic() + 3
        while True:
            snapshot(lab.exit, "service=0")
            if "rejected=1 " in lab.exit.log.read_text():
                break
            self.assertLess(time.monotonic(), deadline)
        self.publish("p up @\n")
        lab.exit.replace_config(lab.exit.path.read_text())
        wait_pool(lab.exit, "service=0", [1], [0])
        while "duplicates=1 " not in lab.exit.log.read_text():
            self.assertLess(time.monotonic(), deadline)
            snapshot(lab.exit, "service=0")
        expect_quiet(primary)
        udp_roundtrip(client, primary, b"first fresh datagram")
        expect_quiet(primary)
        entry, stats = lab.finish()
        self.assertGreater(entry["retries"], 0)
        self.assertGreater(stats["duplicates"], 0)
        self.assertEqual(stats["delivered"], 1)

    def test_pair_udp_over_tcp(self):
        if not socket.has_ipv6:
            self.skipTest("IPv6 unavailable")
        try:
            backup = self.stack.enter_context(socket.socket(socket.AF_INET6, UDP))
            backup.bind(("::1", 0))
        except OSError:
            self.skipTest("IPv6 loopback unavailable")
        backup.settimeout(4)
        app, first, link, readiness = free_ports(4)
        primary = self.sock(first)
        self.sock(readiness, TCP)
        manifest = self.root / "pair.conf"
        manifest.write_text(
            f"protocol udp\ntransport tcp\nservice {ep(app)} {ep(first)}\n"
            f"udp-pool status a b=[::1]:{backup.getsockname()[1]}\n"
            f"rule {LOCAL}/32 best 1\npath 1 local {ep(0)} {ep(link)}\n"
        )
        nodes = self.root / "nodes"
        subprocess.run([BINARY, "pair", manifest, nodes], timeout=6, check=True)
        for role in ("entry", "exit"):
            config = (nodes / role / "flayer.local.conf").read_text()
            self.assertEqual("udp-pool" in config, role == "exit")
        # A local TCP readiness port publishes the backup's status. The UDP
        # application sockets must never receive the readiness check.
        checks = self.root / "checks.conf"
        checks.write_text(f"b tcp {LOCAL} {readiness}\n")
        subprocess.run(
            [BINARY, "dns", "health", checks, nodes / "exit" / "status"],
            timeout=6,
            check=True,
        )
        for role in ("exit", "entry"):
            child = Child(BINARY, self.root, role, "", command=["run", nodes / role])
            self.stack.callback(child.stop)
            child.wait("ready")
        child.wait("path-up id=1 ")
        expect_quiet(backup)
        client = self.client(app)
        peer = udp_roundtrip(client, backup, b"IPv6 backup")
        self.assertEqual(peer[0], "::1")
        expect_quiet(primary)


if __name__ == "__main__":
    BINARY = Path(sys.argv.pop(1)).resolve()
    unittest.main(verbosity=2)
