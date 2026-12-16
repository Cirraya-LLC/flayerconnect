"""TCP backend failover using only loopback listeners and private test keys."""

import contextlib
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from direct import ep, free_ports
from integration import (
    LOCAL,
    Child,
    Lab,
    expect_quiet,
    ports,
    read_exact,
    udp_roundtrip,
)
from reconfigure import exchange


def snapshot(child, key):
    before = child.log.read_text().count("summary ")
    child.process.send_signal(signal.SIGUSR1)
    child.wait("summary ", before + 1)
    report = child.log.read_text().rsplit("snapshot version=", 1)[1]
    return [
        dict(token.split("=", 1) for token in line.split()[2:])
        for line in report.splitlines()
        if line.startswith(f"backend {key} ")
    ]


class BackendPoolTests(unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(
            self.stack.enter_context(
                tempfile.TemporaryDirectory(prefix="flayer-backend-")
            )
        )

    def forward(self, text):
        child = Child(BINARY, self.root, "forward", text)
        self.stack.callback(child.stop)
        child.wait("ready")
        return child

    def tunnel(self, extra):
        lab = Lab(self.root, "tcp", BINARY, extra=extra)
        self.stack.callback(lab.cleanup, False)
        return lab

    def sock(self, port=None, *, listen=False, kind=socket.SOCK_STREAM):
        result = self.stack.enter_context(socket.socket(socket.AF_INET, kind))
        result.settimeout(4)
        if port:
            result.bind((LOCAL, port))
        if listen:
            result.listen()
        return result

    def client(self, port):
        client = self.sock()
        client.connect((LOCAL, port))
        return client

    def request(self, port, target, payload=b"first request"):
        client = self.client(port)
        # Do not wait for the dial, or for a tunnel OPEN acknowledgement.
        client.sendall(payload)
        origin = self.stack.enter_context(target.accept()[0])
        origin.settimeout(4)
        self.assertEqual(read_exact(origin, len(payload)), payload)
        origin.sendall(payload[::-1])
        self.assertEqual(read_exact(client, len(payload)), payload[::-1])
        return client, origin

    def closed(self, sock):
        try:
            self.assertEqual(sock.recv(1), b"")
        except ConnectionResetError:
            pass

    def test_checks(self):
        lab = self.tunnel(0)
        cfg = self.root / "tests.conf"

        def validate(text, ok):
            cfg.write_text(text)
            result = subprocess.run(
                [lab.binary, "check", cfg],
                timeout=10,
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(result.returncode == 0, ok, (text, result.stderr))

        direct = f"role forward\nmap tcp {ep(1)} {ep(2)}\n"
        full = "".join(f"backend {ep(1)} {ep(i)}\n" for i in range(3, 10))
        validate(full + direct, True)
        validate(f"backend {ep(1)} [::1]:3\n" + direct, True)
        for bad in (
            full + f"backend {ep(1)} {ep(10)}",
            f"backend {ep(1)} {ep(3)}\nbackend {ep(1)} {ep(3)}",
            f"backend {ep(1)} {ep(2)}",
            f"backend {ep(1)} {ep(1)}",
            f"backend {ep(1)} {ep(0)}",
            f"backend {ep(1)} 0.0.0.0:5",
            f"backend {ep(1)} [::ffff:127.0.0.1]:5",
            f"backend {ep(3)} {ep(4)}",
            f"backend 1 {ep(4)}",
            f"backend {ep(4)}",
            "backend-cooldown-ms 5000",
            full + "backend-cooldown-ms 49",
            full + "backend-cooldown-ms 600001",
            # A cycle involving two backups and the primary of a third map.
            (
                f"backend {ep(1)} {ep(3)}\nmap tcp {ep(3)} {ep(4)}\n"
                f"map tcp {ep(4)} {ep(5)}\nbackend {ep(4)} {ep(1)}"
            ),
        ):
            validate(direct + bad + "\n", False)
        validate(direct.replace("tcp", "udp") + full, False)
        validate("role forward\nmap tcp [::1]:1 [::1%1]:1\n", False)
        validate(
            "role forward\nmap tcp [::1]:1 [::1]:2\nbackend [::1]:1 [::1%1]:1\n",
            False,
        )
        # Validate a long chain without binding thousands of sockets. Its
        # only cycle is through the very last failover edge.
        chain = "role forward\n" + "".join(
            f"map tcp {ep(i)} {ep(i + 1)}\n" for i in range(1, 8193)
        )
        validate(chain, True)
        validate(chain + f"backend {ep(8192)} {ep(1)}\n", False)
        head = f"role exit\nprotocol tcp\nkey-file test.key\nservice 7 {ep(1)}\n"
        link = f"path 1 a {ep(2)} {ep(0)}\n"
        valid = f"backend 7 {ep(3)}\n"
        validate(head + link + valid + "target-source 127.0.0.1\n", True)
        for bad in (
            f"backend 7 {ep(1)}",
            f"backend 7 {ep(2)}",
            f"backend 8 {ep(3)}",
            f"backend {ep(3)}",
            f"backend {ep(1)} {ep(3)}",
            valid + valid,
            valid + "target-source ::1",
            valid + "connect-ms 30001",
        ):
            validate(head + link + bad + "\n", False)
        validate(
            head.replace("tcp", "udp") + f"path 1 a {ep(2)} {ep(4)}\n" + valid, False
        )
        validate(
            head.replace("exit", "entry")
            + f"path 1 a {ep(0)} {ep(2)}\nrule 7 {LOCAL}/32 best 1\n"
            + valid,
            False,
        )
        (self.root / "routes.mesh").write_text(
            f"entry {ep(10)}\nexit {ep(20)}\nslots 2\nedge entry exit 1\n"
        )
        validate(head + "mesh-file routes.mesh\n" + valid, True)
        validate(head + "mesh-file routes.mesh\n" + f"backend 7 {ep(12)}\n", False)

    def test_direct_recovery_and_reload(self):
        app, first, second, other = free_ports(4)
        primary = self.sock(first)
        backup = self.sock(second, listen=True)
        udp = self.sock(first, kind=socket.SOCK_DGRAM)
        config = (
            f"role forward\nmap both {ep(app)} {ep(first)}\n"
            f"backend {ep(app)} {ep(second)}\nconnect-ms 900\nbackend-cooldown-ms 1200\n"
        )
        child = self.forward(config)
        key = f"listen={ep(app)}"
        self.assertEqual([r["state"] for r in snapshot(child, key)], ["unknown"] * 2)
        first_pair = self.request(app, backup, bytes(range(256)) * 128)
        primary.listen()
        another = self.request(app, backup)
        rows = snapshot(child, key)
        self.assertEqual([row["state"] for row in rows], ["cooldown", "ready"])
        self.assertEqual((rows[0]["failures"], rows[0]["skipped"]), ("1", "1"))
        self.assertEqual(rows[1]["active"], "2")
        datagram = self.sock(kind=socket.SOCK_DGRAM)
        datagram.connect((LOCAL, app))
        udp_roundtrip(datagram, udp, b"UDP stays on the primary")
        time.sleep(int(rows[0]["cooldown_ms"]) / 1000)
        self.assertEqual(snapshot(child, key)[0]["state"], "retry")
        expect_quiet(primary)
        recovered = self.request(app, primary)
        self.assertEqual(snapshot(child, key)[0]["state"], "ready")
        exchange(first_pair, b"original connection")
        # A reset after delivery must never replay the request on the backup.
        recovered[1].setsockopt(
            socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0)
        )
        recovered[1].close()
        self.closed(recovered[0])
        expect_quiet(backup)
        replacement = config.replace(ep(second), ep(other))
        child.replace_config(
            config + f"backend {ep(app)} {ep(first)}\n", "reload-rejected"
        )
        exchange(another, b"configuration rejected")
        child.replace_config(replacement, signum=signal.SIGHUP)
        exchange(another, b"removed backend keeps established socket")
        self.assertEqual(snapshot(child, key)[1]["connected"], "0")
        first_pair[0].shutdown(socket.SHUT_WR)
        self.closed(first_pair[1])
        first_pair[1].sendall(b"done")
        self.assertEqual(read_exact(first_pair[0], 4), b"done")
        first_pair[1].shutdown(socket.SHUT_WR)
        self.closed(first_pair[0])
        child.replace_config(
            replacement.replace(f"{ep(first)}\n", f"{ep(first)} 127.0.0.2/32\n")
        )
        self.closed(another[0])
        self.closed(self.client(app))
        expect_quiet(primary)

    def test_timeout_and_pending_reload(self):
        app, first, second, third = free_ports(4)
        silent = self.sock(first)
        if sys.platform.startswith("linux"):
            # A bound, non-listening loopback socket silently drops SYNs on
            # macOS. Linux refuses them, so fill a small accept queue there.
            silent.listen(1)
            for _ in range(8):
                client = self.sock()
                client.settimeout(0.08)
                try:
                    client.connect((LOCAL, first))
                except TimeoutError:
                    break
            else:
                self.skipTest("kernel did not delay connections on a full accept queue")
        backup = self.sock(second, listen=True)
        new = self.sock(third, listen=True)
        config = (
            f"role forward\nmap tcp {ep(app)} {ep(first)}\nbackend {ep(app)} {ep(second)}\n"
            "connect-ms 1200\nbackend-cooldown-ms 100\nmax-flows 3\n"
        )
        child = self.forward(config)
        key = f"listen={ep(app)}"
        started = time.monotonic()
        live = self.request(app, backup, b"silent primary")
        self.assertLess(time.monotonic() - started, 1.6)
        self.assertEqual(snapshot(child, key)[0]["timeouts"], "1")
        time.sleep(0.12)
        pending = self.client(app)
        pending.sendall(b"never deliver this request")
        self.assertEqual(snapshot(child, key)[0]["state"], "probing")
        # A second connection bypasses the recovering target. A fourth
        # connection would exceed the cap, which includes unfinished dials.
        self.request(app, backup, b"recovery already in progress")
        self.assertEqual(snapshot(child, key)[0]["pending"], "1")
        self.closed(self.client(app))
        child.replace_config(config.replace(ep(second), ep(third)))
        self.closed(pending)
        exchange(live, b"unaffected")
        self.assertEqual(snapshot(child, key)[0]["pending"], "0")
        self.request(app, new, b"fresh request")
        expect_quiet(backup)
        expect_quiet(new)

    def test_tcp_over_udp_cross_family(self):
        if not socket.has_ipv6:
            self.skipTest("IPv6 is disabled")
        try:
            backup = self.stack.enter_context(socket.socket(socket.AF_INET6))
            backup.bind(("::1", 0))
        except OSError:
            self.skipTest("IPv6 loopback unavailable")
        backup.listen()
        backup.settimeout(4)
        lab = self.tunnel(0)
        self.sock(lab.origin)
        source, dest = ports(socket.SOCK_DGRAM, 2)
        common = "transport udp\nprobe-ms 75\nkey-file test.key\n"
        lab.exit = lab.child(
            "exit",
            common + f"role exit\nservice {ep(lab.origin)}\nconnect-ms 600\n"
            f"backend [::1]:{backup.getsockname()[1]}\npath 1 a {ep(dest)} {ep(source)}",
        )
        lab.entry = lab.child(
            "entry",
            common + f"role entry\nservice {ep(lab.app)}\nrule {LOCAL}/32 best 1\n"
            f"path 1 a {ep(source)} {ep(dest)}",
        )
        for child in (lab.entry, lab.exit):
            child.wait("path-up id=1 ")
        pair = self.request(lab.app, backup)
        self.assertEqual(pair[1].getpeername()[0], "::1")
        self.assertEqual(snapshot(lab.exit, "service=0")[1]["connected"], "1")
        expect_quiet(backup)
        lab.finish()

    def test_encrypted_services(self):
        lab = self.tunnel(4)
        second, third, extra, denied = lab.extra
        primary = self.sock(lab.origin)
        self.sock(second)
        backup = self.sock(third, listen=True)
        source = "127.0.0.3" if sys.platform.startswith("linux") else LOCAL
        services = (
            f"service 7 {ep(lab.origin)}\nbackend 7 {ep(second)}\nbackend 7 {ep(third)}\n"
            f"service 8 {ep(lab.origin)}\nbackend 8 {ep(third)}\n"
            f"service 9 {ep(lab.origin)}\nbackend 9 {ep(third)}\n"
            f"target-source {source}\nconnect-ms 1200\nbackend-cooldown-ms 5000"
        )
        lab.start(
            f"rule 7 {LOCAL}/32 duplicate 1,2\nrule 8 {LOCAL}/32 best 1\nrule 9 127.0.0.2/32 best 1",
            entry_services=f"service 7 {ep(lab.app)}\nservice 8 {ep(extra)}\nservice 9 {ep(denied)}",
            exit_services=services,
        )
        live = self.request(lab.app, backup, bytes(range(256)) * 128)
        self.assertEqual(live[1].getpeername()[0], source)
        primary.listen()
        other = self.request(extra, primary)
        self.closed(self.client(denied))
        self.assertEqual(snapshot(lab.exit, "service=9")[0]["state"], "unknown")
        self.assertEqual(snapshot(lab.exit, "service=8")[0]["active"], "1")
        rows = snapshot(lab.exit, "service=7")
        self.assertEqual([r["failures"] for r in rows], ["1", "1", "0"])
        self.assertEqual([r["connected"] for r in rows], ["0", "0", "1"])
        expect_quiet(backup)
        original = lab.exit.path.read_text()
        lab.exit.replace_config(
            original + f"backend 7 {ep(third)}\n", "reload-rejected"
        )
        reordered = original.replace(
            f"service 7 {ep(lab.origin)}\nbackend 7 {ep(second)}\nbackend 7 {ep(third)}",
            f"service 7 {ep(third)}\nbackend 7 {ep(lab.origin)}",
        )
        lab.exit.replace_config(reordered)
        self.request(lab.app, backup)
        rows = snapshot(lab.exit, "service=7")
        self.assertEqual([r["active"] for r in rows], ["2", "0"])
        self.assertEqual(rows[1]["failures"], "1")
        exchange(live, b"original socket after reordering")
        lab.exit.replace_config(
            reordered.replace(
                f"service 7 {ep(third)}\nbackend 7 {ep(lab.origin)}\n", ""
            )
        )
        self.closed(live[0])
        exchange(other, b"independent service")
        expect_quiet(primary)
        lab.finish()

    def test_unnumbered_all_down(self):
        lab = self.tunnel(1)
        self.sock(lab.origin)
        backup = self.sock(lab.extra[0])
        lab.start(
            f"rule {LOCAL}/32 duplicate 1,2",
            exit_services=f"service {ep(lab.origin)}\nbackend {ep(lab.extra[0])}\n"
            "connect-ms 500\nbackend-cooldown-ms 1000",
        )
        self.closed(self.client(lab.app))
        self.closed(self.client(lab.app))
        rows = snapshot(lab.exit, "service=0")
        self.assertEqual([r["failures"] for r in rows], ["1", "1"])
        self.assertEqual([r["skipped"] for r in rows], ["1", "1"])
        backup.listen()
        time.sleep(int(rows[1]["cooldown_ms"]) / 1000)
        stream = self.request(lab.app, backup)
        lab.a.stop(crash=True)
        exchange(stream, b"transport path changed")
        expect_quiet(backup)
        lab.finish()


if __name__ == "__main__":
    BINARY = Path(sys.argv.pop(1)).resolve()
    unittest.main(verbosity=2)
