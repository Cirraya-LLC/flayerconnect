"""Process tests for direct port forwarding. No external interfaces or peers."""

import contextlib
import errno
import os
import secrets
import signal
import socket
import sys
import tempfile
import time
import unittest
from pathlib import Path

from integration import LOCAL, Child, expect_quiet, read_exact

TCP = socket.SOCK_STREAM
UDP = socket.SOCK_DGRAM


def free_ports(count):
    with contextlib.ExitStack() as stack:
        ports = []
        while len(ports) < count:
            stream = stack.enter_context(socket.socket())
            stream.bind((LOCAL, 0))
            address = stream.getsockname()
            datagram = stack.enter_context(socket.socket(socket.AF_INET, UDP))
            try:
                datagram.bind(address)
            except OSError:
                continue
            ports.append(address[1])
        return ports


def ep(port):
    return f"{LOCAL}:{port}"


def free_range(count):
    # Keep listeners below the usual ephemeral range. Otherwise an unrelated
    # outbound connect can take port N+1 between this check and process start.
    for _ in range(64):
        base = 16000 + secrets.randbelow(16001 - count)
        with contextlib.ExitStack() as stack:
            try:
                for port in range(base, base + count):
                    for kind in (TCP, UDP):
                        s = stack.enter_context(socket.socket(socket.AF_INET, kind))
                        s.bind((LOCAL, port))
            except OSError:
                continue
            return base
    raise RuntimeError("could not reserve consecutive loopback ports")


class DirectTests(unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(
            self.stack.enter_context(tempfile.TemporaryDirectory(prefix="flayer-map-"))
        )
        self.app, self.target, self.other, self.extra, self.blocked = free_ports(5)
        self.initial = f"role forward\nmap both {ep(self.app)} {ep(self.target)}\n"

    def start(self, config=None, command=None):
        self.child = Child(BINARY, self.root, "direct", config or self.initial, command)
        self.stack.callback(self.child.stop)
        self.child.wait("ready")
        return self.child

    def test_poll_during_startup(self):
        # Hold configuration loading open until a monitor requests a snapshot.
        path = self.root / "loading"
        os.mkfifo(path)
        child = Child(BINARY, self.root, "early", self.initial, ["run", path])
        self.stack.callback(child.stop)
        deadline = time.monotonic() + 4
        while True:
            try:
                writer = os.open(path, os.O_WRONLY | os.O_NONBLOCK)
                break
            except OSError as error:
                if error.errno != errno.ENXIO or time.monotonic() >= deadline:
                    raise
                time.sleep(0.01)
        with os.fdopen(writer, "wb") as stream:
            child.path.replace(path)
            child.process.send_signal(signal.SIGUSR1)
            child.process.send_signal(signal.SIGUSR2)
            stream.write(self.initial.encode())
        child.wait("ready")
        child.wait("summary ")
        child.wait("reloaded")
        self.exchange(self.pair(self.sock(TCP, self.target)), b"early control")

    def sock(self, kind, port=None, family=socket.AF_INET):
        s = self.stack.enter_context(socket.socket(family, kind))
        s.settimeout(3)
        if port is not None:
            s.bind((LOCAL if family == socket.AF_INET else "::1", port))
            if kind == TCP:
                s.listen()
        return s

    def pair(self, server, port=None):
        client = self.sock(TCP)
        client.connect((LOCAL, port or self.app))
        origin = self.stack.enter_context(server.accept()[0])
        origin.settimeout(3)
        return client, origin

    def exchange(self, pair, data):
        client, origin = pair
        client.sendall(data)
        self.assertEqual(read_exact(origin, len(data)), data)
        origin.sendall(data[::-1])
        self.assertEqual(read_exact(client, len(data)), data[::-1])

    def udp(self, client, port, server, data):
        client.sendto(data, (LOCAL, port))
        payload, peer = server.recvfrom(65536)
        self.assertEqual(payload, data)
        server.sendto(payload, peer)
        self.assertEqual(client.recvfrom(65536), (data, (LOCAL, port)))
        return peer

    def closed(self, client):
        try:
            self.assertEqual(client.recv(1), b"")
        except ConnectionResetError:
            pass

    def snapshot(self):
        count = self.child.log.read_text().count("summary ")
        self.child.process.send_signal(signal.SIGUSR1)
        self.child.wait("summary ", count + 1)
        return self.child.stats()

    def test_command(self):
        tcp, udp = self.sock(TCP, self.target), self.sock(UDP, self.target)
        self.start(command=["forward", "both", ep(self.app), ep(self.target)])
        pair = self.pair(tcp)
        self.exchange(pair, os.urandom(262144))
        client, origin = pair
        client.shutdown(socket.SHUT_WR)
        self.closed(origin)
        origin.sendall(b"done")
        origin.shutdown(socket.SHUT_WR)
        self.assertEqual(read_exact(client, 4), b"done")
        self.closed(client)
        one, two = self.sock(UDP), self.sock(UDP)
        a = self.udp(one, self.app, udp, b"")
        b = self.udp(two, self.app, udp, b"second")
        self.assertNotEqual(a, b)
        self.assertEqual(self.udp(one, self.app, udp, os.urandom(4096)), a)
        self.assertEqual(self.snapshot()["opened"], 3)
        log = self.child.log.read_text()
        self.assertIn("up_bytes=262144 down_bytes=262148", log)
        self.assertIn("up_bytes=4102 down_bytes=4102", log)

    def test_range_command(self):
        base = free_range(6)
        streams = [self.sock(TCP, base + 3 + i) for i in range(3)]
        datagrams = [self.sock(UDP, base + 3 + i) for i in range(3)]
        self.start(
            command=[
                "forward",
                "both",
                f"{ep(base)}-{base + 2}",
                f"{ep(base + 3)}-{base + 5}",
                f"{LOCAL}/32",
            ]
        )
        client = self.sock(UDP)
        for index in (2, 0, 1):
            payload = f"payload {index}".encode()
            self.exchange(self.pair(streams[index], base + index), payload)
            self.udp(client, base + index, datagrams[index], payload)
        self.assertEqual(self.snapshot()["maps"], 6)

    def test_range_atomic_reload(self):
        base = free_range(6)
        target = self.sock(TCP, base + 3)
        middle = self.sock(TCP, base + 4)
        first = f"role forward\nmap both {ep(base)} {ep(base + 3)}\n"
        wider = (
            f"role forward\nmap both {ep(base)}-{base + 2} {ep(base + 3)}-{base + 5}\n"
        )
        # Keep the OS from assigning the future listener ports to the
        # initial connection or its upstream socket.
        busy = self.sock(TCP, base + 2)
        held = self.sock(TCP, base + 1)
        child = self.start(first)
        live = self.pair(target, base)
        held.close()
        child.replace_config(wider, "reload-rejected cannot bind")
        self.assertEqual(self.snapshot()["maps"], 2)
        self.exchange(live, b"failed bind")
        for kind in (TCP, UDP):
            self.sock(kind, base + 1).close()
        busy.close()
        child.replace_config(wider)
        self.exchange(live, b"widened")
        added = self.pair(middle, base + 1)
        self.exchange(added, b"second")
        self.assertEqual(self.snapshot()["maps"], 6)
        child.replace_config(first)
        self.closed(added[0])
        self.exchange(live, b"narrowed")
        self.assertEqual(self.snapshot()["maps"], 2)

    def test_reload(self):
        first = self.sock(TCP, self.target)
        second = self.sock(TCP, self.other)
        udp1 = self.sock(UDP, self.target)
        udp2 = self.sock(UDP, self.other)
        child = self.start()
        live = self.pair(first)
        client = self.sock(UDP)
        peer = self.udp(client, self.app, udp1, b"first")
        self.exchange(live, b"before")
        replacement = f"role forward\nmap both {ep(self.app)} {ep(self.other)}\n"
        extra = f"map tcp {ep(self.extra)} {ep(self.target)}\n"
        child.replace_config(replacement + extra, signum=signal.SIGHUP)
        self.exchange(live, b"still first")
        new = self.pair(second)
        self.exchange(new, b"second")
        additional = self.pair(first, self.extra)
        self.exchange(additional, b"new port")
        self.udp(client, self.app, udp2, b"new target")
        udp1.sendto(b"obsolete", peer)
        expect_quiet(client)
        expect_quiet(udp1)
        child.replace_config(replacement)
        self.closed(additional[0])
        self.exchange(live, b"kept session")
        self.exchange(new, b"second again")
        child.replace_config(replacement.strip() + " 127.0.0.2/32\n")
        for sock in [*live, *new]:
            self.closed(sock)
        denied = self.sock(TCP)
        denied.connect((LOCAL, self.app))
        self.closed(denied)
        client.sendto(b"blocked", (LOCAL, self.app))
        expect_quiet(udp2)
        expect_quiet(second)
        state = self.snapshot()
        self.assertEqual((state["tcp"], state["udp"], state["rejected"]), (0, 0, 2))

    def test_rejected_reload(self):
        first = self.sock(TCP, self.target)
        unused = self.sock(TCP, self.other)
        self.sock(UDP, self.blocked)
        child = self.start()
        pair = self.pair(first)
        bad = (
            f"role forward\nmap tcp {ep(self.app)} {ep(self.other)}\n"
            f"map tcp {ep(self.extra)} {ep(self.other)}\nmap udp {ep(self.blocked)} {ep(self.target)}\n"
        )
        child.replace_config(bad, "reload-rejected cannot bind")
        child.replace_config(
            "role forward\nmap tcp invalid\n", "reload-rejected config line"
        )
        self.exchange(pair, b"original flow")
        self.exchange(self.pair(first), b"original rule")
        expect_quiet(unused)
        self.sock(TCP, self.extra)
        self.assertEqual(self.snapshot()["maps"], 2)

    def test_idle_and_capacity(self):
        server = self.sock(UDP, self.target)
        self.start(self.initial + "max-flows 1\nudp-idle-ms 400\n")
        a, b = self.sock(UDP), self.sock(UDP)
        self.udp(a, self.app, server, b"hold")
        b.sendto(b"later", (LOCAL, self.app))
        expect_quiet(server)
        deadline = time.monotonic() + 3
        while self.snapshot()["udp"]:
            self.assertLess(time.monotonic(), deadline)
            time.sleep(0.08)
        self.udp(b, self.app, server, b"now available")
        stats = self.snapshot()
        self.assertEqual((stats["opened"], stats["rejected"]), (2, 1))

    def test_reconnect_after_target_failure(self):
        unavailable = self.sock(TCP)
        unavailable.bind((LOCAL, self.target))
        # A bound but unlistened port can either reject or ignore the first SYN.
        # Both outcomes must be bounded by the configured dial timeout.
        self.start(self.initial + "connect-ms 300\n")
        client = self.sock(TCP)
        client.connect((LOCAL, self.app))
        self.closed(client)
        self.assertEqual(self.snapshot()["errors"], 1)
        unavailable.listen()
        self.exchange(self.pair(unavailable), b"recovered")

    def test_cross_family(self):
        if not socket.has_ipv6:
            self.skipTest("IPv6 is disabled")
        try:
            server = self.sock(TCP, 0, socket.AF_INET6)
        except OSError:
            self.skipTest("IPv6 loopback is unavailable")
        port = server.getsockname()[1]
        self.start(f"role forward\nmap tcp {ep(self.app)} [::1]:{port} 127.0.0.1/32\n")
        self.exchange(self.pair(server), b"IPv4 to IPv6")


if __name__ == "__main__":
    BINARY = Path(sys.argv.pop(1)).resolve()
    unittest.main(verbosity=2)
