"""Local process-level tests. All sockets, including the relays, use loopback."""

import contextlib
import hashlib
import heapq
import itertools
import os
import select
import selectors
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

LOCAL = "127.0.0.1"


def check(condition, message):
    if not condition:
        raise AssertionError(message)


def paced_wait(seconds):
    """Preserve subsecond traffic spacing under macOS timer coalescing."""
    if sys.platform == "darwin":
        with contextlib.closing(select.kqueue()) as timer:
            timer.control(None, 1, seconds)
    else:
        time.sleep(seconds)


def ports(kind, count):
    with contextlib.ExitStack() as stack:
        result = []
        for _ in range(count):
            sock = stack.enter_context(socket.socket(socket.AF_INET, kind))
            sock.bind((LOCAL, 0))
            result.append(sock.getsockname()[1])
        return result


class Child:
    def __init__(self, binary, root, name, config, command=None):
        self.name = name
        self.path = root / (name + ".conf")
        self.path.write_text(config)
        self.log = root / (name + ".log")
        with self.log.open("w") as output:
            self.process = subprocess.Popen(
                [binary, *(command or ["run", str(self.path)])],
                stdout=output,
                stderr=subprocess.STDOUT,
            )

    def wait(self, pattern, count=1, timeout=6):
        deadline = time.monotonic() + timeout
        while self.process.poll() is None and time.monotonic() < deadline:
            # The child flushes after each field. Only a newline commits a row.
            if self.log.read_text().rpartition("\n")[0].count(pattern) >= count:
                return
            paced_wait(0.015)
        raise AssertionError(f"{self.name}: missing {pattern} x{count}")

    def replace_config(self, config, expected="reloaded", signum=signal.SIGUSR2):
        previous = self.log.read_text().count(expected)
        temp = self.path.with_suffix(".new")
        temp.write_text(config)
        temp.replace(self.path)
        self.process.send_signal(signum)
        self.wait(expected, previous + 1)

    def stop(self, crash=False):
        if crash:
            self.process.kill()
        else:
            self.process.terminate()
        try:
            status = self.process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()
            raise
        check(
            status == (-signal.SIGKILL if crash else 0),
            f"{self.name}: unexpected exit {status}",
        )

    def stats(self):
        # Live events can follow a completed SIGUSR1 snapshot between the
        # traffic() and stats() calls. Still require a final summary on exit.
        rows = self.log.read_text().rpartition("\n")[0].splitlines()
        if self.process.poll() is not None:
            rows = rows[-1:]
        line = next((s for s in reversed(rows) if s.startswith("summary ")), "")
        check(line.startswith("summary "), f"{self.name}: missing metrics")
        return {k: int(v) for k, v in (part.split("=") for part in line.split()[1:])}

    def traffic(self, path):
        count = self.log.read_text().count("summary ")
        self.process.send_signal(signal.SIGUSR1)
        self.wait("summary ", count + 1)
        prefix = f"traffic id={path} "
        line = next(
            s
            for s in reversed(self.log.read_text().splitlines())
            if s.startswith(prefix)
        )
        return {k: int(v) for k, v in (part.split("=") for part in line.split()[1:])}


class Lab:
    def __init__(self, root, protocol, binary, extra=0, *, path_count=2):
        self.binary = Path(binary).resolve()
        self.programs = {}  # Optional per-process overrides for upgrade tests.
        self.root = Path(root)
        self.protocol = protocol
        self.kind = socket.SOCK_DGRAM if protocol == "udp" else socket.SOCK_STREAM
        self.path_count = path_count
        base = 2 + 3 * path_count
        reserved = ports(self.kind, base + extra)
        self.app, self.origin, *self.links = reserved[:base]
        self.extra = reserved[base:]
        self.children = []
        subprocess.run([self.binary, "keygen", str(self.root / "test.key")], check=True)

    def child(self, name, config):
        child = Child(
            self.programs.get(name, self.binary),
            self.root,
            name,
            f"protocol {self.protocol}\n{config}\n",
        )
        self.children.append(child)
        child.wait("ready")
        return child

    def relay(self, index, name):
        client, relay, server = self.links[3 * index : 3 * index + 3]
        if self.protocol == "tcp":
            client = 0
        return self.child(
            name,
            f"""role relay
listen {LOCAL}:{relay}
left {LOCAL}:{client}
right {LOCAL}:{server}""",
        )

    def start(
        self,
        rules,
        first_budget=None,
        external_a=False,
        issuer=None,
        idle=None,
        standby=None,
        entry_services=None,
        exit_services=None,
        direct_a=False,
        external_b=False,
        cipher=None,
    ):
        if not external_a and not direct_a:
            self.a = self.relay(0, "a")
        if not external_b:
            self.b = self.relay(1, "b")
        for index in range(2, self.path_count):
            self.relay(index, f"relay-{index + 1}")
        base = "key-file test.key\nprobe-ms 75\n"
        if cipher is not None:
            base += f"cipher {cipher}\n"
        if idle is not None:
            base += f"idle-probe-ms {idle}\n"
        if standby is not None:
            base += f"standby {standby}\n"
        if issuer:
            base += f"permit {issuer} test.permit\n"
        entry_services = entry_services or f"service {LOCAL}:{self.app}"
        exit_services = exit_services or f"service {LOCAL}:{self.origin}"
        entry = f"role entry\n{entry_services}\n{base}{rules}\n"
        exit_cfg = f"role exit\n{exit_services}\n{base}"
        for i in range(self.path_count):
            client, relay, server = self.links[3 * i : 3 * i + 3]
            prefix = f"path {i + 1} dc-{i} {LOCAL}:"
            port = 0 if self.protocol == "tcp" else client
            source = 0 if self.protocol == "tcp" else relay
            if direct_a and i == 0:
                relay, source = server, port
            limit = f" {first_budget}" if first_budget is not None and i == 0 else ""
            entry += f"{prefix}{port} {LOCAL}:{relay} {i * 100}{limit}\n"
            exit_cfg += f"{prefix}{server} {LOCAL}:{source} {i * 100}\n"
        self.exit = self.child("exit", exit_cfg)
        self.entry = self.child("entry", entry)
        self.wait_paths()

    def wait_paths(self):
        for child in (self.entry, self.exit):
            for path in range(1, self.path_count + 1):
                child.wait(f"path-up id={path} ")

    def replace_relay(self, index, old, port):
        # The entry dials a different port. The UDP exit also pins that port,
        # while the TCP exit still expects the same source IP on loopback.
        position = 3 * index + 1
        previous = self.links[position]
        self.links[position] = port
        relay = self.relay(index, f"replacement-{port}")
        paths = self.entry, self.exit
        before = {child: child.log.read_text() for child in paths}
        for child in paths:
            if child is self.exit and self.protocol == "tcp":
                continue
            child.replace_config(
                child.path.read_text().replace(f"{LOCAL}:{previous}", f"{LOCAL}:{port}")
            )
            event = f"path-replaced id={index + 1}"
            child.wait(event, before[child].count(event) + 1)
        for child in paths:
            for event in (f"path-down id={index + 1}", f"path-up id={index + 1} "):
                child.wait(event, before[child].count(event) + 1)
        old.stop()
        return relay

    def finish(self):
        for child in self.children[::-1]:
            if child.process.poll() is None:
                child.stop()
        for child in (self.entry, self.exit):
            stats = child.stats()
            print(child.name, stats)
            check(stats["invalid"] == 0, "invalid frames during test")
        return self.entry.stats(), self.exit.stats()

    def cleanup(self, failed):
        for child in self.children[::-1]:
            if child.process.poll() is None:
                child.process.kill()
                child.process.wait()
            if failed:
                print(child.name, child.log.read_text(), file=sys.stderr)


def expect_quiet(sock):
    readable, _, _ = select.select([sock], [], [], 0.15)
    check(not readable, "unexpected additional application delivery")


def udp_roundtrip(client, target, payload):
    client.send(payload)
    received, peer = target.recvfrom(2048)
    check(received == payload, "wrong datagram at target")
    target.sendto(received, peer)
    check(client.recv(2048) == payload, "wrong reply at client")
    return peer


@contextlib.contextmanager
def stream(lab, target):
    with socket.socket(socket.AF_INET, lab.kind) as client:
        client.settimeout(6)
        client.connect((LOCAL, lab.app))
        if lab.protocol == "tcp":
            server, _ = target.accept()
            with server:
                server.settimeout(6)

                def transfer(data):
                    client.sendall(data)
                    check(
                        read_exact(server, len(data)) == data, "forward stream changed"
                    )
                    server.sendall(data)
                    check(
                        read_exact(client, len(data)) == data, "return stream changed"
                    )

                yield transfer
                expect_quiet(target)
        else:
            seen = set()

            def exchange(data):
                seen.add(udp_roundtrip(client, target, data))
                check(len(seen) == 1, "UDP mapping changed")

            yield exchange
            expect_quiet(target)


def udp_test(lab, target):
    lab.start("rule 127.0.0.1/32 duplicate 1,2")
    with socket.socket(socket.AF_INET, lab.kind) as client:
        client.settimeout(3)
        client.connect((LOCAL, lab.app))
        first = udp_roundtrip(client, target, b"")
        for i in range(120):
            if i == 30:
                lab.a.stop(crash=True)
            if i == 60:
                lab.entry.wait("path-down id=1")
                lab.exit.wait("path-down id=1")
                lab.relay(0, "a-restarted")
                lab.entry.wait("path-up id=1 ", 2)
                lab.exit.wait("path-up id=1 ", 2)
            if i == 90:
                lab.b.stop(crash=True)
            data = i.to_bytes(4, "big") + os.urandom(1096 if i % 3 == 0 else 43)
            check(
                udp_roundtrip(client, target, data) == first,
                "UDP origin socket changed",
            )
        client.send(b"x" * 1501)
        expect_quiet(target)
        expect_quiet(client)
    entry, exit_stats = lab.finish()
    for stats in (entry, exit_stats):
        check(stats["delivered"] == 121 and stats["opened"] == 1, "UDP count mismatch")
        check(
            stats["duplicates"] > 0 and stats["duplicated"] > 0,
            "no proof of duplication",
        )
    check(entry["rejected"] == 1, "oversized UDP was not rejected")


def rotation_test(lab, target):
    lab.start(f"rule {LOCAL}/32 duplicate 1,2")
    phase = threading.Barrier(2, timeout=8)
    with socket.socket(socket.AF_INET, lab.kind) as client:
        client.settimeout(3)
        client.connect((LOCAL, lab.app))
        peer = udp_roundtrip(client, target, b"begin")

        # Both application sockets now have their ephemeral ports. Reserve
        # future relay ports until each replacement is ready to bind.
        def reserve(stack):
            sock = stack.enter_context(socket.socket(socket.AF_INET, lab.kind))
            sock.bind((LOCAL, 0))
            return sock

        def exchange():
            for n in range(1200):
                if n % 200 == 0:
                    phase.wait()
                data = n.to_bytes(4, "big") + b"flayer" * 127
                check(
                    udp_roundtrip(client, target, data) == peer, "UDP mapping changed"
                )
                paced_wait(0.001)

        relays = [lab.a, lab.b]
        with contextlib.ExitStack() as stack, ThreadPoolExecutor(max_workers=1) as pool:
            replacements = [reserve(stack) for _ in range(6)]
            sender = pool.submit(exchange)
            for step, sock in enumerate(replacements):
                phase.wait()
                paced_wait(0.015)
                index = step % 2
                port = sock.getsockname()[1]
                sock.close()
                relays[index] = lab.replace_relay(index, relays[index], port)
            sender.result()
        expect_quiet(client)
        expect_quiet(target)
    for stats in lab.finish():
        check(stats["opened"] == 1 and stats["delivered"] == 1201, "UDP rotation count")
        check(stats["unsent"] == 0 and stats["duplicates"] > 0, "missing UDP copies")


def read_exact(sock, n):
    result = bytearray()
    while len(result) < n:
        part = sock.recv(n - len(result))
        check(part, "early EOF")
        result.extend(part)
    return result


def tcp_test(lab, target, best=False):
    mode = "best" if best else "duplicate"
    lab.start(f"rule 127.0.0.1/32 {mode} 1,2")
    sent = hashlib.sha256()
    received = hashlib.sha256()
    with socket.create_connection((LOCAL, lab.app), timeout=6) as client:
        origin, _ = target.accept()
        with origin:
            origin.settimeout(6)
            for i in range(32):
                if i == 8:
                    if best:
                        # A live TCP socket stops moving traffic without sending FIN/RST.
                        lab.a.process.send_signal(signal.SIGSTOP)
                    else:
                        lab.a.stop(crash=True)
                if i == 16:
                    lab.entry.wait("path-down id=1")
                    lab.exit.wait("path-down id=1")
                    if best:
                        lab.a.stop(crash=True)
                    lab.relay(0, "a-restarted")
                    lab.entry.wait("path-up id=1 ", 2)
                    lab.exit.wait("path-up id=1 ", 2)
                if i == 24:
                    lab.b.stop(crash=True)
                block = os.urandom(65536)
                sent.update(block)
                client.sendall(block)
                received.update(read_exact(origin, len(block)))
                reply = i.to_bytes(4, "big") + os.urandom(4000)
                origin.sendall(reply)
                check(read_exact(client, len(reply)) == reply, "corrupt reply")
            client.shutdown(socket.SHUT_WR)
            check(origin.recv(1) == b"", "client half-close was lost")
            origin.sendall(b"after EOF")
            origin.shutdown(socket.SHUT_WR)
            check(
                read_exact(client, 9) == b"after EOF" and not client.recv(1),
                "reverse half-close",
            )
    check(received.digest() == sent.digest(), "stream bytes differ")
    expect_quiet(target)
    entry, exit_stats = lab.finish()
    check(entry["opened"] == exit_stats["opened"] == 1, "extra TCP connection")
    if best:
        check(entry["retries"] > 0, "blackholed frames did not get replayed")
    else:
        check(exit_stats["duplicates"] > 0, "no duplicate traffic observed")
    print("TCP 2097152 bytes matched SHA-256", received.hexdigest())


def policy_test(lab, target):
    lab.start("rule 127.0.0.1/32 best 2")
    with socket.socket(socket.AF_INET, lab.kind) as client:
        client.settimeout(2)
        client.connect((LOCAL, lab.app))
        udp_roundtrip(client, target, b"only b")
        lab.entry.wait("primary=2 secondary=0")
        lab.b.stop(crash=True)
        lab.entry.wait("path-down id=2")
        client.send(b"must not use a")
        expect_quiet(target)
    entry, _ = lab.finish()
    check(
        entry["unsent"] > 0 and entry["duplicated"] == 0, "policy allowed another route"
    )


def quota_test(lab, target):
    budget = 8192
    lab.start("rule 127.0.0.1/32 best 1,2", first_budget=budget)
    with socket.socket(socket.AF_INET, lab.kind) as client:
        client.settimeout(2)
        client.connect((LOCAL, lab.app))
        seen = {udp_roundtrip(client, target, bytes([i]) * 1024) for i in range(16)}
        check(len(seen) == 1, "flow changed at quota boundary")
        lab.entry.wait("budget-exhausted id=1")
        lab.entry.wait("primary=2 secondary=0")
        lab.exit.wait("path-down id=1")
        udp_roundtrip(client, target, b"still live")
        expect_quiet(target)
    entry, _ = lab.finish()
    check(
        entry["unsent"] == 0 and entry["duplicated"] == 0,
        "traffic lost at quota boundary",
    )
    lines = lab.entry.log.read_text().splitlines()
    cut, final = [
        int(line.split("tx_bytes=")[1].split()[0])
        for line in lines
        if line.startswith(("budget-exhausted id=1 ", "traffic id=1 "))
    ]
    check(
        0 < cut == final <= budget,
        "budget overflow or further probes after quota exhaustion",
    )
    print("First path stopped at", final, "of", budget, "encrypted bytes")


def standby_test(lab, target):
    # Path 1 would normally win on score. Even duplicate mode must keep
    # application traffic off it while a permitted regular path exists.
    lab.start("rule 127.0.0.1/32 duplicate 1,2", standby=1)
    with socket.socket(socket.AF_INET, lab.kind) as client:
        client.settimeout(2)
        client.connect((LOCAL, lab.app))
        first = udp_roundtrip(client, target, b"ordinary path")
        for endpoint in (lab.entry, lab.exit):
            endpoint.wait("primary=2 secondary=0")
            usage = endpoint.traffic(1)
            check(
                usage["tx_probe_bytes"] == usage["tx_bytes"] > 0,
                "standby carried non-probe traffic",
            )
            check(usage["tx_flow_bytes"] == 0, "business traffic leaked to standby")
        lab.b.stop(crash=True)
        for endpoint in (lab.entry, lab.exit):
            endpoint.wait("primary=1 secondary=0")
        check(
            udp_roundtrip(client, target, b"standby") == first, "standby changed flow"
        )
        totals = [
            endpoint.traffic(1)["tx_flow_bytes"] for endpoint in (lab.entry, lab.exit)
        ]
        check(all(totals), "standby was never used")
        lab.relay(1, "b-returned")
        for endpoint in (lab.entry, lab.exit):
            endpoint.wait("primary=2 secondary=0", 2)
        check(
            udp_roundtrip(client, target, b"regular again") == first,
            "failback changed flow",
        )
        for endpoint, total in zip((lab.entry, lab.exit), totals):
            usage = endpoint.traffic(1)
            check(usage["tx_flow_bytes"] == total, "standby used after recovery")
            check(
                usage["tx_bytes"] == total + usage["tx_probe_bytes"],
                "inconsistent counters",
            )
        expect_quiet(target)
    for stats in lab.finish():
        check(
            stats["packets"] == 3 and stats["duplicated"] == 0, "extra copy on standby"
        )


def idle_test(lab, target):
    lab.start("rule 127.0.0.1/32 adaptive 1,2", idle=10000)
    for child in (lab.entry, lab.exit):
        child.wait("probe-mode idle interval_ms=10000")
    tcp = lab.protocol == "tcp"
    # Exceed the TCP transport's normal 3 s no-response timeout. The quiet
    # interval must not evict a healthy link or defer the return to fast probes.
    time.sleep(3.2 if tcp else 1.0)
    if tcp:
        lab.a.process.send_signal(signal.SIGSTOP)
    else:
        lab.a.stop()
        count = lab.a.stats()["relayed"]
        check(0 < count <= 16, f"unexpected probe traffic while idle: {count}")
        print(f"{count} UDP probe records forwarded on path 1 including warmup")
    with (
        socket.socket(socket.AF_INET, lab.kind) as client,
        contextlib.ExitStack() as stack,
    ):
        client.settimeout(2)
        client.connect((LOCAL, lab.app))
        if tcp:
            origin = stack.enter_context(target.accept()[0])
            origin.settimeout(2)

        def exchange(payload):
            if not tcp:
                return udp_roundtrip(client, target, payload)
            client.sendall(payload)
            check(read_exact(origin, len(payload)) == payload, "TCP wake-up")
            origin.sendall(payload)
            check(read_exact(client, len(payload)) == payload, "TCP wake-up reply")

        first = exchange(b"wake")
        for child in (lab.entry, lab.exit):
            child.wait("probe-mode active interval_ms=75", timeout=2)
            child.wait("path-down id=1", timeout=2)
            child.wait("primary=2 secondary=0", timeout=2)
            check(
                "path-down id=2" not in child.log.read_text(), "healthy path timed out"
            )
        check(exchange(b"after cut") == first, "flow changed after waking")
        if tcp:
            lab.a.stop(crash=True)
            expect_quiet(target)
    for stats in lab.finish():
        check(stats["opened"] == 1 and stats["unsent"] == 0, "wake-up lost a flow")


def users_test(lab, target):
    # Linux provides the whole 127/8 block without installing extra aliases.
    lab.start("rule 127.0.0.1/32 duplicate 1,2\nrule 127.0.0.2/32 best 2")
    with contextlib.ExitStack() as stack:
        clients = []
        for i in range(1, 4):
            client = stack.enter_context(socket.socket(socket.AF_INET, lab.kind))
            client.settimeout(2)
            client.bind((f"127.0.0.{i}", 0))
            client.connect((LOCAL, lab.app))
            clients.append(client)
        first, second, denied = clients
        a = udp_roundtrip(first, target, b"first")
        b = udp_roundtrip(second, target, b"second")
        check(a != b, "client flows were merged")
        lab.entry.wait("flow=1 primary=1 secondary=2")
        lab.entry.wait("flow=2 primary=2 secondary=0")
        denied.send(b"no matching rule")
        expect_quiet(target)
        lab.b.stop(crash=True)
        lab.entry.wait("path-down id=2")
        second.send(b"only the unavailable path was authorized")
        expect_quiet(target)
        check(
            udp_roundtrip(first, target, b"still allowed") == a,
            "unrelated client was reset",
        )
    entry, exit_stats = lab.finish()
    check(entry["opened"] == exit_stats["opened"] == 2, "bad source isolation")
    check(entry["rejected"] == 1 and entry["unsent"] == 1, "denied traffic escaped")


def concurrent_test(lab, target):
    lab.start("rule 127.0.0.1/32 duplicate 1,2")
    count = 12
    with contextlib.ExitStack() as stack:
        pairs = []
        for i in range(count):
            client = stack.enter_context(
                socket.create_connection((LOCAL, lab.app), timeout=6)
            )
            origin = stack.enter_context(target.accept()[0])
            origin.settimeout(6)
            pairs.append((client, origin))
        for direction in range(2):
            for i, pair in enumerate(pairs):
                pair[direction].sendall(bytes([i + direction * count]) * 32768)
            if direction == 0:
                lab.a.stop(crash=True)
            for i, pair in reversed(list(enumerate(pairs))):
                check(
                    read_exact(pair[1 - direction], 32768)
                    == bytes([i + direction * count]) * 32768,
                    "data delivered to wrong client",
                )
        for client, origin in pairs:
            client.shutdown(socket.SHUT_WR)
            origin.shutdown(socket.SHUT_WR)
        for client, origin in pairs:
            check(
                not client.recv(1) and not origin.recv(1),
                "extra data after concurrent transfers",
            )
        expect_quiet(target)
    entry, exit_stats = lab.finish()
    check(
        entry["opened"] == exit_stats["opened"] == count,
        "bad number of concurrent streams",
    )


@contextlib.contextmanager
def delayed_path(lab):
    """Keep the first path available, but vary the delay of each direction."""
    client, port, server = lab.links[:3]
    destinations = {(LOCAL, client): (LOCAL, server), (LOCAL, server): (LOCAL, client)}
    slow = threading.Event()
    done = threading.Event()
    errors = []
    with (
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock,
        selectors.DefaultSelector() as readable,
    ):
        sock.bind((LOCAL, port))
        # Coalesced select() timeouts can turn the injected RTT into an
        # outage on macOS. Keep the same deadlines using kqueue or epoll.
        readable.register(sock, selectors.EVENT_READ)

        def forward():
            pending = []
            try:
                while not done.is_set():
                    now = time.monotonic()
                    while pending and pending[0][0] <= now:
                        _, data, peer = heapq.heappop(pending)
                        sock.sendto(data, peer)
                    wait = min(0.02, pending[0][0] - now) if pending else 0.02
                    if readable.select(wait):
                        data, addr = sock.recvfrom(2048)
                        if addr in destinations:
                            # The maximum added round-trip delay stays below the
                            # heartbeat failure threshold so this is not an outage.
                            due = time.monotonic() + (0.085 if slow.is_set() else 0)
                            heapq.heappush(pending, (due, data, destinations[addr]))
            except OSError as exc:
                errors.append(exc)

        worker = threading.Thread(target=forward)
        worker.start()
        try:
            yield slow
        finally:
            done.set()
            worker.join(timeout=1)
            check(
                not worker.is_alive() and not errors, f"delay fixture failed {errors}"
            )


def latency_test(lab, target):
    with delayed_path(lab) as slow, socket.socket(socket.AF_INET, lab.kind) as client:
        lab.start("rule 127.0.0.1/32 adaptive 1,2", external_a=True)
        client.settimeout(2)
        client.connect((LOCAL, lab.app))
        peer = udp_roundtrip(client, target, b"initial")
        lab.entry.wait("primary=1 secondary=2")
        lab.entry.wait("primary=1 secondary=0")
        slow.set()
        for endpoint in (lab.entry, lab.exit):
            endpoint.wait("primary=2 secondary=1")
        check(
            udp_roundtrip(client, target, b"degraded") == peer,
            "changed target while shifting paths",
        )
        lab.entry.wait("primary=2 secondary=0")
        slow.clear()
        for endpoint in (lab.entry, lab.exit):
            endpoint.wait("primary=1 secondary=2", 2)
        check(
            udp_roundtrip(client, target, b"recovered") == peer,
            "changed target on recovery",
        )
        lab.entry.wait("primary=1 secondary=0", 2)
        expect_quiet(target)
        expect_quiet(client)
    lab.finish()
    for endpoint in (lab.entry, lab.exit):
        log = endpoint.log.read_text()
        check(
            "path-down" not in log,
            "test triggered path failure instead of live re-evaluation",
        )
        primaries = [
            int(line.split("primary=")[1].split()[0])
            for line in log.splitlines()
            if line.startswith("route ")
        ]
        check(
            [k for k, _ in itertools.groupby(primaries)] == [1, 2, 1],
            f"flapping {primaries}",
        )


class Permits:
    def __init__(self, lab):
        self.lab = lab
        self.signer = lab.root / "signer.key"
        self.pub = self.command("signer", self.signer)
        self.service = self.command("id", lab.root / "test.key")
        self.file = lab.root / "test.permit"
        self.initial = self.sign(1, "1,2")
        self.file.write_text(self.initial)
        lab.start("rule 127.0.0.1/32 best 1,2", issuer=self.pub)

    def command(self, *args):
        return subprocess.check_output(
            [self.lab.binary, *map(str, args)], text=True
        ).strip()

    def sign(self, revision, ids, seconds=90):
        return self.command(
            "grant",
            self.signer,
            self.service,
            revision,
            int(time.time()) + seconds,
            ids,
        )

    def publish(self, record, expected):
        temp = self.file.with_suffix(".new")
        temp.write_text(record)
        temp.replace(self.file)
        for child in (self.lab.entry, self.lab.exit):
            child.process.send_signal(signal.SIGHUP)
        for child in (self.lab.entry, self.lab.exit):
            child.wait(expected)


def permit_test(lab, target):
    grants = Permits(lab)
    with socket.create_connection((LOCAL, lab.app), timeout=4) as client:
        sock, _ = target.accept()
        with sock:
            sock.settimeout(4)

            def exchange(message):
                client.sendall(message)
                check(
                    read_exact(sock, len(message)) == message,
                    "grant change broke application flow",
                )
                sock.sendall(message)
                check(
                    read_exact(client, len(message)) == message,
                    "grant change broke reverse flow",
                )

            exchange(b"two available")
            config = lab.entry.path.read_text()
            lab.entry.replace_config(
                config.replace(f"{LOCAL}:{lab.links[1]}", f"{LOCAL}:{lab.links[4]}"),
                "reload-rejected cannot replace a permitted path",
            )
            lab.entry.replace_config(config)
            exchange(b"permitted paths still pinned")
            valid = grants.sign(2, "2")
            corrupt = valid[:-1] + ("0" if valid[-1] != "0" else "1")
            grants.publish(corrupt, "reload-rejected invalid permit signature")
            exchange(b"bad signature had no effect")
            other = lab.root / "other.key"
            grants.command("keygen", other)
            wrong = grants.command(
                "grant",
                grants.signer,
                grants.command("id", other),
                2,
                int(time.time()) + 60,
                "none",
            )
            grants.publish(wrong, "reload-rejected permit for another service")
            grants.publish(valid, "permit revision=2 mask=2")
            lab.entry.wait("primary=2 secondary=0")
            lab.exit.wait("primary=2 secondary=0")
            exchange(b"only the second path remains")
            grants.publish(grants.initial, "reload-rejected stale permit revision")
            exchange(b"old grant had no effect")
            grants.publish(grants.sign(3, "none"), "permit revision=3 mask=0")
            check(
                not client.recv(1) and not sock.recv(1), "fully revoked stream survived"
            )
        expect_quiet(target)
    entry, exit_stats = lab.finish()
    check(
        entry["opened"] == exit_stats["opened"] == 1,
        "permission change reopened the origin",
    )
    config = lab.root / "entry.conf"
    state = lab.root / "entry.conf.permit-state"
    last = state.read_text()
    grants.command("check", config)
    for record, reason in (
        (grants.initial, "stale permit revision on disk"),
        (grants.sign(3, "1"), "conflicting permit at same revision"),
    ):
        grants.file.write_text(record)
        attempt = subprocess.run(
            [lab.binary, "run", str(config)],
            capture_output=True,
            text=True,
            check=False,
            timeout=3,
        )
        check(
            attempt.returncode != 0 and reason in attempt.stderr,
            f"restart: {attempt.stderr}",
        )
        check(state.read_text() == last, "bad replacement changed local state")
    grants.file.write_text(last)
    grants.command("check", config)
    state.write_text("broken")
    attempt = subprocess.run(
        [lab.binary, "check", str(config)], capture_output=True, text=True, check=False
    )
    check(attempt.returncode != 0, "ignored a damaged state record")


def expiry_test(lab, target):
    grants = Permits(lab)
    with socket.socket(socket.AF_INET, lab.kind) as client:
        client.settimeout(2)
        client.connect((LOCAL, lab.app))
        udp_roundtrip(client, target, b"before expiry")
        grants.publish(grants.sign(2, "1", seconds=2), "permit revision=2 mask=1")
        for child in (lab.entry, lab.exit):
            child.wait("permit-expired revision=2")
        client.send(b"expired")
        expect_quiet(target)
        old = subprocess.run(
            [lab.binary, "check", str(lab.root / "entry.conf")],
            capture_output=True,
            text=True,
            check=False,
        )
        check(
            old.returncode != 0 and "expired" in old.stderr,
            "accepted expired permit on startup",
        )
        grants.publish(grants.sign(3, "1,2"), "permit revision=3 mask=3")
        for child in (lab.entry, lab.exit):
            child.wait("path-up id=1 ", 2)
            child.wait("path-up id=2 ", 2)
        udp_roundtrip(client, target, b"renewed")
    entry, _ = lab.finish()
    check(
        entry["opened"] == 2 and entry["rejected"] == 1,
        "expired permission was not enforced",
    )


def main(scenario):
    protocol = (
        "tcp"
        if scenario in ("tcp", "blackhole", "concurrent", "permit", "idle_tcp")
        else "udp"
    )
    with tempfile.TemporaryDirectory(prefix="flayer-") as root:
        lab = Lab(root, protocol, sys.argv[1])
        failed = True
        try:
            with socket.socket(socket.AF_INET, lab.kind) as target:
                target.bind((LOCAL, lab.origin))
                target.settimeout(6)
                if protocol == "tcp":
                    target.listen()
                if scenario in ("idle_udp", "idle_tcp"):
                    idle_test(lab, target)
                elif protocol == "tcp":
                    if scenario == "permit":
                        permit_test(lab, target)
                    elif scenario == "concurrent":
                        concurrent_test(lab, target)
                    else:
                        tcp_test(lab, target, scenario == "blackhole")
                elif scenario == "expiry":
                    expiry_test(lab, target)
                elif scenario == "latency":
                    latency_test(lab, target)
                elif scenario == "quota":
                    quota_test(lab, target)
                elif scenario == "standby":
                    standby_test(lab, target)
                elif scenario == "users":
                    users_test(lab, target)
                elif scenario == "udp":
                    udp_test(lab, target)
                elif scenario == "rotation_udp":
                    rotation_test(lab, target)
                elif scenario == "policy":
                    policy_test(lab, target)
                else:
                    raise ValueError(scenario)
            failed = False
        finally:
            lab.cleanup(failed)


if __name__ == "__main__":
    main(sys.argv[2])
