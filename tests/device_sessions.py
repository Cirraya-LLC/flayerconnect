"""Pair, rekey and revoke real device endpoints over loopback transports."""

import argparse
import contextlib
import os
import selectors
import socket
import subprocess
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import NamedTuple

from direct import ep, free_ports
from integration import (
    LOCAL,
    Lab,
    check,
    expect_quiet,
    paced_wait,
    stream,
    udp_roundtrip,
)
from reconfigure import exchange, pair
from restart import restart
from services import backend


def device(lab, name):
    return subprocess.check_output(
        [lab.binary, "device-keygen", lab.root / f"{name}.key"], text=True
    ).strip()


class Session(NamedTuple):
    state: str
    generation: int
    rotations: int
    ready: bool
    period: int
    retries: int
    expirations: int


def snapshot(node):
    node.traffic(1)  # Wait for the complete SIGUSR1 snapshot, including summary.
    report = node.log.read_text().rsplit("snapshot version=", 1)[-1]
    (line,) = (s for s in report.splitlines() if s.startswith("session_keys "))
    fields = dict(part.split("=") for part in line.split()[1:])
    check(fields["mode"] == "device", "device mode changed")
    return Session(
        fields["state"],
        int(fields["generation"]),
        int(fields["rotations"]),
        "transport peer_transport=2 " in report and " live=1 " in report,
        int(fields.get("rekey_seconds", 0)),
        int(fields.get("handshake_retries", 0)),
        int(fields["expirations"]),
    )


def active(lab, generation=(1, 1), transfer=None):
    # The first pong can arrive before the peer advertises its UDP fragment
    # capability. Keep a numbered stream moving while a rotation is pending.
    deadline = time.monotonic() + 12
    seq = 0
    while True:
        states = [snapshot(node) for node in (lab.entry, lab.exit)]
        if all(
            s.state == "active"
            and s.generation >= minimum
            and s.ready
            and (transfer is None or s.rotations > 0)
            for s, minimum in zip(states, generation)
        ):
            return [s.generation for s in states]
        check(time.monotonic() < deadline, f"device sessions not ready: {states}")
        if transfer:
            for _ in range(5):
                transfer(seq.to_bytes(4, "big") + os.urandom(1496))
                seq += 1
                paced_wait(0.025)
        else:
            paced_wait(0.05)


@contextlib.contextmanager
def network(
    binary,
    protocol="udp",
    transport="udp",
    *,
    via="direct",
    short=None,
    bad=None,
    programs=None,
    idle_ms=None,
):
    with tempfile.TemporaryDirectory() as root, contextlib.ExitStack() as stack:
        lab = Lab(root, protocol, binary, path_count=2 if via == "relays" else 1)
        lab.programs.update(programs or {})
        if transport != protocol:
            lab.app, lab.origin, *lab.links = free_ports(5)
        target = backend(stack, lab, lab.origin)
        keys = {role: device(lab, role) for role in ("entry", "exit")}
        configs = {
            "entry": f"role entry\nservice {ep(lab.app)}\nrule {LOCAL}/32 duplicate all\n",
            "exit": f"role exit\nservice {ep(lab.origin)}\n",
        }
        for role, peer in (("entry", "exit"), ("exit", "entry")):
            configs[role] += f"transport {transport}\nprobe-ms 75\n"
            if bad == (role, "psk"):
                configs[role] += "key-file test.key\n"
            else:
                pin = device(lab, "wrong") if bad == (role, "pin") else keys[peer]
                configs[role] += f"device-key {role}.key\npeer-key {pin}\n"
            if idle_ms:
                configs[role] += f"idle-probe-ms {idle_ms}\n"
            if short == role:
                configs[role] += "rekey-seconds 5\n"
            if via == "loss" and transport == "udp":
                configs[role] += "path-mtu 576\n"
        failed = True
        try:
            if via == "relays":
                lab.a, lab.b = lab.relay(0, "a"), lab.relay(1, "b")
            elif via == "loss":
                bridge = StreamGate if transport == "tcp" else Impaired
                lab.bridge = bridge(stack, lab.links)
            for i in range(lab.path_count):
                left, middle, right = lab.links[3 * i : 3 * i + 3]
                if transport == "tcp":
                    left = 0
                source = (
                    left if via == "direct" else (0 if transport == "tcp" else middle)
                )
                dest = right if via == "direct" else middle
                path = f"path {i + 1} leg-{i}"
                configs["entry"] += f"{path} {ep(left)} {ep(dest)}\n"
                configs["exit"] += f"{path} {ep(right)} {ep(source)}\n"
            lab.exit = lab.child("exit", configs["exit"])
            lab.entry = lab.child("entry", configs["entry"])
            if not bad:
                lab.wait_paths()
                check(active(lab) == [1, 1], "unexpected initial generation")
            yield lab, target
            for child in reversed(lab.children):
                if child.process.poll() is None:
                    child.stop()
            for node in (lab.entry, lab.exit):
                node.stats()
            failed = False
        finally:
            lab.cleanup(failed)


def rotate(lab, target):
    with stream(lab, target) as transfer:
        transfer(b"before")
        if lab.path_count == 2:
            lab.a.stop(crash=True)
            for node in (lab.entry, lab.exit):
                node.wait("path-down id=1")
        active(lab, (2, 2), transfer)
        transfer(b"after")
        if lab.path_count == 2:
            lab.b.stop(crash=True)
            for node in (lab.entry, lab.exit):
                node.wait("path-down id=2")
            for i in (0, 1):
                lab.relay(i, f"restored-{i}")
                for node in (lab.entry, lab.exit):
                    node.wait(f"path-up id={i + 1} ", 2)
            transfer(b"both relays replaced")
    for node in (lab.entry, lab.exit):
        session = snapshot(node)
        check(session.period == 5, "ignored shorter rekey interval")
        check(session.generation == session.rotations + 1, "unexpected session reset")
        check(node.stats()["invalid"] == 0, "invalid frame during rotation")
        check(node.stats()["opened"] == 1, "rekey reopened application flow")


def fresh(lab, target, payload):
    # A restart or a revoked pin invalidates old-key probes in flight. Once
    # the new pair is active its records must open without further errors.
    before = {node: node.stats()["invalid"] for node in (lab.entry, lab.exit)}
    with stream(lab, target) as transfer:
        transfer(payload)
    for node, invalid in before.items():
        snapshot(node)
        check(node.stats()["invalid"] == invalid, "invalid record after re-pairing")


def continuity(binary, protocol):
    with network(binary, protocol, protocol, via="relays", short="entry") as (
        lab,
        target,
    ):
        rotate(lab, target)
        for role in ("entry", "exit"):
            entry, out = active(lab)
            restart(lab, role)
            active(lab, (1, out + 1) if role == "entry" else (entry + 1, 1))
            fresh(lab, target, role.encode())
    # Repeat on the other transport with only the exit requesting fast rekeying.
    outer = "udp" if protocol == "tcp" else "tcp"
    with network(binary, protocol, outer, short="exit") as (lab, target):
        rotate(lab, target)


def idle(binary):
    # Neither a client request nor the next scheduled idle probe should be
    # needed to initiate, confirm or complete a full traffic-key rotation.
    for protocol in ("tcp", "udp"):
        with network(binary, protocol, protocol, short="exit", idle_ms=30000) as (
            lab,
            target,
        ):
            for node in (lab.entry, lab.exit):
                node.wait("probe-mode idle interval_ms=30000")
                check(snapshot(node).generation == 1, "missed initial idle period")
            for node in (lab.entry, lab.exit):
                node.wait("device-session generation=2", timeout=8)
                node.wait("probe-mode idle interval_ms=30000", 2)
                current = snapshot(node)
                check(current.rotations == 1 and current.ready, "no idle rotation")
                check(node.stats()["opened"] == 0, "unexpected application traffic")
            fresh(lab, target, b"first traffic after an idle rotation")


def mismatch(binary, role, fault, *, previous=None):
    programs = {role: previous} if previous else {}
    with network(binary, bad=(role, fault), programs=programs) as (lab, target):
        with socket.socket(type=socket.SOCK_DGRAM) as client:
            for _ in range(3):
                client.sendto(b"unauthorized", (LOCAL, lab.app))
                expect_quiet(target)
        received = 0
        for node in (lab.entry, lab.exit):
            received += node.traffic(1)["rx_bytes"]
            check("path-up " not in node.log.read_text(), "untrusted path became live")
            if fault != "psk" or node.name != role:
                state = snapshot(node)
                check(
                    state.state == "pending" and state.generation == 0,
                    "untrusted session",
                )
        check(received > 0, "negative test never reached a peer")


def reject_updates(lab, node):
    original = node.path.read_text()
    local = f"device-key {node.name}.key"
    pin = original.split("peer-key ")[1].splitlines()[0]
    for update in (
        original.replace(local, "device-key other.key"),
        original.replace(f"{local}\npeer-key {pin}", "key-file test.key"),
    ):
        node.replace_config(update, "reload-rejected")
    # An unchanged path must not hide a change of local device identity.
    key = lab.root / f"{node.name}.key"
    other = lab.root / "other.key"
    saved = key.rename(lab.root / "saved")
    other.rename(key)
    try:
        node.replace_config(original, "reload-rejected")
    finally:
        key.rename(other)
        saved.rename(key)
    return original, original.replace(pin, "revoked")


def closed(sock):
    with contextlib.suppress(ConnectionResetError):
        check(not sock.recv(1), "old TCP stream survived loss of authorization")


class Application:
    """Keep both ends available to test revocation and expiry in each direction."""

    def __init__(self, stack, lab, target):
        self.lab, self.target = lab, target
        self.tcp = lab.protocol == "tcp"
        if self.tcp:
            self.client, self.origin = pair(stack, target, lab.app)
            self.transfer(b"allowed")
        else:
            self.client = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
            self.client.settimeout(3)
            self.client.connect((LOCAL, lab.app))
            self.origin = udp_roundtrip(self.client, target, b"allowed")

    def transfer(self, payload):
        if self.tcp:
            exchange((self.client, self.origin), payload)
        else:
            peer = udp_roundtrip(self.client, self.target, payload)
            check(peer == self.origin, "remapped UDP")

    def blocked(self, revoker=None):
        if self.tcp:
            if revoker is not self.lab.exit:
                closed(self.client)
            if revoker is not self.lab.entry:
                closed(self.origin)
            with (
                contextlib.suppress(
                    ConnectionRefusedError, ConnectionResetError, BrokenPipeError
                ),
                socket.create_connection((LOCAL, self.lab.app), timeout=3) as denied,
            ):
                denied.sendall(b"forbidden")
        else:
            self.client.send(b"forbidden")
            self.target.sendto(b"forbidden", self.origin)
            expect_quiet(self.client)
        expect_quiet(self.target)

    def restored(self, revoker=None):
        if not self.tcp:
            expect_quiet(self.client)
        elif revoker:
            closed(self.origin if revoker is self.lab.entry else self.client)
        expect_quiet(self.target)
        fresh(self.lab, self.target, b"restored")


def revoke(binary, protocol):
    with network(binary, protocol, protocol) as (lab, target):
        device(lab, "other")
        for node in (lab.entry, lab.exit):
            with contextlib.ExitStack() as stack:
                app = Application(stack, lab, target)
                original, revoked = reject_updates(lab, node)
                app.transfer(b"retained")
                before = active(lab)
                node.replace_config(revoked)
                check(snapshot(node).state == "revoked", "revocation not applied")
                app.blocked(node)
                node.replace_config(original)
                active(lab, [gen + 1 for gen in before])
                app.restored(node)


def trust(binary):
    for role in ("entry", "exit"):
        for fault in ("pin", "psk"):
            mismatch(binary, role, fault)
    for protocol in ("tcp", "udp"):
        revoke(binary, protocol)


class StreamGate:
    """Pass complete TLS-control or data records on a reconnectable TCP path."""

    def __init__(self, stack, links):
        _, middle, right = links
        self.server = stack.enter_context(socket.socket())
        self.server.settimeout(0.1)
        self.server.bind((LOCAL, middle))
        self.server.listen()
        self.target = (LOCAL, right)
        self.blackout = threading.Event()
        self.blocked = self.connections = 0
        self.stop = threading.Event()
        worker = stack.enter_context(ThreadPoolExecutor(1)).submit(self.run)
        stack.callback(worker.result, 3)
        stack.callback(self.stop.set)

    def run(self):
        while not self.stop.is_set():
            try:
                client, _ = self.server.accept()
            except TimeoutError:
                continue
            with (
                client,
                contextlib.suppress(ConnectionError),
                socket.create_connection(self.target, timeout=1) as backend,
            ):
                self.connections += 1
                self.forward(client, backend)

    def forward(self, client, backend):
        with selectors.DefaultSelector() as ready:
            for sock, dest in ((client, backend), (backend, client)):
                sock.settimeout(1)
                ready.register(sock, selectors.EVENT_READ, (dest, bytearray()))
            while not self.stop.is_set():
                for key, _ in ready.select(0.1):
                    data = key.fileobj.recv(65536)
                    if not data:
                        return
                    dest, pending = key.data
                    pending.extend(data)
                    while len(pending) >= 2:
                        size = 2 + int.from_bytes(pending[:2], "big")
                        if len(pending) < size:
                            break
                        if self.blackout.is_set() and pending[2:10] == b"FLY3KEX1":
                            self.blocked += 1
                        else:
                            dest.sendall(pending[:size])
                        del pending[:size]


class Impaired:
    """Disturb only handshake records, leaving application traffic intact."""

    def __init__(self, stack, links):
        left, middle, right = ((LOCAL, port) for port in links)
        self.peers = {left: right, right: left}
        self.sock = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
        self.sock.bind(middle)
        self.ready = stack.enter_context(selectors.DefaultSelector())
        self.ready.register(self.sock, selectors.EVENT_READ)
        self.dropped = self.reordered = False
        self.drop_finish = threading.Event()
        self.blackout = threading.Event()
        self.blocked = 0
        self.stop = threading.Event()
        worker = stack.enter_context(ThreadPoolExecutor(1)).submit(self.run)
        stack.callback(worker.result, 2)
        stack.callback(self.stop.set)

    def run(self):
        held = None
        while not self.stop.is_set():
            if not self.ready.select(0.02):
                continue
            packet, source = self.sock.recvfrom(65535)
            dest = self.peers[source]
            # Match the v0.2 wire test's IPv6 + UDP + via reserve.
            check(len(packet) + 74 <= 576, "device record exceeds configured MTU")
            if packet.startswith(b"FLY3KEX1"):
                if self.blackout.is_set():
                    self.blocked += 1
                    continue
                kind = packet[8]
                if kind == 1 and not self.dropped:
                    self.dropped = True
                    continue
                if kind == 2 and not self.reordered:
                    if held is None:
                        held = packet
                        continue
                    check(held != packet, "expected a fragmented server flight")
                    self.sock.sendto(packet, dest)
                    self.sock.sendto(held, dest)
                    self.reordered = True
                if kind == 3 and self.drop_finish.is_set():
                    self.drop_finish.clear()
                    continue
            self.sock.sendto(packet, dest)


def loss(binary):
    with network(binary, via="loss", short="entry") as (lab, target):
        check(lab.bridge.dropped and lab.bridge.reordered, "missed initial handshake")
        lab.bridge.drop_finish.set()
        rotate(lab, target)
        check(not lab.bridge.drop_finish.is_set(), "missed rekey handshake")
        check(snapshot(lab.entry).retries >= 2, "missing hello or finish retry")


def expire(binary, protocol, transport):
    """Exercise the real 5 s rekey period and 30 s grace interval."""
    with (
        network(binary, protocol, transport, via="loss", short="exit") as (lab, target),
        contextlib.ExitStack() as stack,
    ):
        app = Application(stack, lab, target)
        lab.bridge.blackout.set()
        started = time.monotonic()
        # Handshake retries must not interrupt the stream or extend its lease.
        for seq in range(1, 14):
            paced_wait(2)
            app.transfer(seq.to_bytes(4, "big"))
        check(lab.bridge.blocked > 1, "no rekey attempts during blackout")
        for node in (lab.entry, lab.exit):
            node.wait("device-session-expired", timeout=15)
            state = snapshot(node)
            check(
                state.state == "pending" and not state.ready,
                "expired path remained live",
            )
            check(state.generation == state.expirations == 1, "unexpected key lifetime")
        elapsed = time.monotonic() - started
        check(33 <= elapsed <= 42, f"unexpected expiry after {elapsed:.2f}s")
        app.blocked()
        snapshot(lab.entry)
        check(lab.entry.stats()["opened"] == 1, "accepted a flow after key expiry")
        lab.bridge.blackout.clear()
        active(lab, (2, 2))
        app.restored()
        if transport == "tcp":
            check(lab.bridge.connections >= 2, "stale transport survived key expiry")
        print(
            f"{protocol} over {transport} expired after {elapsed:.2f}s, blocked {lab.bridge.blocked} handshake records, re-paired"
        )


def expiry(binary):
    cases = (("tcp", "tcp"), ("udp", "udp"), ("tcp", "udp"))
    with ThreadPoolExecutor(len(cases)) as pool:
        jobs = [pool.submit(expire, binary, *case) for case in cases]
        for job in jobs:
            job.result()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary")
    scenarios = ("tcp", "udp", "trust", "loss", "idle")
    parser.add_argument("scenario", choices=(*scenarios, "expiry"), nargs="?")
    args = parser.parse_args()
    for scene in (args.scenario,) if args.scenario else scenarios:
        if scene in ("tcp", "udp"):
            continuity(args.binary, scene)
        else:
            {"trust": trust, "loss": loss, "idle": idle, "expiry": expiry}[scene](
                args.binary
            )
