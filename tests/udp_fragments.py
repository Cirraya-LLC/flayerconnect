"""Loopback UDP fragmentation, binding lifetime and recovery tests."""

import contextlib
import os
import select
import socket
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor

from integration import LOCAL, Lab, check, expect_quiet, ports, udp_roundtrip
from path_cost import Delay
from quotas import quota
from services import backend


@contextlib.contextmanager
def network(binary, paths=1):
    with tempfile.TemporaryDirectory() as root, contextlib.ExitStack() as stack:
        lab = Lab(root, "udp", binary, extra=1, path_count=paths)
        target = backend(stack, lab, lab.origin)
        client = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
        client.settimeout(3)
        client.connect((LOCAL, lab.app))
        failed = True
        try:
            yield lab, stack, client, target
            lab.finish()
            failed = False
        finally:
            lab.cleanup(failed)


def boundaries(binary, transport):
    with network(binary) as (lab, _, client, target):
        tcp = transport == "tcp"
        left, _, right = lab.links
        if tcp:
            left, right = 0, ports(socket.SOCK_STREAM, 1)[0]
        base = f"transport {transport}\nkey-file test.key\nprobe-ms 60\n"
        # Only the entry has an artificially small MTU. Responses can use
        # a different fragment count for the same application datagram.
        mtu = "" if tcp else "path-mtu 576\n"
        lab.exit = lab.child(
            "exit",
            base
            + f"role exit\nservice 7 {LOCAL}:{lab.origin}\n"
            + f"path 1 direct {LOCAL}:{right} {LOCAL}:{left}",
        )
        lab.entry = lab.child(
            "entry",
            base
            + mtu
            + f"role entry\nservice 7 {LOCAL}:{lab.app}\nrule 7 {LOCAL}/32 best all\n"
            + f"path 1 direct {LOCAL}:{left} {LOCAL}:{right}",
        )
        lab.wait_paths()
        lengths = (
            1200,
            0,
            408,
            409,
            808,
            809,
            1100,
            1101,
            1212,
            1213,
            1280,
            1472,
            1499,
            1500,
        )
        peer = None
        for n in lengths:
            addr = udp_roundtrip(client, target, os.urandom(n))
            check(peer is None or peer == addr, "unexpected UDP remap")
            peer = addr
        client.send(bytes(1501))
        target.sendto(bytes(1501), peer)
        expect_quiet(target)
        expect_quiet(client)
        for node, room in ((lab.entry, 1100 if tcp else 408), (lab.exit, 1100)):
            stats = node.traffic(1)
            fragments = sum((n + room - 5) // (room - 4) for n in lengths if n > room)
            check(stats["tx_payload_bytes"] == sum(lengths), "application byte count")
            check(stats["tx_fragments"] == fragments, "wrong fragment count")
            check(node.stats()["rejected"] == 1, "oversized application message")
            check(node.stats()["delivered"] == len(lengths), "delivery count")


def ready(sock):
    return bool(select.select([sock], [], [], 0)[0])


class Relay:
    """Hold only entry fragments, forwarding unmodified authenticated records."""

    def __init__(self, lab, stack, room):
        self.room = room
        self.incoming = select.poll()
        self.index = {}
        self.paths = []
        self.pending = []
        self.entry_pongs = 0
        for i in range(lab.path_count):
            left, middle, right = lab.links[3 * i : 3 * i + 3]
            proxy = backend(stack, lab, middle)
            self.incoming.register(proxy, select.POLLIN)
            self.index[proxy.fileno()] = i
            self.paths.append((proxy, left, right))
            self.pending.append([])

    def pump(self, done, block=False):
        deadline = time.monotonic() + 3
        while not done():
            check(time.monotonic() < deadline, "relay timed out")
            for fd, _ in self.incoming.poll(2):
                i = self.index[fd]
                proxy, left, right = self.paths[i]
                packet, source = proxy.recvfrom(2048)
                check(len(packet) <= 94 + self.room, "configured MTU exceeded")
                if source == (LOCAL, left):
                    if packet[24] == 14:
                        self.pending[i].append(packet)
                        continue
                    dest = right
                else:
                    check(source == (LOCAL, right), "unknown relay peer")
                    if block and packet[24] == 1:
                        continue
                    if packet[24] == 2:
                        self.entry_pongs += 1
                    dest = left
                proxy.sendto(packet, (LOCAL, dest))

    def run_for(self, seconds, block=False):
        until = time.monotonic() + seconds
        self.pump(lambda: time.monotonic() >= until, block)

    def inject(self, parts, path=0):
        proxy, _, right = self.paths[path]
        for packet in parts:
            proxy.sendto(packet, (LOCAL, right))


def interrupted(binary):
    with network(binary) as (lab, stack, client, target):
        left, middle, right = lab.links
        relay = Relay(lab, stack, 408)
        pending = relay.pending[0]
        pump, run_for, inject = relay.pump, relay.run_for, relay.inject
        spare = backend(stack, lab, lab.extra[0])
        commands = stack.enter_context(ThreadPoolExecutor(max_workers=1))

        def control(command, *args):
            # A slow CLI launch or reload can outlast the 60 ms probe
            # cadence. Keep the relay on this thread while the command runs.
            job = commands.submit(command, *args)
            pump(job.done)
            job.result()

        # The relay can read record kinds in authentication-only mode. It
        # forwards the original records without modifying them.
        common = "cipher none\nkey-file test.key\nprobe-ms 60\npath-mtu 576\n"
        entry_config = (
            common
            + f"role entry\nservice 7 {LOCAL}:{lab.app}\nrule 7 {LOCAL}/32 best all\n"
            + f"path 1 path {LOCAL}:{left} {LOCAL}:{middle}"
        )
        lab.entry = lab.child("entry", entry_config)
        first = os.urandom(1200)
        client.send(first)
        lab.exit = lab.child(
            "exit",
            common
            + f"role exit\nservice 7 {LOCAL}:{lab.origin}\n"
            + f"path 1 path {LOCAL}:{right} {LOCAL}:{middle}",
        )

        def collect(body):
            client.send(body)
            pump(lambda: len(pending) >= 4)
            packets = pending[:]
            pending.clear()
            return packets

        def marker(sock):
            # A later complete datagram confirms that the receiver has
            # processed preceding records without waiting for the missing tail.
            client.send(b"marker")
            pump(lambda: ready(sock))
            check(
                sock.recv(2048) == b"marker", "delivered an incomplete or stale message"
            )

        pump(lambda: "path-up id=1 " in lab.entry.log.read_text(), block=True)
        run_for(0.1, block=True)
        check(
            not pending and not ready(target), "sent fragments before capability ping"
        )
        pump(lambda: len(pending) >= 3)
        check(len(pending) == 3, "wrong first fragment count")
        first_parts = pending.copy()
        inject([pending[2], pending[0], pending[2], pending[1]])
        inject(pending)
        pending.clear()
        pump(lambda: ready(target))
        check(target.recv(2048) == first, "failed initial reassembly")
        marker(target)
        late = collect(os.urandom(1500))
        inject(late[:1])
        marker(target)
        run_for(1.08)
        inject(late)
        marker(target)

        # Retire the mapping while a datagram is split across two updates.
        retired = collect(os.urandom(1500))
        inject(retired[1:])
        marker(target)
        old = lab.exit.path.read_text()
        control(
            lab.exit.replace_config,
            old.replace(f":{lab.origin}\n", f":{lab.extra[0]}\n"),
        )
        inject(retired)
        marker(spare)
        check(not ready(target), "sent old datagram on a retired mapping")
        body = os.urandom(1499)
        packets = collect(body)
        inject(reversed(packets))
        pump(lambda: ready(spare))
        check(spare.recv(2048) == body, "new mapping unusable")
        marker(spare)
        check(not ready(spare), "extra delivery")

        def publish(state):
            expiry = int(time.time()) + 60
            temp = lab.root / "health.new"
            temp.write_text(f"primary {state} {expiry}\nbackup up {expiry}\n")
            temp.chmod(0o600)
            temp.replace(lab.root / "health")

        publish("up")
        pool = (
            lab.exit.path.read_text()
            + f"udp-pool 7 health primary backup={LOCAL}:{lab.origin}\n"
        )
        control(lab.exit.replace_config, pool)
        withdrawn = collect(os.urandom(1500))
        inject(withdrawn[:1])
        marker(spare)
        publish("down")
        control(lab.exit.replace_config, pool)
        inject(withdrawn)
        marker(target)
        check(not ready(spare), "old datagram survived a backend withdrawal")

        # Exhaust every authorized path mid-datagram. Replenishing the quota
        # must not make its old pieces deliverable again.
        meter = lab.root / "limit.quota"
        control(quota, "create", meter, "1MB")
        control(lab.exit.replace_config, pool + "quota 1 limit.quota\n")
        suspended = collect(os.urandom(1500))
        inject(suspended[:1])
        marker(target)
        up = lab.exit.log.read_text().count("path-up id=1 ")
        control(quota, "update", meter, "--used", "1MB")
        pump(lambda: "quota-paused id=1" in lab.exit.log.read_text())
        control(quota, "update", meter, "--used", "0")
        pump(lambda: lab.exit.log.read_text().count("path-up id=1 ") > up)
        inject(suspended)
        # Replay the old pieces immediately. Only the new marker needs the
        # entry's independent return probe to have succeeded as well.
        before = relay.entry_pongs

        def entry_ready():
            if relay.entry_pongs == before:
                return False
            events = lab.entry.log.read_text()
            return events.rfind("path-up id=1 ") > events.rfind("path-down id=1")

        pump(entry_ready)
        marker(target)

        # Exhaust the reassembly table without blocking unrelated small traffic.
        # An overflowed serial must stay rejected after a slot becomes free.
        held = []
        for _ in range(257):
            parts = collect(body)
            inject(parts[:1])
            held.append(parts)
        marker(target)
        inject(held[0][1:])
        pump(lambda: ready(target))
        check(target.recv(2048) == body, "could not complete a pending datagram")
        inject(held[-1])
        marker(target)
        inject(collect(body))
        pump(lambda: ready(target))
        check(target.recv(2048) == body, "released slot was not usable")

        # A fresh entry reuses low serials. Neither old complete records
        # nor a partial record still in the table may reach this mapping.
        lab.entry.stop(crash=True)
        lab.entry = lab.child("new-entry", entry_config)
        pump(
            lambda: (
                "peer-restarted" in lab.exit.log.read_text()
                and "path-up id=1 " in lab.entry.log.read_text()
            )
        )
        fresh = os.urandom(1500)
        pieces = collect(fresh)
        inject(first_parts)
        inject(held[1])
        inject(pieces)
        pump(lambda: ready(target))
        check(target.recv(2048) == fresh, "mixed datagrams across a peer restart")
        marker(target)


def mixed_handoff(binary, duplicate):
    with network(binary, 2) as (lab, stack, client, target):
        relay = Relay(lab, stack, 1100)
        common = "cipher none\nkey-file test.key\nprobe-ms 60\nidle-probe-ms 10000\n"
        entry = f"role entry\nservice {LOCAL}:{lab.app}\nrule {LOCAL}/32 economy all\n"
        exit_cfg = f"role exit\nservice {LOCAL}:{lab.origin}\n"
        for i in range(2):
            left, middle, right = lab.links[3 * i : 3 * i + 3]
            suffix = f" {LOCAL}:{middle} {i * 100}\n"
            entry += f"path {i + 1} dc-{i} {LOCAL}:{left}" + suffix
            exit_cfg += f"path {i + 1} dc-{i} {LOCAL}:{right}" + suffix
        lab.exit = lab.child("exit", common + exit_cfg)
        lab.entry = lab.child("entry", common + entry)
        nodes = lab.entry, lab.exit
        relay.pump(
            lambda: all(n.log.read_text().count("path-up id=") >= 2 for n in nodes)
        )
        idle = [node.log.read_text().count("probe-mode idle") for node in nodes]
        client.send(b"start")
        relay.pump(lambda: ready(target))
        message, peer = target.recvfrom(2048)
        check(message == b"start", "missing warmup datagram")
        relay.pump(
            lambda: all(
                node.log.read_text().count("probe-mode idle") > count
                for node, count in zip(nodes, idle)
            )
        )

        body = os.urandom(1500)
        client.send(body)
        original, repair = relay.pending[0], relay.pending[1]
        relay.pump(lambda: len(repair) == 2)
        check(len(original) == 2, "missing original fragments")
        if duplicate:
            # B0 is then only a copy of A0. It must not nominate a path.
            relay.inject(original[:1])
            relay.run_for(0.03)
        relay.inject(repair[:1], 1)
        # Cross a heartbeat with B0 outstanding before A1 completes the
        # datagram. Late B1 cannot change the decision or deliver it twice.
        relay.run_for(0.09)
        check(not ready(target), "partial repair delivered")
        relay.inject(original[1:])
        relay.pump(lambda: ready(target))
        check(target.recvfrom(2048) == (body, peer), "mixed repair failed")
        relay.inject(repair[1:], 1)
        target.sendto(b"reply", peer)
        relay.pump(lambda: ready(client))
        check(client.recv(2048) == b"reply", "missing return traffic")
        relay.run_for(0.05)
        check(not ready(target), "late repair delivered twice")
        reply = lab.exit.traffic(2)
        check(reply["tx_payload_bytes"] == (0 if duplicate else 5), "wrong return path")
        check(not reply["piggybacks"], "credited B with A's completing fragment")
        check(
            lab.exit.stats()["peer_handoffs"] == int(not duplicate),
            "wrong handoff count",
        )


def startup_quota(binary):
    with network(binary) as (lab, _, client, target):
        # Enough for the initial probes and one 848-byte record. The second
        # piece pauses this group synchronously while draining the startup queue.
        left, _, right = lab.links
        meter = lab.root / "startup.quota"
        quota("create", meter, "1650B", "--direction", "tx")
        common = "key-file test.key\nprobe-ms 120\n"
        lab.entry = lab.child(
            "entry",
            common
            + f"role entry\nservice 7 {LOCAL}:{lab.app}\nrule 7 {LOCAL}/32 best all\n"
            + f"path 1 direct {LOCAL}:{left} {LOCAL}:{right}\nquota 1 startup.quota",
        )
        for _ in range(8):
            client.send(bytes(1500))
        lab.exit = lab.child(
            "exit",
            common
            + f"role exit\nservice 7 {LOCAL}:{lab.origin}\n"
            + f"path 1 direct {LOCAL}:{right} {LOCAL}:{left}",
        )
        lab.entry.wait("quota-paused id=1")
        check(lab.entry.traffic(1)["tx_fragments"] == 1, "missed mid-send pause")
        quota("update", meter, "--limit", "1MB")
        lab.entry.wait("path-up id=1 ", 2)
        lab.wait_paths()
        udp_roundtrip(client, target, os.urandom(1500))
        expect_quiet(target)
        check(lab.entry.traffic(1)["tx_fragments"] == 3, "sent stale startup data")


def recovery(binary):
    with network(binary, 2) as (lab, stack, client, target):
        fast = Delay(stack, lab.links[:3], 0)
        lab.start(f"rule {LOCAL}/32 economy all", external_a=True)
        # Lose the first piece of the first request. No earlier traffic
        # can have put the preferred path into its feedback cooldown.
        fast.skip = True
        body = os.urandom(1500)
        client.send(body)
        check(target.recv(2048) == body, "incomplete handoff repair")
        check(not fast.skip, "fixture did not withhold a piece")
        expect_quiet(target)
        check(lab.entry.traffic(2)["repairs"] == 2, "repair did not use both fragments")
        check(lab.entry.stats()["retries"] == 1, "repaired a datagram more than once")


if __name__ == "__main__":
    for outer in ("udp", "tcp"):
        boundaries(sys.argv[1], outer)
    interrupted(sys.argv[1])
    for duplicate in (False, True):
        mixed_handoff(sys.argv[1], duplicate)
    startup_quota(sys.argv[1])
    recovery(sys.argv[1])
