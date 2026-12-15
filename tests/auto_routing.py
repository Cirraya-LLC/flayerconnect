"""Plain clients sharing one entry port, with two encrypted loopback paths."""

import contextlib
import socket
import subprocess
import sys
import tempfile
import time

from integration import LOCAL, Lab, check, expect_quiet, read_exact, udp_roundtrip
from reconfigure import exchange, pair
from services import backend


class Flow:
    """Keep both application sockets open while the tunnel changes paths."""

    def __init__(self, stack, target, port, tcp):
        self.tcp = tcp
        self.sequence = 0
        if tcp:
            self.client, self.origin = pair(stack, target, port)
            self.ping()
        else:
            self.client = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
            self.client.settimeout(4)
            self.client.connect((LOCAL, port))
            self.origin = target
            self.peer = udp_roundtrip(self.client, target, b"open")

    def ping(self):
        self.sequence += 1
        record = self.sequence.to_bytes(4, "big") + b"move" * 11
        if self.tcp:
            exchange((self.client, self.origin), record)
        else:
            peer = udp_roundtrip(self.client, self.origin, record)
            check(peer == self.peer, "UDP mapping changed")
        return len(record)

    def transfer(self, game=None, *, upload=False):
        # Alternate small bidirectional exchanges with a one-way stream.
        # Each read paces the next write, including for UDP. A lost,
        # duplicated or misdirected record fails the comparison.
        size = 16384 if self.tcp else 1024
        total = 192 * 1024
        interactive = 0
        sender, receiver = self.origin, self.client
        if upload:
            sender, receiver = receiver, sender
        for offset in range(0, total, size):
            self.sequence += 1
            record = self.sequence.to_bytes(4, "big") * (size // 4)
            if self.tcp or upload:
                sender.sendall(record)
            else:
                sender.sendto(record, self.peer)
            move = game and offset % 16384 == 0
            if move and not upload:
                interactive += game.ping()
            data = read_exact(receiver, size) if self.tcp else receiver.recv(2048)
            check(data == record, f"wrong payload at record {self.sequence}")
            if move and upload:
                # Both UDP flows share one backend socket.
                interactive += game.ping()
        return total, interactive


class Snapshot:
    """One complete SIGUSR1 report, so policy and byte counts are simultaneous."""

    def __init__(self, child):
        offset = child.log.stat().st_size
        child.traffic(1)
        self.sessions, self.health, payload = {}, {}, {}
        with child.log.open("rb") as stream:
            stream.seek(offset)
            for line in stream.read().decode().splitlines():
                if line.startswith("summary "):
                    break
                if not line.startswith(("session ", "traffic ", "health ")):
                    continue
                kind, *parts = line.split()
                fields = dict(item.split("=", 1) for item in parts)
                if kind == "session":
                    self.sessions[int(fields["flow"])] = fields
                elif kind == "health":
                    self.health[int(fields["id"])] = fields
                else:
                    payload[int(fields["id"])] = int(fields["tx_payload_bytes"])
        self.payload = (payload[1], payload[2])


def delta(before, after):
    return tuple(y - x for x, y in zip(before, after))


def prefer_first(lab, penalty_ms, options=""):
    # Keep both legs live and give the first a modest latency advantage.
    for child in (lab.entry, lab.exit):
        lines = child.path.read_text().splitlines()
        for i, line in enumerate(lines):
            if line.startswith("path 2 "):
                lines[i] = f"{line.rsplit(' ', 1)[0]} {penalty_ms}"
        child.replace_config("\n".join(lines) + "\n" + options)


def mixed(lab, game, video):
    # Both sockets use the same source address, port mapping and rule.
    # Flow 1 is the game, 2 the download, in order of the opening exchanges.
    initial = Snapshot(lab.exit)
    check(
        len(initial.sessions) == 2 and initial.payload[1] == 0,
        "unexpected startup paths",
    )
    capacities = [int(initial.health[i]["capacity_kbps"]) for i in (1, 2)]
    check(capacities == [2000, 80000], f"capacity reload failed: {capacities}")
    for flow in initial.sessions.values():
        check(flow["mode"] == "auto" and flow["main_path"] == "1", flow)
    video.transfer(game)
    trained = Snapshot(lab.exit)
    sessions = trained.sessions
    check(sessions[1]["class"] == "interactive", sessions[1])
    check(sessions[1]["main_path"] == "1", sessions[1])
    check(sessions[2]["class"] == "bulk", sessions[2])
    check(sessions[2]["main_path"] == "2", sessions[2])
    check(int(sessions[2]["class_changes"]) > 0, sessions[2])
    check(sessions[2]["class_reason"] == "sustained", sessions[2])
    start = Snapshot(lab.entry).sessions
    check(start[2]["class"] == "interactive", "download changed upload policy")
    size, moves = video.transfer(game)
    after = Snapshot(lab.exit)
    sessions = after.sessions
    sent = delta(trained.payload, after.payload)
    check(sent == (moves, size), f"mixed flows used wrong paths: {sent}")
    check(sessions[1]["main_path"] == "1", sessions[1])
    check(sessions[2]["main_path"] == "2", sessions[2])
    print(lab.protocol, "concurrent game / download payloads", sent)

    # Switch the other direction independently, on these same two sockets.
    video.transfer(game, upload=True)
    upstream = Snapshot(lab.entry)
    check(upstream.sessions[2]["class"] == "bulk", upstream.sessions[2])
    video.transfer(game, upload=True)
    sent = delta(upstream.payload, Snapshot(lab.entry).payload)
    check(sent == (moves, size), f"wrong upload paths: {sent}")
    print(lab.protocol, "concurrent game / upload payloads", sent)

    # The same flow should return to an interactive path after it goes quiet.
    time.sleep(1.2)
    before = Snapshot(lab.exit).payload
    small = video.ping()
    idle = Snapshot(lab.exit)
    check(idle.sessions[2]["class"] == "interactive", idle.sessions[2])
    check(delta(before, idle.payload) == (small, 0), "stuck on bulk after idle")


def forced(lab, clients):
    for service, (mode, client) in enumerate(clients.items(), 2):
        before = Snapshot(lab.exit).payload
        size, _ = client.transfer()
        after = Snapshot(lab.exit)
        row = next(s for s in after.sessions.values() if int(s["service"]) == service)
        a, b = delta(before, after.payload)
        print(lab.protocol, mode, "payloads", a, b)
        if mode == "bandwidth":
            check(b > a and a + b == size, "capacity ranking ignored")
        elif mode == "stable":
            check((a, b) == (size, size), "replicas missing")
        elif mode == "cost":
            check(
                [int(after.health[i]["cost"]) for i in (1, 2)] == [100, 1], after.health
            )
            check((a, b) == (0, size), "cost ranking ignored")
        else:
            check((a, b) == (size, 0), f"{mode} used the other path")
        if mode == "restricted":
            check(row["mode"] == "auto" and row["allowed_mask"] == "1", row)
            check(row["class"] == "bulk", row)
        else:
            check(row["mode"] == mode, row)
        client.ping()


def handover(lab, game, video):
    def exchange_on(path):
        before = Snapshot(lab.exit).payload
        amount = game.ping() + video.ping()
        sent = delta(before, Snapshot(lab.exit).payload)
        # An earlier UDP packet may still have a receipt or a bounded repair
        # in flight. Only the eligible path may carry any of those bytes.
        check(
            sent[path - 1] >= amount and sent[2 - path] == 0,
            f"expected only path {path}, received {sent}",
        )
        expect_quiet(video.client)

    # Even a high-capacity link must not carry data when marked standby.
    for child in (lab.entry, lab.exit):
        child.replace_config(child.path.read_text() + "standby 2\n")
    before = Snapshot(lab.exit).payload
    total, moves = video.transfer(game)
    after = Snapshot(lab.exit).payload
    check(delta(before, after) == (total + moves, 0), "standby leaked data")
    expect_quiet(game.client)
    allowance = lab.root / "primary.quota"
    create = [lab.binary, "quota", "create", allowance, "1MB"]
    subprocess.run([*create, "--day", "0", "--used", "1MB"], check=True, timeout=5)
    config = lab.exit.path.read_text()
    lab.exit.replace_config(config + "quota 1 primary.quota\n")
    lab.exit.wait("quota-paused id=1")
    lab.entry.wait("peer-quota paths=1")
    exchange_on(2)
    lab.exit.replace_config(config)
    lab.entry.wait("peer-quota paths=0")
    for child in (lab.entry, lab.exit):
        child.wait("path-up id=1 ", 2)
    exchange_on(1)
    lab.a.stop(crash=True)
    for child in (lab.entry, lab.exit):
        child.wait("path-down id=1", 2)
    exchange_on(2)


def quota_to_stripe(binary, protocol):
    # A send that exhausts a single live primary can unlock two standbys.
    # A stripe still owes this record to exactly one of the new paths.
    with (
        tempfile.TemporaryDirectory(prefix="flayer-auto-boundary-") as root,
        contextlib.ExitStack() as stack,
    ):
        lab = Lab(root, protocol, binary, path_count=3)
        failed = True
        try:
            target = backend(stack, lab, lab.origin)
            lab.start(
                f"rule {LOCAL}/32 bandwidth 1,2,3", standby="2,3", first_budget=900
            )
            client = stack.enter_context(socket.socket(type=lab.kind))
            client.settimeout(3)
            client.connect((LOCAL, lab.app))
            if protocol == "tcp":
                target = stack.enter_context(target.accept()[0])
                target.settimeout(3)
            record = b"Q" * 1024
            client.sendall(record)
            check(
                read_exact(target, len(record)) == record, "quota boundary changed data"
            )
            lab.entry.wait("budget-exhausted id=1 ")
            sends = [lab.entry.traffic(i)["tx_payload_bytes"] for i in (1, 2, 3)]
            check(sends[0] == 0 and sorted(sends[1:]) == [0, len(record)], sends)
            expect_quiet(target)
            lab.finish()
            failed = False
        finally:
            lab.cleanup(failed)


def main(binary, protocol):
    quota_to_stripe(binary, protocol)
    with (
        tempfile.TemporaryDirectory(prefix="flayer-auto-") as root,
        contextlib.ExitStack() as stack,
    ):
        modes = ("game", "bandwidth", "stable", "cost", "restricted")
        lab = Lab(root, protocol, binary, extra=len(modes))
        failed = True
        try:
            target = backend(stack, lab, lab.origin)
            ports = [lab.app, *lab.extra]
            rules = [
                f"rule {i} {LOCAL}/32 {mode} 1,2"
                for i, mode in enumerate(("auto", *modes[:-1]), 1)
            ]
            rules.append(f"rule {len(ports)} {LOCAL}/32 auto 1")
            lab.start(
                "\n".join(rules),
                entry_services="\n".join(
                    f"service {i} {LOCAL}:{port}" for i, port in enumerate(ports, 1)
                ),
                exit_services="\n".join(
                    f"service {i} {LOCAL}:{lab.origin}"
                    for i in range(1, len(ports) + 1)
                ),
            )
            prefer_first(lab, 40, "capacity 1 2000\ncapacity 2 80000\n")

            def connect(port):
                return Flow(stack, target, port, protocol == "tcp")

            game, video = connect(lab.app), connect(lab.app)
            mixed(lab, game, video)
            for child in (lab.entry, lab.exit):
                child.replace_config(child.path.read_text() + "cost 1 100\ncost 2 1\n")
            clients = {mode: connect(port) for mode, port in zip(modes, lab.extra)}
            forced(lab, clients)
            handover(lab, game, video)
            # Path 2 is the only survivor, but this rule does not permit it.
            restricted = clients["restricted"]
            before = Snapshot(lab.entry).payload
            restricted.client.sendall(b"no authorized path")
            expect_quiet(restricted.origin)
            check(Snapshot(lab.entry).payload == before, "source policy bypass")
            expect_quiet(target)
            for stats in lab.finish():
                check(stats["opened"] == len(modes) + 2, "application flow reopened")
            failed = False
        finally:
            lab.cleanup(failed)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
