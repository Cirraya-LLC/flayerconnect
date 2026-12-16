"""Restart one endpoint at a time. Keep relays, clients and targets alive."""

import contextlib
import select
import socket
import sys
import tempfile
import threading

from integration import LOCAL, Child, Lab, check, expect_quiet, udp_roundtrip
from reconfigure import exchange, pair
from services import backend


def restart(lab, name):
    old = getattr(lab, name)
    other = lab.exit if name == "entry" else lab.entry
    before = other.log.read_text()
    old.stop(crash=True)
    new = Child(lab.binary, lab.root, old.name + "-new", old.path.read_text())
    lab.children.append(new)
    setattr(lab, name, new)
    new.wait("ready")
    for event in ["peer-restarted", "path-up id=1 ", "path-up id=2 "]:
        other.wait(event, before.count(event) + 1)
    lab.wait_paths()


def late_listener(binary, reverse):
    # Even with no application traffic, startup must not wait the full idle
    # interval when the listening process starts after the initial probes.
    with tempfile.TemporaryDirectory() as root:
        lab = Lab(root, "tcp", binary)
        listen = f"{LOCAL}:{lab.links[0]}"
        bind = f"{LOCAL}:0"
        path = "reverse-path" if reverse else "path"
        sides = [
            ("entry", f"service {LOCAL}:{lab.app}\nrule {LOCAL}/32 best 1"),
            ("exit", f"service {LOCAL}:{lab.origin}"),
        ]
        if reverse:
            sides.reverse()
        try:
            for i, (role, services) in enumerate(sides):
                local, peer = (listen, bind) if i else (bind, listen)
                node = lab.child(
                    role,
                    f"role {role}\nkey-file test.key\nprobe-ms 75\nidle-probe-ms 60000\n"
                    f"{services}\n{path} 1 local {local} {peer}\n",
                )
                if not i:
                    node.wait("probe-mode idle")
            for child in lab.children:
                child.wait("path-up id=1 ", timeout=4)
            for child in lab.children:
                child.stop()
        finally:
            lab.cleanup(sys.exc_info()[0] is not None)


def test_tcp(stack, lab, server):
    # One direct path and one relay. Neither needs a manual restart.
    lab.start(f"rule {LOCAL}/32 duplicate 1,2", direct_a=True, idle=10000)
    for child in (lab.entry, lab.exit):
        child.wait("probe-mode idle")
    restart(lab, "exit")
    stream = pair(stack, server, lab.app)
    exchange(stream, b"fresh")
    for name in ("entry", "exit"):
        restart(lab, name)
        for sock in stream:
            with contextlib.suppress(ConnectionResetError):
                check(not sock.recv(1), "old TCP stream survived endpoint loss")
        expect_quiet(server)
        stream = pair(stack, server, lab.app)
        exchange(stream, name.encode())
    lab.b.stop(crash=True)
    lab.entry.wait("path-down id=2")
    exchange(stream, b"direct path only")
    expect_quiet(server)


@contextlib.contextmanager
def recording_relay(lab):
    """Hold copies only in memory, and send them from the original path."""
    client, port, server = lab.links[:3]
    peers = {(LOCAL, client): (LOCAL, server), (LOCAL, server): (LOCAL, client)}
    closed, paused = threading.Event(), threading.Event()
    records = []
    errors = []
    received = threading.Condition()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as relay:
        relay.bind((LOCAL, port))

        def forward():
            try:
                while not closed.is_set():
                    if select.select([relay], [], [], 0.02)[0]:
                        packet, source = relay.recvfrom(2048)
                        if source in peers and not paused.is_set():
                            destination = peers[source]
                            with received:
                                records.append((packet, destination))
                                received.notify_all()
                            relay.sendto(packet, destination)
            except OSError as exc:
                errors.append(exc)

        def snapshot():
            # Data has a nonempty payload here. Wait for copies in both
            # directions, including when the other path happened to win.
            def captured():
                return all(
                    len({len(p) for p, dst in records if dst == peer}) >= 2
                    for peer in peers
                )

            with received:
                check(
                    received.wait_for(captured, 3), "missing probes or data to replay"
                )
                saved = records.copy()
                records.clear()

            def replay():
                for packet, destination in saved:
                    relay.sendto(packet, destination)

            return replay

        thread = threading.Thread(target=forward)
        thread.start()
        try:
            yield paused, snapshot
        finally:
            closed.set()
            thread.join()
        if errors:
            raise errors[0]


def test_udp(stack, lab, server):
    paused, snapshot = stack.enter_context(recording_relay(lab))
    lab.start(f"rule {LOCAL}/32 duplicate 1,2", external_a=True, idle=10000)
    for child in (lab.entry, lab.exit):
        child.wait("probe-mode idle")
    restart(lab, "entry")
    client = stack.enter_context(socket.socket(socket.AF_INET, lab.kind))
    client.settimeout(3)
    client.connect((LOCAL, lab.app))
    udp_roundtrip(client, server, b"old")
    for name in ("entry", "exit"):
        replay = snapshot()
        restart(lab, name)
        replay()
        expect_quiet(server)
        expect_quiet(client)
        peer = udp_roundtrip(client, server, name.encode())
    endpoints = lab.entry, lab.exit
    logs = [child.log.read_text() for child in endpoints]
    paused.set()
    lab.b.stop(crash=True)
    for child, log in zip(endpoints, logs):
        for path in (1, 2):
            event = f"path-down id={path}"
            child.wait(event, log.count(event) + 1)
    # Even a valid old probe response cannot take over a disconnected pair.
    replay()
    expect_quiet(server)
    expect_quiet(client)
    paused.clear()
    for child, log in zip(endpoints, logs):
        child.wait("path-up id=1 ", log.count("path-up id=1 ") + 1)
        check(
            child.log.read_text().count("peer-restarted")
            == log.count("peer-restarted"),
            "old records replaced the current peer",
        )
    check(udp_roundtrip(client, server, b"back") == peer, "UDP mapping was lost")
    expect_quiet(server)
    expect_quiet(client)


def main(binary, protocol):
    with (
        tempfile.TemporaryDirectory(prefix="flayer-restart-") as root,
        contextlib.ExitStack() as stack,
    ):
        lab = Lab(root, protocol, binary)
        failed = True
        try:
            server = backend(stack, lab, lab.origin)
            (test_tcp if protocol == "tcp" else test_udp)(stack, lab, server)
            entry, out = lab.finish()
            check(entry["opened"] == 2 and out["opened"] == 1, "wrong flow count")
            if protocol == "udp":
                for stats in (entry, out):
                    check(stats["rejected"] >= 2, "old datagrams were not rejected")
            failed = False
        finally:
            lab.cleanup(failed)


if __name__ == "__main__":
    if sys.argv[2] == "tcp":
        late_listener(sys.argv[1], False)
        late_listener(sys.argv[1], True)
    main(sys.argv[1], sys.argv[2])
