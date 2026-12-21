"""Selective delivery, recovery limits and path permissions on loopback only."""

import contextlib
import os
import socket
import sys
import tempfile
import time

from integration import (
    LOCAL,
    Lab,
    check,
    expect_quiet,
    paced_wait,
    read_exact,
    udp_roundtrip,
)
from path_cost import Delay, tunnel
from quotas import quota
from reconfigure import pair
from services import backend


def client(stack, port):
    sock = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
    sock.settimeout(3)
    sock.connect((LOCAL, port))
    return sock


@contextlib.contextmanager
def network(*, standby=False, restricted=False, several=False, rtt=28):
    with tempfile.TemporaryDirectory() as root, contextlib.ExitStack() as stack:
        lab = Lab(root, "udp", sys.argv[1], extra=4)
        target = backend(stack, lab, lab.origin)
        fast = Delay(stack, lab.links[:3], rtt)
        Delay(stack, lab.links[3:], 126)
        kwargs = {"external_a": True, "external_b": True}
        paths = "1" if restricted else "all"
        rules = f"rule {LOCAL}/32 economy {paths}"
        if standby:
            kwargs["standby"] = "2"
        others = []
        if several:
            endpoints = [lab.app, *lab.extra[:2]]
            servers = [lab.origin, *lab.extra[2:]]
            rules = ""
            kwargs.update(entry_services="", exit_services="")
            for idx, (app, origin) in enumerate(zip(endpoints, servers), 1):
                mode = "best" if idx == 3 else "economy"
                rules += f"rule {idx} {LOCAL}/32 {mode} all\n"
                kwargs["entry_services"] += f"service {idx} {LOCAL}:{app}\n"
                kwargs["exit_services"] += f"service {idx} {LOCAL}:{origin}\n"
                if idx != 1:
                    others.append((client(stack, app), backend(stack, lab, origin)))
        failed = True
        try:
            lab.start(rules, **kwargs)
            sock = client(stack, lab.app)
            peer = udp_roundtrip(sock, target, b"start")
            yield lab, fast, sock, target, peer, others
            stats = lab.finish()
            check(all(not row["duplicated"] for row in stats), "unexpected copies")
            failed = False
        finally:
            lab.cleanup(failed)


def interleave():
    with network(several=True, rtt=44) as (lab, fast, c, target, peer, others):
        (c2, t2), (c3, t3) = others
        p2, p3 = (udp_roundtrip(s, t, b"init") for s, t in others)
        for size in (0, 1, 1084, 1085, 1100):
            for s, t, p in [(c, target, peer), (c2, t2, p2), (c3, t3, p3)]:
                check(udp_roundtrip(s, t, os.urandom(size)) == p, "mapping changed")
        check(lab.exit.traffic(1)["piggybacks"] > 0, "no inline feedback")
        # Drop one packet on the first port. More than a full bitmap of
        # other users' packets must not bury this port's only missing serial.
        paced_wait(0.09)
        fast.skip = True
        missing = os.urandom(1100)
        c.send(missing)
        end = time.monotonic() + 0.1
        while fast.skip and time.monotonic() < end:
            paced_wait(0.001)
        check(not fast.skip, "missing loss injection")
        for i in range(48):
            c2.send(bytes([i]))
            c3.send(bytes([i + 64]))
            if i % 8 == 7:
                paced_wait(0.002)
        c.send(b"after")
        check(target.recvfrom(2048) == (b"after", peer), "UDP waited for the gap")
        check(target.recvfrom(2048) == (missing, peer), "missing one-way repair")
        for s, p, base in [(t2, p2, 0), (t3, p3, 64)]:
            records = {s.recvfrom(2048) for _ in range(48)}
            check(records == {(bytes([base + i]), p) for i in range(48)}, "cross-talk")
        expect_quiet(target)
        for child in (lab.entry, lab.exit):
            check(not child.traffic(2)["tx_flow_bytes"], "avoidable backup traffic")
        check(lab.entry.traffic(1)["repairs"] == 1, "not a selective repair")
        check(lab.exit.traffic(1)["repairs"] == 0, "spurious reverse recovery")
        check(lab.entry.stats()["opened"] == 3, "a flow was recreated")


def silence():
    with network() as (lab, fast, c, target, peer, _):
        # A length-dependent outage leaves all probes and their replies
        # intact. One missing packet, no later packet to expose a gap.
        paced_wait(0.12)
        fast.data_only_outage = True
        packet = os.urandom(888)
        c.send(packet)
        check(target.recvfrom(2048) == (packet, peer), "lost the last datagram")
        lab.entry.wait("from_path=1 reason=feedback")
        check("path-down id=1" not in lab.entry.log.read_text(), "probes were lost")
        check(lab.entry.traffic(2)["repairs"] == 1, "tail not repaired once")
        fast.data_only_outage = False
        expect_quiet(target)
        check(udp_roundtrip(c, target, b"alive") == peer, "new mapping")
        lab.entry.wait("from_path=2 reason=quality")
        check(lab.entry.traffic(2)["probes_saved"] > 0, "busy backup")


def persistent_failure():
    # A successful ping does not prove the path can carry a full payload.
    # Repeated failures extend this flow's hold, without any new copies.
    with network() as (lab, fast, c, target, peer, _):
        paced_wait(0.15)
        fast.data_only_outage = True

        def exchange_one():
            packet = os.urandom(888)
            c.send(packet)
            check(target.recvfrom(2048) == (packet, peer), "failed to repair datagram")

        def snapshot():
            lab.entry.traffic(2)
            line = next(
                line
                for line in reversed(lab.entry.log.read_text().splitlines())
                if line.startswith("session ")
            )
            return dict(item.split("=", 1) for item in line.split()[1:])

        exchange_one()
        lab.entry.wait("from_path=2 reason=quality")
        exchange_one()
        status = snapshot()
        check(
            status.get("deferred_path") == "1" and int(status["cooldown_ms"]) > 1200,
            "no backoff for repeated data outage",
        )
        paced_wait(1.1)
        exchange_one()
        check(lab.entry.traffic(2)["repairs"] == 2, "oscillating on healthy pings")
        check("path-down id=1" not in lab.entry.log.read_text(), "probe failure")
        fast.data_only_outage = False
        deadline = time.monotonic() + 4
        while snapshot()["main_path"] != "1":
            check(time.monotonic() < deadline, "failed to retry primary")
            paced_wait(0.1)
        exchange_one()
        paced_wait(0.15)
        fast.data_only_outage = True
        exchange_one()
        check(
            0 < int(snapshot()["cooldown_ms"]) <= 1000,
            "successful payload receipt did not reset backoff",
        )
        expect_quiet(target)


def standby():
    with network(standby=True) as (lab, fast, c, target, peer, _):
        paced_wait(0.1)
        fast.dark = True
        c.send(b"only on failure")
        paced_wait(0.125)
        check(lab.entry.traffic(2)["tx_flow_bytes"] == 0, "early standby use")
        check(target.recvfrom(2048) == (b"only on failure", peer), "standby gap")
        lab.entry.wait("from_path=1 reason=offline")
        check(lab.entry.traffic(2)["repairs"] == 1, "missing standby repair")
        check(lab.entry.stats()["early_switches"] == 0, "ignored strict standby")
        fast.dark = False
        expect_quiet(target)


def restricted():
    with network(restricted=True) as (lab, fast, c, target, peer, _):
        paced_wait(0.1)
        fast.skip = True
        lonely = os.urandom(900)
        c.send(lonely)
        check(target.recvfrom(2048) == (lonely, peer), "single-path tail lost")
        check(lab.entry.traffic(1)["repairs"] == 1, "expected one local retry")
        expect_quiet(target)
        fast.dark = True
        c.send(b"do not cross over")
        lab.entry.wait("path-down id=1")
        paced_wait(0.12)
        check(lab.entry.traffic(2)["tx_flow_bytes"] == 0, "permission bypass")
        fast.dark = False
        lab.entry.wait("path-up id=1 ", 2)
        expect_quiet(target)
        check(udp_roundtrip(c, target, b"permitted") == peer, "permission changed")


def metered():
    with network() as (lab, fast, c, target, peer, _):
        meter = lab.root / "last.quota"
        quota("create", meter, "1MB")
        lab.entry.replace_config(lab.entry.path.read_text() + "quota 2 last.quota\n")
        paced_wait(0.1)
        quota("update", meter, "--used", "1MB")
        lab.entry.wait("quota-paused id=2")
        fast.dark = True
        c.send(b"pending before exhaustion")
        # Block every path, wait for a cache timeout, then restore the pool.
        lab.entry.replace_config(
            lab.entry.path.read_text().replace("quota 2 ", "quota 1,2 ")
        )
        lab.entry.wait("quota-paused id=1")
        c.send(b"no credit")
        paced_wait(0.15)
        quota("update", meter, "--used", "0")
        lab.entry.wait("quota-restored id=2")
        fast.dark = False
        lab.entry.wait("path-up id=1 ", 2)
        expect_quiet(target)
        check(udp_roundtrip(c, target, b"renewed") == peer, "lost after renewal")


def delayed_feedback():
    # Make a healthy reverse path's gap response arrive just after the
    # original lone-tail deadline. No data belongs on the slow path.
    with tempfile.TemporaryDirectory() as root, contextlib.ExitStack() as stack:
        lab = Lab(root, "tcp", sys.argv[1])
        failed = True
        try:
            target, fast, _ = tunnel(stack, lab, "economy", 60)
            source, dest = pair(stack, target, lab.app)
            source.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            source.sendall(b"warm")
            check(read_exact(dest, 4) == b"warm", "no opening data")
            paced_wait(0.08)
            for _ in range(4):
                a, b = os.urandom(980), os.urandom(980)
                fast.skip = True
                source.sendall(a)
                paced_wait(0.028)
                fast.return_lag = 0.014
                source.sendall(b)
                check(read_exact(dest, len(a + b)) == a + b, "wrong gap repair order")
                fast.return_lag = 0.0
                paced_wait(0.08)
            check(not lab.entry.traffic(2)["tx_flow_bytes"], "premature slow-path copy")
            check(
                lab.entry.traffic(1)["repairs"] == 4, "expected four selective repairs"
            )
            check(not lab.finish()[0]["early_switches"], "premature slow-path change")
            failed = False
        finally:
            lab.cleanup(failed)


def late_receipts():
    # The payload arrives promptly, but a short reverse-path queue delays
    # its receipt. Switching to the 300 ms path would slow the *next* request.
    for protocol in ("tcp", "udp"):
        with tempfile.TemporaryDirectory() as root, contextlib.ExitStack() as stack:
            lab = Lab(root, protocol, sys.argv[1])
            failed = True
            try:
                target, fast, _ = tunnel(stack, lab, "economy", 60)
                tcp = protocol == "tcp"
                if tcp:
                    source, dest = pair(stack, target, lab.app)
                    source.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                else:
                    source, dest = client(stack, lab.app), target

                for index in range(3):
                    fast.return_lag = 0.045 if index == 1 else 0
                    message = bytes([index]) * 300
                    source.sendall(message)
                    data = read_exact(dest, len(message)) if tcp else dest.recv(1024)
                    check(
                        data == message, "late feedback affected application delivery"
                    )
                    paced_wait(0.18)
                check(not lab.entry.traffic(2)["tx_flow_bytes"], "unnecessary slow leg")
                check(not lab.entry.traffic(1)["repairs"], "unexpected retransmission")
                check(not lab.finish()[0]["early_switches"], "premature handover")
                failed = False
            finally:
                lab.cleanup(failed)


def single_tcp():
    with tempfile.TemporaryDirectory() as root, contextlib.ExitStack() as stack:
        lab = Lab(root, "tcp", sys.argv[1])
        failed = True
        try:
            target, fast, _ = tunnel(stack, lab, "economy", 60, allowed="1")
            source, dest = pair(stack, target, lab.app)
            fast.skip = True
            body = os.urandom(970)
            start = time.monotonic()
            source.sendall(body)
            check(read_exact(dest, len(body)) == body, "TCP one-path tail lost")
            check(time.monotonic() - start < 0.4, "TCP waited for the periodic retry")
            expect_quiet(dest)
            check(lab.entry.traffic(1)["repairs"] == 1, "expected one TCP repair")
            check(not lab.entry.traffic(2)["tx_flow_bytes"], "TCP permission bypass")
            check(lab.finish()[1]["opened"] == 1, "new connection")
            failed = False
        finally:
            lab.cleanup(failed)


def bounded():
    with network(restricted=True, rtt=170) as (lab, fast, c, target, peer, _):
        paced_wait(0.15)
        fast.data_only_outage = True
        for i in range(320):
            c.send(i.to_bytes(2, "little"))
            if i % 8 == 7:
                paced_wait(0.002)
        paced_wait(0.12)
        lab.entry.traffic(1)
        check(lab.entry.stats()["cache_evictions"] > 0, "unbounded repair cache")
        paced_wait(0.4)
        fast.data_only_outage = False
        expect_quiet(target)
        check(udp_roundtrip(c, target, b"end") == peer, "lost overloaded flow")


if __name__ == "__main__":
    for scenario in (
        interleave,
        silence,
        persistent_failure,
        standby,
        restricted,
        metered,
        bounded,
        single_tcp,
        delayed_feedback,
        late_receipts,
    ):
        scenario()
        print(scenario.__name__, "OK", flush=True)
