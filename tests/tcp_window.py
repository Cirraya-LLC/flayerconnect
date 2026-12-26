"""Exercise TCP window bounds, selective repairs and ordered handover on loopback."""

import contextlib
import os
import select
import signal
import socket
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor

from integration import LOCAL, Lab, check, expect_quiet, ports, read_exact
from path_cost import Delay
from quotas import quota
from reconfigure import exchange, pair
from services import backend


def status(node):
    node.traffic(1)
    line = next(
        s
        for s in reversed(node.log.read_text().splitlines())
        if s.startswith("session ")
    )
    return {
        key: int(value)
        for field in line.split()[1:]
        for key, value in [field.split("=", 1)]
        if key.startswith("tcp_")
    }


def drain(node):
    end = time.monotonic() + 6
    while time.monotonic() < end:
        data = status(node)
        if not data["tcp_inflight"]:
            check(not data["tcp_inflight_bytes"], "retired bytes still charged")
            return data
    raise AssertionError("pending flight did not drain")


@contextlib.contextmanager
def connection(binary, mode, window):
    with tempfile.TemporaryDirectory() as root, contextlib.ExitStack() as stack:
        lab = Lab(root, "tcp", binary)
        lab.links = ports(socket.SOCK_DGRAM, 6)
        target = backend(stack, lab, lab.origin)
        fast, slow = (18, 112) if mode == "stripe" else (32, 115)
        paths = [Delay(stack, lab.links[:3], fast), Delay(stack, lab.links[3:], slow)]

        def endpoint(name, port, side):
            cfg = [
                f"role {name}",
                f"service {LOCAL}:{port}",
                "key-file test.key",
                "probe-ms 100",
                "transport udp",
                f"tcp-window {window if not side else 16}",
            ]
            for i in range(2):
                local, relay, other = lab.links[i * 3 : i * 3 + 3]
                cfg.append(
                    f"path {i + 1} dc{i} {LOCAL}:{other if side else local} {LOCAL}:{relay} 0"
                )
            if not side:
                pool = "all" if mode == "stripe" else "1"
                cfg.append(f"rule {LOCAL}/32 {mode} {pool}")
            return lab.child(name, "\n".join(cfg))

        failed = True
        try:
            lab.exit = endpoint("exit", lab.origin, True)
            lab.entry = endpoint("entry", lab.app, False)
            lab.wait_paths()
            source, dest = pair(stack, target, lab.app)
            for stream in (source, dest):
                stream.settimeout(8)
                stream.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            exchange((source, dest), b"warmup")
            yield lab, paths, source, dest

            source.shutdown(socket.SHUT_WR)
            check(not dest.recv(1), "extra bytes before FIN")
            dest.sendall(b"ok")
            dest.shutdown(socket.SHUT_WR)
            check(read_exact(source, 2) == b"ok" and not source.recv(1), "half-close")
            expect_quiet(target)
            for stats in lab.finish():
                check(stats["opened"] == 1, "flow reopened")
            failed = False
        finally:
            lab.cleanup(failed)


def transfer(source, dest, size):
    data = os.urandom(size)
    with ThreadPoolExecutor(1) as pool:
        sent = pool.submit(source.sendall, data)
        check(read_exact(dest, size) == data, "changed TCP bytes")
        sent.result()


def controlled_loss(binary):
    with connection(binary, "best", 64) as (lab, paths, source, dest):
        check(drain(lab.entry)["tcp_window"] == 16, "inflated by a small request")
        transfer(source, dest, 256 * 1024)
        before = drain(lab.entry)
        check(16 < before["tcp_window"] <= 64, before)
        transfer(dest, source, 80 * 1024)
        check(drain(lab.exit)["tcp_window"] == 16, "sender ignored its own limit")

        # A missing full-size record, followed by enough successors for a gap
        # report. Retain the granted path and avoid replaying the entire flight.
        repairs = lab.entry.traffic(1)["repairs"]
        paths[0].skip = True
        transfer(source, dest, 16 * 1024)
        after = drain(lab.entry)
        check(not paths[0].skip, "loss was not injected")
        check(after["tcp_window_cuts"] > before["tcp_window_cuts"], after)
        delta = lab.entry.traffic(1)["repairs"] - repairs
        check(1 <= delta < 8, f"unexpected repairs for a single gap: {delta}")
        check(not lab.entry.traffic(2)["tx_flow_bytes"], "sent on forbidden path")
        check(not status(lab.exit)["tcp_reorder_bytes"], "reorder bytes leaked")
        print("growth and gap", before, after, "repairs", delta)

        # Suppress a whole flight but keep both probes healthy. There is no
        # later application write to tell the receiver about the missing tail.
        body = os.urandom(9 * 1100)
        repairs = lab.entry.traffic(1)["repairs"]
        relay = paths[0]
        start = len(relay.events)
        relay.data_only_outage = True
        source.sendall(body)
        end = time.monotonic() + 2
        while sum(size > 94 for _, size in relay.events[start:]) < 9:
            check(time.monotonic() < end, "could not inject flight loss")
            select.poll().poll(1)
        relay.data_only_outage = False
        check(read_exact(dest, len(body)) == body, "lost a complete flight")
        drain(lab.entry)
        delta = lab.entry.traffic(1)["repairs"] - repairs
        check(9 <= delta < 20, f"unexpected repairs for a lost flight: {delta}")
        check(not lab.entry.traffic(2)["tx_flow_bytes"], "ungranted repair path")
        print("lost flight repairs", delta)


def handover(binary):
    with connection(binary, "stripe", 160) as (lab, paths, source, dest):
        # A fast ACK on the 18 ms leg is a poor RTT estimate for the
        # 112 ms leg. Reordering alone must not cause a repair storm.
        for _ in range(3):
            transfer(source, dest, 384 * 1024)
        before = drain(lab.entry)
        legs = [lab.entry.traffic(i) for i in (1, 2)]
        check(all(leg["tx_payload_bytes"] > 0 for leg in legs), "stripe leg unused")
        repairs = sum(leg["repairs"] for leg in legs)
        check(repairs < 32, f"excessive repairs on healthy stripes: {repairs}")
        check(16 < before["tcp_window"] <= 160, before)
        check(before["tcp_window_cuts"] < 8, before)
        check(not status(lab.exit)["tcp_reorder_bytes"], "undelivered striped data")
        print("asymmetric stripe", before, "repairs", repairs)
        # This time the entire leg disappears while its new records are due.
        paths[0].dark = True
        transfer(source, dest, 384 * 1024)
        lab.entry.wait("path-down id=1")
        after = drain(lab.entry)
        check(16 <= after["tcp_window"] <= 160, after)
        exchange((source, dest), b"after link failure")
        print("stripe handover", after)


def quota_gap(binary):
    with connection(binary, "best", 64) as (lab, paths, source, dest):
        meter = lab.root / "gap.quota"
        quota("create", meter, "1MB", "--direction", "tx")
        lab.entry.replace_config(lab.entry.path.read_text() + "quota 1 gap.quota\n")
        drain(lab.entry)
        retries = lab.entry.stats()["retries"]
        repairs = lab.entry.traffic(1)["repairs"]
        # Enough for both originals plus several probes, short of a third
        # full record. The first GAP response cannot be charged or enqueued.
        payload = os.urandom(2180)
        quota("update", meter, "--used", "996900")
        paths[0].skip = True
        source.sendall(payload)
        lab.entry.wait("quota-paused id=1")
        check(not paths[0].skip, "lost record not injected")
        check(status(lab.exit)["tcp_reorder_bytes"] > 0, "no buffered successor")
        check(lab.entry.traffic(1)["repairs"] == repairs, "charged a failed repair")
        check(lab.entry.stats()["retries"] == retries, "counted a failed repair")
        # Quota notices may still use another paired control path.
        denied = lab.entry.traffic(2)
        check(
            not denied["tx_payload_bytes"] and not denied["repairs"],
            "ungranted repair route",
        )
        quota("update", meter, "--used", "0")
        lab.entry.wait("quota-restored id=1")
        check(read_exact(dest, len(payload)) == payload, "gap forgotten during pause")
        drain(lab.entry)
        delta = lab.entry.traffic(1)["repairs"] - repairs
        check(delta == 1, f"unexpected repairs after top-up: {delta}")
        check(
            lab.entry.stats()["retries"] == retries + 1, "wrong successful retry count"
        )
        print("quota gap repaired", delta)

        # A rejected first send remains an original. Its eventual acceptance
        # must not consume a repair or retrain the window with the paused time.
        quota("update", meter, "--used", "999400")
        payload = os.urandom(1000)
        source.sendall(payload)
        lab.entry.wait("quota-paused id=1", 2)
        drain_state = status(lab.entry)
        check(drain_state["tcp_inflight_bytes"] == len(payload), drain_state)
        paused = lab.entry.traffic(1)
        quota("update", meter, "--used", "0")
        lab.entry.wait("quota-restored id=1", 2)
        check(read_exact(dest, len(payload)) == payload, "original lost during pause")
        drain(lab.entry)
        # The return direction can take another probe to resume. Account
        # for any real timeout retries separately from the first acceptance.
        resumed = lab.entry.traffic(1)
        extra = resumed["repairs"] - paused["repairs"]
        sent = resumed["tx_payload_bytes"] - paused["tx_payload_bytes"]
        check(extra < 3 and sent == len(payload) * (1 + extra), "wrong original count")


def pressure(binary):
    # Stall a TCP carrier after the handshake. Its receive and send buffers
    # fill first. Keep a separate direct path and both application streams up.
    with tempfile.TemporaryDirectory() as root, contextlib.ExitStack() as stack:
        lab = Lab(root, "tcp", binary, extra=2)
        stack.callback(lab.cleanup, False)
        app, origin = lab.extra
        target = backend(stack, lab, lab.origin)
        other = backend(stack, lab, origin)
        _, _, fast, _, relay, slow = lab.links
        secondary = lab.relay(1, "secondary")
        common = "key-file test.key\nprobe-ms 1000"
        lab.exit = lab.child(
            "exit",
            f"""role exit
{common}
service 1 {LOCAL}:{lab.origin}
service 2 {LOCAL}:{origin}
path 1 fast {LOCAL}:{fast} {LOCAL}:0 0
path 2 slow {LOCAL}:{slow} {LOCAL}:0 100""",
        )
        lab.entry = lab.child(
            "entry",
            f"""role entry
{common}
service 1 {LOCAL}:{lab.app}
service 2 {LOCAL}:{app}
rule 1 {LOCAL}/32 duplicate 1,2
rule 2 {LOCAL}/32 stripe 1,2
path 1 fast {LOCAL}:0 {LOCAL}:{fast} 0
path 2 slow {LOCAL}:0 {LOCAL}:{relay} 100""",
        )
        lab.wait_paths()
        copies = pair(stack, target, lab.app)
        striped = pair(stack, other, app)
        exchange(copies, b"warm")
        exchange(striped, b"warm")
        for s in (*copies, *striped):
            s.settimeout(6)
        secondary.process.send_signal(signal.SIGSTOP)
        try:
            # The second striped record is assigned to the paused leg. It
            # has no successor, so the periodic replay must reach the primary.
            _, status = os.waitpid(secondary.process.pid, os.WUNTRACED)
            check(os.WIFSTOPPED(status), "relay not suspended")
            striped[0].sendall(b"tail")
            transfer(*copies, 8 * 1024 * 1024)
            check(read_exact(striped[1], 4) == b"tail", "blocked striped replay")
            # Kernel buffers can absorb the first queued copies while the
            # tail waits for repair. Keep the stalled leg under load when
            # sampling its user-space queue, before any path timeout.
            transfer(*copies, 2 * 1024 * 1024)
            first = lab.entry.traffic(1)
            second = lab.entry.traffic(2)
            line = next(
                line
                for line in reversed(lab.entry.log.read_text().splitlines())
                if line.startswith("health id=2 ")
            )
            health = dict(field.split("=", 1) for field in line.split()[1:])
            print(
                "TCP writer pressure",
                health["live"],
                health["queue_bytes"],
                first["repairs"],
                first["tx_payload_bytes"],
                second["tx_payload_bytes"],
            )
            check(health["live"] == "1", "waiting for the congested leg to expire")
            check(int(health["queue_bytes"]) >= 512 * 1024, "no output pressure")
            check(0 < first["repairs"] < 8, "unexpected striped tail repairs")
            check(
                first["tx_payload_bytes"] >= 10 * 1024 * 1024, "primary sent no copies"
            )
            check(second["tx_payload_bytes"] > 512 * 1024, "replicas were bypassed")
        finally:
            secondary.process.send_signal(signal.SIGCONT)
        exchange(copies, b"resumed")
        exchange(striped, b"recovered")
        for stats in lab.finish():
            check(stats["opened"] == 2, "application session reopened")


if __name__ == "__main__":
    controlled_loss(sys.argv[1])
    handover(sys.argv[1])
    quota_gap(sys.argv[1])
    pressure(sys.argv[1])
