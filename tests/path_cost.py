"""Compare one application stream on 30 and 300 ms RTT paths. No external traffic."""

import argparse
import contextlib
import heapq
import itertools
import json
import os
import select
import socket
import statistics
import tempfile
import threading
import time

from integration import LOCAL, Lab, check, udp_roundtrip
from mesh import reserve
from reconfigure import pair
from services import backend

SIZE = 800
PERIOD = 0.025
BEGIN, END, DROP, FAIL, RETURN, STOP = 100, 260, 272, 312, 388, 484


class Delay:
    """Opaque bidirectional relay. Delay each direction independently."""

    def __init__(self, stack, ports, ms):
        left, port, right = ports
        self.peers = {(LOCAL, left): (LOCAL, right), (LOCAL, right): (LOCAL, left)}
        self.left = left
        self.sock = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
        self.sock.bind((LOCAL, port))
        self.delay = ms / 2000
        self.return_lag = 0.0
        self.dark = self.skip = self.data_only_outage = False
        self.events = []
        self.errors = []
        self.stop = threading.Event()
        self.worker = threading.Thread(target=self.run)
        self.worker.start()
        stack.callback(self.close)

    def close(self):
        self.stop.set()
        self.worker.join(1)
        check(not self.worker.is_alive() and not self.errors, "delay loop stalled")

    def run(self):
        queue = []
        try:
            while not self.stop.is_set():
                now = time.monotonic()
                while queue and queue[0][0] <= now:
                    _, packet, dest = heapq.heappop(queue)
                    self.sock.sendto(packet, dest)
                wait = min(0.01, queue[0][0] - now) if queue else 0.01
                if not select.select([self.sock], [], [], wait)[0]:
                    continue
                data, peer = self.sock.recvfrom(2048)
                if peer not in self.peers:
                    continue
                now = time.monotonic()
                self.events.append((now, len(data)))
                if self.dark or (self.data_only_outage and len(data) > 94):
                    continue
                if self.skip and peer[1] == self.left and len(data) > SIZE:
                    self.skip = False
                    continue
                lag = self.return_lag if peer[1] != self.left else 0.0
                heapq.heappush(queue, (now + self.delay + lag, data, self.peers[peer]))
        except OSError as err:
            self.errors.append(err)


def tunnel(stack, lab, mode, probe, settings="", allowed="all"):
    target = backend(stack, lab, lab.origin)
    bases = reserve(6, 0, [lab.origin, lab.app])
    fast, slow = Delay(stack, bases[:3], 30), Delay(stack, bases[3:], 300)

    def start(name, offset, port):
        cfg = f"role {name}\ntransport udp\nkey-file test.key\nprobe-ms {probe}\n{settings}service {LOCAL}:{port}\n"
        for index in (0, 1):
            cfg += f"path {index + 1} via{index} {LOCAL}:{bases[3 * index + offset]} {LOCAL}:{bases[3 * index + 1]} 0\n"
        if not offset:
            cfg += f"rule {LOCAL}/32 {mode} {allowed}\n"
        return lab.child(name, cfg)

    lab.exit = start("exit", 2, lab.origin)
    lab.entry = start("entry", 0, lab.app)
    for node in (lab.entry, lab.exit):
        for path in (1, 2):
            node.wait(f"path-up id={path} ", timeout=3)

    return target, fast, slow


def trial(stack, lab, mode, probe):
    target, fast, slow = tunnel(stack, lab, mode, probe)
    tcp = lab.protocol == "tcp"
    if tcp:
        client, origin = pair(stack, target, lab.app)
        for s in (client, origin):
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    else:
        client = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
        client.settimeout(3)
        client.connect((LOCAL, lab.app))
        addr = udp_roundtrip(client, target, b"start")
        origin = target
    content = os.urandom(SIZE - 4)
    starts, delivered, replies = {}, {}, {}
    buffers = {origin: bytearray(), client: bytearray()}
    begin = time.monotonic()
    issued = 0
    while time.monotonic() < begin + PERIOD * STOP + 1.8:
        if issued == STOP and len(replies) == STOP:
            break
        due = begin + issued * PERIOD
        if issued < STOP and time.monotonic() >= due:
            if issued == DROP:
                fast.skip = True
            if issued in (FAIL, RETURN):
                fast.dark = issued == FAIL
            starts[issued] = time.monotonic()
            client.sendall(issued.to_bytes(4, "big") + content)
            issued += 1
            continue
        for s in select.select(
            [client, origin],
            [],
            [],
            max(0, min(0.05, due - time.monotonic())) if issued < STOP else 0.05,
        )[0]:
            if s is origin and not tcp:
                part, peer = s.recvfrom(2048)
                check(peer == addr, "changed target socket")
            else:
                part = s.recv(65536)
            check(part and (tcp or len(part) == SIZE), "unexpected EOF or length")
            buf = buffers[s]
            buf.extend(part)
            while len(buf) >= SIZE:
                item = bytes(buf[:SIZE])
                del buf[:SIZE]
                seq = int.from_bytes(item[:4], "big")
                seen = delivered if s is origin else replies
                check(
                    seq in starts and seq not in seen and item[4:] == content,
                    "duplicate or corrupt record",
                )
                if tcp:
                    check(seq == len(seen), "TCP reorder")
                seen[seq] = time.monotonic()
                if s is origin:
                    if tcp:
                        s.sendall(item)
                    else:
                        s.sendto(item, addr)
    time.sleep(0.37)
    for s in (origin, client):
        check(not select.select([s], [], [], 0)[0] and not buffers[s], "duplicate tail")
    check(not fast.skip, "loss trigger missed")
    before = starts[BEGIN]
    after = starts[END]

    def cost(link, lo=before, hi=after):
        return sum(n for t, n in link.events if lo <= t < hi)

    def latency(lo, hi):
        samples = [1000 * (t - starts[n]) for n, t in replies.items() if lo <= n < hi]
        check(samples, "no replies")
        return round(statistics.median(samples), 2)

    def gap(seen):
        # Arrival order is intentional. A live UDP stream may deliver
        # packets out of order when the faster path comes back.
        t = sorted(t for n, t in seen.items() if FAIL - 6 <= n < RETURN)
        return round(1000 * max(b - a for a, b in itertools.pairwise(t)), 2)

    result = {
        "mode": mode,
        "protocol": lab.protocol,
        "probe": probe,
        "rtt_ms": latency(BEGIN, END),
        "slow_rtt_ms": latency(FAIL + 32, RETURN - 6),
        "restored_ms": latency(STOP - 20, STOP),
        "fast_bytes": cost(fast),
        "backup_bytes": cost(slow),
        "total_bytes": cost(fast, begin, starts[STOP - 1])
        + cost(slow, begin, starts[STOP - 1]),
        "failover_bytes": cost(slow, starts[FAIL], starts[RETURN]),
        "sent": issued,
        "steady_seconds": round(after - before, 3),
        "steady_payload": 2 * SIZE * (END - BEGIN),
        "drop_ms": round(1000 * (delivered[DROP] - starts[DROP]), 2)
        if DROP in delivered
        else None,
        "gap_ms": gap(delivered),
        "reply_gap_ms": gap(replies),
        "up_missing": STOP - len(delivered),
        "echo_missing": STOP - len(replies),
    }
    for node in (lab.entry, lab.exit):
        check("path-down id=2" not in node.log.read_text(), "backup aged out")
        for path in (1, 2):
            counters = node.traffic(path)
            for name in (
                "feedback_bytes",
                "piggybacks",
                "repair_bytes",
                "probes_saved",
            ):
                result[name] = result.get(name, 0) + counters[name]
    if os.environ.get("FLAYER_COST_DEBUG"):
        for ch in (lab.entry, lab.exit):
            for row in ch.log.read_text().splitlines():
                if row.startswith(
                    ("path-up", "path-down", "route ", "traffic ", "health ")
                ):
                    print(ch.name, row)
    stats = lab.finish()
    for m in stats:
        check(m["opened"] == 1, "session reopened")
    for name in ("retries", "early_switches"):
        result[name] = sum(m[name] for m in stats)
    print("COST " + json.dumps(result), flush=True)
    check(
        result["rtt_ms"] < 100 and result["restored_ms"] < 100,
        "slow path held up fast delivery",
    )
    check(245 < result["slow_rtt_ms"] < 450, "unexpected backup RTT")
    if tcp or mode in ("duplicate", "economy"):
        check(len(replies) == len(delivered) == STOP, "loss on protected stream")
    if mode == "duplicate":
        check(
            result["backup_bytes"] >= result["steady_payload"] * 0.8,
            "duplicate not active",
        )
    if mode == "economy":
        check(
            result["backup_bytes"] < result["steady_payload"] * 0.08,
            "too much standby traffic",
        )
        check(result["drop_ms"] < 135, "isolated hole was not repaired on fast path")
        check(result["gap_ms"] < 460, "slow handover")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("binary")
    parser.add_argument(
        "--mode",
        choices=["best", "duplicate", "adaptive", "economy", "all"],
        default="economy",
    )
    parser.add_argument("--protocol", choices=["udp", "tcp", "both"], default="both")
    parser.add_argument("--probe", type=int, default=60)
    args = parser.parse_args()
    for protocol in ["tcp", "udp"] if args.protocol == "both" else [args.protocol]:
        for mode in (
            ["best", "duplicate", "adaptive", "economy"]
            if args.mode == "all"
            else [args.mode]
        ):
            with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as stack:
                lab = Lab(tmp, protocol, args.binary)
                try:
                    trial(stack, lab, mode, args.probe)
                finally:
                    lab.cleanup(False)
