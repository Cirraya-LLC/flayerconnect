"""Discard in-flight overlay work when a signed gateway grant changes."""

import contextlib
import errno
import queue
import select
import shutil
import socket
import sys
import threading
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from control_helpers import control
from integration import LOCAL, check, paced_wait
from overlay_tools import active, path_snapshot, replace

from overlay import deliver, packet, quiet, start

PREFIX = "10.71.5.0/24"
HOST = "10.71.5.9"


def prepare(lab, subject, port, *, udp):
    for name in "abc":
        lab.enroll(name)
    if udp:
        lab.owner("mode", "b", "economy")
    lab.owner("route", "b", "a", PREFIX)
    for name in "abc":
        lab.sync(name)

    # Leave the enrolled credentials in the lab's private temporary directory.
    # Prepare two later signed revisions before entering the timing-sensitive
    # part of the test. The running copy only advances through these revisions.
    root = lab.directory / "running"
    shutil.copytree(lab.root, root)
    replace(
        root / "a/network.local.conf",
        f"route b {PREFIX}\nrelay b 1 {LOCAL}:{port}\n",
    )
    if udp:
        reverse = f"relay a 1 {LOCAL}:{port}\n"
    else:
        reverse = ""
    replace(root / "b/network.local.conf", f"export a {PREFIX}\n{reverse}")

    def revision(*args):
        lab.owner("route", "b", "a", PREFIX, *args)
        lab.sync(subject)
        return (lab.root / subject / "membership.signed").read_text()

    return root, revision("--remove"), revision()


def apply(lab, root, node, record):
    lab.run("_control", "apply", root / node.name, data=record)
    node.reload()


def worker(stack, fn, stop):
    task = stack.enter_context(ThreadPoolExecutor(1)).submit(fn)
    stack.callback(task.result, 3)
    stack.callback(stop.set)


def routed(fds, size):
    body = packet("a", HOST, size)
    fds["a"].send(body)
    check(fds["b"].recv(2048) == body, "gateway traffic lost or modified")


class DatagramGate:
    def __init__(self, stack, lab):
        self.sock = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
        self.sock.bind((LOCAL, 0))
        self.a, self.b = (LOCAL, lab.bases["a"] + 1), (LOCAL, lab.bases["b"])
        self.hold = threading.Event()
        self.to_b = queue.Queue()
        self.to_a = queue.Queue()
        self.stop = threading.Event()
        worker(stack, self.forward, self.stop)

    def forward(self):
        delayed = deque()
        while not self.stop.is_set():
            while delayed and delayed[0][0] <= time.monotonic():
                self.sock.sendto(delayed.popleft()[1], self.b)
            if not select.select([self.sock], [], [], 0.01)[0]:
                continue
            raw, source = self.sock.recvfrom(2048)
            check(source in (self.a, self.b), "unexpected UDP source")
            if source == self.a and len(raw) <= 128:
                # Keep the repair deadline above a local signal round-trip.
                delayed.append((time.monotonic() + 0.10, raw))
            elif (
                self.hold.is_set()
                and len(raw) > 128
                and not raw.startswith(b"FLY3KEX1")
            ):
                (self.to_a if source == self.b else self.to_b).put(raw)
            else:
                self.sock.sendto(raw, self.b if source == self.a else self.a)


def datagrams(binary):
    with control(binary) as lab, contextlib.ExitStack() as stack:
        gate = DatagramGate(stack, lab)
        root, revoke, restore = prepare(lab, "b", gate.sock.getsockname()[1], udp=True)
        nodes, fds = start(stack, binary, root, "abc")
        active(nodes)
        routed(fds, 1280)
        gate.hold.set()

        reply = packet(HOST, "a", 420)
        # First demonstrate that this mode would repair an unacknowledged tail.
        fds["b"].send(reply)
        gate.to_a.get(timeout=3)
        gate.to_a.get(timeout=3)
        active(nodes)

        # Give B the first half of an authorized packet. Reserve the rest in
        # the relay so that a later arrival cannot complete it after regrant.
        fds["a"].send(packet("a", HOST, 1280))
        fragments = [gate.to_b.get(timeout=3) for _ in range(2)]
        b = nodes["b"]
        prior = int(b.snapshot()[1]["a"]["rejected"])
        gate.sock.sendto(fragments[0], gate.b)
        quiet(fds, 0.03)

        # Now leave B an unacknowledged *outbound* packet as well.
        fds["b"].send(reply)
        gate.to_a.get(timeout=3)
        apply(lab, root, b, revoke)
        check(int(b.snapshot()[1]["a"]["rejected"]) > prior, "stale assembly retained")
        deliver(fds, "c", "b", v6=True)
        apply(lab, root, b, restore)
        for part in [fragments[1], *fragments]:
            gate.sock.sendto(part, gate.b)
        quiet(fds, 0.6)
        check(gate.to_a.empty(), "old gateway datagram was repaired after withdrawal")
        gate.hold.clear()
        routed(fds, 1280)
        deliver(fds, "a", "b", v6=True)
        quiet(fds)


class StreamGate:
    """A TCP hop that can stop reading until its previous writer has aborted."""

    def __init__(self, stack, lab):
        self.target = (LOCAL, lab.bases["b"])
        self.sock = stack.enter_context(socket.socket())
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        self.sock.bind((LOCAL, 0))
        self.sock.listen()
        self.hold = threading.Event()
        self.frozen = threading.Event()
        self.release = threading.Event()
        self.aborted = threading.Event()
        self.stop = threading.Event()
        worker(stack, self.forward, self.stop)

    def forward(self):
        while not self.stop.is_set():
            if not select.select([self.sock], [], [], 0.02)[0]:
                continue
            left, _ = self.sock.accept()
            with left:
                try:
                    with socket.create_connection(self.target, timeout=2) as right:
                        self.pump(left, right)
                except (ConnectionRefusedError, ConnectionResetError, BrokenPipeError):
                    # Peers start independently. Their next dial may succeed.
                    continue

    def pump(self, left, right):
        left.settimeout(1)
        while not self.stop.is_set():
            if self.hold.is_set():
                self.frozen.set()
                if not self.release.wait(0.02):
                    continue
                # Drain only this isolated test hop. The process must have
                # closed the old connection before we allow another stream.
                try:
                    while left.recv(65536):
                        pass
                except ConnectionResetError:
                    pass
                self.aborted.set()
                self.hold.clear()
                return
            for src in select.select([left, right], [], [], 0.02)[0]:
                data = src.recv(65536)
                if not data:
                    return
                (right if src is left else left).sendall(data)


def streams(binary):
    with control(binary, transport="tcp") as lab, contextlib.ExitStack() as stack:
        gate = StreamGate(stack, lab)
        root, revoke, restore = prepare(lab, "a", gate.sock.getsockname()[1], udp=False)
        # Fill the stalled TCP sender before its health probes expire. The
        # simulated TUN must support a burst even on a 4 KiB Darwin socket.
        nodes, fds = start(stack, binary, root, "abc", buffered=True)
        active(nodes)
        routed(fds, 1280)
        gate.hold.set()
        check(gate.frozen.wait(2), "failed to stall the TCP test hop")
        a = nodes["a"]

        def queued():
            return int(path_snapshot(a, "b")[1]["queued_bytes"])

        # Kernels have different send buffer sizes. Stop at the first batch
        # that actually queues user-space records, with a fixed upper bound.
        raw = packet("a", HOST, 1280)
        sent = blocked = peak = 0
        threshold = 64 * 1024
        deadline = time.monotonic() + 3
        for batch in range(1, 33):
            while sent < batch * 160 and time.monotonic() < deadline:
                try:
                    fds["a"].send(raw)
                    sent += 1
                except OSError as error:
                    # ENOBUFS is backpressure on the test adapter, not a send.
                    if error.errno != errno.ENOBUFS:
                        raise
                    blocked += 1
                    paced_wait(0.0002)
            # A fast burst can race the first async write completion. The
            # backlog must survive a second snapshot with no new test input.
            pending = queued()
            if pending >= threshold:
                peak = max(peak, min(pending, queued()))
            if peak >= threshold or time.monotonic() >= deadline:
                break
        check(
            peak >= threshold,
            f"no TCP backlog on stalled path: {sent=} {blocked=} {peak=}",
        )

        apply(lab, root, a, revoke)
        check(queued() == 0, "pending TCP records survived withdrawal")
        deliver(fds, "a", "c", v6=True)
        gate.release.set()
        check(gate.aborted.wait(2), "old TCP stream still open")
        active(nodes)
        fds["a"].send(raw)
        quiet(fds)
        deliver(fds, "a", "b")
        apply(lab, root, a, restore)
        active(nodes)
        routed(fds, 1280)
        quiet(fds)


if __name__ == "__main__":
    binary = Path(sys.argv[1]).resolve()
    datagrams(binary)
    streams(binary)
