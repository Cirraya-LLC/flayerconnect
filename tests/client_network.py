"""Two isolated Linux hosts with translated UDP endpoints and live NAT changes."""

import contextlib
import os
import select
import socket
import subprocess
import sys
import tempfile
import threading
import time

from integration import LOCAL, Lab, check, udp_roundtrip
from ip_network import enter, new_network
from mesh import reserve
from reconfigure import exchange, pair
from services import backend


class Translator:
    """A separate outside mapping per flow, with no unsolicited inbound route."""

    def __init__(self, stack, private, public, port):
        def bind(ip, number):
            s = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
            s.bind((ip, number))
            return s

        enter(private)
        self.local = bind(LOCAL, port)
        enter(public)
        self.outside = [bind("127.0.0.2", 0), bind("127.0.0.3", 0)]
        check(
            self.outside[0].getsockname() != self.outside[1].getsockname(),
            "same mapping",
        )
        self.current = 0
        self.sent = 0
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()
        stack.callback(self.close)

    def close(self):
        self.stop.set()
        self.thread.join(1)
        check(not self.thread.is_alive(), "translation loop stalled")

    def run(self):
        destination = self.local.getsockname()
        client = None
        while not self.stop.is_set():
            readable, _, _ = select.select([self.local, *self.outside], [], [], 0.03)
            for s in readable:
                data, source = s.recvfrom(1800)
                if s == self.local:
                    client = source
                    self.outside[self.current].sendto(data, destination)
                    self.sent += 1
                elif (
                    client and s == self.outside[self.current] and source == destination
                ):
                    self.local.sendto(data, client)


def run(stack, lab, left, right):
    c, g1, g2, d = reserve(4, 2, [lab.app, lab.origin])

    def cli(*args):
        subprocess.run([lab.binary, *args], cwd=lab.root, check=True)

    cli("keygen", "client.key")
    cli("keygen", "measure.key")
    (lab.root / "graph.mesh").write_text(f"""client 0.0.0.0:{c}
exit {LOCAL}:{d}
layers 2
member 1 1 gate1 {LOCAL}:{g1} west
member 1 2 gate2 {LOCAL}:{g2} east
""")
    common = "mesh-file graph.mesh\nmeasure-key measure.key\nmeasure-ms 250\n"
    routes = []
    ingress = []
    for path, base in enumerate([g1, g2], start=1):
        routes.append(
            [Translator(stack, left, right, port) for port in [base, base + path]]
        )
        cli("pool", "ingress-key", "client.key", f"{LOCAL}:{base}", f"gate{path}.key")
        enter(right)
        ingress.append(
            lab.child(
                f"gate{path}",
                common + f"role transit\nself gate{path}\naccess-key gate{path}.key",
            )
        )
    target = backend(stack, lab, lab.origin)
    end = common + "key-file test.key\nprobe-ms 60\n"
    lab.exit = lab.child("exit", end + f"role exit\nservice {LOCAL}:{lab.origin}")
    enter(left)
    lab.entry = lab.child(
        "entry",
        end
        + f"role entry\nservice {LOCAL}:{lab.app}\naccess-key client.key\nrule {LOCAL}/32 duplicate all",
    )
    lab.wait_paths()
    if lab.protocol == "udp":
        s = stack.enter_context(socket.socket(type=lab.kind))
        s.settimeout(3)
        s.connect((LOCAL, lab.app))
        peer = udp_roundtrip(s, target, b"start")

        def send(msg):
            check(udp_roundtrip(s, target, msg) == peer, "origin UDP source changed")
    else:
        conn = pair(stack, target, lab.app)

        def send(msg):
            exchange(conn, msg)

    send(b"before")
    for i, route in enumerate(routes, start=1):
        before = time.monotonic()
        for mapping in route:
            mapping.current = 1
        for n in range(100):
            send(bytes([i, n]) * 370)
            time.sleep(0.004)
        lab.entry.wait(f"path-down id={i}")
        ingress[i - 1].wait(f"access-ready id={i}", 2, timeout=3)
        for child in [lab.entry, lab.exit]:
            child.wait(f"path-up id={i} ", 2, timeout=3)
        print(
            lab.protocol,
            "new client tuple on",
            i,
            "verified in",
            round(time.monotonic() - before, 3),
        )
        baseline = lab.entry.traffic(i)["tx_payload_bytes"]
        send(b"after")
        check(
            lab.entry.traffic(i)["tx_payload_bytes"] > baseline,
            "recovered path never used",
        )
        check(route[0].sent and route[1].sent, "no control or data path")
    for metrics in lab.finish():
        check(metrics["opened"] == 1, "application session changed")


if __name__ == "__main__":
    if not hasattr(os, "setns"):
        sys.exit(77)
    for protocol in ("tcp", "udp"):
        with contextlib.ExitStack() as stack, tempfile.TemporaryDirectory() as tmp:
            left, right = new_network(stack), new_network(stack)
            lab = Lab(tmp, protocol, sys.argv[1])
            failed = True
            try:
                run(stack, lab, left, right)
                failed = False
            finally:
                lab.cleanup(failed)
