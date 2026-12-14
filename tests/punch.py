"""Two loopback NATs. Each inbound tuple opens only after the reverse packet."""

import contextlib
import os
import select
import socket
import subprocess
import sys
import tempfile
import threading
import time

from integration import (
    LOCAL,
    Child,
    Lab,
    check,
    expect_quiet,
    ports,
    udp_roundtrip,
)
from reconfigure import exchange, pair
from services import backend


class NatPair:
    def __init__(self, stack):
        def bind():
            s = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            s.bind((LOCAL, 0))
            return s

        self.front = [bind(), bind()]
        self.public = [bind(), bind()]
        self.fresh = bind()
        self.rebind = threading.Event()
        self.disabled = threading.Event()
        self.drop_once = threading.Event()
        self.stop = threading.Event()
        self.direct = [0, 0]
        self.control = []
        self.dropped = 0
        self.error = None

    def run(self, server, private):
        opened = [None, None]
        try:
            while not self.stop.is_set():
                if self.rebind.is_set():
                    self.public[0] = self.fresh
                    self.rebind.clear()
                    opened = [None, None]
                for sock in select.select(self.front + self.public, [], [], 0.02)[0]:
                    data, source = sock.recvfrom(2048)
                    if sock in self.front:
                        i = self.front.index(sock)
                        check(source == private[i], "unexpected registration source")
                        check(len(data) == 98, "data sent to rendezvous")
                        self.public[i].sendto(data, server)
                        continue
                    i = self.public.index(sock)
                    if source == server:
                        self.control.append((i, data))
                        self.front[i].sendto(data, private[i])
                        continue
                    j = 1 - i
                    if source != private[j]:
                        continue
                    opened[j] = sock.getsockname()
                    if (
                        self.disabled.is_set()
                        or opened[i] != self.public[j].getsockname()
                    ):
                        self.dropped += 1
                        continue
                    if self.drop_once.is_set() and len(data) > 94:
                        self.drop_once.clear()
                        continue
                    self.public[j].sendto(data, private[i])
                    self.direct[j] += 1
        except (OSError, AssertionError) as error:
            self.error = error

    def start(self, stack, server, private):
        thread = threading.Thread(target=self.run, args=(server, private))
        thread.start()

        def close():
            self.stop.set()
            thread.join(2)
            check(not thread.is_alive(), "NAT harness stalled")
            if self.error:
                raise self.error

        stack.callback(close)


def launch(lab, name, config):
    child = Child(lab.binary, lab.root, name, config)
    lab.children.append(child)
    child.wait("ready")
    return child


def run(stack, lab, nat, protocol):
    private = [(LOCAL, lab.links[i]) for i in (0, 2)]
    server = (LOCAL, lab.links[1])
    for name in ("registry", "wrong"):
        subprocess.run(
            [lab.binary, "keygen", str(lab.root / f"{name}.key")], check=True
        )

    def registry(key):
        return lab.child(
            key, f"role rendezvous\nlisten {LOCAL}:{server[1]}\nkey-file {key}.key"
        )

    wrong = registry("wrong")
    backup = lab.child(
        "backup",
        f"""role rendezvous
listen {LOCAL}:{lab.links[4]}
key-file registry.key
relay-paths 2
relay-limit 8000000""",
    )
    if protocol == "tcp":
        lab.kind = socket.SOCK_STREAM
        lab.app, lab.origin = ports(lab.kind, 2)
        lab.protocol = protocol
    target = backend(stack, lab, lab.origin)
    nat.start(stack, server, private)

    def config(i):
        listen = lab.app if i == 0 else lab.origin
        rule = f"rule {LOCAL}/32 best all" if i == 0 else ""
        return f"""protocol {protocol}
transport udp
role {"entry" if i == 0 else "exit"}
key-file test.key
service {LOCAL}:{listen}
probe-ms 60
path 1 direct {LOCAL}:{private[i][1]} {LOCAL}:{nat.front[i].getsockname()[1]}
punch 1 registry.key {LOCAL}/32 300
path 2 backup {LOCAL}:{lab.links[3 + 2 * i]} {LOCAL}:{lab.links[4]}
via 2 registry.key 300
standby 2
{rule}
"""

    lab.exit = launch(lab, "exit", config(1))
    lab.entry = launch(lab, "entry", config(0))
    both = (lab.entry, lab.exit)
    for node in both:
        node.wait("path-up id=2 ")
        check(
            "punch-peer" not in node.log.read_text(), "wrong registration key accepted"
        )
    if protocol == "tcp":
        stream = pair(stack, target, lab.app)

        def transfer():
            exchange(stream, os.urandom(96 * 1024))
    else:
        peers = set()
        client = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        client.connect((LOCAL, lab.app))
        client.settimeout(3)

        def transfer():
            for length in (0, 17, 1100):
                peers.add(udp_roundtrip(client, target, os.urandom(length)))
            check(len(peers) == 1, "NAT change replaced UDP target mapping")

    transfer()
    wrong.stop()
    check(wrong.stats()["rejected"] >= 1, "wrong key was not tested")
    lab.protocol = "udp"
    registry_node = registry("registry")
    for node in both:
        node.wait("path-up id=1 ")
    initial = [node.traffic(2)["tx_payload_bytes"] for node in both]
    transfer()
    check(nat.dropped > 0 and min(nat.direct) > 0, "simulated filters not exercised")
    for n, node in enumerate(both):
        values = node.traffic(1)
        check(values["tx_payload_bytes"] > 0, "direct path unused")
        check(
            values["tx_punch_bytes"] > 0 and values["rx_punch_bytes"] > 0, "no controls"
        )
        check(
            values["tx_flow_bytes"]
            + values["tx_probe_bytes"]
            + values["tx_punch_bytes"]
            == values["tx_bytes"],
            "traffic accounting",
        )
        check(node.traffic(2)["tx_payload_bytes"] == initial[n], "backup still used")

    if protocol == "tcp":
        nat.drop_once.set()
        transfer()
        check(not nat.drop_once.is_set(), "failed to drop a payload")
    nat.disabled.set()
    if protocol == "tcp":
        transfer()
    for node in both:
        node.wait("path-down id=1")
    transfer()
    for n, node in enumerate(both):
        check(node.traffic(2)["tx_payload_bytes"] > initial[n], "fallback failed")
    old_replies = list(nat.control)
    nat.rebind.set()
    lab.exit.wait("punch-peer id=1", 2)
    nat.disabled.clear()
    for node in both:
        node.wait("path-up id=1 ", 2)
    registry_node.stop()
    backup.stop()
    check(0 < backup.stats()["relay_bytes"] < 8000000, "unexpected relay amount")
    for i, packet in old_replies:
        nat.front[i].sendto(packet, private[i])
    for node in both:
        node.wait("path-down id=2")
    transfer()
    check(lab.exit.log.read_text().count("punch-peer id=1") == 2, "stale response")
    previous = lab.entry.path.read_text()
    lab.entry.replace_config(
        previous.replace("registry.key", "test.key"), "reload-rejected"
    )
    lab.entry.replace_config(
        previous.replace("registry.key", "wrong.key"), "reload-rejected"
    )
    transfer()
    expect_quiet(target)
    result = lab.finish()
    if protocol == "tcp":
        check(result[0]["retries"] > 0, "missing data was never retransmitted")
    for stats in result:
        check(stats["opened"] == 1, "extra application connection")


def limits(lab):
    # Both the registration and its proof are subject to the encrypted path cap.
    server = lab.links[1]
    server_node = lab.child(
        "limit-registry",
        f"role rendezvous\nlisten {LOCAL}:{server}\nkey-file registry.key",
    )
    cfg = f"""role entry
protocol udp
key-file test.key
service {LOCAL}:{lab.app}
rule {LOCAL}/32 best all
probe-ms 60
path 1 limited {LOCAL}:{lab.links[0]} {LOCAL}:{server} 0 98
punch 1 registry.key {LOCAL}/32 250
"""
    child = launch(lab, "capped", cfg)
    child.wait("budget-exhausted id=1")
    time.sleep(0.35)
    stats = child.traffic(1)
    check(
        stats["tx_bytes"] == stats["tx_punch_bytes"] == 98, "registration exceeded cap"
    )
    child.stop()
    other = launch(
        lab,
        "wrong-scope",
        cfg.replace(" 0 98", "").replace(
            f"registry.key {LOCAL}/32", "registry.key 192.0.2.0/24"
        ),
    )
    peer = launch(
        lab,
        "scope-peer",
        cfg.replace("role entry", "role exit")
        .replace(f"rule {LOCAL}/32 best all", "")
        .replace(f":{lab.links[0]} ", f":{lab.links[2]} ")
        .replace(" 0 98", ""),
    )
    peer.wait("punch-peer id=1")
    time.sleep(0.45)
    check("punch-peer" not in other.log.read_text(), "peer outside permitted network")
    other.stop()
    peer.stop()
    server_node.stop()


def ipv6(lab):
    with contextlib.ExitStack() as stack:
        selected = []
        for _ in range(3):
            sock = stack.enter_context(
                socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
            )
            sock.bind(("::1", 0))
            selected.append(sock.getsockname()[1])
    address = f"[::1]:{selected[0]}"
    registry = lab.child(
        "registry-v6", f"role rendezvous\nlisten {address}\nkey-file registry.key"
    )
    with contextlib.ExitStack() as stack:
        target = backend(stack, lab, lab.origin)
        client = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        client.connect((LOCAL, lab.app))
        client.settimeout(3)
        nodes = []
        for i, side in enumerate(("entry", "exit")):
            node = lab.child(
                side + "-v6",
                f"""role {side}
key-file test.key
service {LOCAL}:{lab.origin if i else lab.app}
path 32 direct [::1]:{selected[i + 1]} {address}
punch 32 registry.key ::1/128 250
probe-ms 60
{"rule 127.0.0.1/32 duplicate 32" if i == 0 else ""}
""",
            )
            nodes.append(node)
        for node in nodes:
            node.wait("path-up id=32 ")
        udp_roundtrip(client, target, b"mapped IPv6 endpoint")
        for node in nodes:
            node.stop()
    registry.stop()


def main(binary, protocol):
    with (
        tempfile.TemporaryDirectory(prefix="flayer-punch-") as root,
        contextlib.ExitStack() as stack,
    ):
        nat = NatPair(stack)
        lab = Lab(root, "udp", binary)
        failed = True
        try:
            run(stack, lab, nat, protocol)
            stack.close()
            if protocol == "udp":
                limits(lab)
                ipv6(lab)
            failed = False
        finally:
            lab.cleanup(failed)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
