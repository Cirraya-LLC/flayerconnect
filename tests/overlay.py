"""Unprivileged full-process IP tests. All links use loopback or socketpair."""

import contextlib
import itertools
import queue
import select
import socket
import struct
import subprocess
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from ipaddress import ip_address

from integration import LOCAL, Child, check
from mesh import reserve
from overlay_tools import Node, active, address, buffered_pair, bundle, replace, setting


def checksum(data):
    data += b"\0" * (len(data) % 2)
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return 65535 - total


def packet(src, dst, size=96, v6=False):
    """Make distinct, checksummed inner UDP datagrams, including IPv6 UDP."""
    src, dst = (
        ip_address(address(x, v6) if len(x) == 1 else x).packed for x in (src, dst)
    )
    length = size - (40 if v6 else 20)
    if v6:
        head = struct.pack("!IHBB", 6 << 28, length, 17, 64) + src + dst
        pseudo = src + dst + struct.pack("!I3xB", length, 17)
    else:
        head = (
            struct.pack("!BBHHHBBH", 0x45, 0, size, 27, 0x4000, 64, 17, 0) + src + dst
        )
        head = head[:10] + struct.pack("!H", checksum(head)) + head[12:]
        pseudo = src + dst + struct.pack("!BBH", 0, 17, length)
    body = (b"flayer overlay test/" * (length // 20 + 1))[: length - 8]
    udp = struct.pack("!HHHH", 42000, 3030 + size, length, 0) + body
    return head + udp[:6] + struct.pack("!H", checksum(pseudo + udp) or 65535) + body


def start_node(stack, binary, directory, *, buffered=False):
    link, child = (
        buffered_pair()
        if buffered
        else socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    )
    stack.enter_context(link)
    link.settimeout(3)
    with child:
        node = stack.enter_context(Node(binary, directory, tun_fd=child.fileno()))
    return node, link


def start(stack, binary, root, names, *, buffered=False):
    nodes, fds = {}, {}
    for name in names:
        nodes[name], fds[name] = start_node(
            stack, binary, root / name, buffered=buffered
        )
    for node in nodes.values():
        node.wait("ready")
    return nodes, fds


def quiet(fds, seconds=0.15):
    readable = select.select(list(fds.values()), [], [], seconds)[0]
    wrong = [name for name, link in fds.items() if link in readable]
    check(not wrong, f"unexpected or duplicate IP packet at {wrong}")


def deliver(fds, src, dst, size=96, v6=False):
    raw = packet(src, dst, size, v6)
    fds[src].send(raw)
    check(fds[dst].recv(2048) == raw, f"{src} to {dst} changed {size}-byte packet")


def mesh(binary):
    sizes = (48, 408, 409, 809, 1280, 1500)
    for transport in ("udp", "tcp"):
        with (
            bundle(binary, "abc", transport=transport) as root,
            contextlib.ExitStack() as stack,
        ):
            nodes, fds = start(stack, binary, root, "abc")
            active(nodes)
            for src, dst in itertools.permutations(fds, 2):
                for v6 in (False, True):
                    for size in sizes:
                        deliver(fds, src, dst, size, v6)
            quiet(fds)
            for node in nodes.values():
                stats, _ = node.snapshot()
                check(
                    stats["tx_packets"] == stats["rx_packets"] == 4 * len(sizes),
                    "packet accounting",
                )
                check(
                    stats["tx_bytes"] == stats["rx_bytes"] == 4 * sum(sizes),
                    "byte accounting",
                )

            # All of these records arrive from A's TUN. Neither a third node's
            # source nor an unrelated address can select a valid tunnel.
            rejected = 0
            for v6 in (False, True):
                valid = packet("a", "b", v6=v6)
                invalid = [
                    packet("c", "b", v6=v6),
                    packet("d", "b", v6=v6),
                    packet("a", "d", v6=v6),
                    packet("a", "a", v6=v6),
                    valid[:15],
                    valid[:-1],
                    valid + b"\0",
                    b"\x70" + valid[1:],
                ]
                if v6:
                    # A zero hop limit and an unsupported routing header.
                    invalid += [
                        valid[:7] + b"\0" + valid[8:],
                        valid[:6] + b"\x2b" + valid[7:],
                    ]
                else:
                    invalid.append(valid[:10] + bytes([valid[10] ^ 1]) + valid[11:])
                rejected += len(invalid)
                # Empty and over-MTU records must be discarded by the adapter
                # itself before reaching network-layer accounting.
                for bad in [*invalid, b"", packet("a", "b", 1501, v6)]:
                    fds["a"].send(bad)
                quiet(fds)
                deliver(fds, "a", "b", 1280, v6)
            quiet(fds)
            stats, _ = nodes["a"].snapshot()
            check(
                stats["tx_packets"] == 4 * len(sizes) + 2
                and stats["dropped"] == stats["invalid_ip"] == rejected,
                "invalid packets admitted",
            )


class Gate:
    """A UDP hop with a switch, and a queue for unchanged encrypted fragments."""

    def __init__(self, stack, root, index):
        self.sock = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
        self.sock.bind((LOCAL, 0))
        self.sock.settimeout(0.05)
        self.left, self.right = [
            self.redirect(root / a / f"{b}.conf", index) for a, b in ("ab", "ba")
        ]
        self.frames = 0
        self.drop_one = threading.Event()
        self.dropped = threading.Event()
        self.block = threading.Event()
        self.stop = threading.Event()
        self.hold = threading.Event()
        self.parts = queue.Queue()
        task = stack.enter_context(ThreadPoolExecutor(1)).submit(self.forward)
        stack.callback(task.result, 2)
        stack.callback(self.stop.set)

    def redirect(self, path, index):
        text = path.read_text()
        (old,) = (s for s in text.splitlines() if s.startswith(f"path {index} "))
        row = old.split()
        host, port = row[3].split(":")
        check(host == LOCAL and row[4].startswith(LOCAL + ":"), "nonlocal path")
        row[4] = f"{LOCAL}:{self.sock.getsockname()[1]}"
        replace(path, text.replace(old, " ".join(row)))
        return host, int(port)

    def forward(self):
        while not self.stop.is_set():
            try:
                raw, src = self.sock.recvfrom(65535)
            except TimeoutError:
                continue
            check(src in (self.left, self.right), "unexpected link endpoint")
            # Reserve IPv6, UDP and the relay wrapper even on IPv4 loopback.
            check(len(raw) + 74 <= 576, "record exceeds configured path MTU")
            self.frames += 1
            if self.block.is_set() or self.drop_one.is_set():
                self.drop_one.clear()
                self.dropped.set()
                continue
            if (
                self.hold.is_set()
                and src == self.left
                and len(raw) > 256
                and not raw.startswith(b"FLY3KEX1")
            ):
                self.parts.put(raw)
            else:
                self.sock.sendto(raw, self.right if src == self.left else self.left)

    def replay(self, raw):
        self.sock.sendto(raw, self.right)


def idle(binary):
    """One missing reply needs confirmation on that path alone."""
    p, q, r, s = reserve(4, 2, [])
    links = [
        f"node a {LOCAL}:{p} 1",
        f"link a 2 {LOCAL}:{q}",
        f"node b {LOCAL}:{r} 2",
        f"link b 2 {LOCAL}:{s}",
    ]
    with (
        bundle(binary, links=links, settings=["mode economy"]) as root,
        contextlib.ExitStack() as stack,
    ):
        for me, peer in ("ab", "ba"):
            replace(
                root / me / "network.local.conf",
                f"idle-probe-ms 2500\nstandby {peer} 2\n",
            )
        primary, backup = (Gate(stack, root, i) for i in (1, 2))
        nodes, fds = start(stack, binary, root, "ab")
        active(nodes, 3)
        deliver(fds, "a", "b")
        deliver(fds, "b", "a")
        for node in nodes.values():
            node.wait("probe-mode idle interval_ms=2500")
        quiet(fds, 0.2)

        # Dropping one ping costs a retry, without taking the path down.
        before = primary.frames
        primary.drop_one.set()
        check(primary.dropped.wait(6), "no scheduled idle probe")
        quiet(fds, 1.0)
        check(primary.frames - before >= 5, "lost idle ping was not retried")
        for node in nodes.values():
            check("path-down" not in node.log.read_text(), "one loss withdrew a path")
        active(nodes, 3)

        # Four more idle intervals would take at least ten seconds. The
        # affected path should use its normal 75 ms confirmation cadence.
        before = backup.frames
        primary.block.set()
        for node in nodes.values():
            node.wait("path-down id=1", timeout=6)
        active(nodes, 2)
        # Allow two ordinary ping/pong rounds for phase and scheduler skew.
        check(
            backup.frames - before <= 8, "healthy standby was probed at the busy rate"
        )
        deliver(fds, "a", "b", 1280, True)
        deliver(fds, "b", "a", 1280)
        quiet(fds)
        primary.block.clear()
        active(nodes, 3)


def paths(binary):
    with bundle(binary, dual_path=True) as root, contextlib.ExitStack() as stack:
        first, second = [Gate(stack, root, i) for i in (1, 2)]
        nodes, fds = start(stack, binary, root, "ab")
        active(nodes, 3)
        deliver(fds, "b", "a", 1500)
        for gate in (first, second):
            gate.hold.set()
        original = packet("a", "b", 1500, True)
        fds["a"].send(original)
        # The 576-byte path MTU leaves at most 408 bytes per record.
        groups = [
            [gate.parts.get(timeout=3) for _ in range(4)] for gate in (first, second)
        ]
        quiet(fds, 0.04)
        for gate, parts in zip((first, second), groups):
            gate.hold.clear()
            for raw in reversed(parts):
                check(original[48:96] not in raw, "plaintext on the underlay")
                gate.replay(raw)
                gate.replay(raw)
        check(fds["b"].recv(2048) == original, "reassembly changed the datagram")
        quiet(fds)
        for raw in groups[0]:
            first.replay(raw)
        quiet(fds)
        check(
            nodes["b"].snapshot()[0]["rx_packets"] == 1, "replicas counted as packets"
        )

        first.block.set()
        deliver(fds, "a", "b", 1500)
        for node in nodes.values():
            node.wait("path-down id=1")
        active(nodes, 2)
        deliver(fds, "b", "a", 1500, True)
        for node in nodes.values():
            node.wait("device-session generation=2", timeout=10)
            _, peers = node.snapshot()
            check(
                int(next(iter(peers.values()))["rotations"]) > 0, "missing key rotation"
            )
        deliver(fds, "a", "b", 1500, True)
        first.block.clear()
        active(nodes, 3)
        second.block.set()
        active(nodes, 1)
        deliver(fds, "b", "a", 1500)
        quiet(fds)
        # The physical link for path 1 still works, but it is no longer allowed.
        for name, peer in ("ab", "ba"):
            path = root / name / f"{peer}.conf"
            replace(path, setting(path.read_text(), "ip-policy", "best 2"))
            nodes[name].reload()
            stats, peers = nodes[name].snapshot()
            check(
                stats["online"] == 0 and int(peers[peer]["enabled"]) == 2,
                "unavailable policy path did not stop forwarding",
            )
        fds["a"].send(packet("a", "b"))
        fds["b"].send(packet("b", "a", v6=True))
        quiet(fds)
        second.block.clear()
        active(nodes, 2)
        quiet(fds)
        deliver(fds, "a", "b", 1500)
        deliver(fds, "b", "a", 1500, True)


def bad_descriptor(binary, directory, link):
    fd = link.fileno()
    result = subprocess.run(
        [binary, "run", directory, "--tun-fd", str(fd)],
        pass_fds=(fd,),
        check=False,
        timeout=3,
        capture_output=True,
        text=True,
    )
    check(
        result.returncode > 0 and "TUN adapter" in result.stderr,
        "invalid descriptor did not fail adapter validation",
    )


def keygen(binary, path):
    return subprocess.check_output([binary, "device-keygen", path], text=True).strip()


def service_isolation(binary, transport):
    # The ordinary UDP service uses the same pinned keys, physical ports and
    # transport. Neither endpoint may pair across payload domains.
    with (
        bundle(binary, transport=transport) as root,
        contextlib.ExitStack() as stack,
        socket.socket(type=socket.SOCK_DGRAM) as target,
    ):
        target.bind((LOCAL, 0))
        config = (root / "b" / "a.conf").read_text()
        service = setting(config, "protocol", "udp").replace(
            "ip-policy best all", f"service {LOCAL}:{target.getsockname()[1]}"
        )
        nodes, fds = start(stack, binary, root, "a")
        peer = Child(binary, root / "b", "service", service)
        try:
            peer.wait("ready")
            for _ in range(4):
                fds["a"].send(packet("a", "b"))
                quiet({**fds, "service": target})
            check(nodes["a"].snapshot()[0]["online"] == 0, "service paired as IP")
            check("path-up" not in peer.log.read_text(), "IP paired as service")
        finally:
            peer.stop()
        nodes["b"], fds["b"] = start_node(stack, binary, root / "b")
        nodes["b"].wait("ready")
        active(nodes)
        quiet(fds)
        deliver(fds, "b", "a", 1500, True)
        deliver(fds, "a", "b")


def trust(binary):
    for transport in ("udp", "tcp"):
        service_isolation(binary, transport)

    with bundle(binary) as root:
        with contextlib.ExitStack() as stack:
            stream, other = socket.socketpair()
            stack.enter_context(other)
            bad_descriptor(binary, root / "a", stack.enter_context(stream))
            unconnected = stack.enter_context(
                socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
            )
            bad_descriptor(binary, root / "a", unconnected)

        top, config = root / "a" / "flayer.local.conf", root / "a" / "b.conf"
        text = top.read_text()
        foreign = keygen(binary, root.parent / "foreign.key")
        # Leave IPv4 intact in the address test. An IPv4 packet must still
        # be rejected when the two endpoints disagree about the IPv6 binding.
        for path, changed in (
            (top, setting(text, "network-id", "12" * 16)),
            (top, setting(text, "mtu", 1280)),
            (top, text.replace(address("b", True), address("c", True))),
            (config, setting(config.read_text(), "peer-key", foreign)),
        ):
            previous = path.read_text()
            replace(path, changed)
            with contextlib.ExitStack() as stack:
                nodes, fds = start(stack, binary, root, "ab")
                for _ in range(3):
                    fds["a"].send(packet("a", "b"))
                    fds["b"].send(packet("b", "a"))
                    quiet(fds)
                for node in nodes.values():
                    check(node.snapshot()[0]["online"] == 0, "foreign session accepted")
            replace(path, previous)
        with contextlib.ExitStack() as stack:
            nodes, fds = start(stack, binary, root, "ab")
            active(nodes)
            deliver(fds, "b", "a")

    with bundle(binary, v6=False) as root, contextlib.ExitStack() as stack:
        nodes, fds = start(stack, binary, root, "ab")
        active(nodes)
        fds["a"].send(packet("a", "b", v6=True))
        quiet(fds)
        deliver(fds, "a", "b")


def reload(binary):
    with bundle(binary, "abc") as root, contextlib.ExitStack() as stack:
        nodes, fds = start(stack, binary, root, "abc")
        active(nodes)
        node = nodes["a"]
        ab, ac = root / "a" / "b.conf", root / "a" / "c.conf"
        pin, original = ab.read_text(), ac.read_text()
        # A later peer fails validation. The earlier revocation must roll back.
        replace(ab, setting(pin, "peer-key", "revoked"))
        replace(ac, original + "invalid-setting 1\n")
        node.reload("reload-rejected")
        deliver(fds, "a", "b")
        deliver(fds, "c", "a", v6=True)
        # This combination parses correctly but changes C's local credential,
        # which requires restarting A. No peer may be updated in this case.
        keygen(binary, root / "a" / "other.key")
        replace(ac, setting(original, "device-key", "other.key"))
        subprocess.run([binary, "check", root / "a"], check=True)
        node.reload("reload-rejected")
        deliver(fds, "b", "a", v6=True)
        deliver(fds, "a", "c")
        replace(ac, original)
        node.reload()
        stats, peers = node.snapshot()
        check(
            stats["online"] == 1 and peers["b"]["state"] == "revoked",
            "wrong revocation",
        )
        fds["a"].send(packet("a", "b", 1500))
        fds["b"].send(packet("b", "a", 1500, True))
        quiet(fds)
        deliver(fds, "a", "c", v6=True)
        deliver(fds, "b", "c")
        replace(ab, pin)
        node.reload()
        active(nodes)
        quiet(fds)
        deliver(fds, "b", "a", 1500, True)
        deliver(fds, "a", "b", 1500)
        check(
            node.snapshot()[1]["c"]["generation"] == peers["c"]["generation"],
            "unaffected peer restarted",
        )

    with bundle(binary) as root, contextlib.ExitStack() as stack:
        nodes, fds = start(stack, binary, root, "a")
        with contextlib.ExitStack() as previous:
            nodes["b"], fds["b"] = start_node(previous, binary, root / "b")
            nodes["b"].wait("ready")
            active(nodes)
            deliver(fds, "b", "a")
        # Reuse both addresses and the physical endpoint. Only an explicit
        # pin change at A should authorize the replacement identity.
        nodes["a"].wait("path-down id=1")
        key = root / "b" / "a.key"
        key.rename(root.parent / "old.key")
        public = keygen(binary, key)
        nodes["b"], fds["b"] = start_node(stack, binary, root / "b")
        nodes["b"].wait("ready")
        fds["b"].send(packet("b", "a"))
        quiet(fds, 0.5)
        check(
            nodes["a"].snapshot()[0]["online"] == 0, "replacement trusted without pin"
        )
        path = root / "a" / "b.conf"
        replace(path, setting(path.read_text(), "peer-key", public))
        nodes["a"].reload()
        active(nodes)
        quiet(fds)
        deliver(fds, "a", "b", 1500)
        deliver(fds, "b", "a", 1500, True)


if __name__ == "__main__":
    scenarios = {
        "mesh": mesh,
        "paths": paths,
        "idle": idle,
        "trust": trust,
        "reload": reload,
    }
    for scenario in sys.argv[2:] or scenarios:
        scenarios[scenario](sys.argv[1])
        print(f"overlay {scenario} passed")
