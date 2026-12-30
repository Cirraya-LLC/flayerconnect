"""Common node lifecycle and generated plans for the two IP overlay suites."""

import contextlib
import signal
import socket
import subprocess
import tempfile
import time
from pathlib import Path

from integration import LOCAL, Child, check, paced_wait
from mesh import reserve


def buffered_pair():
    # Darwin's default Unix datagram receive buffer can be only 4 KiB.
    pair = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    try:
        for sock in pair:
            for option in (socket.SO_RCVBUF, socket.SO_SNDBUF):
                sock.setsockopt(socket.SOL_SOCKET, option, 128 * 1024)
    except BaseException:
        for sock in pair:
            sock.close()
        raise
    return pair


def address(name, v6=False):
    return ("fd42:1234::" if v6 else "100.80.0.") + str(ord(name) - ord("a") + 1)


@contextlib.contextmanager
def bundle(
    binary,
    names="ab",
    *,
    transport="udp",
    dual_path=False,
    v4=True,
    v6=True,
    links=None,
    settings=(),
):
    with tempfile.TemporaryDirectory() as work:
        directory = Path(work)
        plan, root = directory / "plan", directory / "network"
        options = [
            "mtu 1500",
            f"transport {transport}",
            "probe-ms 75",
            *settings,
        ]
        if v4:
            options.append("ipv4 100.80.0.0/24")
        if v6:
            options.append("ipv6 fd42:1234::/64")
        if transport == "udp":
            options.append("path-mtu 576")
        if dual_path:
            options += ["mode duplicate", "rekey-seconds 5"]
        if links is None:
            ports = iter(reserve(len(names) * (2 if dual_path else 1), len(names), []))
            links = []
            for i, name in enumerate(names, 1):
                links.append(f"node {name} {LOCAL}:{next(ports)} {i}")
                if dual_path:
                    links.append(f"link {name} 2 {LOCAL}:{next(ports)}")
        plan.write_text("\n".join(options + links) + "\n")
        subprocess.run([binary, "network", "init", plan, root], check=True)
        for name in names:
            subprocess.run([binary, "check", root / name], check=True)
        yield root


def replace(path, text):
    temporary = path.with_suffix(".new")
    temporary.touch(mode=0o600, exist_ok=False)
    temporary.write_text(text)
    temporary.replace(path)


def setting(text, key, value):
    (previous,) = (line for line in text.splitlines() if line.startswith(key + " "))
    check(previous != f"{key} {value}", f"unchanged {key} setting")
    return text.replace(previous + "\n", f"{key} {value}\n")


class Node(Child):
    """Run a complete directory without overwriting its generated credentials."""

    def __init__(self, binary, directory, *, tun_fd):
        self.name = directory.name
        self.path = directory / "flayer.local.conf"
        self.log = directory.parent.parent / f"{self.name}.log"
        args = [binary, "run", directory]
        if tun_fd is not None:
            args += ["--tun-fd", str(tun_fd)]
        with self.log.open("w") as output:
            self.process = subprocess.Popen(
                args,
                pass_fds=() if tun_fd is None else (tun_fd,),
                stdout=output,
                stderr=subprocess.STDOUT,
            )

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        try:
            self.stop()
        finally:
            if exc is not None or self.process.returncode:
                print(self.log.read_text())

    def request(self, signum, expected):
        old = self.log.read_text().count(expected)
        self.process.send_signal(signum)
        self.wait(expected, old + 1)

    def reload(self, expected="reloaded"):
        self.request(signal.SIGUSR2, expected)

    def snapshot(self):
        self.request(signal.SIGUSR1, "summary ")
        text = self.log.read_text().rpartition("snapshot version=1 role=network")[2]
        peers = {}
        for row in text.splitlines():
            if row.startswith("network_peer "):
                info = dict(column.split("=", 1) for column in row.split()[1:])
                peers[info["peer"]] = info
        stats = self.stats()
        check(len(peers) == stats["peers"], "incomplete network snapshot")
        return stats, peers


def active(nodes, live=1, *, timeout=8):
    for name, node in nodes.items():
        deadline = time.monotonic() + timeout
        while True:
            stats, peers = node.snapshot()
            check(set(peers) == set(nodes) - {name}, "wrong peer list")
            if stats["online"] == len(peers) and all(
                p["state"] == "active" and int(p["live"], 0) == live
                for p in peers.values()
            ):
                break
            check(time.monotonic() < deadline, f"{name} peers not ready: {peers}")
            paced_wait(0.05)


def path_snapshot(node, peer=None):
    """Return per-path counters for one overlay peer without exposing addresses."""
    _, peers = node.snapshot()
    if peer is None:
        (peer,) = peers
    check(peer in peers, "unknown peer in path snapshot")
    snapshot = node.log.read_text().rpartition("snapshot version=1 role=network")[2]
    rows = {}
    for row in snapshot.splitlines():
        if row.startswith("network_path "):
            fields = dict(token.split("=", 1) for token in row.split()[1:])
            check(fields["peer"] in peers, "path attached to the wrong peer")
            check(":" not in row and ".key" not in row, "underlay metadata in snapshot")
            if fields["peer"] != peer:
                continue
            identity = int(fields["id"])
            check(identity not in rows, "duplicate path counters")
            rows[identity] = fields
    return rows
