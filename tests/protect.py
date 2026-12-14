"""Kill actual ingress and egress processes while end applications stay connected."""

import contextlib
import hashlib
import os
import socket
import stat
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor

from integration import (
    LOCAL,
    Child,
    Lab,
    check,
    expect_quiet,
    ports,
    read_exact,
    udp_roundtrip,
)
from reconfigure import exchange, pair
from services import backend


def deployment(lab, mode):
    root = lab.root / "bundle"
    source = lab.root / "protection.conf"
    # Linux routes the full loopback block. Exercise explicit source binding there.
    hosts = (
        [f"127.0.0.{i}" for i in range(2, 8)]
        if sys.platform.startswith("linux")
        else [LOCAL] * 6
    )
    access, origin, a, b, c, d = hosts
    p = lab.links if lab.protocol == "tcp" else ports(socket.SOCK_STREAM, 6)
    plan = f"""access-ip {access}
origin-ip {origin}
protocol {lab.protocol}
service 7 {LOCAL}:{lab.app} {LOCAL}:{lab.origin}
rule 7 {LOCAL}/32 {mode} all
gateway 1 west {a}:{p[0]} {b}:{p[1]} {p[2]}
gateway 2 east {c}:{p[3]} {d}:{p[4]} {p[5]} 80
probe-ms 75
"""

    if lab.protocol == "udp":
        plan += "cipher xsalsa20-poly1305\n"

    def create(text, ok):
        source.write_text(text)
        r = subprocess.run(
            [lab.binary, "protect", source, root],
            capture_output=True,
            text=True,
            check=False,
        )
        check((r.returncode == 0) == ok, f"unexpected generation result {r.stderr}")

    for bad in (
        plan + "cipher unknown\n",
        plan.replace("east", "west"),
        plan.replace(f" {p[5]} 80", f" {p[2]} 80"),
        plan.replace("gateway 2", "gateway 1"),
        plan.replace(f"{mode} all", f"{mode} 1,3"),
        plan + "gateway ../  bad\n",
        plan.replace("access-ip", "missing"),
    ):
        create(bad, False)
        check(not root.exists(), "partial deployment left behind")
    create(plan, True)
    names = ["access", "origin", "in-1", "out-1", "in-2", "out-2"]
    check(set(names) == {f.name for f in root.iterdir()}, "unexpected deployment")
    keys = []
    for name in names:
        part = root / name
        config = part / "flayer.local.conf"
        for item in (part, config, part / "tunnel.key"):
            check(
                stat.S_IMODE(item.stat().st_mode) & 0o077 == 0, "world-readable bundle"
            )
        report = subprocess.check_output([lab.binary, "check", config], text=True)
        suite = "xchacha20-poly1305" if lab.protocol == "tcp" else "xsalsa20-poly1305"
        check(f"cipher={suite}" in report, "inconsistent bundle cipher")
        keys.append((part / "tunnel.key").read_bytes())
    check(keys[::2] == keys[1::2] and len(set(keys)) == 3, "incorrect key separation")
    create(plan, False)
    check(
        (root / "access" / "tunnel.key").read_bytes() == keys[0],
        "existing key overwritten",
    )
    return root


def run(lab, stack, large, mode):
    root = deployment(lab, mode)
    target = backend(stack, lab, lab.origin)
    nodes = {}

    def start(name):
        child = Child(
            lab.binary,
            root / name,
            f"{name}-{len(lab.children)}",
            "",
            ["run", str(root / name / "flayer.local.conf")],
        )
        child.path = root / name / "flayer.local.conf"
        lab.children.append(child)
        child.wait("ready")
        nodes[name] = child
        return child

    for name in ("origin", "out-1", "out-2", "in-1", "in-2", "access"):
        start(name)
    lab.entry = nodes["access"]
    lab.exit = nodes["origin"]
    anchors = lab.entry, lab.exit
    lab.wait_paths()
    tcp = lab.protocol == "tcp"
    if tcp:
        stream = pair(stack, target, lab.app)
        for sock in stream:
            sock.settimeout(12)
        pool = stack.enter_context(ThreadPoolExecutor(max_workers=4))
        exchange(stream, b"established")
        size = 8 * 1024 * 1024 if large else 384 * 1024

        def transfer(fail=None):
            data = [os.urandom(size), os.urandom(size)]
            for i in (0, 1):
                stream[i].sendall(data[i][:4096])
            if fail:
                fail()
            writers = [pool.submit(s.sendall, d[4096:]) for s, d in zip(stream, data)]
            readers = [pool.submit(read_exact, s, size) for s in reversed(stream)]
            for future in writers:
                future.result()
            for expected, future in zip(data, readers):
                check(
                    hashlib.sha256(future.result()).digest()
                    == hashlib.sha256(expected).digest(),
                    "stream changed",
                )
    else:
        client = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        client.connect((LOCAL, lab.app))
        client.settimeout(6)
        seen = set()
        serial = 0

        def transfer(fail=None):
            nonlocal serial
            for n in range(100):
                if fail and n == 20:
                    fail()
                data = serial.to_bytes(8, "big") + os.urandom(1092)
                serial += 1
                seen.add(udp_roundtrip(client, target, data))
            check(len(seen) == 1, "mapping moved at target")

    def replace_gateway(name, path):
        # Move the stopped gateway, then retarget only its two neighbours.
        # On Linux also change the loopback source IP required at the receiver.
        incoming = name.startswith("in-")
        stopped = nodes[name].path
        config = stopped.read_text()
        line = next(
            row
            for row in config.splitlines()
            if row.startswith("service " if incoming else "path ")
        )
        address = line.split()[1 if incoming else 3]
        host = address.rsplit(":", 1)[0]
        new_host = (
            f"127.0.0.{(30 if incoming else 40) + path}"
            if sys.platform.startswith("linux")
            else host
        )
        replacement = f"{new_host}:{ports(socket.SOCK_STREAM, 1)[0]}"
        stopped.write_text(config.replace(address, replacement).replace(host, new_host))
        caller = nodes["access" if incoming else f"in-{path}"]
        caller.replace_config(caller.path.read_text().replace(address, replacement))
        if new_host != host:
            acceptor = nodes[f"out-{path}" if incoming else "origin"]
            acceptor.replace_config(
                acceptor.path.read_text().replace(f"{host}:0", f"{new_host}:0")
            )

    transfer()
    attempts = {1: 1, 2: 1}
    for name in ("in-1", "out-2", "out-1", "in-2"):
        path = int(name[-1])

        def crash(name=name):
            nodes[name].stop(crash=True)

        transfer(crash)
        for node in anchors:
            node.wait(f"path-down id={path}", attempts[path], timeout=10)
        transfer()
        replace_gateway(name, path)
        start(name)
        attempts[path] += 1
        for node in anchors:
            node.wait(f"path-up id={path} ", attempts[path], timeout=10)
    if tcp:
        # A bounded interval with no live gateways stalls delivery. The same
        # stream and pending bytes resume once either gateway pair returns.
        for name in ("in-1", "in-2"):
            nodes[name].stop(crash=True)
        for node in anchors:
            for path, count in attempts.items():
                node.wait(f"path-down id={path}", count, timeout=10)
        message = os.urandom(8000)
        stream[0].sendall(message)
        expect_quiet(stream[1])
        start("in-1")
        check(
            read_exact(stream[1], len(message)) == message, "resume lost pending bytes"
        )
        stream[0].shutdown(socket.SHUT_WR)
        check(stream[1].recv(1) == b"", "missing FIN")
        stream[1].sendall(b"tail")
        stream[1].shutdown(socket.SHUT_WR)
        check(
            read_exact(stream[0], 4) == b"tail" and stream[0].recv(1) == b"",
            "bad half close",
        )
    else:
        transfer()
        print("distinct UDP round trips", serial)
    expect_quiet(target)
    for metrics in lab.finish():
        check(metrics["opened"] == 1, "more than one application connection")
        if mode == "duplicate":
            check(metrics["duplicates"] > 0, "redundant gateway not used")
        else:
            check(metrics["duplicated"] == 0, "continuous copies in economy mode")


def main(binary, protocol, large, mode="duplicate"):
    with (
        tempfile.TemporaryDirectory(prefix="flayer-protect-") as root,
        contextlib.ExitStack() as stack,
    ):
        lab = Lab(root, protocol, binary)
        failed = True
        try:
            run(lab, stack, large, mode)
            failed = False
        finally:
            lab.cleanup(failed)


if __name__ == "__main__":
    main(
        sys.argv[1],
        sys.argv[2],
        "--large" in sys.argv,
        "economy" if "--economy" in sys.argv else "duplicate",
    )
