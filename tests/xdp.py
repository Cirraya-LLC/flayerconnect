"""Fixed UDP XDP relay. Only attach to new veth devices in disposable namespaces."""

import contextlib
import os
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from integration import Child, check, expect_quiet, ports
from ip_events import ip
from ip_network import connect, enter, new_network
from kernel import rows
from quotas import quota, run

BINARY = Path(sys.argv[1]).resolve()
REQUIRE = os.getenv("FLAYER_TEST_REQUIRE_XDP") == "1"


def options(root):
    first, second, listen = ports(socket.SOCK_DGRAM, 3)
    cfg = f"""role relay
protocol udp
listen 127.0.0.1:{listen}
left 127.0.0.1:{first}
right 127.0.0.1:{second}
xdp auto missingdev
"""
    file = root / "check.conf"
    for bad in ("other", "native a b", "auto missingdev\nxdp native lo"):
        file.write_text(cfg.replace("auto missingdev", bad))
        run("check", file, ok=False)
    file.write_text(cfg.replace("xdp auto", "xdp native"))
    run("run", file, ok=False)
    file.write_text(cfg.replace("xdp auto", "xdp native") + "quota all cost.quota\n")
    quota("create", root / "cost.quota", "1GB")
    run("check", file, ok=False)
    child = Child(BINARY, root, "fallback", cfg)
    try:
        child.wait("ready")
        child.wait("xdp-fallback")
        with (
            socket.socket(type=socket.SOCK_DGRAM) as a,
            socket.socket(type=socket.SOCK_DGRAM) as b,
        ):
            a.bind(("127.0.0.1", first))
            b.bind(("127.0.0.1", second))
            b.settimeout(2)
            data = os.urandom(1194)
            a.sendto(data, ("127.0.0.1", listen))
            check(b.recv(2048) == data, "XDP portable fallback lost data")
    finally:
        child.stop()


def pass_object(root):
    file = root / "pass.o"
    subprocess.run(
        [
            os.getenv("BPF_CLANG", "clang"),
            "-target",
            "bpf",
            "-g",
            "-O2",
            "-x",
            "c",
            "-c",
            "-",
            "-o",
            file,
        ],
        input='struct xdp_md; __attribute__((section("xdp"),used)) int peer(struct xdp_md* c){return 2;}\n'
        '__attribute__((section("license"),used)) char LICENSE[]="GPL";\n',
        text=True,
        check=True,
    )
    return str(file)


def report(child):
    before = child.log.read_text().count("summary ")
    child.process.send_signal(signal.SIGUSR1)
    child.wait("summary ", before + 1)
    return {k: int(v) for k, v in rows(child.log.read_text(), "xdp")[-1].items()}


def checksummed(local, port, listener, raw, dst):
    # Run only across our disposable veth pair. Build a software UDP checksum
    # because veth hardware offload can otherwise leave it unfinished at XDP.
    for n in (94, 95, 105, 1193, 1194):
        payload = os.urandom(n)
        pseudo = struct.pack(
            "!4s4sHH", socket.inet_aton(local), socket.inet_aton(listener[0]), 17, n + 8
        )
        header = struct.pack("!HHH", port, listener[1], n + 8)
        body = pseudo + header + b"\0\0" + payload + bytes(n % 2)
        total = sum(v[0] for v in struct.iter_unpack("!H", body))
        while total >> 16:
            total = (total & 0xFFFF) + (total >> 16)
        valid = (total ^ 0xFFFF) or 0xFFFF
        raw.sendto(header + struct.pack("!H", valid) + payload, listener)
        check(dst.recv(1600) == payload, "software UDP checksum")
        wrong = valid ^ 1 if valid != 1 else 2
        raw.sendto(header + struct.pack("!H", wrong) + payload, listener)
        expect_quiet(dst)


def compare(root, cfg, listener, a, b):
    address = (listener[0], 24567)
    ordinary = Child(
        BINARY,
        root,
        "normal",
        cfg.replace(":24560", ":24567").replace("xdp auto server1\n", ""),
    )
    try:
        ordinary.wait("ready")
        payload = os.urandom(1024)
        for trial in range(5):
            for where in (address, listener) if trial % 2 == 0 else (listener, address):
                start = time.monotonic_ns()
                for _ in range(2000):
                    a.sendto(payload, where)
                    if b.recv(1600) != payload:
                        raise AssertionError("benchmark data mismatch")
                print(
                    "XDP_TIMING",
                    "native" if where == listener else "socket",
                    trial,
                    round((time.monotonic_ns() - start) / 2000),
                )
    finally:
        ordinary.stop()


def real(root, stack):
    peer, server = new_network(stack), new_network(stack)
    connect(peer, server)
    enter(peer)
    passthrough = pass_object(root)
    ip("link", "set", "client1", "xdp", "obj", passthrough, "sec", "xdp")
    local = "192.0.2.1"
    listener = ("192.0.2.2", 24560)

    def sock(port):
        s = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
        # A veth can carry CHECKSUM_PARTIAL. Use IPv4's optional input
        # checksum here. The relay still computes a full outgoing checksum.
        s.setsockopt(socket.SOL_SOCKET, 11, 1)
        s.bind((local, port))
        s.settimeout(2)
        return s

    a, b, other = [sock(24561 + i) for i in range(3)]
    raw = stack.enter_context(
        socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_UDP)
    )
    raw.bind((local, 0))
    enter(server)
    cfg = f"""role relay
protocol udp
listen {listener[0]}:{listener[1]}
left {local}:24561
right {local}:24562
xdp auto server1
"""
    server_ip = listener[0]
    plain = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
    plain.bind((server_ip, 24564))
    plain.settimeout(2)
    # A different XDP program already belongs to this interface. The
    # optional relay must fall back; native mode must fail without replacing it.
    ip("link", "set", "server1", "xdp", "obj", passthrough, "sec", "xdp")
    occupied = Child(BINARY, root, "occupied", cfg)
    try:
        occupied.wait("ready")
        occupied.wait("xdp-fallback")
        data = os.urandom(101)
        a.sendto(data, listener)
        check(b.recv(1600) == data, "occupied device fallback")
    finally:
        occupied.stop()
    file = root / "native.conf"
    file.write_text(cfg.replace("xdp auto ", "xdp native "))
    run("run", file, ok=False)
    ip("link", "set", "server1", "xdp", "off")
    child = Child(BINARY, root, "accelerated", cfg)
    stack.callback(lambda: child.stop() if child.process.poll() is None else None)
    try:
        child.wait("ready")
        child.wait("xdp active=1")

        def send(src, dst, n):
            data = os.urandom(n)
            src.sendto(data, listener)
            got, addr = dst.recvfrom(2048)
            check(data == got and addr == listener, "UDP checksum or payload mismatch")

        forward = Path("/proc/sys/net/ipv4/conf/server1/forwarding")
        forward.write_text("0\n")
        send(a, b, 94)
        first = report(child)
        check(
            first["packets"] == 0 and first["forwarding_off"] == 1,
            "unexpected forwarding",
        )
        # Only the disposable server namespace may forward. No host sysctl.
        forward.write_text("1\n")
        for n in (94, 95, 1194, 1193, 288, 940, 101, 994, 1024):
            send(a, b, n)
            send(b, a, n)
        state = report(child)
        print("xdp", state)
        check(state["packets"] >= 12, "missing native XDP packets")
        checksummed(local, 24561, listener, raw, b)
        valid = report(child)
        check(
            valid["packets"] == state["packets"] + 5 and valid["checksum_miss"] == 5,
            "checksum fallback",
        )
        for length in range(94, 1195):
            send(b, a, length)
        state = report(child)
        check(
            state["packets"] == valid["packets"] + 1101, "length-dependent XDP failure"
        )
        a.sendto(b"unrelated", plain.getsockname())
        check(plain.recv(128) == b"unrelated", "unrelated port intercepted")
        other.sendto(os.urandom(200), listener)
        a.sendto(os.urandom(93), listener)
        b.sendto(os.urandom(1195), listener)
        expect_quiet(a)
        expect_quiet(b)
        check(
            report(child)["packets"] == state["packets"], "invalid traffic accelerated"
        )
        check(child.stats()["rejected"] == 3, "fixed tuple or length validation")
        child.replace_config(cfg + "quota all cost.quota\n")
        disabled = report(child)
        check(not disabled["active"], "XDP still active with quota")
        send(a, b, 199)
        check(report(child)["packets"] == disabled["packets"], "quota bypassed")
        check(
            int(quota("show", root / "cost.quota")["used"]) == 398,
            "missing metered copy",
        )
        child.replace_config(cfg)
        send(b, a, 199)
        check(report(child)["packets"] > disabled["packets"], "XDP not restored")
        if os.getenv("FLAYER_TEST_BENCH_XDP"):
            before = report(child)
            compare(root, cfg, listener, a, b)
            check(
                report(child)["packets"] - before["packets"] == 10000,
                "benchmark missed XDP",
            )
        # A stalled process cannot leave the native route active indefinitely.
        child.process.send_signal(signal.SIGSTOP)
        try:
            _, stopped = os.waitpid(child.process.pid, os.WUNTRACED)
            check(os.WIFSTOPPED(stopped), "process still running")
            time.sleep(2.1)
            before_stop = os.urandom(255)
            a.sendto(before_stop, listener)
            expect_quiet(b)
        finally:
            child.process.send_signal(signal.SIGCONT)
        check(b.recv(1600) == before_stop, "socket did not receive after lease expiry")
        child.stop(crash=True)
        replacement = Child(BINARY, root, "replacement", file.read_text())
        try:
            replacement.wait("ready")
            replacement.wait("xdp active=1")
            send(b, a, 99)
            check(report(replacement)["packets"] == 1, "native link not reclaimed")
        finally:
            replacement.stop()
        print("XDP relay verified")
    finally:
        print(child.log.read_text()[-1100:])


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as folder, contextlib.ExitStack() as stack:
        root = Path(folder)
        options(root)
        if REQUIRE:
            real(root, stack)
