"""Real TUN tests. Only configure devices inside two fresh Linux network namespaces."""

import contextlib
import json
import os
import select
import shutil
import socket
import subprocess
import sys
import tempfile
from ipaddress import ip_address, ip_network
from pathlib import Path

from integration import check, udp_roundtrip
from ip_events import ip
from ip_network import connect, enter, new_network
from overlay_tools import Node, active, address, bundle, replace, setting
from reconfigure import exchange

LINKS = [
    "node a 192.0.2.1:21000 1",
    "node b 192.0.2.2:22000 2",
    "link a 2 198.51.100.1:23000",
    "link b 2 198.51.100.2:24000",
]
MARKER = b"private-overlay-datagram/"


def query(*args):
    return json.loads(subprocess.check_output(["ip", "-j", *args]))


def unreachable(dst):
    result = subprocess.run(
        ["ip", "-6" if ":" in dst else "-4", "route", "get", dst],
        capture_output=True,
        check=False,
    )
    check(result.returncode > 0, f"unexpected route to {dst}")


def clean():
    check(
        not any(dev.startswith("flayer") for _, dev in socket.if_nameindex()),
        "leaked TUN",
    )
    for name in "ab":
        for v6 in (False, True):
            unreachable(address(name, v6))


def routes(name, peer, device, underlay):
    (info,) = query("addr", "show", "dev", device)
    check("UP" in info["flags"] and info["mtu"] == 1500, "TUN not up at requested MTU")
    addresses = {
        (a["local"], a["prefixlen"])
        for a in info["addr_info"]
        if a["scope"] == "global"
    }
    check(
        addresses == {(address(name), 32), (address(name, True), 128)},
        "unexpected TUN addresses",
    )
    for v6 in (False, True):
        flag, dst = ("-6" if v6 else "-4"), address(peer, v6)
        table = {
            ip_network(r["dst"]) for r in query(flag, "route", "show", "dev", device)
        }
        check(
            {net for net in table if not net.is_link_local} == {ip_network(dst)},
            "route exceeds peer address",
        )
        (row,) = query(flag, "route", "get", dst)
        check(
            row["dev"] == device and row["prefsrc"] == address(name, v6),
            "wrong route or source",
        )
        unreachable(address("c", v6))
        subprocess.run(
            ["ping", flag, "-c", "1", "-W", "2", "-s", "1452" if v6 else "1472", dst],
            check=True,
            timeout=5,
        )
    for i, subnet in enumerate(("192.0.2.", "198.51.100."), 1):
        (row,) = query("route", "get", subnet + ("2" if peer == "b" else "1"))
        check(row["dev"] == f"{underlay}{i}", "overlay captured an underlay route")


def denied_run(binary, directory, message, **credentials):
    result = subprocess.run(
        [binary, "run", directory],
        check=False,
        timeout=5,
        stderr=subprocess.STDOUT,
        stdout=subprocess.PIPE,
        text=True,
        **credentials,
    )
    check(
        result.returncode > 0 and message in result.stdout,
        f"missing failure {message}: {result.stdout}",
    )


def negative(binary, directory):
    # Let an unprivileged child read a *private copy* and check it successfully
    # before verifying that native TUN creation itself fails without permission.
    with tempfile.TemporaryDirectory() as work:
        folder = Path(work)
        executable, copy = folder / "flayer", folder / "node"
        shutil.copyfile(binary, executable)
        executable.chmod(0o755)
        shutil.copytree(directory, copy)
        for path in [*copy.iterdir(), copy]:
            os.chown(path, 65534, 65534)
        folder.chmod(0o711)
        credentials = {"user": 65534, "group": 65534, "extra_groups": [], "cwd": folder}
        subprocess.run([executable, "check", copy], check=True, **credentials)
        denied_run(executable, copy, "CAP_NET_ADMIN", **credentials)
    clean()

    # A competing host route must survive failed startup, even with a
    # different metric. Neither a partial address nor the TUN may survive.
    dst = address("b") + "/32"
    ip("route", "add", dst, "dev", "lo", "metric", "123")
    original = query("route", "show", dst)
    denied_run(binary, directory, "host route already exists")
    check(
        original and query("route", "show", dst) == original, "competing route changed"
    )
    ip("route", "del", dst, "dev", "lo", "metric", "123")
    clean()

    # An existing, unattached TUN can be opened by another process unless the
    # driver requests exclusive creation. Keep its address and identity intact.
    ip("tuntap", "add", "dev", "flayer7", "mode", "tun")
    try:
        ip("addr", "add", "203.0.113.7/32", "dev", "flayer7")
        before = query("-4", "addr", "show", "dev", "flayer7")
        denied_run(binary, directory, "TUNSETIFF")
        check(
            before and query("-4", "addr", "show", "dev", "flayer7") == before,
            "existing interface changed",
        )
    finally:
        ip("tuntap", "del", "dev", "flayer7", "mode", "tun")
    clean()


def open_port(stack, hosts, kind, v6, src="a", dst="b"):
    def endpoint():
        family = socket.AF_INET6 if v6 else socket.AF_INET
        sock = stack.enter_context(socket.socket(family, kind))
        sock.settimeout(4)
        return sock

    enter(hosts[dst])
    server = endpoint()
    server.bind((address(dst, v6), 0))
    if kind == socket.SOCK_STREAM:
        server.listen()
    enter(hosts[src])
    client = endpoint()
    client.connect(server.getsockname())
    if kind == socket.SOCK_DGRAM:
        return client, server
    channel, remote = server.accept()
    stack.enter_context(channel)
    channel.settimeout(4)
    check(remote[0] == address(src, v6), "unexpected TCP source")
    return client, channel


def open_ports(stack, hosts):
    return [
        (kind, *open_port(stack, hosts, kind, v6, src, dst), address(src, v6))
        for v6 in (False, True)
        for src, dst in ("ab", "ba")
        for kind in (socket.SOCK_DGRAM, socket.SOCK_STREAM)
        for _ in range(2)
    ]


def traffic(pairs, stage):
    datagrams = []
    for i, (kind, client, channel, src) in enumerate(pairs):
        record = MARKER + bytes([stage, i])
        if kind == socket.SOCK_STREAM:
            exchange((client, channel), record * 160)
        else:
            remote = udp_roundtrip(client, channel, record * 50)
            check(remote[0] == src, "unexpected UDP source")
            datagrams.extend((client, channel))
    # Even when two paths send every packet, no extra copy may be waiting in
    # any kernel receive queue.
    check(not select.select(datagrams, [], [], 0.05)[0], "duplicate UDP")


def underlay(stack):
    # Read in memory only, and only on this test's private veth devices.
    monitors = []
    for i in (1, 2):
        # Start receiving only after selecting the individual underlay.
        sock = stack.enter_context(
            socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, 0)
        )
        sock.bind((f"client{i}", 3))
        sock.setblocking(False)
        monitors.append(sock)
    return monitors


def no_leak(monitors):
    hosts = {ip_address(address(node, v6)) for node in "ab" for v6 in (False, True)}
    for i, sock in enumerate(monitors, 1):
        large = 0
        while select.select([sock], [], [], 0)[0]:
            data, link = sock.recvfrom(65535)
            check(link[0] == f"client{i}", "traffic from another interface")
            if link[1] not in (0x0800, 0x86DD):
                continue
            if link[1] == 0x0800:
                src, dst = data[12:16], data[16:20]
                if data[9] == 17:
                    check(len(data) <= 576, "physical packet exceeds path MTU")
                    large += len(data) > 256
            else:
                src, dst = data[8:24], data[24:40]
            check(
                not {ip_address(src), ip_address(dst)} & hosts,
                "inner address on physical link",
            )
            check(MARKER not in data, "plaintext application data on physical link")
        check(large > 0, "missing underlay traffic")


def exercise(binary, root, hosts):
    enter(hosts["a"])
    path = root / "a" / "flayer.local.conf"
    replace(path, setting(path.read_text(), "interface", "flayer7"))
    negative(binary, root / "a")
    with contextlib.ExitStack() as stack:
        nodes = {}
        for name, ns in hosts.items():
            enter(ns)
            nodes[name] = stack.enter_context(Node(binary, root / name, tun_fd=None))
        for node in nodes.values():
            for index in (1, 2):
                node.wait(f"path-up id={index}")
        active(nodes, 3)
        enter(hosts["a"])
        routes("a", "b", "flayer7", "client")
        enter(hosts["b"])
        routes("b", "a", "flayer0", "server")
        pairs = open_ports(stack, hosts)
        enter(hosts["a"])
        monitors = underlay(stack)
        traffic(pairs, 1)
        no_leak(monitors)
        ip("link", "set", "client1", "down")
        for node in nodes.values():
            node.wait("path-down id=1")
        active(nodes, 2)
        traffic(pairs, 2)
        old = int(nodes["a"].snapshot()[1]["b"]["generation"])
        for node in nodes.values():
            node.wait(f"device-session generation={old + 1}", timeout=12)
        traffic(pairs, 3)
        ip("link", "set", "client1", "up")
        for node in nodes.values():
            node.wait("path-up id=1", 2)
        active(nodes, 3)
        traffic(pairs, 4)
    for ns in hosts.values():
        enter(ns)
        clean()

    # A hard stop skips application teardown. The kernel must still remove
    # the nonpersistent interface and all host routes that referenced it.
    enter(hosts["a"])
    node = Node(binary, root / "a", tun_fd=None)
    try:
        node.wait("ready")
        check(socket.if_nametoindex("flayer7") > 0, "missing interface before kill")
    finally:
        node.stop(crash=True)
    clean()


def single_stack(binary, hosts, v6):
    # Use TCP over a documentation-only IPv6 underlay. The virtual network
    # can be IPv4-only or IPv6-only, independently of that transport.
    links = ["node a [2001:db8:42::1]:25000 1", "node b [2001:db8:42::2]:26000 2"]
    with (
        bundle(binary, transport="tcp", links=links, v4=not v6, v6=v6) as root,
        contextlib.ExitStack() as stack,
    ):
        nodes = {}
        for name, ns in hosts.items():
            enter(ns)
            nodes[name] = stack.enter_context(Node(binary, root / name, tun_fd=None))
        for node in nodes.values():
            node.wait("ready")
            node.wait("path-up id=1")
        active(nodes)
        for name, other in ("ab", "ba"):
            enter(hosts[name])
            (info,) = query("address", "show", "dev", "flayer0")
            ips = {ip["local"] for ip in info["addr_info"] if ip["scope"] == "global"}
            check(ips == {address(name, v6)}, "unexpected single-stack address")
            flag = "-6" if v6 else "-4"
            dst = address(other, v6)
            (route,) = query(flag, "route", "get", dst)
            check(
                route["dev"] == "flayer0" and route["prefsrc"] == address(name, v6),
                "unexpected single-stack route",
            )
            unreachable(address(other, not v6))
            unreachable(address("c", v6))
            subprocess.run(
                [
                    "ping",
                    flag,
                    "-c",
                    "1",
                    "-W",
                    "2",
                    "-s",
                    "1452" if v6 else "1472",
                    dst,
                ],
                check=True,
                timeout=5,
            )
    for ns in hosts.values():
        enter(ns)
        clean()


def run(binary):
    if (
        sys.platform != "linux"
        or os.geteuid() != 0
        or not hasattr(os, "setns")
        or not Path("/dev/net/tun").is_char_device()
        or not shutil.which("ping")
    ):
        print("need Linux, root, Python setns, /dev/net/tun, ping")
        sys.exit(77)
    with contextlib.ExitStack() as stack:
        hosts = {name: new_network(stack) for name in "ab"}
        connect(hosts["a"], hosts["b"])
        with bundle(binary, dual_path=True, links=LINKS) as root:
            exercise(binary, root, hosts)
        for i, device in enumerate(("client1", "server1"), 1):
            enter(hosts["ab"[i - 1]])
            ip("-6", "addr", "add", f"2001:db8:42::{i}/64", "dev", device, "nodad")
        for v6 in (False, True):
            single_stack(binary, hosts, v6)


if __name__ == "__main__":
    try:
        run(sys.argv[1])
    except SystemExit as exc:
        if exc.code == 77 and os.getenv("FLAYER_TEST_REQUIRE_TUN") == "1":
            raise RuntimeError(
                "required isolated Linux TUN environment unavailable"
            ) from exc
        raise
    print("overlay Linux TUN passed")
