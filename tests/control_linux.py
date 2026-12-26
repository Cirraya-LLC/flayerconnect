"""Managed TUN hot-add across three private Linux network namespaces.

HTTPS enrollment and sync happen on loopback in a fourth, isolated namespace.
Each native data process and real application socket lives in its own network.
"""

import contextlib
import itertools
import os
import select
import socket
import sys
from ipaddress import ip_network
from pathlib import Path

from control_helpers import connected, control, revoked
from integration import check, udp_roundtrip
from ip_events import ip
from ip_network import enter, new_network
from overlay_linux import open_port, query, unreachable
from overlay_tools import Node, address
from reconfigure import exchange


def underlay(hosts, ips):
    # One point-to-point Ethernet link for each pair. The underlay source
    # address is local to its namespace and independent of TUN lifetimes.
    for name, ns in hosts.items():
        enter(ns)
        ip("addr", "add", ips[name] + "/32", "dev", "lo")
    for left, right in itertools.combinations(hosts, 2):
        enter(hosts[left])
        a, b = "to" + right, "to" + left
        ip("link", "add", a, "type", "veth", "peer", "name", b)
        ip("link", "set", b, "netns", f"/proc/{os.getpid()}/fd/{hosts[right]}")
        for local, peer in ((left, right), (right, left)):
            enter(hosts[local])
            nic = "to" + peer
            ip("link", "set", nic, "up")
            ip("route", "add", ips[peer] + "/32", "dev", nic, "src", ips[local])


def routes(peers):
    for flag, v6 in (("-4", False), ("-6", True)):
        table = query(flag, "route", "show", "dev", "flayer0")
        actual = {ip_network(row["dst"]) for row in table}
        check(
            {dst for dst in actual if not dst.is_link_local}
            == {ip_network(address(peer, v6)) for peer in peers},
            "unexpected TUN host routes",
        )
        unreachable(address("d", v6))


def exercise(lab, management, hosts):
    with contextlib.ExitStack() as stack:
        nodes = {}
        indexes = {}

        def launch(name):
            enter(hosts[name])
            node = stack.enter_context(Node(lab.binary, lab.root / name, tun_fd=None))
            node.wait("ready")
            nodes[name] = node
            indexes[name] = socket.if_nametoindex("flayer0")

        lab.enroll("a")
        launch("a")
        routes("")
        enter(management)
        lab.enroll("b")
        lab.sync("a")
        launch("b")
        connected(nodes)
        streams = [
            open_port(stack, hosts, socket.SOCK_STREAM, v6) for v6 in (False, True)
        ]
        for pair in streams:
            exchange(pair, b"before-addition")
        enter(hosts["a"])
        routes("b")
        # Reserve only C's IPv6 destination. A failed live addition must not
        # leave the IPv4 half installed, replace our route or drop A-B.
        dst = address("c", True) + "/128"
        args = [dst, "dev", "tob", "metric", "123"]
        ip("-6", "route", "add", *args)
        old = query("-6", "route", "show", dst)
        enter(management)
        lab.enroll("c")
        lab.sync("a")
        nodes["a"].reload("reload-rejected")
        enter(hosts["a"])
        routes("b")
        check(old and query("-6", "route", "show", dst) == old, "route replaced")
        for pair in streams:
            exchange(pair, b"while-route-blocked")
        ip("-6", "route", "del", *args)
        enter(management)
        lab.sync("b")
        launch("c")
        connected(nodes)
        for pair in streams:
            exchange(pair, b"three-members")
        udp = [
            open_port(stack, hosts, socket.SOCK_DGRAM, v6, name, "c")
            for name in "ab"
            for v6 in (False, True)
        ]
        for client, server in udp:
            udp_roundtrip(client, server, b"before-revocation")
        enter(management)
        lab.owner("revoke", "c")
        for name in "ab":
            lab.sync(name)
            revoked(nodes[name], "c")
        # C is still running with its old cache. Blackhole both directions
        # while keeping exact host routes so traffic cannot fall through.
        for client, server in udp:
            client.send(b"blocked-to-C")
            server.sendto(b"blocked-from-C", client.getsockname())
        check(
            not select.select([sock for pair in udp for sock in pair], [], [], 0.35)[0],
            "revoked traffic crossed the overlay",
        )
        for pair in streams:
            exchange(pair, b"after-revocation")
        for name, ns in hosts.items():
            enter(ns)
            check(socket.if_nametoindex("flayer0") == indexes[name], "TUN replaced")
            routes(set(hosts) - {name})
    for ns in hosts.values():
        enter(ns)
        check(
            not any(n.startswith("flayer") for _, n in socket.if_nameindex()),
            "TUN leak",
        )
        for name in hosts:
            for v6 in (False, True):
                unreachable(address(name, v6))


def run(binary):
    if (
        sys.platform != "linux"
        or os.geteuid() != 0
        or not hasattr(os, "setns")
        or not Path("/dev/net/tun").is_char_device()
    ):
        print("need Linux, root, Python setns and /dev/net/tun")
        sys.exit(77)
    with contextlib.ExitStack() as stack:
        management = new_network(stack)
        hosts = {name: new_network(stack) for name in "abc"}
        ips = {name: f"192.0.2.{i}" for i, name in enumerate(hosts, 1)}
        underlay(hosts, ips)
        enter(management)
        with control(binary, hosts=ips) as lab:
            exercise(lab, management, hosts)


if __name__ == "__main__":
    try:
        run(sys.argv[1])
    except SystemExit as exc:
        if exc.code == 77 and os.getenv("FLAYER_TEST_REQUIRE_TUN") == "1":
            raise RuntimeError("required managed TUN test unavailable") from exc
        raise
    print("managed Linux TUN passed")
