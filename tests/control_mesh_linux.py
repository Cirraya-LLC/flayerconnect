"""Opt-in managed mesh exercise with real TUNs in disposable Linux namespaces."""

import argparse
import contextlib
import itertools
import json
import os
import select
import socket
import sys
from pathlib import Path

from control_helpers import control, revoked, until
from integration import check
from ip_events import ip
from ip_network import enter, new_network
from overlay_linux import open_port
from overlay_tools import Node, active, replace
from reconfigure import exchange


def make_hosts(stack, names):
    fabric = new_network(stack)
    ip("link", "add", "lan", "type", "bridge")
    ip("link", "set", "lan", "up")
    hosts, ips = {}, {}
    for number, name in enumerate(names, 1):
        hosts[name] = new_network(stack)
        ips[name] = f"192.0.2.{number}"
        enter(fabric)
        port = f"port{number}"
        ip("link", "add", port, "type", "veth", "peer", "name", "local")
        ip("link", "set", "local", "netns", f"/proc/{os.getpid()}/fd/{hosts[name]}")
        ip("link", "set", port, "master", "lan")
        ip("link", "set", port, "up")
        enter(hosts[name])
        ip("addr", "add", ips[name] + "/24", "dev", "local")
        ip("link", "set", "local", "up")
    return hosts, ips


def enroll(lab, names, indices):
    for i in indices:
        name = names[i]
        ticket = lab.directory / f"{name}.invite"
        lab.owner(
            "invite",
            name,
            f"{lab.hosts[name]}:24000",
            ticket,
            "--auto",
            "--slot",
            str(i + 1),
        )
        lab.join(name, ticket)
    members = names[: indices.stop]
    doc = json.loads(lab.owner("policy", "--json"))
    check(doc["default"] == "deny", "new network should isolate devices")
    doc.update(groups={"members": members}, allow=[["members", "members"]])
    policy = lab.directory / "policy.json"
    replace(policy, json.dumps(doc))
    lab.owner("policy", policy, "--apply")
    for name in members:
        lab.sync(name)


def launch(stack, lab, hosts, nodes, names):
    for name in names:
        enter(hosts[name])
        node = stack.enter_context(Node(lab.binary, lab.root / name, tun_fd=None))
        node.wait("ready", timeout=12)
        nodes[name] = node
    for node in nodes.values():
        until(
            lambda n=node: n.snapshot()[0]["peers"] == len(nodes) - 1,
            "membership adoption timed out",
            timeout=30,
        )
    active(nodes, timeout=45)


def receivers(stack, hosts):
    sockets = {}
    for i, (name, namespace) in enumerate(hosts.items(), 1):
        enter(namespace)
        for family, addr in (
            (socket.AF_INET, f"100.80.0.{i}"),
            (socket.AF_INET6, f"fd42:1234::{i:x}"),
        ):
            sock = stack.enter_context(socket.socket(family, socket.SOCK_DGRAM))
            sock.settimeout(4)
            sock.bind((addr, 0))
            sockets[name, family] = sock
    return sockets


def matrix(sockets, names, *, denied=None):
    count = 0
    for src, dst in itertools.permutations(names, 2):
        if denied and denied not in (src, dst):
            continue
        for family in (socket.AF_INET, socket.AF_INET6):
            sender, receiver = sockets[src, family], sockets[dst, family]
            payload = f"{src}-{dst}-{family}".encode().ljust(96, b".")
            sender.sendto(payload, receiver.getsockname())
            if not denied:
                data, origin = receiver.recvfrom(2048)
                check(
                    data == payload and origin == sender.getsockname(),
                    f"wrong packet or source {src} to {dst}",
                )
            count += 1
    check(
        not select.select(list(sockets.values()), [], [], 0.5)[0],
        "unexpected delivery or duplicate",
    )
    return count


def run(binary, size, transport):
    names = ["a", "b", *(f"n{i:02}" for i in range(3, size + 1))]
    with contextlib.ExitStack() as stack:
        management = new_network(stack)
        hosts, ips = make_hosts(stack, names)
        enter(management)
        lab = stack.enter_context(
            control(binary, transport=transport, lease=600, hosts=ips, access=None)
        )
        nodes = {}
        with contextlib.ExitStack() as live:
            enroll(lab, names, range(2))
            launch(live, lab, hosts, nodes, names[:2])
            streams = [
                open_port(live, hosts, socket.SOCK_STREAM, v6) for v6 in (False, True)
            ]
            for pair in streams:
                exchange(pair, b"initial pair")
            enter(management)
            enroll(lab, names, range(2, size))
            launch(live, lab, hosts, nodes, names[2:])
            for pair in streams:
                exchange(pair, b"mesh ready")
            sockets = receivers(live, hosts)
            before = matrix(sockets, names)

            # The withdrawn node still has a valid lease and stale permissions.
            enter(management)
            lab.owner("revoke", names[-1])
            for name in names[:-1]:
                lab.sync(name)
            for name in names[:-1]:
                revoked(nodes[name], names[-1])
            check(
                lab.status(names[-1])["status"] == "active", "lost the old lease early"
            )
            blocked = matrix(sockets, names, denied=names[-1])
            after = matrix(sockets, names[:-1])
            for pair in streams:
                exchange(pair, b"after revocation")
        for namespace in hosts.values():
            enter(namespace)
            check(
                not any(dev == "flayer0" for _, dev in socket.if_nameindex()),
                "TUN leak",
            )
        print(
            json.dumps(
                {
                    "transport": transport,
                    "nodes": size,
                    "udp_before": before,
                    "udp_blocked": blocked,
                    "udp_after": after,
                    "continuous_tcp": len(streams),
                }
            )
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary")
    parser.add_argument("--nodes", type=int, default=32, choices=range(3, 33))
    parser.add_argument("--transport", choices=("udp", "tcp"), default="udp")
    options = parser.parse_args()
    if (
        sys.platform != "linux"
        or not hasattr(os, "setns")
        or os.geteuid()
        or not Path("/dev/net/tun").is_char_device()
    ):
        parser.error("requires a disposable Linux guest, root, os.setns and TUN")
    run(options.binary, options.nodes, options.transport)
