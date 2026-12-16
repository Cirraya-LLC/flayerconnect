"""Publish a service over an outward TCP connection from the private exit."""

import contextlib
import socket
import subprocess
import sys
import tempfile

from direct import ep, free_ports
from integration import LOCAL, Child, Lab, check, expect_quiet, udp_roundtrip
from ip_pool import start
from reconfigure import exchange, pair
from service_ranges import deploy
from services import backend


def run(lab, stack):
    app, target, listen, peer, direct = free_ports(5)
    plan = f"""protocol {lab.protocol}
transport tcp
service 8 {ep(app)} {ep(target)}
rule 8 {LOCAL}/32 best all
reverse-path 1 home {ep(listen)} {ep(0)} {LOCAL} {ep(peer)}
path 2 normal {ep(0)} {ep(direct)}
standby 2
probe-ms 75
"""
    for invalid in (
        plan.replace("transport tcp", "transport udp"),
        plan.replace(f"{ep(0)} {LOCAL}", f"{ep(1)} {LOCAL}"),
        plan.replace(f"{LOCAL} {ep(peer)}", f"0.0.0.0 {ep(peer)}"),
        plan.replace(f"{LOCAL} {ep(peer)}", f"{LOCAL} {ep(0)}"),
        plan.replace(f"home {ep(listen)}", f"home {ep(0)}"),
        plan.replace("path 2 normal", "path 1 normal"),
        plan + "uplink 1 lo 127.0.0.1\n",
    ):
        deploy(lab, invalid, valid=False)

    directory = deploy(lab, plan)
    entry = (directory / "entry/flayer.local.conf").read_text()
    exit_config = (directory / "exit/flayer.local.conf").read_text()
    check(f"reverse-path 1 home {ep(listen)} {ep(0)}" in entry, "wrong source filter")
    check(f"reverse-path 1 home {ep(0)} {ep(peer)}" in exit_config, "wrong dialer")
    for name in ("entry", "exit"):
        subprocess.run([lab.binary, "check", directory / name], check=True, timeout=5)

    def relay(name):
        # A separate listener simulates the public side of an address mapping.
        # This path is usable only if the exit dials and the entry accepts.
        node = Child(
            lab.binary,
            lab.root,
            name,
            f"protocol tcp\nrole relay\nlisten {ep(peer)}\nleft {ep(0)}\nright {ep(listen)}\n",
        )
        lab.children.append(node)
        node.wait("ready")
        return node

    link = relay("first")
    server = backend(stack, lab, target)
    start(lab, directory)
    if lab.protocol == "tcp":
        flow = pair(stack, server, app)

        def transfer(data):
            exchange(flow, data)

    else:
        client = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        client.settimeout(4)
        client.connect((LOCAL, app))
        origin = udp_roundtrip(client, server, b"first")

        def transfer(data):
            check(udp_roundtrip(client, server, data) == origin, "UDP mapping changed")

    transfer(b"outbound")
    lab.entry.wait("primary=1 secondary=0 service=8")
    # Hot reload must not reinterpret an existing acceptor as a dialer.
    flipped = entry.replace(
        f"reverse-path 1 home {ep(listen)} {ep(0)}",
        f"path 1 home {ep(0)} {ep(listen)}",
    )
    lab.entry.replace_config(flipped, "reload-rejected")
    lab.entry.replace_config(entry)
    transfer(b"after-rejected-edit")
    link.stop(crash=True)
    for child in (lab.entry, lab.exit):
        child.wait("path-down id=1")
    transfer(b"standby")
    lab.entry.wait("primary=2 secondary=0 service=8")
    relay("restored")
    for child in (lab.entry, lab.exit):
        child.wait("path-up id=1 ", 2)
    before = lab.entry.traffic(1)["tx_flow_bytes"]
    transfer(b"recovered")
    check(
        lab.entry.traffic(1)["tx_flow_bytes"] > before, "reverse link did not recover"
    )
    expect_quiet(server)
    lab.finish()


if __name__ == "__main__":
    for protocol in ("tcp", "udp"):
        with tempfile.TemporaryDirectory() as home, contextlib.ExitStack() as scope:
            lab = Lab(home, protocol, sys.argv[1])
            try:
                run(lab, scope)
            finally:
                lab.cleanup(sys.exc_info()[0] is not None)
