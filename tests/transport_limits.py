"""Check endpoint transport capabilities, configured limits and mixed-version restarts."""

import argparse
import contextlib
import os
import socket
import subprocess
import tempfile
import time
from pathlib import Path

from direct import ep, free_ports
from integration import LOCAL, Lab, check, expect_quiet, udp_roundtrip
from ip_pool import start
from path_cost import Delay
from reconfigure import exchange, pair
from restart import restart
from service_ranges import deploy
from services import backend


def transport(node, version):
    # Path-up can precede the peer's own ping. Echoing our probe alone does
    # not advertise anything about the peer's capabilities.
    deadline = time.monotonic() + 4
    while time.monotonic() < deadline:
        node.traffic(1)
        record = next(
            line
            for line in reversed(node.log.read_text().splitlines())
            if line.startswith("transport ")
        )
        fields = {k: int(v) for k, v in (w.split("=") for w in record.split()[1:])}
        if fields["peer_transport"] == version:
            return fields
        time.sleep(0.02)
    raise AssertionError(f"did not learn transport version {version}")


def manifest(binary):
    with tempfile.TemporaryDirectory() as root, contextlib.ExitStack() as stack:
        lab = Lab(root, "tcp", binary, path_count=1)
        left, right = free_ports(2)
        target = backend(stack, lab, lab.origin)
        plan = f"""protocol tcp
transport udp
service {ep(lab.app)} {ep(lab.origin)}
rule {LOCAL}/32 best 1
path 1 local {ep(left)} {ep(right)}
path-mtu 800
tcp-window 64
"""
        try:
            deploy(lab, plan.replace("tcp-window 64", "tcp-window 8"), valid=False)
            start(lab, deploy(lab, plan))
            stream = pair(stack, target, lab.app)
            for node in (lab.entry, lab.exit):
                state = transport(node, 2)
                check(state["tcp_window_limit"] == 64, "lost window setting")
                check(
                    state["path_mtu"] == 800 and state["record_payload"] == 632,
                    "bad MTU",
                )
                original = node.path.read_text()
                for before, after in (
                    ("path-mtu 800", "path-mtu 1000"),
                    ("tcp-window 64", "tcp-window 256"),
                ):
                    node.replace_config(
                        original.replace(before, after), "reload-rejected"
                    )
                    check(
                        transport(node, 2) == state, "failed reload changed transport"
                    )
                    exchange(stream, os.urandom(8192))
                node.replace_config(original)
            exchange(stream, os.urandom(65536))
            lab.finish()
        finally:
            lab.cleanup(False)


def on_wire(binary, protocol):
    with tempfile.TemporaryDirectory() as root, contextlib.ExitStack() as stack:
        lab = Lab(root, protocol, binary, path_count=1)
        lab.app, lab.origin, left, relay, right = free_ports(5)
        target = backend(stack, lab, lab.origin)
        bridge = Delay(stack, (left, relay, right), 0)
        common = "key-file test.key\nprobe-ms 75\ntransport udp\npath-mtu 576\n"
        try:
            lab.exit = lab.child(
                "exit",
                common
                + f"role exit\nservice {ep(lab.origin)}\npath 1 lab {ep(right)} {ep(relay)}",
            )
            lab.entry = lab.child(
                "entry",
                common
                + f"role entry\nservice {ep(lab.app)}\npath 1 lab {ep(left)} {ep(relay)}\nrule {LOCAL}/32 economy 1",
            )
            lab.wait_paths()
            for node in (lab.entry, lab.exit):
                check(
                    transport(node, 2)["record_payload"] == 408,
                    "wrong low-MTU record bound",
                )
            if protocol == "tcp":
                stream = pair(stack, target, lab.app)
                exchange(stream, os.urandom(128 * 1024))
            else:
                client = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
                client.settimeout(4)
                client.connect((LOCAL, lab.app))
                for size in (0, 408, 409, 1200, 1500):
                    udp_roundtrip(client, target, os.urandom(size))
            # Wire envelope is 94 bytes. Reserve another 74 for IPv6, UDP
            # and the optional active-relay wrapper, even on IPv4 loopback.
            largest = max(n for _, n in bridge.events)
            check(largest == 502, "unexpected largest record")
            lab.finish()
        finally:
            lab.cleanup(False)


def wrapped_ipv6(binary):
    # Observe both directions *outside* the active relay wrapper. The configured
    # send budget is independent of the loopback interface's actual MTU.
    with tempfile.TemporaryDirectory() as root, contextlib.ExitStack() as stack:
        lab = Lab(root, "udp", binary, path_count=1)
        target = backend(stack, lab, lab.origin)
        with contextlib.ExitStack() as reservations:
            ports = []
            for _ in range(4):
                sock = reservations.enter_context(
                    socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
                )
                sock.bind(("::1", 0))
                ports.append(sock.getsockname()[1])
        left, mirror, relay, right = ports
        bridge = Delay(stack, (left, mirror, relay), 0, ipv6=True)
        subprocess.run([lab.binary, "keygen", lab.root / "via.key"], check=True)
        try:
            lab.child(
                "relay",
                f"role rendezvous\nlisten [::1]:{relay}\nkey-file via.key\nrelay-paths 1\nrelay-limit 1000000",
            )
            common = "key-file test.key\nprobe-ms 75\npath-mtu 576\nvia 1 via.key 250\n"
            lab.exit = lab.child(
                "exit",
                common
                + f"role exit\nservice {ep(lab.origin)}\npath 1 lab [::1]:{right} [::1]:{relay}",
            )
            lab.entry = lab.child(
                "entry",
                common
                + f"role entry\nservice {ep(lab.app)}\npath 1 lab [::1]:{left} [::1]:{mirror}\nrule {LOCAL}/32 best 1",
            )
            lab.wait_paths()
            client = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
            client.settimeout(4)
            client.connect((LOCAL, lab.app))
            for size in (408, 409, 1200, 1500):
                udp_roundtrip(client, target, os.urandom(size))
            sizes = [n for _, n in bridge.events]
            check(
                max(sizes) + 40 + 8 == 576 and sizes.count(528) == 2, "IPv6 relay MTU"
            )
            for node in (lab.entry, lab.exit):
                check(node.traffic(1)["tx_fragments"] == 2 + 3 + 4, "fragment geometry")
            lab.finish()
        finally:
            lab.cleanup(False)


def mixed(binary, previous, protocol, side):
    with tempfile.TemporaryDirectory() as root, contextlib.ExitStack() as stack:
        lab = Lab(root, protocol, binary)
        lab.programs.update({side: previous, "a": previous, "b": previous})
        other = "exit" if side == "entry" else "entry"
        target = backend(stack, lab, lab.origin)
        try:
            lab.start(f"rule {LOCAL}/32 best all")
            # Keep one v0.2 process alive while its peer upgrades and then
            # rolls back. Both relays remain old and see only opaque records.
            for n, version in enumerate((1, 2, 1)):
                if n:
                    lab.binary = binary if version == 2 else previous
                    restart(lab, side)
                current = getattr(lab, other)
                state = transport(current, version)
                if protocol == "tcp":
                    check(
                        state["tcp_window_limit"] == (1024 if version == 2 else 16),
                        "stale window",
                    )
                    with contextlib.ExitStack() as sockets:
                        exchange(pair(sockets, target, lab.app), os.urandom(256 * 1024))
                else:
                    with socket.socket(type=socket.SOCK_DGRAM) as client:
                        client.settimeout(4)
                        client.connect((LOCAL, lab.app))
                        addr = udp_roundtrip(client, target, os.urandom(1100))
                        if version == 2:
                            udp_roundtrip(client, target, os.urandom(1500))
                        else:
                            before = current.stats()["rejected"]
                            if other == "entry":
                                client.send(bytes(1200))
                                expect_quiet(target)
                            else:
                                target.sendto(bytes(1200), addr)
                                expect_quiet(client)
                            current.traffic(1)
                            check(
                                current.stats()["rejected"] > before,
                                "failed to bound legacy peer",
                            )
                        udp_roundtrip(client, target, b"still here")
                check(getattr(lab, side).traffic(1)["tx_bytes"] > 0, "peer inactive")
                check(
                    getattr(lab, side).stats()["invalid"] == 0, "peer got unknown frame"
                )
            lab.finish()
        finally:
            lab.cleanup(False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument(
        "--baseline", type=Path, help="v0.1 binary for upgrade and rollback checks"
    )
    args = parser.parse_args()
    candidate = args.binary.resolve(strict=True)
    manifest(candidate)
    wrapped_ipv6(candidate)
    for protocol in ("tcp", "udp"):
        on_wire(candidate, protocol)
        if args.baseline:
            for side in ("entry", "exit"):
                mixed(candidate, args.baseline.resolve(strict=True), protocol, side)
