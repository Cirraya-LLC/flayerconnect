"""Optional full-duplex TUN transfer through two private veth paths on Linux."""

import argparse
import contextlib
import json
import select
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from duplex import BLOCK, BLOCKS, CUTS, receive, send
from integration import check
from ip_events import ip
from ip_network import connect, enter, new_network
from overlay_linux import LINKS, clean, open_port
from overlay_tools import Node, active, bundle


def datagrams(pair, stop):
    # Measure application loss independently of TCP retransmission. Never
    # retry a missing UDP sequence at the application layer.
    client, server = pair
    server.connect(client.getsockname())
    seen = [set(), set()]
    sent = duplicates = 0
    next_send, drain = time.monotonic(), None
    while True:
        now = time.monotonic()
        if drain is None and stop.is_set():
            drain = now + 0.75
        if drain is not None and now >= drain:
            break
        if drain is None and next_send <= now:
            for i, sock in enumerate(pair):
                record = (bytes([i]) + sent.to_bytes(4, "big")) * 240
                check(sock.send(record) == len(record), "short UDP send")
            sent += 1
            next_send = now + 0.005
        timeout = max(0, (drain or next_send) - now)
        for sock in select.select(pair, [], [], timeout)[0]:
            data = sock.recv(2048)
            sender = int(sock is client)
            seq = int.from_bytes(data[1:5], "big")
            check(
                seq < sent and data == (bytes([sender]) + seq.to_bytes(4, "big")) * 240,
                "wrong UDP data or direction",
            )
            duplicates += seq in seen[sender]
            seen[sender].add(seq)
    return {
        "sent_each": sent,
        "missing": [sent - len(records) for records in seen],
        "duplicates": duplicates,
    }


def transfer(nodes, tcp, udp):
    stop = threading.Event()
    phase = threading.Barrier(3, timeout=15)
    with ThreadPoolExecutor(5) as workers:
        probe = workers.submit(datagrams, udp, stop)
        try:
            readers = [workers.submit(receive, s) for s in reversed(tcp)]
            writers = [
                workers.submit(send, sock, tag, phase, True)
                for sock, tag in zip(tcp, (b"east", b"west"))
            ]
            for i in range(CUTS):
                phase.wait()
                device = f"client{1 + i % 2}"
                ip("link", "set", device, "down")
                active(nodes, 2 if i % 2 == 0 else 1)
                ip("link", "set", device, "up")
                active(nodes, 3)
            for writer, reader in zip(writers, readers):
                check(writer.result() == reader.result(), "TCP digest mismatch")
        finally:
            stop.set()
            phase.abort()
        return probe.result()


def run(binary, transport):
    v6 = transport == "tcp"
    with contextlib.ExitStack() as namespaces:
        hosts = {name: new_network(namespaces) for name in "ab"}
        connect(hosts["a"], hosts["b"])
        with (
            bundle(binary, dual_path=True, links=LINKS, transport=transport) as root,
            contextlib.ExitStack() as stack,
        ):
            nodes = {}
            for name, ns in hosts.items():
                enter(ns)
                nodes[name] = stack.enter_context(
                    Node(binary, root / name, tun_fd=None)
                )
                nodes[name].wait("ready")
            active(nodes, 3)
            tcp = open_port(stack, hosts, socket.SOCK_STREAM, v6)
            udp = open_port(stack, hosts, socket.SOCK_DGRAM, not v6)
            enter(hosts["a"])
            result = transfer(nodes, tcp, udp)
            rotations = [
                int(nodes[src].snapshot()[1][dst]["rotations"])
                for src, dst in ("ab", "ba")
            ]
            print(
                json.dumps(
                    {
                        "transport": transport,
                        "tcp_family": 6 if v6 else 4,
                        "tcp_verified_bytes_each": BLOCK * BLOCKS,
                        "udp_family": 4 if v6 else 6,
                        "udp": result,
                        "link_interruptions": CUTS,
                        "rotations": rotations,
                    }
                )
            )
            check(min(rotations) > 0, "missing rotation during transfer")
            check(result["sent_each"] > 0, "no UDP traffic")
            check(
                not any(result["missing"]) and not result["duplicates"],
                "UDP loss or duplication",
            )
        for ns in hosts.values():
            enter(ns)
            clean()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--transport", choices=("udp", "tcp"), default="udp")
    args = parser.parse_args()
    run(args.binary.resolve(), args.transport)
