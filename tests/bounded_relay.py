"""One-shot metered UDP fixture for the small two-path smoke test."""

import argparse
import ipaddress
import json
import select
import socket
import time

LIMIT = 64 * 1024
DEADLINE = 12
MAX_FRAME = 110  # 94 bytes of envelope plus a 16-byte test record
IP_UDP = 28
PROBE = 94


def run(peer, left, right, port, cut, local=False):
    """Only the test host can exchange frames, and only between its fixed pair of ports."""
    a, b = (peer, left), (peer, right)
    if a == b or (local and port in (left, right)):
        raise ValueError("distinct ports required")
    incoming = outgoing = forwarded = records = dropped = 0
    start = time.monotonic()
    deadline = start + DEADLINE
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1" if local else "0.0.0.0", port))
        # Each relay initiates both UDP associations before the endpoints start.
        if not local:
            for addr in (a, b):
                outgoing += sock.sendto(b"\x00", addr) + IP_UDP
        print("ready", flush=True)
        while incoming + outgoing + 2 * (MAX_FRAME + IP_UDP) <= LIMIT:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([sock], [], [], remaining)[0]:
                break
            packet, address = sock.recvfrom(65535)
            incoming += len(packet) + IP_UDP
            if address not in (a, b) or len(packet) not in (PROBE, MAX_FRAME):
                dropped += 1
                continue
            if cut and records >= 6:
                # Keep counting ingress traffic while simulating a silent relay outage.
                dropped += 1
                continue
            outgoing += sock.sendto(packet, b if address == a else a) + IP_UDP
            forwarded += 1
            if len(packet) == MAX_FRAME:
                records += 1
            if records >= (6 if cut else 16):
                deadline = min(deadline, time.monotonic() + (4 if cut else 1))
    print(
        json.dumps(
            {
                "rx": incoming,
                "tx": outgoing,
                "ip_bytes": incoming + outgoing,
                "forwarded": forwarded,
                "records": records,
                "dropped": dropped,
                "cut": cut,
            }
        ),
        flush=True,
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("peer", type=ipaddress.IPv4Address)
    parser.add_argument("left", type=int)
    parser.add_argument("right", type=int)
    parser.add_argument("port", type=int)
    parser.add_argument("--cut", action="store_true")
    parser.add_argument("--local", action="store_true")
    args = parser.parse_args()
    if any(p < 1024 or p > 65535 for p in (args.left, args.right, args.port)):
        parser.error("use unprivileged ports")
    if args.peer.is_unspecified or args.peer.is_multicast or args.peer.is_reserved:
        parser.error("peer must be a unicast address")
    if args.local != args.peer.is_loopback:
        parser.error("local mode requires a loopback peer and vice versa")
    run(str(args.peer), args.left, args.right, args.port, args.cut, args.local)
