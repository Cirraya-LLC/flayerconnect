"""Optional live ABI check using an installed PowerDNS and its pipe module, loopback only."""

import ipaddress
import os
import socket
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from dns import PLAY, ZONE, replace
from integration import LOCAL, check, ports, read_exact

TYPES = {"A": 1, "NS": 2, "SOA": 6, "AAAA": 28}


def question(owner, kind, network):
    extra = b""
    if network:
        source = ipaddress.ip_network(network)
        length = source.prefixlen
        octets = source.network_address.packed[: (length + 7) // 8]
        subnet = (
            struct.pack("!HBB", 1 if source.version == 4 else 2, length, 0) + octets
        )
        option = struct.pack("!HH", 8, len(subnet)) + subnet
        extra = struct.pack("!BHHIH", 0, 41, 1232, 0, len(option)) + option
    labels = b"".join(
        bytes([len(part)]) + part.encode("ascii") for part in owner.split(".")
    )
    return (
        struct.pack("!6H", 123, 0, 1, 0, 0, int(bool(extra)))
        + labels
        + struct.pack("!BHH", 0, TYPES[kind], 1)
        + extra
    )


def after_name(packet, offset):
    while packet[offset]:
        if packet[offset] & 0xC0 == 0xC0:
            return offset + 2
        offset += 1 + packet[offset]
    return offset + 1


def lookup(port, owner=PLAY, kind="A", subnet=None, *, tcp=False, rcode=0):
    packet = question(owner, kind, subnet)
    with socket.socket(type=socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as sock:
        sock.settimeout(3)
        sock.connect((LOCAL, port))
        if tcp:
            sock.sendall(struct.pack("!H", len(packet)) + packet)
            response = read_exact(sock, int.from_bytes(read_exact(sock, 2), "big"))
        else:
            sock.send(packet)
            response = sock.recv(4096)
    ident, flags, count, answers = struct.unpack_from("!4H", response)
    check(ident == 123 and flags & 0x8000 and count == 1, "unexpected DNS response")
    check(flags & 15 == rcode, (owner, kind, subnet, flags & 15, "expected", rcode))
    if rcode == 0:
        check(flags & 0x400, "not authoritative")
    cursor = after_name(response, 12) + 4
    rows = []
    for _ in range(answers):
        cursor = after_name(response, cursor)
        rrtype, rrclass, ttl, size = struct.unpack_from("!HHIH", response, cursor)
        cursor += 10
        check(rrclass == 1 and rrtype == TYPES[kind], "unexpected record")
        data = bytes(response[cursor : cursor + size])
        if rrtype in (1, 28):
            check(0 < ttl <= 30, "unexpected TTL")
            rows.append(str(ipaddress.ip_address(data)))
        else:
            rows.append(kind)
        cursor += size
    return rows


def exercise(port, status, until):
    assert lookup(port, "edge.example", "SOA") == ["SOA"]
    assert lookup(port, "edge.example", "NS") == ["NS", "NS"]
    assert lookup(port) == ["192.0.2.1"]
    assert lookup(port, tcp=True) == ["192.0.2.1"]
    assert lookup(port, kind="AAAA") == ["2001:db8::1"]
    assert lookup(port, "sub.edge.example") == []
    assert lookup(port, "play.sub.edge.example") == ["192.0.2.1"]
    assert lookup(port, "unknown.edge.example", rcode=3) == []
    assert lookup(port, "movie.edge.example", "AAAA") == []
    assert lookup(port, subnet="198.51.100.16/28") == ["192.0.2.2"]
    assert lookup(port, subnet="198.51.100.0/28") == ["192.0.2.1"]
    for state in ["down", "up"]:
        replace(status, f"near {state} {until}\nwide up {until}\n")
        assert lookup(port) == ["192.0.2.2" if state == "down" else "192.0.2.1"]
    replace(status, f"near up 1\nwide up {until} 32000 0 0\n")
    assert lookup(port, rcode=2) == []
    replace(status, f"wide up {until}\n")
    assert lookup(port) == ["192.0.2.2"]
    print(
        "PowerDNS pipe passed UDP/TCP, ECS, TTL, SOA, NS, NODATA, NXDOMAIN and failover"
    )


def main(binary, server="pdns_server"):
    with tempfile.TemporaryDirectory(prefix="flayer-pdns-") as temp:
        root = Path(temp).resolve()
        port = ports(socket.SOCK_STREAM, 1)[0]
        until = int(time.time()) + 300
        status = root / "ingress.status"
        replace(
            status, "".join(f"{key} up {until}\n" for key in ("near", "wide", "wide6"))
        )
        (root / "edge.conf").write_text(ZONE + "name play.sub.edge.example game all\n")
        (root / "flayer").symlink_to(Path(binary).resolve())
        (root / "pdns.conf").write_text(f"""local-address=127.0.0.1
local-port={port}
security-poll-suffix=
daemon=no
guardian=no
socket-dir={root}
launch=pipe
pipe-command={root}/flayer dns pipe {root}/edge.conf
pipe-abi-version=3
disable-axfr=yes
zone-cache-refresh-interval=0
cache-ttl=0
query-cache-ttl=0
negquery-cache-ttl=0
edns-subnet-processing=yes
""")
        with subprocess.Popen(
            [server, f"--config-dir={root}"],
            cwd=root,
            env=dict(os.environ, HOME=str(root)),
        ) as process:
            try:
                for _ in range(100):
                    if process.poll() is not None:
                        raise AssertionError("PowerDNS exited")
                    try:
                        with socket.create_connection((LOCAL, port), timeout=0.1):
                            break
                    except OSError:
                        time.sleep(0.05)
                exercise(port, status, until)
            finally:
                process.terminate()
                try:
                    process.wait(3)
                except subprocess.TimeoutExpired:
                    process.kill()


if __name__ == "__main__":
    main(*sys.argv[1:])
