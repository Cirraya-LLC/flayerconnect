"""Local authoritative DNS on running nodes, over loopback and socketpair only."""

import contextlib
import ipaddress
import select
import signal
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path

from control_helpers import connected, control, revoked
from control_policy import export, submit
from integration import LOCAL, check, read_exact
from overlay_tools import active, address, bundle, replace

from overlay import deliver, start


def free_port(ip):
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    for _ in range(20):
        with (
            socket.socket(family) as tcp,
            socket.socket(family, socket.SOCK_DGRAM) as udp,
        ):
            tcp.bind((ip, 0))
            port = tcp.getsockname()[1]
            try:
                udp.bind((ip, port))
                return port
            except OSError:
                continue
    raise RuntimeError("cannot allocate a loopback DNS port")


def wire_name(name):
    return (
        b"".join(bytes([len(label)]) + label.encode() for label in name.split("."))
        + b"\0"
    )


def query(name, kind=1, *, edns=False, version=0, flags=0x110, pad=3):
    header = struct.pack("!6H", 42, flags, 1, 0, 0, int(edns))
    question = wire_name(name) + struct.pack("!HH", kind, 1)
    opt = b""
    if edns:
        padding = struct.pack("!HH", 12, pad) + bytes(pad)
        opt = (
            struct.pack("!BHHBBHH", 0, 41, 1232, 0, version, 0x8000, len(padding))
            + padding
        )
    return header + question + opt


def framed(data):
    return len(data).to_bytes(2, "big") + data


def receive(stream):
    return read_exact(stream, int.from_bytes(read_exact(stream, 2), "big"))


def lookup(sock, name, kind=1, *, rcode=0, edns=False, version=0):
    raw = query(name, kind, edns=edns, version=version)
    if sock.type == socket.SOCK_STREAM:
        sock.sendall(framed(raw))
        data = receive(sock)
    else:
        sock.send(raw)
        data = sock.recv(4096)
    ident, flags, qd, an, ns, ar = struct.unpack_from("!6H", data)
    check(ident == 42 and flags & 0x8110 == 0x8110, "lost ID, QR, RD or CD")
    check(
        not flags & 0x2A0 and flags & 15 == rcode, f"bad flags for {name}: {flags:#x}"
    )
    check((qd, ns, ar) == (1, 0, int(edns)), "wrong DNS counts")
    check(bool(flags & 0x400) == (rcode in (0, 3) and not version), "wrong authority")
    cursor = 12 + len(wire_name(name)) + 4
    check(data[12:cursor] == raw[12:cursor], "changed the question")
    results = []
    for _ in range(an):
        owner, rrtype, klass, ttl, length = struct.unpack_from("!HHHIH", data, cursor)
        check((owner, klass, ttl) == (0xC00C, 1, 0), "wrong DNS record or TTL")
        cursor += 12
        record = data[cursor : cursor + length]
        check(len(record) == length, "truncated DNS answer")
        results.append((rrtype, record))
        cursor += length
    if edns:
        root, rrtype, size, ext, ver, z, length = struct.unpack_from(
            "!BHHBBHH", data, cursor
        )
        check(
            (root, rrtype, ext, ver, z, length)
            == (0, 41, int(version != 0), 0, 0x8000, 0)
            and 512 <= size <= 4096,
            "invalid OPT",
        )
        cursor += 11
    check(cursor == len(data) <= 512, "extra or oversized response")
    return results


def question_checks(udp, tcp):
    name = "LaB_Pc.TeAm.TEsT"
    v4, v6 = (ipaddress.ip_address(address("b", family)) for family in (False, True))
    records = [(1, v4.packed), (28, v6.packed)]
    for sock in (udp, tcp):
        check(lookup(sock, name) == records[:1], "missing A")
        check(lookup(sock, name, 28, edns=True) == records[1:], "missing AAAA")
        check(lookup(sock, name, 255) == records, "missing records")
        for ip in (v4, v6):
            check(
                lookup(sock, ip.reverse_pointer.upper(), 12)
                == [(12, wire_name(name.lower()))],
                "bad PTR",
            )
            check(not lookup(sock, ip.reverse_pointer), "wrong reverse data")
        check(not lookup(sock, name, 65), "unexpected HTTPS record")
        check(not lookup(sock, "team.test"), "apex should be empty")
        check(not lookup(sock, "missing.team.test", rcode=3), "unknown host")
        check(not lookup(sock, "otherteam.test", rcode=5), "recursion")
        check(not lookup(sock, "team.test.example", rcode=5), "outside suffix")
        check(not lookup(sock, "1.0.0.127.in-addr.arpa", 12, rcode=5), "outside PTR")
        check(not lookup(sock, name, edns=True, version=2), "unsupported EDNS version")

    packet = query(name)
    udp.send(query(name, edns=True, pad=4096 - len(packet) - 15))
    check(udp.recv(512)[7] == 1, "valid padded EDNS query rejected")
    for bad in (
        packet[:12] + b"\xc0\x0c" + packet[-4:],
        packet[:12] + b"\x0blab_pc.team\x04test\0" + packet[-4:],
        packet[:-1],
        packet + b"\0",
        packet[:4] + b"\0\x02" + packet[6:],
        query(".".join(["x" * 63] * 4)),
        query(name, edns=True)[:-1],
        query(name, edns=True)[:-5] + b"\0\x04" + bytes(3),
    ):
        udp.send(bad)
        reply = udp.recv(1024)
        check(len(reply) == 12 and reply[3] & 15 == 1, "invalid DNS request accepted")
    udp.send(query(name, flags=0x8000))
    udp.send(b"short")
    udp.send(packet + bytes(4096))
    check(
        not select.select([udp], [], [], 0.1)[0],
        "answered response or invalid datagram",
    )
    check(lookup(udp, name) == records[:1], "UDP read loop stopped")
    first, second = framed(packet), framed(query(name, 28))
    tcp.sendall(first[:1])
    tcp.sendall(first[1:] + second)
    check(
        receive(tcp).endswith(v4.packed) and receive(tcp).endswith(v6.packed),
        "TCP pipeline",
    )


@contextlib.contextmanager
def sockets(ip, port):
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as udp, socket.socket(family) as tcp:
        for sock in (udp, tcp):
            sock.settimeout(3)
            sock.connect((ip, port))
        yield udp, tcp


def offline(binary):
    with bundle(binary, ("East", "lab_pc")) as root, contextlib.ExitStack() as stack:
        port = free_port(LOCAL)
        bind = f"{LOCAL}:{port}"
        settings = root / "East" / "network.local.conf"
        for invalid in (
            f"0.0.0.0:{port}",
            f"[::]:{port}",
            f"192.0.2.1:{port}",
            f"{LOCAL}:0",
            f"{bind} a..b",
            f"{bind} -a.test",
            f"{bind} ip6.arpa",
            f"{bind} *.test",
            f"{bind} {'z' * 64}.test",
            f"{bind} {'.'.join(['z' * 63] * 3 + ['z' * 21])}",
            f"{bind}\ndns {bind}",
        ):
            replace(settings, f"dns {invalid}\n")
            p = subprocess.run(
                [binary, "check", root / "East"],
                capture_output=True,
                timeout=5,
                check=False,
            )
            check(p.returncode == 1, "invalid DNS configuration accepted")
        replace(settings, f"dns {bind} TeaM.TeSt.\n")
        for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
            with (
                socket.socket(type=kind) as occupied,
                contextlib.ExitStack() as holders,
            ):
                occupied.bind((LOCAL, port))
                if kind == socket.SOCK_STREAM:
                    occupied.listen()
                child, adapter = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
                holders.enter_context(child)
                holders.enter_context(adapter)
                p = subprocess.run(
                    [binary, "run", root / "East", "--tun-fd", str(child.fileno())],
                    pass_fds=(child.fileno(),),
                    capture_output=True,
                    timeout=5,
                    check=False,
                )
                check(p.returncode == 1, "ignored DNS port collision")
        nodes, _ = start(stack, binary, root, ("East", "lab_pc"))
        active(nodes)
        with sockets(LOCAL, port) as (udp, tcp):
            question_checks(udp, tcp)
            for size in (0, 11, 4097):
                with socket.create_connection((LOCAL, port), timeout=3) as stream:
                    stream.sendall(size.to_bytes(2, "big"))
                    check(not stream.recv(2), "invalid frame length")
            replace(settings, f"dns {bind} a..b\n")
            nodes["East"].reload("reload-rejected")
            check(lookup(tcp, "lab_pc.team.test"), "invalid edit replaced the DNS view")
            check(lookup(udp, "east.team.test"), "lost local DNS entry")
    with bundle(binary, v6=False) as root, contextlib.ExitStack() as stack:
        port = free_port("::1")
        directory = root / "a"
        replace(directory / "network.local.conf", f"dns [::1]:{port}\n")

        def command(*args):
            return subprocess.check_output(
                [binary, *map(str, args)], text=True, timeout=10
            ).strip()

        key = root.parent / "signer.key"
        issuer = command("signer", key)
        config = directory / "b.conf"
        identity = command("device-id", config)

        def permit(revision, paths):
            record = command(
                "grant", key, identity, revision, int(time.time()) + 120, paths
            )
            replace(directory / "b.permit", record + "\n")

        permit(1, "1")
        replace(config, config.read_text() + f"permit {issuer} b.permit\n")
        nodes, fds = start(stack, binary, root, "ab")
        active(nodes)
        with sockets("::1", port) as (udp, tcp):
            check(lookup(udp, "a.flayer.internal"), "missing default zone")
            name = "b.flayer.internal"
            check(not lookup(tcp, name, 28), "unexpected IPv6 record")
            check(lookup(tcp, name), "missing authorized peer")
            deliver(fds, "a", "b")
            permit(2, "none")
            nodes["a"].request(signal.SIGHUP, "network-permit peer=b status=applied")
            check(not lookup(tcp, name, rcode=3), "withdrawn peer still visible")
            permit(3, "1")
            nodes["a"].request(signal.SIGHUP, "network-permit peer=b status=applied")
            check(lookup(tcp, name), "renewed permit not visible")


def managed(binary):
    port = free_port(LOCAL)
    with control(binary, access=None) as lab, contextlib.ExitStack() as stack:
        for name in "ab":
            lab.enroll(name)
        lab.sync("a")
        settings = lab.root / "a" / "network.local.conf"
        replace(settings, f"dns {LOCAL}:{port}\n")
        nodes, fds = start(stack, binary, lab.root, "ab")
        name = "b.flayer.internal"
        reverse = ipaddress.ip_address(address("b")).reverse_pointer
        with sockets(LOCAL, port) as (udp, tcp):
            check(not lookup(udp, name, rcode=3), "default deny")
            check(not lookup(tcp, reverse, 12, rcode=5), "denied address exposed")
            # A membership update must not adopt an uncommitted local edit.
            replace(settings, f"dns {LOCAL}:{port} pending.test\n")
            draft = export(lab)
            draft.update(groups={"team": ["a", "b"]}, allow=[["team", "team"]])
            submit(lab, draft, added=["ab"])
            for n in "ab":
                lab.sync(n)
            connected(nodes)
            deliver(fds, "a", "b")
            check(lookup(udp, name), "grant not visible")
            check(lookup(tcp, reverse, 12), "reverse grant not visible")
            check(not lookup(udp, "b.pending.test", rcode=5), "unexpected zone change")
            lab.owner("block", "a", "b")
            lab.sync("a")
            revoked(nodes["a"], "b")
            check(not lookup(tcp, name, rcode=3), "old answer on live TCP stream")
            check(
                not lookup(udp, reverse, 12, rcode=5), "reverse answer survived block"
            )
            check(lookup(udp, "a.flayer.internal"), "lost local host after block")
    with control(binary, lease=6) as lab, contextlib.ExitStack() as stack:
        port = free_port(LOCAL)
        lab.enroll("a")
        replace(lab.root / "a" / "network.local.conf", f"dns {LOCAL}:{port}\n")
        nodes, _ = start(stack, binary, lab.root, "a")
        name = "a.flayer.internal"
        with sockets(LOCAL, port) as (udp, tcp):
            tcp.sendall(b"\x00")  # Incomplete length must time out, not block the loop.
            check(lookup(udp, name), "missing local host")
            lab.stop()
            nodes["a"].wait("membership-expired", timeout=12)
            check(not lookup(udp, name, rcode=2), "expired host visible")
            old = nodes["a"].log.read_text().count("membership-applied")
            lab.start()
            lab.sync("a")
            nodes["a"].wait("membership-applied", old + 1, timeout=10)
            check(lookup(udp, name), "renewed DNS view missing")
            check(not tcp.recv(2), "idle DNS client still open")


if __name__ == "__main__":
    program = Path(sys.argv[1]).resolve(strict=True)
    offline(program)
    managed(program)
    print("network DNS loopback UDP, TCP, policy changes and lease expiry passed")
