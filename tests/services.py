"""Exercise several independent ports over the same pair of encrypted paths."""

import contextlib
import socket
import sys
import tempfile

from integration import LOCAL, Lab, check, expect_quiet, read_exact


def backend(stack, lab, port):
    server = stack.enter_context(socket.socket(socket.AF_INET, lab.kind))
    server.settimeout(4)
    server.bind((LOCAL, port))
    if lab.protocol == "tcp":
        server.listen()
    return server


def test_tcp(stack, lab, targets):
    clients, origins = [], []
    for port, target in zip([lab.app, lab.extra[0]], targets):
        clients.append(
            stack.enter_context(socket.create_connection((LOCAL, port), timeout=4))
        )
        origin = stack.enter_context(target.accept()[0])
        origin.settimeout(4)
        origins.append(origin)
    for step in range(3):
        if step == 1:
            lab.a.stop(crash=True)
        messages = [bytes([step, n]) * 32768 for n in (1, 2)]
        for client, message in zip(clients, messages):
            client.sendall(message)
        for origin, message in reversed(list(zip(origins, messages))):
            check(read_exact(origin, len(message)) == message, "wrong TCP service")
            origin.sendall(message[::-1])
        for client, message in zip(clients, messages):
            check(read_exact(client, len(message)) == message[::-1], "wrong TCP reply")
    for port in lab.extra[2:]:
        with socket.create_connection((LOCAL, port), timeout=3) as client:
            # A missing exit mapping and an unauthorized source must both fail closed.
            check(client.recv(1) == b"", "unexpected TCP fallback")
    for target in targets:
        expect_quiet(target)


def test_udp(stack, lab, targets):
    client = stack.enter_context(socket.socket(socket.AF_INET, lab.kind))
    client.bind((LOCAL, 0))
    client.settimeout(3)
    first = {}
    for step in range(3):
        if step == 1:
            lab.a.stop(crash=True)
        # Same client socket and two different destination ports. Replies come
        # back in reverse order and must retain the correct source ports.
        sent = {lab.app: bytes([step, 1]), lab.extra[0]: bytes([step, 2])}
        for port, message in sent.items():
            client.sendto(message, (LOCAL, port))
        for target, (port, expected) in reversed(list(zip(targets, sent.items()))):
            data, peer = target.recvfrom(128)
            check(data == expected, "wrong UDP service")
            check(first.setdefault(port, peer) == peer, "UDP origin changed")
            target.sendto(data, peer)
        for _ in range(2):
            data, peer = client.recvfrom(128)
            check(peer[0] == LOCAL and sent.pop(peer[1]) == data, "wrong UDP reply")
    check(len(set(first.values())) == 2, "UDP flows were merged")
    for port in lab.extra[2:]:
        client.sendto(b"denied", (LOCAL, port))
    for target in [*targets, client]:
        expect_quiet(target)


def main(protocol, binary):
    with (
        tempfile.TemporaryDirectory(prefix="flayer-services-") as root,
        contextlib.ExitStack() as stack,
    ):
        lab = Lab(root, protocol, binary, extra=4)
        failed = True
        try:
            second, target, missing, denied = lab.extra
            targets = [backend(stack, lab, port) for port in (lab.origin, target)]
            lab.start(
                f"rule 7 {LOCAL}/32 duplicate 1,2\nrule 42 {LOCAL}/32 best 2\n"
                f"rule 50 {LOCAL}/32 best 2\nrule 60 127.0.0.2/32 best 2",
                entry_services=f"service 7 {LOCAL}:{lab.app}\nservice 42 {LOCAL}:{second}\n"
                f"service 50 {LOCAL}:{missing}\nservice 60 {LOCAL}:{denied}",
                exit_services=f"service 42 {LOCAL}:{target}\nservice 7 {LOCAL}:{lab.origin}\n"
                f"service 60 {LOCAL}:{lab.origin}",
            )
            if protocol == "tcp":
                test_tcp(stack, lab, targets)
            else:
                test_udp(stack, lab, targets)
            for child in (lab.entry, lab.exit):
                child.wait("primary=1 secondary=2 service=7")
                child.wait("primary=2 secondary=0 service=42")
                child.wait("primary=2 secondary=0 service=7")
            entry, out = lab.finish()
            check(entry["opened"] == 3 and out["opened"] == 2, "unexpected flow count")
            check(entry["rejected"] and out["rejected"], "expected explicit denials")
            failed = False
        finally:
            lab.cleanup(failed)


if __name__ == "__main__":
    main(sys.argv[2], sys.argv[1])
