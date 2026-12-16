"""Fill both encrypted endpoint tables, lose a relay and reuse a released slot."""

import resource
import socket
import sys
import tempfile
from contextlib import ExitStack

from auto_routing import Flow
from integration import LOCAL, Lab, check, expect_quiet
from services import backend


def at_capacity(lab, target, limit):
    lab.entry.traffic(1)
    before = lab.entry.stats()
    check(before["opened"] == limit, "table did not reach its limit")
    with socket.socket(type=lab.kind) as overflow:
        overflow.settimeout(3)
        overflow.connect((LOCAL, lab.app))
        if lab.kind == socket.SOCK_STREAM:
            try:
                check(not overflow.recv(1), "unexpected data on excess connection")
            except ConnectionResetError:
                pass
        else:
            overflow.send(b"excess")
        expect_quiet(target)
    lab.entry.traffic(1)
    after = lab.entry.stats()
    check(after["opened"] == limit, "admitted excess flow")
    check(after["rejected"] == before["rejected"] + 1, "missing capacity rejection")


def exercise(stack, lab, limit):
    tcp = lab.protocol == "tcp"
    target = backend(stack, lab, lab.origin)
    lab.start(
        f"rule 1 {LOCAL}/32 best 1,2\nrule 2 {LOCAL}/32 best 1,2",
        entry_services=(
            f"service 1 {LOCAL}:{lab.app}\nservice 2 {LOCAL}:{lab.extra[0]}\n"
            "rate 1 4096 4096\nsource-rate 1 4096"
        ),
        exit_services=(
            f"service 1 {LOCAL}:{lab.origin}\nservice 2 {LOCAL}:{lab.origin}\n"
            "rate 1 4096 4096"
        ),
    )
    spare = Flow(stack, target, lab.extra[0], tcp)
    flows = [Flow(stack, target, lab.app, tcp) for _ in range(limit - 1)]
    if not tcp:
        peers = {f.peer for f in [spare, *flows]}
        check(len(peers) == limit, "two clients shared a UDP mapping")
    at_capacity(lab, target, limit)

    # Keep the same application sockets while one relay is offline.
    lab.a.stop(crash=True)
    for node in (lab.entry, lab.exit):
        node.wait("path-down id=1")
    spare.ping()
    for flow in flows:
        flow.ping()

    # Remove exactly one numbered service, first at entry, then at exit.
    # At capacity this must release its slot on both ends immediately.
    for node in (lab.entry, lab.exit):
        node.replace_config(
            "".join(
                line
                for line in node.path.read_text().splitlines(keepends=True)
                if not line.startswith(("service 2 ", "rule 2 "))
            )
        )
    flows.append(Flow(stack, target, lab.app, tcp))
    for flow in flows:
        flow.ping()
    expect_quiet(target)
    for node in (lab.entry, lab.exit):
        node.traffic(2)
        stats = node.stats()
        check(stats["opened"] == limit + 1, "unexpected reopen count")
        check(not stats["invalid"], "invalid tunnel frames")
    print(lab.protocol, "concurrent", limit, "rejected 1, reclaimed 1")


def main(binary):
    soft, _ = resource.getrlimit(resource.RLIMIT_NOFILE)
    if soft != resource.RLIM_INFINITY and soft < 600:
        print("The full UDP table test needs a soft descriptor limit of at least 600")
        return 77
    for protocol, limit in (("tcp", 128), ("udp", 512)):
        with tempfile.TemporaryDirectory() as root, ExitStack() as stack:
            lab = Lab(root, protocol, binary, extra=1)
            try:
                exercise(stack, lab, limit)
                lab.finish()
            finally:
                lab.cleanup(False)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
