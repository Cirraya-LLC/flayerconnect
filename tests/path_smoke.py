"""Check eight numbered round trips through two independent, metered test relays."""

import argparse
import contextlib
import ipaddress
import json
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from bounded_relay import LIMIT
from integration import LOCAL, Lab, check, expect_quiet, udp_roundtrip


def endpoint_test(lab, paths, local):
    bind = LOCAL if local else "0.0.0.0"
    common = "key-file test.key\nprobe-ms 400\n"
    entry = f"role entry\nservice {LOCAL}:{lab.app}\n{common}rule {LOCAL}/32 duplicate 1,2\n"
    exit_cfg = f"role exit\nservice {LOCAL}:{lab.origin}\n{common}"
    for i, (left, right, host, port) in enumerate(paths):
        prefix = f"path {i + 1} domain-{i + 1} {bind}:"
        # Keep the relay that is going to fail as the preferred path.
        entry += f"{prefix}{left} {host}:{port} {i * 250}\n"
        exit_cfg += f"{prefix}{right} {host}:{port} {i * 250}\n"

    with (
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as target,
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client,
    ):
        target.settimeout(1.2)
        client.settimeout(1.2)
        target.bind((LOCAL, lab.origin))
        lab.exit = lab.child("exit", exit_cfg)
        lab.entry = lab.child("entry", entry)
        lab.wait_paths()
        client.connect((LOCAL, lab.app))
        first = None
        for i in range(8):
            if i == 6:
                # Three exchanges during duplication, then three during the
                # outage before the health probes declare the first path down.
                lab.entry.wait("path-down id=1")
                lab.exit.wait("path-down id=1")
                lab.entry.wait("primary=2 secondary=0")
            record = i.to_bytes(16, "big")
            peer = udp_roundtrip(client, target, record)
            if first is None:
                first = peer
            check(peer == first, "target saw a new flow")
            time.sleep(0.05)
        expect_quiet(target)
        expect_quiet(client)
    for stats in lab.finish():
        check(
            stats["opened"] == 1 and stats["delivered"] == 8, "delivery count mismatch"
        )
        check(stats["duplicates"] > 0, "second path did not deliver copies")
    for service in (lab.entry, lab.exit):
        print(service.name, *service.log.read_text().splitlines()[1:-1], sep="\n")
    print("8/8 round trips, one UDP flow, no additional application delivery")


def local_test(lab, stack):
    paths = []
    processes = []
    for i in range(2):
        left, port, right = lab.links[i * 3 : i * 3 + 3]
        paths.append((left, right, LOCAL, port))
        cmd = [
            sys.executable,
            str(Path(__file__).with_name("bounded_relay.py")),
            LOCAL,
            str(left),
            str(right),
            str(port),
            "--local",
        ]
        if i == 0:
            cmd.append("--cut")
        proc = stack.enter_context(
            subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True)
        )
        stack.callback(proc.terminate)
        check(proc.stdout.readline().strip() == "ready", "relay did not start")
        processes.append(proc)
    endpoint_test(lab, paths, True)
    for i, proc in enumerate(processes):
        report = json.loads(proc.communicate(timeout=6)[0])
        print(report)
        check(
            proc.returncode == 0 and report["ip_bytes"] <= LIMIT,
            "relay exceeded budget",
        )
        check(report["records"] == (6 if i == 0 else 16), "unexpected relay traffic")
        if i == 0:
            check(report["dropped"] > 0, "first relay did not simulate failure")


def deadline(*_):
    raise TimeoutError("endpoint test deadline reached")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--paths", nargs=2, metavar="LEFT,RIGHT,IP,PORT")
    args = parser.parse_args()
    signal.signal(signal.SIGALRM, deadline)
    with (
        tempfile.TemporaryDirectory(prefix="flayer-path-") as root,
        contextlib.ExitStack() as stack,
    ):
        lab = Lab(root, "udp", args.binary)
        failed = True
        try:
            signal.alarm(9)
            if args.paths:
                paths = []
                for value in args.paths:
                    a, b, host, port = value.split(",")
                    ip = ipaddress.IPv4Address(host)
                    check(
                        ip.is_global and not ip.is_multicast,
                        "expected public IPv4 relay",
                    )
                    check(
                        all(1024 <= int(p) <= 65535 for p in (a, b, port)),
                        "use unprivileged ports",
                    )
                    paths.append((int(a), int(b), str(ip), int(port)))
                endpoint_test(lab, paths, False)
            else:
                local_test(lab, stack)
            failed = False
        finally:
            signal.alarm(0)
            lab.cleanup(failed)


if __name__ == "__main__":
    main()
