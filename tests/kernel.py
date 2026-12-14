"""Portable fallback and opt-in BPF integration in a disposable Linux guest."""

import os
import socket
import sys
import tempfile
import time
from pathlib import Path

from integration import LOCAL, Child, check, ports
from quotas import environment, quota, run, stream

BINARY = Path(sys.argv[1]).resolve()
REQUIRE = os.getenv("FLAYER_TEST_REQUIRE_BPF") == "1"


def options():
    built = "built=1" in run("kernel")
    check(built or not REQUIRE, "kernel instrumentation missing")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        port, dest = ports(socket.SOCK_STREAM, 2)
        base = f"role forward\nmap tcp {LOCAL}:{port} {LOCAL}:{dest} {LOCAL}/32\n"
        cfg = root / "test.conf"
        for bad in ("maybe", "auto\nkernel auto", "required\nkernel-headers 1"):
            cfg.write_text(base + "kernel " + bad + "\n")
            run("check", cfg, ok=False)
        if not built:
            cfg.write_text(base + "kernel required\n")
            run("run", cfg, ok=False)
        # Attaching programs is opt-in, including in the test suite.
        if built and not REQUIRE:
            return
        auto = Child(BINARY, root, "test", base + "kernel auto\n")
        try:
            auto.wait("ready")
            auto.wait("kernel active=1 scope=process" if built else "kernel-fallback")
            auto.replace_config(base + "kernel off\n", "reload-rejected")
        finally:
            auto.stop()


def rows(text, kind):
    return [
        dict(chunk.split("=", 1) for chunk in line.split()[1:])
        for line in text.splitlines()
        if line.startswith(kind + " ")
    ]


def real(protocol):
    with environment(protocol) as (lab, target):
        meter = lab.root / "usage.quota"
        quota("create", meter, "1GB", "--direction", "tx")
        rules = "rule 127.0.0.1/32 duplicate all\nkernel required\nquota 1 usage.quota\nkernel-headers 1"
        lab.start(rules, exit_services=f"service {LOCAL}:{lab.origin}\nkernel required")
        for child in [lab.entry, lab.exit]:
            child.wait("kernel active=1 scope=process")
            pid = child.process.pid
            group = Path(f"/proc/{pid}/cgroup").read_text()
            check(f"/flayer.{pid}." in group, "unscoped observation")
        cfg = lab.root / "bad.conf"
        for change in (
            rules.replace("kernel required", "kernel auto"),
            rules.replace("kernel-headers 1", "kernel-headers 2"),
        ):
            cfg.write_text(lab.entry.path.read_text().replace(rules, change))
            run("check", cfg, ok=False)
        # An unrelated socket pair on the same interface must not be metered.
        with socket.socket(type=socket.SOCK_DGRAM) as unrelated:
            unrelated.bind((LOCAL, 0))
            port = unrelated.getsockname()[1]
            unrelated.sendto(b"other process", (LOCAL, port))
            unrelated.recv(64)
        with stream(lab, target) as transfer:
            for _ in range(24):
                transfer(os.urandom(640))
            time.sleep(1.1)
            transfer(b"last packet")
            for child in [lab.entry, lab.exit]:
                child.traffic(1)
                text = child.log.read_text()
                data = rows(text, "kernel-meter")
                check(
                    not any(
                        r["port"] == str(port) and r["proto"] == "17" for r in data
                    ),
                    "foreign port metered",
                )
                for path in [1, 2]:
                    check(
                        any(
                            r["device"] == "lo"
                            and r["id"] == str(path)
                            and int(r["port"])
                            and int(r["tx"])
                            and int(r["rx"])
                            for r in data
                        ),
                        "missing local meter",
                    )
                    stats = child.traffic(path)
                    for key in ("tx", "rx"):
                        check(
                            stats["l3_" + key] >= stats[key + "_bytes"] > 0,
                            f"missing {key} L3 traffic",
                        )
                        check(stats["headers_" + key] > 0, "missing header bytes")
                if protocol == "tcp":
                    health = rows(text, "health")
                    check(
                        all(int(r["kernel_events"]) for r in health),
                        "missing TCP events",
                    )
                    check(
                        all(float(r["kernel_rtt_ms"]) > 0 for r in health),
                        "missing TCP RTT",
                    )
            if protocol == "tcp":
                check(
                    "client_kernel_events=" in lab.entry.log.read_text(),
                    "missing client events",
                )
            text = lab.entry.log.read_text()
            stats = [r for r in rows(text, "traffic") if r["id"] == "1"][-1]
            used = int(rows(text, "quota")[-1]["used"])
            check(
                used == int(stats["tx_bytes"]) + int(stats["headers_tx"]),
                "header charge",
            )
            quota("update", meter, "--used", "1GB")
            lab.entry.wait("quota-paused id=1")
            transfer(b"fallback")
            check(lab.entry.traffic(2)["tx_payload_bytes"] > 0, "no backup traffic")
            quota("update", meter, "--used", "0")
            lab.entry.wait("quota-restored id=1")
            lab.entry.wait("path-up id=1 ", 2)
            transfer(b"restored")
    print(
        "Kernel isolated", protocol, "traffic, quotas and application continuity passed"
    )


def retransmission():
    # These helpers verify that both ends are NEW private namespaces.
    from contextlib import ExitStack

    from integration import Lab
    from ip_events import ip
    from ip_network import connect, enter, new_network
    from ip_pool import snapshot
    from reconfigure import exchange, pair
    from services import backend

    with ExitStack() as stack, tempfile.TemporaryDirectory() as tmp:
        a, b = new_network(stack), new_network(stack)
        connect(a, b)
        lab = Lab(tmp, "tcp", BINARY)
        common = "kernel required\nkey-file test.key\nprobe-ms 250\n"
        failed = True
        try:
            enter(b)
            target = backend(stack, lab, lab.origin)
            lab.exit = lab.child(
                "exit",
                common
                + f"""role exit
service {LOCAL}:{lab.origin}
path 1 a 192.0.2.2:24001 192.0.2.1:0
path 2 b 198.51.100.2:24002 198.51.100.1:0""",
            )
            enter(a)
            lab.entry = lab.child(
                "entry",
                common
                + f"""role entry
service {LOCAL}:{lab.app}
rule {LOCAL}/32 duplicate all
path 1 a 192.0.2.1:0 192.0.2.2:24001
path 2 b 198.51.100.1:0 198.51.100.2:24002 15
uplink 1 client1 192.0.2.1
uplink 2 client2 198.51.100.1""",
            )
            lab.wait_paths()
            conn = pair(stack, target, lab.app)
            exchange(conn, b"before")
            before = snapshot(lab.entry)
            # Lose packets in the first isolated veth pair without closing the socket.
            ip(
                "neigh",
                "replace",
                "192.0.2.2",
                "lladdr",
                "02:00:00:00:00:fe",
                "nud",
                "permanent",
                "dev",
                "client1",
            )
            try:
                for _ in range(9):
                    exchange(conn, os.urandom(512))
                    time.sleep(0.05)
            finally:
                ip("neigh", "del", "192.0.2.2", "dev", "client1")
            until = time.monotonic() + 2
            while True:
                after = snapshot(lab.entry)
                if float(after[1]["kernel_penalty_ms"]) > 0:
                    break
                check(time.monotonic() < until, "missed transport penalty")
                time.sleep(0.08)
            check(
                int(after[1]["kernel_retransmits"])
                > int(before[1]["kernel_retransmits"])
                or int(after[1]["kernel_timeouts"]) > int(before[1]["kernel_timeouts"]),
                "missing loss callback",
            )
            check(after[2]["kernel_penalty_ms"] == "0", "unrelated leg penalized")
            text = lab.entry.log.read_text()
            for i in (1, 2):
                check(
                    any(
                        r["id"] == str(i)
                        and r["device"] == f"client{i}"
                        and int(r["tx"]) > 0
                        for r in rows(text, "kernel-meter")
                    ),
                    "wrong uplink",
                )
            exchange(conn, b"recovered")
            until = time.monotonic() + 5
            while True:
                last = snapshot(lab.entry)[1]
                if last["kernel_penalty_ms"] == "0" and last["live"] == "1":
                    break
                check(time.monotonic() < until, "penalty failed to age out")
                time.sleep(0.2)
            exchange(conn, b"original stream")
            for stats in lab.finish():
                check(stats["opened"] == 1, "stream was replaced")
            failed = False
            print(
                "TCP loss and recovery",
                after[1]["kernel_retransmits"],
                after[1]["kernel_timeouts"],
            )
        finally:
            lab.cleanup(failed)


if __name__ == "__main__":
    options()
    if REQUIRE:
        real("udp")
        real("tcp")
        if os.getenv("FLAYER_TEST_REQUIRE_VETH") == "1":
            retransmission()
