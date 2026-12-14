"""Quota exhaustion, peer handover, restart and NIC metering, loopback only."""

import contextlib
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from integration import (
    LOCAL,
    Child,
    Lab,
    check,
    expect_quiet,
    read_exact,
    udp_roundtrip,
)

BINARY = Path(sys.argv[1]).resolve()
DEVICE = "lo0" if sys.platform == "darwin" else "lo"


def run(*command, ok=True):
    result = subprocess.run(
        [BINARY, *command], capture_output=True, text=True, timeout=5, check=False
    )
    check((result.returncode == 0) == ok, f"exit {result.returncode}: {result.stderr}")
    return result.stdout


def quota(mode, file, *args, ok=True):
    text = run("quota", mode, file, *args, ok=ok)
    return dict(item.split("=", 1) for item in text.split()[1:])


def options(root):
    f = root / "meter.quota"
    s = quota(
        "create",
        f,
        "2TB",
        "--used",
        "300GB",
        "--reserve",
        "4GiB",
        "--day",
        "31",
        "--utc-offset",
        "-03:30",
    )
    check(
        s["offset"] == "-210" and int(s["remaining"]) == 1700000000000 - 4 * 1024**3,
        "units and offset",
    )
    check(s["direction"] == "both" and int(s["next_reset"]) > time.time(), "defaults")
    check(f.stat().st_mode & 0o777 == 0o600, "file permissions")
    quota("create", f, "1GB", ok=False)
    for args in (
        ("--day", "32"),
        ("--limit", "0"),
        ("--used", "-1"),
        ("--limit", "5EB"),
        ("--reserve", "2TB"),
        ("--day", "2", "--day", "3"),
        ("--direction", "bad"),
        ("--utc-offset", "+14:01"),
        ("--utc-offset", "-13:00"),
        ("--interface", "missing_fc_0"),
        ("--limit", "1.4GB"),
    ):
        quota("update", f, *args, ok=False)
    check(quota("show", f) == s, "rejected update changed quota")
    next_profile = quota("update", f, "--day", "15", "--expect-revision", s["revision"])
    quota("update", f, "--used", "0", "--expect-revision", s["revision"], ok=False)
    check(quota("show", f) == next_profile, "stale quota form overwrote a newer policy")
    link = root / "link.quota"
    link.symlink_to(f)
    quota("show", link, ok=False)
    os.chmod(f, 0o644)
    quota("show", f, ok=False)
    os.chmod(f, 0o600)
    os.link(f, root / "copy.quota")
    quota("show", f, ok=False)
    (root / "copy.quota").unlink()
    broken = root / "bad.quota"
    broken.write_bytes(bytes(f.stat().st_size))
    broken.chmod(0o600)
    quota("show", broken, ok=False)
    s = quota("update", f, "--day", "0", "--used", "2TB")
    check(s["blocked"] == "1" and s["next_reset"] == "0", "non-renewing cap")
    print("Private files, units, cycle and invalid edits passed")


@contextlib.contextmanager
def environment(protocol, *, path_count=2):
    with tempfile.TemporaryDirectory() as tmp:
        lab = Lab(tmp, protocol, BINARY, path_count=path_count)
        failed = True
        try:
            with socket.socket(socket.AF_INET, lab.kind) as target:
                target.settimeout(6)
                target.bind((LOCAL, lab.origin))
                if protocol == "tcp":
                    target.listen(4)
                yield lab, target
            lab.finish()
            failed = False
        finally:
            lab.cleanup(failed)


@contextlib.contextmanager
def stream(lab, target):
    with socket.socket(socket.AF_INET, lab.kind) as client:
        client.settimeout(6)
        client.connect((LOCAL, lab.app))
        if lab.protocol == "tcp":
            server, _ = target.accept()
            with server:
                server.settimeout(6)

                def transfer(data):
                    client.sendall(data)
                    check(
                        read_exact(server, len(data)) == data, "forward stream changed"
                    )
                    server.sendall(data)
                    check(
                        read_exact(client, len(data)) == data, "return stream changed"
                    )

                yield transfer
                expect_quiet(target)
        else:
            seen = set()

            def exchange(data):
                seen.add(udp_roundtrip(client, target, data))
                check(len(seen) == 1, "UDP mapping changed")

            yield exchange
            expect_quiet(target)


def path_handover(protocol):
    with environment(protocol) as (lab, target):
        f = lab.root / "a.quota"
        quota(
            "create",
            f,
            "12500",
            "--reserve",
            "1500",
            "--used",
            "800",
            "--direction",
            "tx",
        )
        lab.start("rule 127.0.0.1/32 best 1,2", standby=2)
        cfg = lab.entry.path.read_text()
        live = cfg + "quota 1 a.quota\n"
        with stream(lab, target) as transfer:
            transfer(b"before")
            lab.entry.replace_config(live)
            for i in range(18):
                transfer(bytes([i]) * 1000)
            lab.entry.wait("quota-paused id=1")
            lab.exit.wait("peer-quota paths=1")
            lab.entry.wait("primary=2 secondary=0")
            used = quota("show", f)
            check(
                used["blocked"] == "1" and 9800 <= int(used["used"]) <= 11000,
                "preflight did not stop at reserve",
            )
            tx = lab.entry.traffic(1)
            rx = lab.exit.traffic(1)
            check(
                tx["quota_blocked"] == 1 and rx["peer_blocked"] == 1,
                "quota status missing",
            )
            for _ in range(5):
                transfer(b"alternate")
            check(
                lab.entry.traffic(1)["tx_bytes"] == tx["tx_bytes"],
                "entry sent after exhaustion",
            )
            check(
                lab.exit.traffic(1)["tx_bytes"] == rx["tx_bytes"],
                "peer sent after withdrawal",
            )
            for invalid in (
                "quota 2 missing.quota",
                "quota 3 a.quota",
                "quota 1 a.quota\nquota 1 a.quota",
                "quota 1 a.quota\nquota 2 ./a.quota",
            ):
                lab.entry.replace_config(cfg + invalid + "\n", "reload-rejected")
            lab.entry.replace_config(live)
            check(quota("show", f) == used, "reload refilled quota")
            transfer(b"after reload")
            higher = quota("update", f, "--limit", "2MB")
            check(higher["used"] == used["used"], "top-up reset used")
            lab.entry.wait("quota-restored id=1")
            lab.exit.wait("peer-quota paths=0")
            for ch in (lab.entry, lab.exit):
                ch.wait("path-up id=1 ", 2)
            transfer(b"restored")
            check(
                lab.entry.traffic(1)["tx_payload_bytes"] > tx["tx_payload_bytes"],
                "regular path did not recover",
            )
            check(lab.entry.traffic(2)["tx_payload_bytes"] > 0, "standby not used")
        print(
            protocol,
            "same application session, stopped at",
            used["used"],
            "of 11000 and resumed",
        )


def shared_handover(protocol):
    with environment(protocol, path_count=3) as (lab, target):
        f = lab.root / "monthly.quota"
        quota("create", f, "1TB", "--reserve", "20GB", "--direction", "tx")
        lab.start(
            "rule 127.0.0.1/32 duplicate 1,2,3\nquota 1,2 monthly.quota",
            standby=3,
        )

        with stream(lab, target) as transfer:

            def verify_paths(message, expected):
                def payload(path):
                    return lab.entry.traffic(path)["tx_payload_bytes"]

                before = {path: payload(path) for path in (1, 2, 3)}
                transfer(message)
                active = {path for path, size in before.items() if payload(path) > size}
                check(
                    active == expected,
                    f"{message!r}: sent on {active}, expected {expected}",
                )

            verify_paths(b"both paid paths", {1, 2})
            # Move the provider reading to the cutoff between exchanges so
            # this also tests UDP without depending on in-flight datagrams.
            quota("update", f, "--used", "980GB")
            for path in (1, 2):
                lab.entry.wait(f"quota-paused id={path}")
            lab.exit.wait("peer-quota paths=3")
            verify_paths(b"independent allowance", {3})
            quota("update", f, "--limit", "2TB")
            lab.exit.wait("peer-quota paths=0")
            for child in (lab.entry, lab.exit):
                for path in (1, 2):
                    child.wait(f"path-up id={path} ", 2)
            verify_paths(b"both paid paths restored", {1, 2})
        print(protocol, "two paths shared one cap and handed off to a third")


def shared_and_restart():
    with environment("udp") as (lab, target):
        f = lab.root / "shared.quota"
        quota("create", f, "300KB", "--day", "0")
        lab.start("rule 127.0.0.1/32 duplicate 1,2\nquota 1,2 shared.quota")
        with socket.socket(socket.AF_INET, lab.kind) as client:
            client.settimeout(4)
            client.connect((LOCAL, lab.app))
            udp_roundtrip(client, target, b"both paths")
            for path in (1, 2):
                check(lab.entry.traffic(path)["tx_payload_bytes"] > 0, "not duplicated")
            config = lab.entry.path.read_text()
            lab.entry.stop(crash=True)
            snapshot = quota("show", f)
            check(
                int(snapshot["used"]) > 2 * len(b"both paths"), "SIGKILL erased quota"
            )
            quota("update", f, "--limit", snapshot["used"])
            lab.entry = Child(BINARY, lab.root, "restarted", config)
            lab.children.append(lab.entry)
            lab.entry.wait("ready")
            for path in (1, 2):
                lab.entry.wait(f"quota-paused id={path}")
            client.send(b"never deliver")
            expect_quiet(target)
            check(
                quota("show", f)["used"] == snapshot["used"],
                "restarted entry spent extra",
            )
            for path in (1, 2):
                check(
                    lab.entry.traffic(path)["tx_bytes"] == 0,
                    "shared paths did not both stop",
                )
            quota("update", f, "--limit", "500KB")
            for path in (1, 2):
                lab.entry.wait(f"path-up id={path} ")
            lab.exit.wait("peer-restarted")
            udp_roundtrip(client, target, b"renewed")
            expect_quiet(target)
        print("Shared group survives SIGKILL and recovers after top-up")


def restricted_pool():
    with environment("udp") as (lab, target):
        f = lab.root / "narrow.quota"
        quota("create", f, "100KB")
        lab.start("rule 127.0.0.1/32 best 1\nquota 1 narrow.quota", standby=2)
        with socket.socket(socket.AF_INET, lab.kind) as client:
            client.settimeout(4)
            client.connect((LOCAL, lab.app))
            original = udp_roundtrip(client, target, b"first")
            quota("update", f, "--used", "100KB")
            lab.entry.wait("quota-paused id=1")
            lab.exit.wait("peer-quota paths=1")
            client.send(b"must not borrow unapproved path 2")
            expect_quiet(target)
            check(
                lab.entry.traffic(2)["tx_payload_bytes"] == 0,
                "policy widened at exhaustion",
            )
            quota("update", f, "--limit", "200KB")
            for ch in (lab.entry, lab.exit):
                ch.wait("path-up id=1 ", 2)
            check(
                udp_roundtrip(client, target, b"back") == original,
                "lost restricted mapping",
            )
        print("A healthy but unauthorized standby does not receive payloads")


def server_limit(protocol):
    with environment(protocol) as (lab, target):
        f = lab.root / "server.quota"
        quota("create", f, "8MiB", "--direction", "both")
        lab.start("rule 127.0.0.1/32 best 1,2", standby=2)
        original = lab.a.path.read_text()
        lab.a.replace_config(original + "quota all server.quota\n")
        lab.a.replace_config(original + "quota 1 server.quota\n", "reload-rejected")
        with stream(lab, target) as transfer:
            transfer(b"before")
            s = quota("update", f, "--used", "8MiB")
            check(s["blocked"] == "1", "relay cap")
            for ch in (lab.entry, lab.exit):
                ch.wait("path-down id=1")
            transfer(b"after")
            check(
                lab.entry.traffic(2)["tx_payload_bytes"] > 0,
                "relay failure not bypassed",
            )
            quota("update", f, "--used", "0")
            for ch in (lab.entry, lab.exit):
                ch.wait("path-up id=1 ", 2)
            transfer(b"return")
            check(int(quota("show", f)["used"]) > 0, "relay stopped metering")
            lab.a.replace_config(original)
            quota("update", f, "--used", "8MiB")
            transfer(b"unbound")
        print(
            protocol, "server-side quota stops relay, standby carries original session"
        )


def interface_limit():
    with environment("udp") as (lab, target):
        f = lab.root / "nic.quota"
        # The host loopback device is shared with every local program. Bring
        # both paths up before establishing the small measurement window.
        quota("create", f, "1TB", "--interface", DEVICE, "--direction", "tx")
        lab.start("rule 127.0.0.1/32 best 1,2\nquota 1 nic.quota", standby=2)
        with stream(lab, target) as transfer:
            transfer(b"first")
            window = quota("update", f, "--used", "0", "--limit", "300KB")
            check(
                window["limit"] == "300000" and window["interface"] == DEVICE,
                "wrong interface or measurement window",
            )
            # Traffic from another program, unrelated to the tunnel.
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as other:
                other.settimeout(2)
                other.bind((LOCAL, 0))
                for _ in range(360):
                    other.sendto(bytes(1000), other.getsockname())
                    other.recv(1200)
            lab.entry.wait("quota-paused id=1")
            lab.exit.wait("peer-quota paths=1")
            transfer(b"after external traffic")
            report = quota("show", f)
            check(
                int(report["used"]) >= 360000 and report["blocked"] == "1",
                "missed external traffic",
            )
            quota("update", f, "--limit", "1TB")
            lab.exit.wait("peer-quota paths=0")
            lab.entry.wait("path-up id=1 ", 2)
            transfer(b"restored")
            f.rename(lab.root / "moved.quota")
            lab.entry.wait("quota-paused id=1", 2)
            lab.exit.wait("peer-quota paths=1", 2)
            transfer(b"missing file stays closed")
        print(
            "Interface counts external loopback traffic and fails closed on lost state"
        )


def main():
    with tempfile.TemporaryDirectory() as tmp:
        options(Path(tmp))
    for protocol in ("udp", "tcp"):
        path_handover(protocol)
        shared_handover(protocol)
        server_limit(protocol)
    restricted_pool()
    shared_and_restart()
    interface_limit()


if __name__ == "__main__":
    main()
