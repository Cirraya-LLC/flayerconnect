"""Independent device pairs and gateway failures on one loopback service."""

import argparse
import json
import socket
import stat
import subprocess
import time

from device_routes import network
from device_sessions import Application, active, snapshot
from direct import ep
from integration import LOCAL, Child, check, expect_quiet, paced_wait, ports

PAIRS = (("access", "origin"), ("in-1", "out-1"), ("in-2", "out-2"))


def deploy(lab):
    plan = lab.root / "protect.plan"
    bundle = lab.root / "protected"
    p = lab.links if lab.protocol == "tcp" else ports(socket.SOCK_STREAM, 6)
    base = (
        f"protocol {lab.protocol}\naccess-ip {LOCAL}\norigin-ip {LOCAL}\n"
        f"service 7 {ep(lab.app)} {ep(lab.origin)}\nrule 7 {LOCAL}/32 duplicate all\n"
        f"gateway 1 west {ep(p[0])} {ep(p[1])} {p[2]}\n"
        f"gateway 2 east {ep(p[3])} {ep(p[4])} {p[5]}\nprobe-ms 75\n"
    )

    def command(*args):
        return subprocess.check_output(
            [lab.binary, *args], text=True, timeout=5
        ).strip()

    def create(text, dest, ok):
        plan.write_text(text)
        result = subprocess.run(
            [lab.binary, "protect", plan, dest],
            capture_output=True,
            check=False,
            timeout=10,
        )
        check(result.returncode == (0 if ok else 1), "unexpected deployment result")
        check(not list(lab.root.glob(".flayer-pair.*")), "staging directory leaked")

    legacy = lab.root / "legacy"
    create(base, legacy, True)
    ids = set()
    for left, right in PAIRS:
        a = command("id", legacy / left / "tunnel.key")
        b = command("id", legacy / right / "tunnel.key")
        check(a == b and a not in ids, "legacy key separation")
        ids.add(a)
    create(base + "rekey-seconds 5\n", bundle, False)
    auth = base + "auth device\n"
    if not json.loads(command("version", "--json"))["device_tls"]:
        create(auth, bundle, False)
        check(not bundle.exists(), "device configuration published without TLS")
        return None

    for invalid in (
        auth + "auth device\n",
        auth + "cipher none\n",
        auth + "key-file shared.key\n",
        auth + "peer-key revoked\n",
        auth + "rekey-seconds 4\n",
        auth + "rekey-seconds 86401\n",
        auth + "rekey-seconds 5\nrekey-seconds 60\n",
        auth.replace("east", "west"),
        auth.replace("gateway 2", "gateway 1"),
    ):
        create(invalid, bundle, False)
        check(not bundle.exists(), "invalid deployment left partial keys")
    empty = lab.root / "empty"
    empty.mkdir()
    create(auth, empty, False)
    check(not list(empty.iterdir()), "overwrote existing directory")
    defaults = lab.root / "defaults"
    create(auth.replace("gateway 2", "gateway 9"), defaults, True)
    for role in ("access", "origin", "in-1", "out-1", "in-9", "out-9"):
        check(
            "rekey-seconds=3600" in command("check", defaults / role), "default period"
        )
    create(auth + "rekey-seconds 5\n", bundle, True)
    names = {name for pair in PAIRS for name in pair}
    check({path.name for path in bundle.iterdir()} == names, "deployment layout")
    check(stat.S_IMODE(bundle.stat().st_mode) == 0o700, "unsafe bundle permissions")
    public = {}
    for name in names:
        directory = bundle / name
        check(stat.S_IMODE(directory.stat().st_mode) == 0o700, "unsafe node directory")
        check(
            {item.name for item in directory.iterdir()}
            == {"device.key", "flayer.local.conf"},
            "unexpected credential or missing configuration",
        )
        for item in directory.iterdir():
            check(stat.S_IMODE(item.stat().st_mode) == 0o600, "unsafe file permissions")
        public[name] = command("device-public", directory / "device.key")
        check("rekey-seconds=5" in command("check", directory), "rotation not applied")
    check(len(set(public.values())) == len(names), "device identity reused")
    ids.clear()
    for left, right in PAIRS:
        a = command("device-id", bundle / left)
        b = command("device-id", bundle / right)
        check(a == b and a not in ids, "incorrect pair identifier")
        ids.add(a)
        for local, remote in ((left, right), (right, left)):
            lines = (bundle / local / "flayer.local.conf").read_text().splitlines()
            check(f"peer-key {public[remote]}" in lines, "wrong peer pinned")
    create(auth, bundle, False)
    for name in names:
        check(
            command("device-public", bundle / name / "device.key") == public[name],
            "replaced a device key",
        )
    return bundle


def exercise(lab, target, stack, bundle):
    nodes = {}

    def start(role):
        node = Child(
            lab.binary,
            lab.root,
            f"{role}-{len(lab.children)}",
            "",
            ["run", str(bundle / role)],
        )
        lab.children.append(node)
        node.wait("ready")
        nodes[role] = node

    for role in ("origin", "out-1", "out-2", "in-1", "in-2", "access"):
        start(role)
    lab.entry, lab.exit = nodes["access"], nodes["origin"]
    lab.wait_paths()
    active(lab)
    app = Application(stack, lab, target)
    anchors = (lab.entry, lab.exit)

    def rotate(roles):
        baseline = {role: snapshot(nodes[role]) for role in roles}
        deadline = time.monotonic() + 15
        serial = 0
        while True:
            app.transfer(b"rotate" + serial.to_bytes(4, "big"))
            serial += 1
            if all(
                f"device-session generation={state.generation + 1}"
                in nodes[role].log.read_text()
                for role, state in baseline.items()
            ):
                break
            check(time.monotonic() < deadline, "missing protected rotation")
            paced_wait(0.05)
        for role, previous in baseline.items():
            state = snapshot(nodes[role])
            check(state.period == 5 and state.ready, "protected session not usable")
            check(
                state.rotations > previous.rotations and state.expirations == 0,
                "session restarted during rotation",
            )

    rotate(nodes)
    # An ingress failure and an egress failure on different branches. The
    # surviving gateway and the anchors rotate while the other ingress is down.
    for role, path, other in (("in-1", 1, 2), ("out-2", 2, 1)):
        down, up = f"path-down id={path}", f"path-up id={path} "
        before = {node: node.log.read_text() for node in anchors}
        nodes[role].stop(crash=True)
        for node in anchors:
            node.wait(down, before[node].count(down) + 1, timeout=10)
        previous = [node.traffic(other)["tx_payload_bytes"] for node in anchors]
        app.transfer(b"surviving branch")
        for node, count in zip(anchors, previous):
            check(node.traffic(other)["tx_payload_bytes"] > count, "no failover")
        if path == 1:
            rotate(("access", "origin", "in-2", "out-2"))
        start(role)
        for node in anchors:
            node.wait(up, before[node].count(up) + 1, timeout=10)
        app.transfer(b"restored branch")
    expect_quiet(target)
    for node in anchors:
        snapshot(node)
        summary = node.stats()
        check(summary["opened"] == 1, "application reopened after gateway failure")
        check(summary["invalid"] == 0, "invalid record at a persistent endpoint")
        check(summary["duplicates"] > 0, "second gateway never carried traffic")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("flayer")
    parser.add_argument("protocol", choices=("tcp", "udp"), nargs="?")
    args = parser.parse_args()
    for protocol in [args.protocol] if args.protocol else ["tcp", "udp"]:
        with network(args.flayer, protocol, 2) as (lab, target, stack):
            bundle = deploy(lab)
            if bundle is not None:
                exercise(lab, target, stack, bundle)


if __name__ == "__main__":
    main()
