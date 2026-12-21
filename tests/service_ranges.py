"""Exercise compact pair and protect manifests with real loopback traffic."""

import contextlib
import socket
import subprocess
import sys
import tempfile

from direct import ep, free_range
from integration import LOCAL, Lab, check, expect_quiet, udp_roundtrip
from ip_pool import start
from reconfigure import exchange, pair
from services import backend


def deploy(lab, plan, *, action="pair", valid=True):
    manifest = lab.root / "manifest"
    destination = lab.root / action
    manifest.write_text(plan)
    result = subprocess.run(
        [lab.binary, action, manifest, destination],
        capture_output=True,
        check=False,
        text=True,
        timeout=5,
    )
    check(
        (result.returncode == 0) == valid, f"unexpected {action} result {result.stderr}"
    )
    check(destination.exists() == valid, "invalid manifest left a partial deployment")
    return destination


def negative_cases(lab, plan, base):
    for bad in (
        plan.replace("service 20 ", "service "),
        plan.replace("service 20 ", "service 65535 "),
        plan.replace(f"{base}-{base + 2}", f"{base}-{base + 1}"),
        plan.replace("20-21", "21-20"),
        plan.replace("20-21", "20-23"),
        plan.replace("20-21", "0-21"),
        plan.replace("20-21", "20-276"),
        plan.replace("20-21", "20--21"),
        plan + f"service 21 {ep(base + 15)} {ep(base + 17)}\n",
        plan + f"service 40 {ep(base + 2)} {ep(base + 16)}\n",
        plan + f"backend 21 {ep(base + 2)}\n",
        plan + f"backend 65535 {ep(base + 10)}-{base + 11}\n",
        plan + f"backend 77 {ep(base + 10)}\n",
    ):
        deploy(lab, bad, valid=False)


def verify_protect(lab, common, base):
    plan = (
        common
        + f"""access-ip {LOCAL}
origin-ip {LOCAL}
gateway 1 a {ep(base + 12)} {ep(base + 13)} {base + 14}
gateway 2 b {ep(base + 15)} {ep(base + 16)} {base + 17}
"""
    )
    deploy(lab, plan + f"backend 21 {ep(base + 13)}\n", action="protect", valid=False)
    deploy(
        lab,
        plan.replace(ep(base + 3), ep(base + 1)).replace(
            f"-{base + 5}", f"-{base + 3}"
        ),
        action="protect",
        valid=False,
    )
    directory = deploy(lab, plan, action="protect")
    for node in directory.iterdir():
        subprocess.run([lab.binary, "check", node], check=True, timeout=5)
        config = (node / "flayer.local.conf").read_text()
        if lab.protocol == "tcp":
            check("tcp-window 64\n" in config, "window missing on protected branch")
        expected = 3 if node.name == "origin" and lab.protocol == "tcp" else 0
        check(config.count("backend ") == expected, "backups escaped the origin")


def exercise(lab, stack):
    base = free_range(18)
    tcp = lab.protocol == "tcp"
    common = f"""protocol {lab.protocol}
probe-ms 75
service 20 {ep(base)}-{base + 2} {ep(base + 3)}-{base + 5}
rule 20-21 {LOCAL}/32 duplicate 1,2
rule 22 {LOCAL}/32 best 2
"""
    if tcp:
        common += f"""tcp-window 64
backend 20 {ep(base + 6)}-{base + 8}
backend-cooldown-ms 500
connect-ms 1000
"""
    plan = common + "".join(
        f"path {i + 1} net{i} {ep(0 if tcp else base + 9 + i)} {ep(base + 11 + i)}\n"
        for i in range(2)
    )
    negative_cases(lab, plan, base)
    verify_protect(lab, common, base)
    root = deploy(lab, plan)
    for i in range(3):
        details = subprocess.check_output(
            [lab.binary, "explain", root / "entry", LOCAL, str(20 + i)], text=True
        )
        expected = "mode=best paths=2" if i == 2 else "mode=duplicate paths=1,2"
        check(expected in details, "wrong policy after range expansion")
    # Leave the second TCP primary down. Each service must retain its own
    # destination, including the matching offset in the backup range.
    servers = [
        backend(stack, lab, base + 3 + i + (3 if tcp and i == 1 else 0))
        for i in range(3)
    ]
    start(lab, root)
    for i, target in enumerate(servers):
        payload = bytes([i, 20 + i]) * 100
        if tcp:
            exchange(pair(stack, target, base + i), payload)
            expect_quiet(target)
        else:
            client = stack.enter_context(socket.socket(socket.AF_INET, lab.kind))
            client.settimeout(3)
            client.connect((LOCAL, base + i))
            udp_roundtrip(client, target, payload)
            expect_quiet(target)
    lab.finish()


if __name__ == "__main__":
    for protocol in ("tcp", "udp"):
        with tempfile.TemporaryDirectory() as folder, contextlib.ExitStack() as scope:
            scenario = Lab(folder, protocol, sys.argv[1])
            try:
                exercise(scenario, scope)
            finally:
                scenario.cleanup(sys.exc_info()[0] is not None)
