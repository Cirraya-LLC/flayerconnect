"""Offline checks of independently distributable device bundles."""

import json
import stat
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from integration import check


def test(binary, root):
    manifest = root / "plan"
    output = root / "pair"

    def run(*args):
        return subprocess.run(
            [binary, *args],
            cwd=root,
            text=True,
            capture_output=True,
            timeout=10,
            check=False,
        )

    def command(*args):
        result = run(*args)
        check(result.returncode == 0, f"{args[0]} failed")
        return result.stdout.strip()

    def reject(plan, action="pair"):
        manifest.write_text(plan)
        check(run(action, manifest, output).returncode == 1, "invalid plan accepted")
        check(not output.exists(), "incomplete bundle published")
        check(not list(root.glob(".flayer-pair.*")), "private staging directory leaked")

    def verify(folder, interval):
        check({p.name for p in folder.iterdir()} == {"entry", "exit"}, "pair layout")
        check(stat.S_IMODE(folder.stat().st_mode) == 0o700, "unsafe bundle permissions")
        public = {}
        configs = {}
        ids = set()
        for role in ("entry", "exit"):
            side = folder / role
            check(stat.S_IMODE(side.stat().st_mode) == 0o700, "unsafe node permissions")
            check(
                {p.name for p in side.iterdir()} == {"device.key", "flayer.local.conf"},
                "extra key or missing file",
            )
            for item in side.iterdir():
                check(stat.S_IMODE(item.stat().st_mode) == 0o600, "unsafe private file")
            public[role] = command("device-public", side / "device.key")
            configs[role] = (side / "flayer.local.conf").read_text().splitlines()
            check("device-key device.key" in configs[role], "wrong device key path")
            check(f"rekey-seconds={interval}" in command("check", side), "rekey period")
            ids.add(command("device-id", side))
        check(len(ids) == 1, "generated pair identifiers differ")
        check(public["entry"] != public["exit"], "both sides share a private key")
        for role, other in (("entry", "exit"), ("exit", "entry")):
            check(f"peer-key {public[other]}" in configs[role], "wrong peer pinned")
        return ids.pop()

    plan = (
        "protocol udp\n"
        "service 7 127.0.0.1:21100 127.0.0.1:21101\n"
        "rule 7 127.0.0.1/32 best all\n"
        "path 1 local 127.0.0.1:21102 127.0.0.1:21103\n"
    )
    manifest.write_text(plan)
    legacy = root / "legacy"
    command("pair", manifest, legacy)
    key = (legacy / "entry" / "tunnel.key").read_bytes()
    check(key == (legacy / "exit" / "tunnel.key").read_bytes(), "legacy key changed")
    for role in ("entry", "exit"):
        command("check", legacy / role)
        check(
            not (legacy / role / "device.key").exists(), "legacy generated device key"
        )
    reject(plan + "rekey-seconds 5\n")
    device = plan + "auth device\n"
    if not json.loads(command("version", "--json"))["device_tls"]:
        reject(device)
        return
    for bad in (
        "auth device",
        "auth unknown",
        "cipher none",
        "device-key other",
        "key-file service",
        "peer-key revoked",
        "rekey-seconds 4",
        "rekey-seconds 86401",
        "rekey-seconds 5\nrekey-seconds 6",
        "pin 2",
    ):
        reject(device + bad + "\n")
    reject(device.replace("21101", "21100"))
    protect = (
        "protocol udp\naccess-ip 127.0.0.1\norigin-ip 127.0.0.1\n"
        "service 127.0.0.1:21100 127.0.0.1:21101\nrule 127.0.0.1/32 best all\n"
        "gateway 1 one 127.0.0.1:21110 127.0.0.1:21111 21112\n"
        "gateway 2 two 127.0.0.1:21120 127.0.0.1:21121 21122\n"
    )
    reject(protect + "auth device\ncipher none\n", "protect")
    reject(protect + "rekey-seconds 5\n", "protect")

    manifest.write_text(device + "rekey-seconds 5\n")
    empty = root / "empty"
    empty.mkdir()
    check(run("pair", manifest, empty).returncode == 1, "replaced empty directory")
    check(not list(empty.iterdir()), "modified empty directory")
    alias = root / "alias"
    alias.symlink_to(empty, target_is_directory=True)
    check(run("pair", manifest, alias).returncode == 1, "replaced symlink")
    check(alias.is_symlink() and not list(empty.iterdir()), "followed symlink")
    with ThreadPoolExecutor(max_workers=2) as pool:
        attempts = [pool.submit(run, "pair", manifest, output) for _ in range(2)]
    check(sorted(a.result().returncode for a in attempts) == [0, 1], "publication race")
    first = verify(output, 5)
    check(run("pair", manifest, output).returncode == 1, "overwrote existing pair")
    check(verify(output, 5) == first, "changed existing device identities")
    tcp = device.replace("protocol udp", "protocol tcp").replace(":21102", ":0")
    manifest.write_text(tcp)
    command("pair", manifest, "tcp/")
    check(verify(root / "tcp", 3600) != first, "reused identities across deployments")
    check(not list(root.glob(".flayer-pair.*")), "private staging directory leaked")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        test(Path(sys.argv[1]).resolve(), Path(directory))
