"""Offline, atomic deployment of an independent device pair for every edge."""

import json
import re
import stat
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from integration import check


def test(binary, root):
    manifest = root / "plan"
    output = root / "network"

    def run(*args):
        return subprocess.run(
            [binary, *args],
            cwd=root,
            text=True,
            capture_output=True,
            timeout=15,
            check=False,
        )

    def command(*args):
        result = run(*args)
        check(result.returncode == 0, f"{args[0]} failed: {result.stderr}")
        return result.stdout.strip()

    def clean():
        check(not list(root.glob(".flayer-network.*")), "leaked staged credentials")

    def reject(plan):
        manifest.write_text(plan)
        result = run("network", "init", manifest, output)
        check(
            result.returncode == 1, f"accepted invalid plan ending in {plan[-128:]!r}"
        )
        check(not output.exists(), "published a partial bundle")
        clean()

    primary = "node a 127.0.0.1:23000\n"
    second = "node b 127.0.0.1:24000\n"
    nodes = primary + second
    prefix = "ipv4 100.80.0.0/24\n"
    basic = prefix + nodes
    if not json.loads(command("version", "--json"))["device_tls"]:
        reject(basic)
        return

    for cidr in (
        "ipv4 192.0.2.0/24",
        "ipv4 100.64.0.0/9",
        "ipv4 10.0.0.0/7",
        "ipv4 10.0.0.1/24",
        "ipv4 10.0.0.0/31",
        "ipv4 10.0.0.0/32",
        "ipv4 fd42::/64",
        "ipv6 2001:db8::/64",
        "ipv6 fc00::/6",
        "ipv6 fd42::1/64",
        "ipv6 fd42::/127",
        "ipv6 fd42::%1/64",
    ):
        reject(cidr + "\n" + nodes)

    for extra in (
        "node a 127.0.0.1:22000",
        "node A 127.0.0.1:22000",
        "node x 127.0.0.1:23000",
        "node x 0.0.0.0:22000",
        "node x 100.80.0.200:22000",
        "node x 127.0.0.1:0",
        "node x 127.0.0.1:22000 0",
        "node x 127.0.0.1:22000 255",
        "node ../x 127.0.0.1:22000",
        "node flayer.local 127.0.0.1:22000",
        "node a\0x 127.0.0.1:22000",
        "link x 2 127.0.0.1:22000",
        "link a 1 127.0.0.1:22000",
        "link a 2 127.0.0.1:22000",
        "link a 2 127.0.0.1:22000\nlink b 3 127.0.0.1:25000",
        "link a 2 [::1]:22000\nlink b 2 127.0.0.1:25000",
        "link a 2 127.0.0.1:22000\nlink b 2 127.0.0.1:25000\nlink b 2 127.0.0.1:25001",
        "ipv4 10.0.0.0/24",
        "mode best\nmode stripe",
        "mode unknown",
        "transport ip",
        "transport tcp\npath-mtu 1500",
        "mtu 1279",
        "mtu 1501",
        "cipher none",
        "rekey-seconds 4",
        "probe-ms 49",
        "weight 2 1",
        "weight 1 2\nweight 01 3",
        "standby 4",
        "device-key external",
        "service 127.0.0.1:22000",
        "rule 0.0.0.0/0 best all",
    ):
        reject(basic + extra + "\n")

    reject(nodes)
    reject(basic + "#" * 5000)
    reject(basic + ("#" * 1023 + "\n") * 256)
    reject(prefix + primary)
    reject(
        prefix + "".join(f"node n{i} 127.0.0.1:{20000 + i * 100}\n" for i in range(33))
    )
    reject(prefix + nodes.replace(":23000", ":65535"))
    reject(
        prefix
        + "transport tcp\n"
        + nodes.replace(":23000", ":23000 2").replace(":24000", ":65535")
    )
    reject(prefix + nodes.replace(":24000", ":23001"))  # derived port collision
    reject(prefix + nodes.replace(":24000", ":24000 2").replace(":23000", ":23000 2"))
    reject("ipv4 10.0.0.0/30\n" + nodes.replace(":24000", ":24000 3"))  # broadcast
    reject("ipv6 fd42::/126\n" + nodes.replace(":24000", ":24000 4"))
    reject("ipv6 fd42::/64\nnode a [fd42::f]:23000\nnode b [::1]:24000\n")
    reject("ipv4 10.0.0.0/30\n" + nodes + "node c 127.0.0.1:25000\n")

    plan = """# b reserves the first slot before a gets an automatic address.
link c 7 [::1]:35000
node c 127.0.0.1:25000
ipv6 fd42:1234::/64
node a 127.0.0.1:23000
link a 7 [::1]:33000
node b 127.0.0.1:24000 1
ipv4 100.80.0.0/24
link b 7 [::1]:34000
mode stripe
mtu 1350
probe-ms 75
path-mtu 1500
rekey-seconds 5
cipher xchacha20-poly1305
weight 1 3
weight 7 1
capacity 7 100000
cost 7 20
limit 7 1000000
standby 7
"""
    manifest.write_text(plan)
    empty = root / "empty"
    empty.mkdir()
    alias = root / "alias"
    alias.symlink_to(empty, target_is_directory=True)
    for destination in (empty, alias, manifest):
        check(
            run("network", "init", manifest, destination).returncode == 1,
            "overwrote destination",
        )
    check(alias.is_symlink() and not list(empty.iterdir()), "followed a symlink")
    check(manifest.read_text() == plan, "overwrote the original plan")
    clean()
    with ThreadPoolExecutor(max_workers=2) as pool:
        attempts = [
            pool.submit(run, "network", "init", manifest, output) for _ in range(2)
        ]
    check(sorted(a.result().returncode for a in attempts) == [0, 1], "publication race")
    clean()

    slots = {"a": 2, "b": 1, "c": 3}
    ports = {"a": 23000, "b": 24000, "c": 25000}

    def verify(folder):
        check({p.name for p in folder.iterdir()} == slots.keys(), "wrong nodes")
        check(
            stat.S_IMODE(folder.stat().st_mode) == 0o700, "unsafe network permissions"
        )
        ids, public, pairs = set(), {}, set()
        for local, slot in slots.items():
            directory = folder / local
            command("check", directory)
            check(
                stat.S_IMODE(directory.stat().st_mode) == 0o700,
                "unsafe node permissions",
            )
            files = {"flayer.local.conf", ".gitignore"}
            check((directory / ".gitignore").read_text() == "*\n", "missing Git guard")
            config = (directory / "flayer.local.conf").read_text().splitlines()
            check(config[0] == "role network", "role missing")
            network = config[1].removeprefix("network-id ")
            check(
                re.fullmatch("[0-9a-f]{32}", network) and int(network, 16),
                "invalid network ID",
            )
            ids.add(network)
            check(f"node {local}" in config and "mtu 1350" in config, "node metadata")
            check(f"address 100.80.0.{slot}" in config, "wrong IPv4 slot")
            check(f"address fd42:1234::{slot}" in config, "wrong IPv6 slot")
            for remote, other in slots.items():
                if remote == local:
                    continue
                files.update((remote + ".key", remote + ".conf"))
                row = f"peer {remote} 100.80.0.{other},fd42:1234::{other} {remote}.conf"
                check(row in config, "wrong peer assignment")
                public[local, remote] = command(
                    "device-public", directory / (remote + ".key")
                )
                pair = directory / (remote + ".conf")
                pairs.add(command("device-id", pair))
                settings = pair.read_text().splitlines()
                role = "entry" if local < remote else "exit"
                left, right = ports[local] + other - 1, ports[remote] + slot - 1
                for line in (
                    f"role {role}",
                    "protocol ip",
                    "transport udp",
                    f"device-key {remote}.key",
                    "ip-policy stripe all",
                    "rekey-seconds 5",
                    "path-mtu 1500",
                    "probe-ms 75",
                    "weight 1 3",
                    "weight 7 1",
                    "standby 7",
                    "limit 7 1000000",
                    "capacity 7 100000",
                    "cost 7 20",
                    "cipher xchacha20-poly1305",
                    f"path 1 leg-1 127.0.0.1:{left} 127.0.0.1:{right}",
                    f"path 7 leg-7 [::1]:{left + 10000} [::1]:{right + 10000}",
                ):
                    check(line in settings, f"missing generated directive {line}")
            check(
                {p.name for p in directory.iterdir()} == files,
                "unexpected private file",
            )
            for item in directory.iterdir():
                check(
                    stat.S_IMODE(item.stat().st_mode) == 0o600,
                    "unsafe private file permissions",
                )
        check(len(ids) == 1 and len(pairs) == 3, "inconsistent network or pairs")
        check(len(set(public.values())) == 6, "device keys reused")
        for (local, remote), key in public.items():
            config = (folder / remote / (local + ".conf")).read_text().splitlines()
            check(f"peer-key {key}" in config, "peer public key mismatch")
        return ids.pop(), set(public.values())

    first, keys = verify(output)
    check(
        run("network", "init", manifest, output).returncode == 1,
        "overwrote existing network",
    )
    check(verify(output) == (first, keys), "replaced active credentials")
    manifest.write_text("\n".join(reversed(plan.splitlines())))
    command("network", "init", manifest, "reordered/")
    other, fresh = verify(root / "reordered")
    check(
        first != other and keys.isdisjoint(fresh), "reused network or device identities"
    )

    # All peer files and keys are relative to the node folder, independent of cwd.
    directory = output / "a"
    top = directory / "flayer.local.conf"
    peer = directory / "b.conf"

    def inspect(revoked):
        text = command("network", "show", directory)
        raw = command("network", "show", directory, "--json")
        for hidden in (
            *keys,
            first,
            "network-id",
            "network_id",
            ".key",
            "127.0.0.1",
            "[::1]",
        ):
            check(
                hidden not in text + raw, "network show exposed private deployment data"
            )
        check("100.80.0.2" in text and not text.startswith("{"), "network summary")
        report = json.loads(raw)
        check(report["schema_version"] == 1 and report["node"] == "a", "network schema")
        check(report["interface"] == "auto" and report["mtu"] == 1350, "TUN settings")
        check(report["addresses"] == ["100.80.0.2", "fd42:1234::2"], "local addresses")
        peers = {item["name"]: item for item in report["peers"]}
        check(set(peers) == {"b", "c"}, "peer list")
        for name, item in peers.items():
            slot = slots[name]
            disabled = revoked and name == "b"
            check(
                item["addresses"] == [f"100.80.0.{slot}", f"fd42:1234::{slot}"],
                "peer IPs",
            )
            check(
                item["transport"] == "udp" and item["mode"] == "stripe", "peer policy"
            )
            check(item["cipher"] == "xchacha20-poly1305", "peer cipher")
            check(item["revoked"] is disabled, "peer revocation")
            check(item["allowed"] == (0 if disabled else 65), "allowed paths")
            for ip in item["addresses"]:
                args = ("network", "route", directory, ip)
                if disabled:
                    check(run(*args).returncode > 0, "route to revoked peer")
                else:
                    route = command(*args).split()
                    check(
                        {f"peer={name}", "mode=stripe", "allowed=65"} <= set(route),
                        "peer route",
                    )

    inspect(False)
    for destination in ("100.80.0.2", "100.80.0.99", "fd42:1234::4", "bad-address"):
        check(
            run("network", "route", directory, destination).returncode > 0,
            "unknown route",
        )

    def broken(file, before, after):
        text = file.read_text()
        check(before in text, "bad fixture")
        file.write_text(text.replace(before, after))
        try:
            check(
                run("check", directory).returncode == 1, "accepted damaged node config"
            )
        finally:
            file.write_text(text)

    for before, after in (
        (first, "0" * 32),
        (first, "F" * 32),
        ("node a", "node b"),
        ("node a", "node B"),
        ("interface auto", "interface lo0"),
        ("address 100.80.0.2", "address 192.0.2.1"),
        ("address 100.80.0.2", "address 100.80.0.3"),
        ("100.80.0.1,fd42:1234::1", "100.80.0.1"),
        ("b.conf", "../b/b.conf"),
        ("b.conf", "c.conf"),
        ("mtu 1350", "mtu 1350\nmtu 1350"),
    ):
        broken(top, before, after)
    for before, after in (
        ("role entry", "role network"),
        ("protocol ip", "protocol udp"),
        ("device-key b.key", "device-key missing.key"),
        ("ip-policy stripe all", "ip-policy stripe 4"),
        ("127.0.0.1:23000", "100.80.0.3:23000"),
        ("127.0.0.1:23000", "127.0.0.1:23002"),
        ("127.0.0.1:24001", "127.0.0.1:23002"),
        ("cipher xchacha20-poly1305", "cipher none"),
    ):
        broken(peer, before, after)
    pin = command("device-public", output / "b/a.key")
    broken(peer, pin, command("device-public", output / "c/a.key"))
    broken(peer, pin, command("device-public", directory / "b.key"))
    active = peer.read_text()
    peer.write_text(active.replace(pin, "revoked"))
    try:
        inspect(True)
    finally:
        peer.write_text(active)
    saved = directory / "saved"
    peer.rename(saved)
    peer.symlink_to(saved)
    check(run("check", directory).returncode == 1, "accepted a symlinked peer config")
    peer.unlink()
    saved.rename(peer)
    command("check", directory)

    manifest.write_text("ipv4 192.168.1.252/30\ntransport tcp\n" + nodes)
    command("network", "init", manifest, "tcp")
    for name, peer, slot in (("a", "b", 1), ("b", "a", 2)):
        folder = root / "tcp" / name
        command("check", folder)
        config = (folder / "flayer.local.conf").read_text().splitlines()
        check(
            f"address 192.168.1.{252 + slot}" in config and "mtu 1280" in config,
            "small subnet",
        )
        side = (folder / (peer + ".conf")).read_text().splitlines()
        left, right = (0, 24000) if name == "a" else (24000, 0)
        check(
            f"path 1 leg-1 127.0.0.1:{left} 127.0.0.1:{right}" in side,
            "TCP port direction",
        )
        check("transport tcp" in side and "ip-policy best all" in side, "default mode")

    manifest.write_text("ipv6 fd42::fc/126\n" + nodes.replace(":24000", ":24000 3"))
    command("network", "init", manifest, "v6")
    command("check", root / "v6" / "b")
    check(
        "address fd42::ff\n" in (root / "v6/b/flayer.local.conf").read_text(),
        "IPv6 slot",
    )
    manifest.write_text(
        "ipv4 172.16.0.0/12\nnode a 127.0.0.1:65282\nnode b 127.0.0.1:24000 254"
    )
    command("network", "init", manifest, "last")
    config = (root / "last/a/b.conf").read_text().splitlines()
    check("path 1 leg-1 127.0.0.1:65535 127.0.0.1:24000" in config, "last usable port")
    clean()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        test(Path(sys.argv[1]).resolve(), Path(directory))
