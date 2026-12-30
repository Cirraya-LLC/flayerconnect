"""Offline preflight checks. The fixtures live in a private temporary directory."""

import json
import os
import resource
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from integration import check


def test(binary, root):
    config = root / "flayer.local.conf"
    secrets = ["private-test", str(root), "127.0.0.1"]

    def command(*args):
        return subprocess.check_output([binary, *args], cwd=root, text=True).strip()

    def snapshot():
        return {
            p.name: (p.stat().st_mtime_ns, p.read_bytes() if p.is_file() else None)
            for p in root.iterdir()
        }

    def doctor(*args, status=0, limit=None, human=False, role=None):
        def lower_limit():
            _, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
            resource.setrlimit(resource.RLIMIT_NOFILE, (limit, hard))

        before = snapshot()
        options = [] if human else ["--json"]
        run = subprocess.run(
            [binary, "doctor", *options, *args],
            cwd=root,
            preexec_fn=lower_limit if limit else None,
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        check(snapshot() == before, "preflight created or modified local state")
        for secret in secrets:
            check(secret not in run.stdout + run.stderr, "diagnostic leaked raw input")
        check(
            run.returncode == status and not run.stderr, "unexpected status or stderr"
        )
        if human:
            return run.stdout
        report = json.loads(run.stdout)
        check(report["schema_version"] == 1 and report["role"] == role, "bad schema")
        check(report["ok"] == (status == 0), "invalid success flag")
        if limit:
            check(report["fd_limit"] == limit, "wrong descriptor limit")
        codes = {}
        for item in report["checks"]:
            check(item["message"] and item["code"] not in codes, "bad diagnostic")
            codes[item["code"]] = item["level"]
        check(("error" in codes.values()) == (status != 0), "inconsistent errors")
        return codes

    def inspect(text, role, status=0, limit=None):
        config.write_text(text)
        return doctor(config, role=role, status=status, limit=limit)

    host = doctor()
    build = json.loads(command("version", "--json"))
    check(("bpf" in host) == build["bpf"], "BPF mismatch")
    check(("pool_https" in host) == build["pool_https"], "HTTPS mismatch")
    check("flayer doctor" in doctor("--help", human=True), "help missing")
    for args in (("--private-test",), ("--json",), ("",), ("one", "two")):
        check(doctor(*args, status=2)["usage"] == "error", "bad arguments")
    check("config_file" in doctor(root, status=1), "missing bundle file")
    os.mkfifo(root / "private-test.pipe")
    check("config_file" in doctor("private-test.pipe", status=1), "accepted a FIFO")
    check("config_invalid" in inspect("role private-test\n", None, 1), "bad config")
    doctor(config, human=True, status=1)

    # A documentation address is only used in text. No sockets or DNS lookups.
    inventory = command("ips")
    other = next(
        f"192.0.2.{i}"
        for i in range(1, 255)
        if f"address=192.0.2.{i} " not in inventory
    )
    secrets.append(other)
    direct = f"role forward\nmap tcp 127.0.0.1:21000 {other}:22000\nmax-flows 80\n"
    codes = inspect(direct, "forward", limit=128)
    check(codes["direct_plaintext"] == codes["fd_capacity"] == "warning", "capacity")
    check(
        "fd_capacity"
        not in inspect(direct.replace("tcp", "udp"), "forward", limit=128),
        "UDP accounting",
    )
    check("direct_plaintext" in doctor(root, human=True), "missing bundle warning")
    full = f"role forward\nmap both 127.0.0.1:21000-21079 {other}:22000-22079\n"
    check("fd_listeners" in inspect(full, "forward", 1, limit=128), "map range count")

    key = "private-test.key"
    command("keygen", key)
    entry = (
        f"role entry\nprotocol udp\nkey-file {key}\nservice 127.0.0.1:20001\n"
        f"path 1 private-test 127.0.0.1:20002 {other}:20003\nrule 127.0.0.1/32 best all\n"
    )
    check(inspect(entry, "entry")["endpoint_credentials"] == "ok", "valid entry")
    check(
        inspect(entry + "cipher none\n", "entry")["authenticated_plaintext"]
        == "warning",
        "cipher warning",
    )
    (root / key).chmod(0o644)
    check(
        "endpoint_credentials" in inspect(entry, "entry", 1), "public key file accepted"
    )
    (root / key).chmod(0o600)
    pool = entry + f"path 2 spare {other}:20004 127.0.0.1:20005\nip-pool all\n"
    check(inspect(pool, "entry")["partial_paths"] == "warning", "partial pool")
    check("no_local_paths" in inspect(pool + "pin 2\n", "entry", 1), "absent pin")
    check("partial_paths" not in inspect(pool + "pin 1\n", "entry"), "excluded slot")
    partial_rule = pool + "rule 127.0.0.2/32 best 2\npin 1\n"
    check(
        inspect(partial_rule, "entry")["rule_paths_unavailable"] == "warning",
        "entry rule without an assigned path",
    )
    check(
        "no_eligible_paths"
        in inspect(pool.replace("best all", "best 2") + "pin 1\n", "entry", 1),
        "rule intersection",
    )

    origin = (
        entry.replace("role entry", "role exit")
        .split("rule ")[0]
        .replace("service 127.0.0.1", f"service {other}")
    )
    check("local_paths" in inspect(origin, "exit"), "remote service treated as local")
    check(
        "local_address_missing"
        in inspect(origin + f"target-source {other}\n", "exit", 1),
        "missing target source",
    )
    relay = f"role relay\nprotocol udp\nlisten 127.0.0.1:21000\nleft {other}:21001\nright {other}:21002\n"
    check("local_addresses" in inspect(relay, "relay"), "relay")
    check(
        "local_address_missing"
        in inspect(relay.replace("127.0.0.1", other), "relay", 1),
        "missing listener",
    )
    for mode in ("auto", "required"):
        required = mode == "required" and not build["bpf"]
        result = inspect(relay + f"kernel {mode}\n", "relay", int(required))
        if not build["bpf"]:
            check(
                result["bpf_unavailable"] == ("error" if required else "warning"),
                "BPF mode",
            )
    for mode, status in (("auto", 0), ("native", 1)):
        result = inspect(relay + f"xdp {mode} private-test\n", "relay", status)
        check(
            result["xdp_address"] == ("error" if status else "warning"), "XDP loopback"
        )
    inspect(
        f"role rendezvous\nprotocol udp\nlisten 127.0.0.1:21000\nkey-file {key}\n",
        "rendezvous",
    )

    signer = "private-test.signer"
    pub = command("signer", signer)
    service = command("id", key)
    secrets.extend([pub, service])
    end = str(int(time.time()) + 300)
    grant = root / "private-test.permit"
    permitted = entry + f"permit {pub} {grant.name}\n"
    grant.write_text(command("grant", signer, service, "1", end, "1"))
    inspect(permitted, "entry")
    command("check", config)
    state = root / (config.name + ".permit-state")
    check(not state.exists(), "check installed permit")
    state.write_bytes(grant.read_bytes())
    previous = state.read_bytes()
    grant.write_text(command("grant", signer, service, "2", end, "none"))
    check("no_eligible_paths" in inspect(permitted, "entry", 1), "revoked permit")
    check("Configuration OK" in command("check", config), "valid revocation rejected")
    check(state.read_bytes() == previous, "check overwrote the installed permit")
    grant.write_text("private-test-invalid")
    check("endpoint_credentials" in inspect(permitted, "entry", 1), "bad permit")
    command("quota", "create", "private-test.quota", "1MiB")
    inspect(entry + "quota all private-test.quota\n", "entry")

    (root / "graph").write_text(
        "entry 127.0.0.1:22000\nexit 127.0.0.1:23000\nslots 2\n"
        "node one 127.0.0.1:24000 private-test\nedge entry one 1\nedge one exit 0\n"
    )
    command("pool", "sign", signer, "demo", "1", end, "graph", "seed")
    transit = (
        "role transit\nprotocol udp\nself one\nmesh-file seed\n"
        f"pool-trust demo {pub}\npool-source https://127.0.0.1/private-test\n"
    )
    result = inspect(transit, "transit")
    check(("pool_https" in result) == build["pool_https"], "subscription capability")
    check(
        inspect(transit + "pool-ca private-test.pem\n", "transit")["pool_ca_missing"]
        == "warning",
        "missing CA",
    )

    check(build["network"] == build["device_tls"], "unexpected network capability")
    if build["network"]:
        plan = root / "network.plan"
        plan.write_text(
            "ipv4 100.80.0.0/24\nipv6 fd42:1234::/64\n"
            "node private-test 127.0.0.1:21000 1\nnode west 127.0.0.1:22000 2\n"
        )
        command("network", "init", plan, "network")
        node = root / "network" / "private-test"
        peer = node / "west.conf"
        original = peer.read_text()
        secrets.extend(
            ["100.80.0.", "fd42:1234:", command("device-public", node / "west.key")]
        )
        codes = doctor(node, role="network")
        check(
            codes["tun_permissions"] == "warning"
            and codes["network_credentials"] == "ok"
            and codes["local_addresses"] == "ok",
            "network preflight failed",
        )
        settings = node / "network.local.conf"
        settings.touch(mode=0o600)
        settings.write_text(
            "dns 127.0.0.1:5303 private-test.internal\n"
            "external-routes\nexport west 10.71.9.0/24\n"
        )
        secrets.extend(["5303", "10.71.9.0"])
        codes = doctor(node, role="network", limit=24)
        check(
            codes["network_dns"] == "ok"
            and codes["external_routes"] == codes["gateway_forwarding"] == "warning"
            and codes["fd_network_capacity"] == "warning",
            "missing gateway diagnosis",
        )
        settings.write_text("exit west both\n")
        if sys.platform == "linux":
            check(
                doctor(node, role="network")["exit_source"] == "warning", "exit policy"
            )
        else:
            check(
                doctor(node, role="network", status=1)["exit_platform"] == "error",
                "missing external routing requirement",
            )
        settings.unlink()
        if sys.platform in ("darwin", "linux"):
            host_file = node / "flayer.local.conf"
            auto = host_file.read_text()
            local, foreign = (
                ("utun7", "flayer7")
                if sys.platform == "darwin"
                else ("flayer7", "utun7")
            )
            host_file.write_text(auto.replace("interface auto", f"interface {local}"))
            check("tun_interface" not in doctor(node, role="network"), "local TUN name")
            host_file.write_text(auto.replace("interface auto", f"interface {foreign}"))
            command("check", node)
            check(
                doctor(node, role="network", status=1)["tun_interface"] == "error",
                "wrong platform TUN name accepted",
            )
            host_file.write_text(auto)
        check("network_peer" in doctor(peer, role="entry"), "peer startup warning")
        peer.write_text(original.replace("127.0.0.1:21001", "192.0.2.131:21001"))
        check(
            "local_address_missing" in doctor(node, role="network", status=1),
            "missing underlay not detected",
        )
        peer.write_text(original)
        (node / "west.key").chmod(0o644)
        check(
            "endpoint_credentials" in doctor(node, role="network", status=1),
            "unsafe network key accepted",
        )

        # C listens on 16 TCP paths. Each active path has its own accepted
        # stream in addition to the listener. A dials the same 16 paths.
        lines = ["ipv4 100.80.0.0/24", "transport tcp"]
        for index, name in enumerate("abc"):
            base = 24000 + 1000 * index
            lines.append(f"node {name} 127.0.0.1:{base}")
            lines.extend(
                f"link {name} {i} 127.0.0.1:{base + i * 10}" for i in range(2, 9)
            )
        plan.write_text("\n".join(lines) + "\n")
        command("network", "init", plan, "many")
        listener = root / "many" / "c"
        check(
            "fd_network" in doctor(listener, role="network", limit=16, status=1),
            "TUN listeners",
        )
        check(
            doctor(listener, role="network", limit=24)["fd_network_capacity"]
            == "warning",
            "accepted streams",
        )
        check(
            "fd_limit" in doctor(listener, role="network", limit=64),
            "valid TUN capacity",
        )
        check(
            "fd_limit" in doctor(root / "many" / "a", role="network", limit=24),
            "TCP dialers",
        )


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        test(Path(sys.argv[1]).resolve(), Path(directory))
