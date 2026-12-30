"""Smoke-test an installed prefix without opening a listener or a browser."""

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools.source_dist import project_version


def compare_files(destination, files):
    for source in files:
        target = destination / source.relative_to(ROOT)
        if not source.is_file() or not source.stat().st_size:
            raise ValueError(f"missing or empty source file {source}")
        if target.read_bytes() != source.read_bytes():
            raise ValueError(f"installed file differs from source {target}")


def check_notices(directory):
    """Local links in the installed notices must work without a source tree."""
    directory = directory.resolve()
    text = (directory / "THIRD_PARTY.md").read_text(encoding="utf-8")
    for link in re.findall(r"\]\(([^\s)]+)\)", text):
        url = urlsplit(link)
        if url.scheme or url.netloc or not url.path:
            continue
        target = (directory / unquote(url.path)).resolve()
        if not target.is_relative_to(directory) or not target.is_file():
            raise ValueError(f"unresolved installed notice link {link}")


def check_gateways(home, run):
    """Read only the documented data, never interpret examples as commands."""
    examples = []
    for page in ("gateways.md", "gateways.zh-CN.md"):
        text = (ROOT / "docs" / page).read_text(encoding="utf-8")
        examples.append(re.findall(r"```sh\n(.*?)\n```", text, flags=re.DOTALL))
    if len(examples[0]) != 3 or examples[0] != examples[1]:
        raise ValueError("gateway examples differ between guides")
    for name, peer in (("east", "west"), ("west", "east")):
        folder = Path(home) / "hosts" / name
        marker = f"cat > hosts/{name}/network.local.conf <<'EOF'\n"
        data = "\n".join(examples[0]).partition(marker)[2].partition("\nEOF\n")[0]
        config = folder / "network.local.conf"
        config.touch(mode=0o600, exist_ok=False)
        config.write_text(data + "\n")
        run("check", folder)
        plan = json.loads(run("network", "show", folder, "--json"))
        (route,) = plan["routes"]
        if (
            route["peer"] != peer
            or route["cidr"] != "10.27.8.0/24"
            or route["export"] != (name == "west")
            or not all(route[k] for k in ("effective", "granted", "requested"))
            or plan["dns_zone"] != ("flayer.internal" if name == "east" else "")
        ):
            raise ValueError(f"unexpected installed gateway policy for {name}")
    if "peer=west " not in run("network", "route", "hosts/east", "10.27.8.10"):
        raise ValueError("installed network subnet route missing")
    if "usage:" not in run("control", "route", "--help"):
        raise ValueError("installed route grant helper missing")


def check_devices(binary, home, env):
    def run(*args):
        return subprocess.check_output(
            [binary, *args], cwd=home, env=env, text=True, timeout=10
        ).strip()

    public = run("device-keygen", "one.key")
    if len(public) != 64 or run("device-public", "one.key") != public:
        raise ValueError("installed device tools disagree")
    if "reload-permit" not in run("service", "--help"):
        raise ValueError("installed service helper lacks permit reload")
    init = ("control", "init", "owner", "--url", "https://127.0.0.1:44443")
    if not json.loads(run("version", "--json"))["device_tls"]:
        refused = subprocess.run(
            [binary, *init],
            cwd=home,
            env=env,
            capture_output=True,
            timeout=10,
            check=False,
        )
        if refused.returncode != 1 or (Path(home) / "owner").exists():
            raise ValueError("control requires device TLS support")
        return

    for action in ("control", "join", "sync", "status", "up"):
        if "usage:" not in run(action, "--help"):
            raise ValueError("missing installed management helper")
    blocks = []
    for page in ("control.md", "control.zh-CN.md"):
        text = (ROOT / "docs" / page).read_text(encoding="utf-8")
        blocks.append(re.findall(r"```sh\n(.*?)\n```", text, flags=re.DOTALL))
    if len(blocks[0]) != 5 or blocks[0] != blocks[1]:
        raise ValueError("managed examples differ between guides")
    run(*init, "--organization", "lab")
    policy = json.loads(run("control", "policy", "owner", "--json"))
    if policy["organization"] != "lab" or policy["default"] != "deny":
        raise ValueError("unexpected managed network defaults")
    run("control", "invite", "owner", "lab", "127.0.0.1:22000", "lab.invite")
    listing = json.loads(run("control", "list", "owner", "--json"))
    if [r["status"] for r in listing["devices"]] != ["invited"]:
        raise ValueError("installed invitation failed")
    run("control", "revoke", "owner", "lab")
    if not json.loads(run("control", "events", "owner", "--json"))["events"]:
        raise ValueError("installed control event history missing")

    # Extract data only. Never execute documentation as a shell script.
    plans = []
    for page in ("overlay.md", "overlay.zh-CN.md"):
        text = (ROOT / "docs" / page).read_text(encoding="utf-8")
        plans.append(
            text.partition("cat > hosts.plan <<'EOF'\n")[2].partition("\nEOF\n")[0]
        )
    if not plans[0] or plans[0] != plans[1]:
        raise ValueError("network plans differ between guides")
    (Path(home) / "hosts.plan").write_text(plans[0] + "\n")
    run("network", "init", "hosts.plan", "hosts")
    for name, other in (("east", "west"), ("west", "east")):
        folder = f"hosts/{name}"
        run("check", folder)
        plan = json.loads(run("network", "show", folder, "--json"))
        (peer,) = plan["peers"]
        if peer["name"] != other or len(peer["addresses"]) != 2:
            raise ValueError("installed network assignment failed")
        for ip in peer["addresses"]:
            if f"peer={other} " not in run("network", "route", folder, ip):
                raise ValueError("installed network route missing")

    check_gateways(home, run)

    manifests = []
    examples = []
    for page in ("device.md", "device.zh-CN.md"):
        text = (ROOT / "docs" / page).read_text(encoding="utf-8")
        block = text.partition("cat > pair.conf <<'EOF'\n")[2].partition("\nEOF\n")[0]
        if "auth device\n" not in block:
            raise ValueError(f"missing device example in {page}")
        manifests.append(block)
        permit = text.partition("  issuer=$(flayer signer issuer.key)\n")[2].partition(
            "\n)\n"
        )[0]
        if 'flayer grant issuer.key "$pair_id" 1 "$expires" 1' not in permit:
            raise ValueError(f"missing first permit in {page}")
        examples.append(permit)
    if manifests[0] != manifests[1] or examples[0] != examples[1]:
        raise ValueError("device examples differ between guides")
    (Path(home) / "pair.conf").write_text(manifests[0] + "\n")
    run("pair", "pair.conf", "nodes")
    ids = []
    for side in ("nodes/entry", "nodes/exit"):
        run("check", side)
        ids.append(run("device-id", side))
    if ids[0] != ids[1] or len(ids[0]) != 32:
        raise ValueError("installed device pairing failed")

    issuer = run("signer", "issuer.key")
    expiry = str(int(time.time()) + 3600)
    grant = run("grant", "issuer.key", ids[0], "1", expiry, "1")
    for side in ("nodes/entry", "nodes/exit"):
        node = Path(home) / side
        (node / "path.permit").write_text(grant + "\n")
        with (node / "flayer.local.conf").open("a", encoding="utf-8") as config:
            config.write(f"\npermit {issuer} path.permit\n")
        run("check", side)
        if list(node.glob("*.permit-state*")):
            raise ValueError("validation updated the live permit revision")


def smoke(prefix):
    version = project_version((ROOT / "CMakeLists.txt").read_text(encoding="utf-8"))
    licenses = [path for path in (ROOT / "licenses").rglob("*") if path.is_file()]
    if not licenses:
        raise ValueError("missing third-party license files")
    notices = prefix / "share/doc/flayer"
    compare_files(notices, [ROOT / "LICENSE", ROOT / "THIRD_PARTY.md", *licenses])
    check_notices(notices)
    resources = [
        ROOT / "tools/control.py",
        ROOT / "tools/control_common.py",
        ROOT / "tools/control_client.py",
        ROOT / "tools/control_owner.py",
        ROOT / "tools/control_policy.py",
        ROOT / "tools/control_store.py",
        ROOT / "tools/control_routes.py",
        ROOT / "tools/edge_health.py",
        ROOT / "tools/metrics.py",
        ROOT / "tools/metrics_fields.py",
        ROOT / "tools/metrics_network.py",
        ROOT / "tools/service.py",
        ROOT / "tools/service_files.py",
        ROOT / "tools/service_managers.py",
        ROOT / "tools/service_runtime.py",
        ROOT / "tools/service_reload.py",
        ROOT / "assets/icon.svg",
    ]
    resources.extend(
        path
        for path in (ROOT / "panel").rglob("*")
        if path.suffix in {".py", ".js", ".css", ".html"}
    )
    compare_files(prefix / "share/flayer", resources)
    with tempfile.TemporaryDirectory() as home:
        env = dict(os.environ, HOME=home, XDG_CONFIG_HOME=home)
        for command in (
            "--version",
            "version --json",
            "--help",
            "gui --help",
            "menu --help",
            "lab --help",
            "dns health --help",
            "metrics --help",
            "service --help",
        ):
            text = subprocess.check_output(
                [prefix / "bin/flayer", *command.split()],
                cwd=home,
                env=env,
                timeout=10,
                encoding="utf-8",
            ).strip()
            if not text or (command == "--version" and text != f"flayer {version}"):
                raise ValueError(f"unexpected output from flayer {command}: {text!r}")
            if command == "version --json":
                info = json.loads(text)
                if (
                    info["schema_version"] != 1
                    or info["version"] != version
                    or not isinstance(info["pool_https"], bool)
                    or not isinstance(info["device_tls"], bool)
                    or info["network"] != info["device_tls"]
                    or info["control"] != info["device_tls"]
                    or not isinstance(info["bpf"], bool)
                    or info["udp_relay_batch"] < 1
                    or info["transport_version"] != 2
                    or info["udp_service_max"] != 1500
                ):
                    raise ValueError("invalid version or feature information")
        check_devices(prefix / "bin/flayer", home, env)
    print(f"Installed flayer {version} and its resources passed smoke checks.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("prefix", type=Path, help="cmake --install --prefix directory")
    smoke(parser.parse_args().prefix.resolve())
