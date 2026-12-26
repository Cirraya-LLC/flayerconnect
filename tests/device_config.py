"""Offline device provisioning, endpoint validation and permit checks."""

import hashlib
import json
import re
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from integration import check


def test(binary, root):
    def run(*args, status=0):
        result = subprocess.run(
            [binary, *args],
            cwd=root,
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        check(result.returncode == status, f"{args[0]} returned {result.returncode}")
        return result.stdout.strip()

    enabled = json.loads(run("version", "--json"))["device_tls"]
    check(isinstance(enabled, bool), "invalid device TLS capability flag")
    bundle = root / "pair"
    bundle.mkdir()
    config = bundle / "flayer.local.conf"
    local = bundle / "local"
    remote = bundle / "remote"
    first = run("device-keygen", local)
    second = run("device-keygen", remote)
    check(first != second, "device keys reused")
    for path, public in ((local, first), (remote, second)):
        check(re.fullmatch("[0-9a-f]{64}", public), "non-canonical device public key")
        check(run("device-public", path) == public, "public key changed")
        check(stat.S_IMODE(path.stat().st_mode) == 0o600, "bad private key mode")

    original = local.read_bytes()
    check(original.startswith(b"FLDEV001") and len(original) == 72, "device format")
    run("device-keygen", local, status=1)
    check(local.read_bytes() == original, "overwrote existing key")
    symlink = bundle / "alias"
    symlink.symlink_to(local.name)
    run("device-public", symlink, status=1)
    local.chmod(0o644)
    run("device-public", local, status=1)
    local.chmod(0o600)
    for offset in (0, 8, 71):
        damaged = bytearray(original)
        damaged[offset] ^= 1
        local.write_bytes(damaged)
        run("device-public", local, status=1)
    local.write_bytes(original[:-1])
    run("device-public", local, status=1)
    local.write_bytes(original)

    psk = bundle / "service"
    signer = bundle / "signer"
    run("keygen", psk)
    issuer = run("signer", signer)
    expires = str(int(time.time()) + 300)
    run("id", local, status=1)
    run("device-public", signer, status=1)
    run("device-public", psk, status=1)
    run("grant", local, run("id", psk), "1", expires, "1", status=1)

    def inspect(text, status=0):
        config.write_text(text)
        return run("check", bundle, status=status)

    path = "path 1 local 127.0.0.1:21002 127.0.0.1:21003\n"
    rule = "rule 127.0.0.1/32 best all\n"
    base = "role entry\nprotocol udp\nservice 127.0.0.1:21001\n" + path + rule
    keys = f"device-key local\npeer-key {second}\n"
    entry = base + keys
    legacy = base + "key-file service\n"
    inspect(legacy)
    inspect(legacy + "via 1 service\n", status=1)
    inspect(legacy + "rekey-seconds 3600\n", status=1)
    inspect(legacy + keys, status=1)
    if not enabled:
        inspect(entry, status=1)
        inspect(base + "device-key local\npeer-key revoked\n", status=1)
        return

    check("rekey-seconds=3600" in inspect(entry), "missing default rekey period")
    pair = run("device-id", bundle)
    expected = hashlib.blake2b(
        b"FLPAIR01" + bytes.fromhex(first + second), digest_size=16
    ).hexdigest()
    check(pair == expected, "incorrect ordered pair identifier")
    origin = (
        "role exit\nprotocol udp\nservice 127.0.0.1:21004\n"
        "path 1 local 127.0.0.1:21003 127.0.0.1:21002\n"
        f"device-key remote\npeer-key {first}\n"
    )
    inspect(origin + "rekey-seconds 5\n")
    check(run("device-id", config) == pair, "pair differs between endpoints")
    inspect(entry + "rekey-seconds 86400\ncipher xsalsa20-poly1305\n")
    check(run("device-id", config) == pair, "settings changed the pair identifier")
    inspect(base + f"device-key remote\npeer-key {first}\n")
    check(run("device-id", config) != pair, "reversed roles kept pair identifier")
    for invalid in (
        base + "device-key local\n",
        base + f"peer-key {second}\n",
        base + f"device-key signer\npeer-key {second}\n",
        base + f"device-key local\npeer-key {first}\n",
        entry + "cipher none\n",
        entry + "rekey-seconds 4\n",
        entry + "rekey-seconds 86401\n",
        entry + "rekey-seconds 5\nrekey-seconds 6\n",
        entry + "device-key remote\n",
        entry + "peer-key revoked\n",
        entry + "via 1 local\n",
        "role forward\nmap udp 127.0.0.1:21001 127.0.0.1:21002\n" + keys,
        "role rendezvous\nprotocol udp\nlisten 127.0.0.1:21001\n" + keys,
        "role relay\nprotocol udp\nlisten 127.0.0.1:21001\n"
        "left 127.0.0.1:21002\nright 127.0.0.1:21003\n" + keys,
    ):
        inspect(invalid, status=1)
    for invalid in ("00" * 32, "01" + "00" * 31, second[:-1], "A" + second[1:]):
        inspect(base + f"device-key local\npeer-key {invalid}\n", status=1)

    run("quota", "create", bundle / "cap", "1GB")
    inspect(entry + "via 1 service\nquota 1 cap\n")
    inspect(entry + "punch 1 service 127.0.0.1/32\n")
    (bundle / "routes").write_text(
        "entry 127.0.0.1:22000\nexit 127.0.0.1:23000\nslots 2\n"
        "node one 127.0.0.1:24000 test\nedge entry one 1\nedge one exit 0\n"
    )
    mesh = entry.replace(path, "mesh-file routes\n")
    inspect(mesh + "measure-key service\n")
    inspect("role transit\nprotocol udp\nself one\nmesh-file routes\n" + keys, 1)

    permit = bundle / "grant"
    permit.write_text(run("grant", signer, pair, "1", expires, "1"))
    permitted = entry + f"permit {issuer} grant\n"
    inspect(permitted)
    report = run("doctor", "--json", config)
    check(json.loads(report)["ok"] and second not in report, "device preflight")
    check("paths=1" in run("drill", config, "127.0.0.1"), "pair grant ignored")
    check(not list(bundle.glob("flayer.local.conf.permit-state*")), "installed grant")
    third = run("device-keygen", bundle / "new")
    inspect(permitted.replace(second, third), status=1)
    run("drill", config, "127.0.0.1", status=1)
    run("explain", config, "127.0.0.1", status=1)

    revoked = permitted.replace(second, "revoked")
    check("revoked" in inspect(revoked), "revocation not reported")
    run("device-id", bundle, status=1)
    check("peer_revoked" in run("doctor", "--json", bundle, status=1), "revocation")
    check("state=blocked" in run("drill", bundle, "127.0.0.1"), "revoked grant")
    check("rule=denied" in run("explain", bundle, "127.0.0.1"), "revoked rule")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        test(Path(sys.argv[1]).resolve(), Path(directory))
