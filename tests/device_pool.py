"""Distribute pinned devices through signed pools and update a live loopback stream."""

import contextlib
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path

from integration import LOCAL, Child, check, expect_quiet, ports
from mesh import reserve
from pool_https import Mirror
from reconfigure import exchange, pair


@contextlib.contextmanager
def mirror(root, openssl):
    if not openssl:
        yield None
        return
    (root / "cert.cnf").write_text(
        "[req]\nprompt=no\ndistinguished_name=dn\nx509_extensions=ext\n"
        "[dn]\nCN=localhost\n[ext]\nsubjectAltName=IP:127.0.0.1\n"
        "basicConstraints=critical,CA:TRUE\n"
    )
    subprocess.run(
        [
            openssl,
            "req",
            "-x509",
            "-days",
            "1",
            "-nodes",
            "-newkey",
            "rsa:2048",
            "-keyout",
            "tls.key",
            "-out",
            "ca.pem",
            "-config",
            "cert.cnf",
        ],
        cwd=root,
        check=True,
        capture_output=True,
        timeout=10,
    )
    with ThreadingHTTPServer((LOCAL, 0), Mirror) as server:
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(root / "ca.pem", root / "tls.key")
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join(timeout=4)


def inspect_release(cli, owner, number):
    revision = owner / f"v{number}"
    roots = {role: owner / f"{role}.device.key" for role in ("entry", "exit")}
    public = {role: cli("device-public", key) for role, key in roots.items()}
    check(public["entry"] != public["exit"], "shared device identity")
    check(not list(owner.rglob("tunnel.key")), "device mode emitted a PSK")
    ids = set()
    for role, peer in (("entry", "exit"), ("exit", "entry")):
        side = revision / role
        key = side / "device.key"
        check((side.stat().st_mode & 0o777) == 0o700, "public bundle")
        check((key.stat().st_mode & 0o777) == 0o600, "public key file")
        check(not key.samefile(roots[role]), "owner key linked to bundle")
        check(key.read_bytes() == roots[role].read_bytes(), "device identity changed")
        peer_secret = roots[peer].read_bytes()[8:40]
        for item in side.iterdir():
            if item.is_file():
                check(peer_secret not in item.read_bytes(), "peer secret in bundle")
        lines = (side / "flayer.local.conf").read_text().splitlines()
        check(
            "device-key device.key" in lines and f"peer-key {public[peer]}" in lines,
            "incorrect pairing",
        )
        check("rekey-seconds=5" in cli("check", side), "missing rotation period")
        ids.add(cli("device-id", side))
    check(len(ids) == 1, "bundle identifiers differ")
    private = [b"device-key ", b"peer-key ", b"rekey-seconds ", b"FLDEV001"]
    private.extend(k.encode() for k in public.values())
    private.extend(bytes.fromhex(k) for k in public.values())
    private.extend(k.read_bytes()[8:40] for k in roots.values())
    untrusted = [owner / "public", *revision.glob("node-*")]
    for folder in untrusted:
        for item in folder.iterdir():
            data = item.read_bytes()
            check(
                not any(token in data for token in private),
                "endpoint data in public or transit files",
            )
    check(not list(revision.rglob("owner.key")), "distributed signing key")
    return ids.pop()


def install(cli, owner, root):
    entry = owner / "v1" / "entry"
    source = root / "delivery"
    shutil.copytree(entry, source)
    catalog = root / "sessions"
    cli("pool", "install", source, "client", catalog)
    client = catalog / "pools" / "client"
    cli("pool", "install", source, "client", catalog, ok=False)
    cli("pool", "install", owner / "v1" / "exit", "origin", catalog, ok=False)
    check(cli("device-id", client) == cli("device-id", entry), "wrong installed pair")
    key = source / "device.key"
    installed = client / "device.key"
    check(
        installed.read_bytes() == key.read_bytes() and not installed.samefile(key),
        "installer did not make a private copy",
    )
    check(installed.stat().st_mode & 0o777 == 0o600, "installed permissions")

    def reject():
        cli("pool", "install", source, "invalid", catalog, ok=False)
        check(not (catalog / "pools" / "invalid").exists(), "partial import")

    conf = source / "flayer.local.conf"
    text = conf.read_text()
    local = cli("device-public", key)
    other = cli("device-public", owner / "exit.device.key")
    for changed in [
        text.replace("device-key device.key", "device-key ../device.key"),
        text.replace("device-key device.key", f"device-key {key}"),
        text.replace("device-key device.key", "device-key tunnel.key"),
        text.replace(f"peer-key {other}\n", ""),
        text.replace(other, "revoked"),
        text.replace(other, local),
        text.replace(other, "0" * 64),
        text.replace("rekey-seconds 5", "rekey-seconds 4"),
        text.replace("rekey-seconds 5", "rekey-seconds 86401"),
        text + "key-file tunnel.key\n",
        text + "cipher none\n",
        text + "pool-source ../feed\n",
    ]:
        conf.write_text(changed)
        reject()
    conf.write_text(text)
    seed = source / "initial.pool"
    signed = seed.read_bytes()
    seed.write_bytes(signed + b"# unsigned change\n")
    reject()
    seed.write_bytes(signed)
    extra = source / "tunnel.key"
    cli("keygen", extra)
    reject()
    extra.unlink()
    raw = key.read_bytes()
    for bad in (raw[:32], b"x" + raw[1:], raw[:-1] + bytes([raw[-1] ^ 1])):
        key.write_bytes(bad)
        reject()
    key.write_bytes(raw)
    key.chmod(0o644)
    reject()
    key.unlink()
    key.symlink_to(entry / "device.key")
    reject()
    shutil.rmtree(source)
    return client


def run(binary, root, server, disabled):
    def cli(*args, ok=True):
        result = subprocess.run(
            [binary, *args],
            cwd=root,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        check(
            result.returncode == (0 if ok else 1),
            f"unexpected result from {args[0]}: {result.stderr}",
        )
        return (result.stdout if ok else result.stderr).strip()

    features = json.loads(cli("version", "--json"))
    check(features["device_tls"] != disabled, "wrong device TLS build")
    port, target = ports(socket.SOCK_STREAM, 2)
    a, b, gate, spare = reserve(
        4, 2, [port, target] + ([server.server_port] if server else [])
    )
    graph = root / "graph"
    graph.write_text(
        f"client 0.0.0.0:{a}\nexit {LOCAL}:{b}\nlayers 2\n"
        f"member 1 1 first {LOCAL}:{gate} alpha\n"
    )
    source = (
        "pool-source local\n"
        if not server
        else f"pool-source https://{LOCAL}:{server.server_port}/current\npool-ca ca.pem\n"
    )
    base = (
        f"group lab\nprotocol tcp\nservice 7 {LOCAL}:{port} {LOCAL}:{target}\n"
        f"rule 7 {LOCAL}/32 best all\n{source}pool-interval 1\nprobe-ms 60\n"
        "path-mtu 960\ntcp-window 128\n"
    )
    profile = root / "profile"
    profile.write_text(base)
    legacy = root / "legacy"
    cli("pool", "init", profile, graph, legacy)
    cli("pool", "renew", legacy)
    for version in ("v1", "v2"):
        for side in ("entry", "exit"):
            bundle = legacy / version / side
            check(
                (bundle / "tunnel.key").read_bytes()
                == (legacy / "tunnel.key").read_bytes(),
                "changed PSK package",
            )
            check(not (bundle / "device.key").exists(), "mixed legacy package")
    if server:
        cli("pool", "install", legacy / "v1" / "entry", "legacy", root / "sessions")

    owner = root / "owner"
    device = "auth device\n"
    for invalid in (
        "rekey-seconds 5\n",
        device * 2,
        "auth psk\n",
        device + "key-file tunnel.key\n",
        device + "peer-key revoked\n",
        device + "rekey-seconds 4\n",
        device + "rekey-seconds 86401\n",
        device + "cipher none\n",
    ):
        profile.write_text(base + invalid)
        cli("pool", "init", profile, graph, owner, ok=False)
        check(not owner.exists(), "rejected pool left an owner directory")
    profile.write_text(base + device)
    if disabled:
        check(
            "device TLS support"
            in cli("pool", "init", profile, graph, owner, ok=False),
            "missing build restriction",
        )
        if features["pool_https"]:
            # A disabled installer must reject device mode before reading any keys.
            sample = root / "sample"
            sample.mkdir()
            trust = (legacy / "authority.local.conf").read_text().splitlines()[0]
            (sample / "flayer.local.conf").write_text(
                f"role entry\nmesh-file initial.pool\npool-source https://{LOCAL}/current\n"
                f"device-key device.key\npeer-key {trust}\n"
            )
            error = cli(
                "pool", "install", sample, "disabled", root / "sessions", ok=False
            )
            check("device TLS support" in error, "missing installer restriction")
        return

    cli("pool", "init", profile, graph, root / "default")
    check(
        "rekey-seconds=3600" in cli("check", root / "default/v1/entry"),
        "default rotation",
    )
    profile.write_text(base + "rekey-seconds 5\n" + device)
    cli("pool", "init", profile, graph, owner)
    first = owner / "v1"
    feed = owner / "public" / "latest.pool"
    original = feed.read_bytes()
    identity = inspect_release(cli, owner, 1)
    if server:
        server.release = original
        client = install(cli, owner, root)
    else:
        client = first / "entry"
        cli("pool", "install", client, "local", root / "sessions", ok=False)

    graph.write_text(graph.read_text() + f"member 1 2 next {LOCAL}:{spare} beta\n")
    for side in ("entry", "exit"):
        key = owner / f"{side}.device.key"
        backup = key.rename(root / "original.key")
        cli("device-keygen", key)
        cli("pool", "stage", owner, graph, ok=False)
        check(not (owner / "v2").exists(), "owner accepted a replaced device")
        backup.replace(key)

    with contextlib.ExitStack() as stack:

        def launch(name, folder):
            node = Child(binary, root, name, "", command=["run", str(folder)])
            stack.callback(node.stop)
            node.wait("ready")
            return node

        observer = stack.enter_context(socket.socket())
        observer.bind((LOCAL, target))
        observer.listen()
        observer.settimeout(4)
        transit = launch("relay", first / "node-first")
        exit_node = launch("origin", first / "exit")
        entry = launch("subscriber", client)
        for endpoint in (entry, exit_node):
            endpoint.wait("device-session generation=1")
            endpoint.wait("path-up id=1 ")
        stream = pair(stack, observer, port)
        exchange(stream, b"private endpoint bundles")
        cli("pool", "stage", owner, graph)
        check(feed.read_bytes() == original, "staging changed the published feed")
        check(inspect_release(cli, owner, 2) == identity, "new pair on topology update")
        launch("additional", owner / "v2/node-next")
        cli("pool", "publish", owner, "2")
        if server:
            server.release = feed.read_bytes()
        for node in (entry, exit_node, transit):
            node.wait("pool-updated revision=2")
        entry.wait("path-up id=2 ")
        exchange(stream, b"signed update")
        cli("pool", "renew", owner)
        if server:
            server.release = feed.read_bytes()
        check(inspect_release(cli, owner, 3) == identity, "new pair on renewal")
        for node in (entry, exit_node):
            node.wait("pool-updated revision=3")
            node.wait("device-session generation=2", timeout=10)
        exchange(stream, b"renewed and rotated")
        expect_quiet(observer)
        check("revision=3 " in cli("pool", "status", client), "stale client cache")
        if server:
            cli("pool", "install", client, "restored", root / "sessions")
            restored = root / "sessions/pools/restored"
            check(cli("device-id", restored) == identity, "reimport lost device")
            check(
                "revision=3 " in cli("pool", "status", restored),
                "reimport lost revision",
            )


if __name__ == "__main__":
    os.environ["NO_PROXY"] = os.environ["no_proxy"] = "*"
    off = sys.argv[2:] == ["--disabled"]
    executable = sys.argv[2] if len(sys.argv) == 3 and not off else None
    with (
        tempfile.TemporaryDirectory() as folder,
        mirror(Path(folder), executable) as feed,
    ):
        run(Path(sys.argv[1]).resolve(), Path(folder), feed, off)
