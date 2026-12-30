"""Loopback TLS and transfer limits for signed topology feeds."""

import contextlib
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from socketserver import TCPServer

from direct import free_range
from integration import LOCAL, Child, check, expect_quiet, ports, read_exact
from mesh import reserve
from reconfigure import exchange, pair


class Mirror(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_GET(self):
        data = self.server.release
        if self.path == "/moved":
            self.send_response(302)
            self.send_header("Location", "/current")
            self.end_headers()
            return
        if self.path == "/large":
            data = b"x" * 300000
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        try:
            self.wfile.write(data)
        except OSError:
            pass


class MirrorServer(ThreadingHTTPServer):
    """Bind the test feed to numeric loopback without a reverse DNS lookup."""

    def __init__(self):
        super().__init__((LOCAL, 0), Mirror)

    def server_bind(self):
        TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address


def run(folder):
    target = Path(sys.argv[1]).resolve()

    def execute(*args, ok=True):
        result = subprocess.run(
            [target, *args],
            cwd=folder,
            timeout=10,
            check=False,
            capture_output=True,
            text=True,
        )
        check(
            (result.returncode == 0) == ok,
            f"{args[0]} {args[1]} failed: {result.stderr}",
        )
        return result.stdout.strip()

    config = folder / "cert.conf"
    config.write_text(
        "[req]\nprompt=no\ndistinguished_name=dn\nx509_extensions=ext\n[dn]\nCN=localhost\n[ext]\nsubjectAltName=IP:127.0.0.1\nbasicConstraints=critical,CA:TRUE\n"
    )
    subprocess.run(
        [
            sys.argv[2],
            "req",
            "-x509",
            "-days",
            "1",
            "-nodes",
            "-newkey",
            "rsa:2048",
            "-keyout",
            "https.key",
            "-out",
            "ca.pem",
            "-config",
            config,
        ],
        cwd=folder,
        timeout=10,
        check=True,
        capture_output=True,
    )
    with MirrorServer() as server:
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(folder / "ca.pem", folder / "https.key")
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        url = f"https://{LOCAL}:{server.server_port}"
        pub = execute("signer", "master.key")
        execute("keygen", "service.key")
        port, origin = ports(socket.SOCK_STREAM, 2)
        a, b = reserve(2, 2, [port, origin, server.server_port])
        graph = f"entry {LOCAL}:{a}\nexit {LOCAL}:{b}\nslots 2\n"
        (folder / "mesh.txt").write_text(graph)

        def publish(version, lifetime):
            execute(
                "pool",
                "sign",
                "master.key",
                "net",
                str(version),
                str(int(time.time()) + lifetime),
                "mesh.txt",
                "latest.pool",
            )
            server.release = (folder / "latest.pool").read_bytes()

        publish(1, 6)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            fetch = ["pool", "fetch", "net", pub]
            for path in ["/moved", "/large"]:
                execute(*fetch, url + path, "init.pool", "ca.pem", ok=False)
            execute(*fetch, url + "/current", "init.pool", ok=False)
            execute(*fetch, url + "/current", "init.pool", "ca.pem")
            p = Child(
                target,
                folder,
                "client",
                f"role entry\nprotocol tcp\nservice {LOCAL}:{port}\nkey-file service.key\nprobe-ms 75\nrule {LOCAL}/32 best all\nmesh-file init.pool\npool-source {url}/current\npool-ca ca.pem\npool-interval 1\npool-trust net {pub}\n",
            )
            try:
                with contextlib.ExitStack() as stack:
                    observer = stack.enter_context(socket.socket())
                    observer.bind((LOCAL, origin))
                    observer.listen()
                    observer.settimeout(4)
                    (folder / "exit.pool").write_bytes(server.release)
                    other = Child(
                        target,
                        folder,
                        "exit",
                        f"role exit\nprotocol tcp\nservice {LOCAL}:{origin}\nkey-file service.key\nprobe-ms 75\nmesh-file exit.pool\npool-source {url}/current\npool-ca ca.pem\npool-interval 1\npool-trust net {pub}\n",
                    )
                    stack.callback(other.stop)
                    for ch in (p, other):
                        ch.wait("path-up id=1 ")
                    stream = pair(stack, observer, port)
                    exchange(stream, b"verified feed")
                    for ch in (p, other):
                        ch.wait("pool-expired revision=1", timeout=8)
                        ch.traffic(1)
                        ch.wait("health id=1 enabled=1 live=0")
                    stream[0].sendall(b"paused")
                    expect_quiet(stream[1])
                    publish(2, 120)
                    for ch in (p, other):
                        ch.wait("pool-updated revision=2")
                    check(read_exact(stream[1], 6) == b"paused", "pending data lost")
                    exchange(stream, b"recovered")
                    expect_quiet(observer)
                check(
                    "revision=2 " in execute("pool", "status", "client.conf"),
                    "not cached",
                )
                check(
                    (folder / "init.pool.pool-state").stat().st_mode & 0o777 == 0o600,
                    "public cache",
                )
                print("TLS, stale feed, expiry, size and redirect limits verified")
            finally:
                if p.process.poll() is None:
                    p.stop()
            # Deliver only the client directory. There is no path back to
            # the issuer, its staging area or a shared local feed.
            new_port = free_range(6)
            new_target = new_port + 2
            spare = new_port + 4
            c, d, g1, g2 = reserve(
                4, 2, [*range(new_port, new_port + 6), server.server_port]
            )
            (folder / "profile.conf").write_text(f"""group https-test
protocol tcp
pool-source {url}/current
pool-interval 1
pool-ca ca.pem
service 20 {LOCAL}:{new_port}-{new_port + 1} {LOCAL}:{new_target}-{new_target + 1}
rule 20-21 {LOCAL}/32 adaptive all
backend 20 {LOCAL}:{spare}-{spare + 1}
rate 20-21 128 256
source-rate 20-21 64
probe-ms 60
""")
            topology = folder / "new.mesh"
            topology.write_text(
                f"client 0.0.0.0:{c}\nexit {LOCAL}:{d}\nlayers 2\nmember 1 1 first {LOCAL}:{g1} alpha\n"
            )
            owner = folder / "private"
            execute("pool", "init", "profile.conf", topology, owner)
            feed = owner / "public" / "latest.pool"
            server.release = feed.read_bytes()
            node = owner / "v1"
            origin_cfg = (node / "exit" / "flayer.local.conf").read_text()
            relay_cfg = (node / "node-first" / "flayer.local.conf").read_text()
            for word in (b"service ", b"rule ", b"rate ", b"backend "):
                check(
                    word not in server.release and word.decode() not in relay_cfg,
                    "leaked private service settings",
                )
            check(
                f"backend 21 {LOCAL}:{spare + 1}\n" in origin_cfg
                and "rate 21 128 256\n" in origin_cfg
                and "source-rate " not in origin_cfg,
                "incorrect generated exit policy",
            )
            delivered = folder / "received"
            shutil.copytree(owner / "v1" / "entry", delivered)
            catalog = folder / "catalog"
            execute("pool", "install", delivered, "home", catalog)
            execute("pool", "install", delivered, "home", catalog, ok=False)
            execute("pool", "install", delivered, "../other", catalog, ok=False)
            execute(
                "pool", "install", owner / "v1" / "exit", "wrong", catalog, ok=False
            )
            install = catalog / "pools" / "home"
            check((install.stat().st_mode & 0o777) == 0o700, "unprotected installation")
            cfg = delivered / "flayer.local.conf"
            original = cfg.read_text()
            check(
                "source-rate 21 64\n" in original
                and "rate 20 128 256\n" in original
                and "backend " not in original,
                "incorrect generated entry policy",
            )
            for change in [
                original.replace("key-file tunnel.key", "key-file ../tunnel.key"),
                original.replace("role entry", "role exit"),
                original.replace("pool-source https:", "pool-source http:"),
                original.replace("service 21 127.0.0.1:", "service 21 192.0.2.1:"),
                original + "rate 30 100 100\n",
                original + "source-rate 20 10\n",
                original + "backend 20 127.0.0.1:8080\n",
                original + "kernel required\n",
                original + "cipher none\n",
                original + "pool-source ../local.pool\n",
            ]:
                cfg.write_text(change)
                execute("pool", "install", delivered, "bad", catalog, ok=False)
                check(not (catalog / "pools" / "bad").exists(), "partial installation")
            cfg.write_text(original)
            for part in (
                "flayer.local.conf",
                "tunnel.key",
                "initial.pool",
                "pool-ca.pem",
            ):
                file = delivered / part
                file.unlink()
                file.symlink_to(owner / "v1" / "entry" / part)
                execute("pool", "install", delivered, "bad", catalog, ok=False)
                check(
                    not (catalog / "pools" / "bad").exists(),
                    "installed a linked package",
                )
                file.unlink()
                shutil.copy2(owner / "v1" / "entry" / part, file)
            shutil.rmtree(delivered)
            with contextlib.ExitStack() as stack:
                observer = stack.enter_context(socket.socket())
                observer.bind((LOCAL, new_target))
                observer.listen()
                observer.settimeout(4)
                # Only the backup for service 21 is listening.
                backup = stack.enter_context(socket.socket())
                backup.bind((LOCAL, spare + 1))
                backup.listen()
                backup.settimeout(4)

                def launch(name, directory):
                    child = Child(
                        target, folder, name, "", command=["run", str(directory)]
                    )
                    stack.callback(child.stop)
                    child.wait("ready")
                    return child

                exit_node = launch("origin", owner / "v1" / "exit")
                gate = launch("first", owner / "v1" / "node-first")
                client = launch("installed", install)
                client.wait("path-up id=1 ")
                conn = pair(stack, observer, new_port)
                exchange(conn, b"distributed bundle")
                peer = pair(stack, backup, new_port + 1)
                exchange(peer, b"secondary via its own backup")
                topology.write_text(
                    topology.read_text() + f"member 1 2 next {LOCAL}:{g2} beta\n"
                )
                execute("pool", "stage", owner, topology)
                launch("second", owner / "v2" / "node-next")
                execute("pool", "publish", owner, "2")
                server.release = feed.read_bytes()
                for ch in [client, exit_node, gate]:
                    ch.wait("pool-updated revision=2")
                client.wait("path-up id=2 ")
                exchange(conn, b"updated over TLS")
                exchange(peer, b"secondary kept the same socket")
                expect_quiet(backup)
                check(
                    "revision=2 " in execute("pool", "status", install),
                    "downloaded bundle was stale",
                )
                expect_quiet(observer)
                execute("pool", "install", install, "new-device", catalog)
                check(
                    "revision=2 "
                    in execute("pool", "status", catalog / "pools" / "new-device"),
                    "new copy lost the high-water version",
                )
        finally:
            server.shutdown()
            thread.join(timeout=4)


if __name__ == "__main__":
    os.environ["no_proxy"] = "*"
    os.environ["NO_PROXY"] = "*"
    with tempfile.TemporaryDirectory() as root:
        run(Path(root))
