"""A disposable controller, its public CLI, and node directories outside the checkout."""

import contextlib
import json
import signal
import socket
import subprocess
import tempfile
import time
from pathlib import Path

from integration import LOCAL, Child, check, paced_wait, ports
from mesh import reserve
from overlay_tools import active


def until(test, failure, timeout=10):
    deadline = time.monotonic() + timeout
    while not test():
        check(time.monotonic() < deadline, failure)
        paced_wait(0.05)


def connected(nodes):
    # New membership reaches each native process on its own clock.
    for name, node in nodes.items():
        until(
            lambda node=node, name=name: set(node.snapshot()[1]) == set(nodes) - {name},
            f"{name} did not adopt all peers",
        )
    active(nodes)


def revoked(node, other):
    def denied():
        peer = node.snapshot()[1][other]
        return peer["state"] == "revoked" and peer["online"] == peer["enabled"] == "0"

    until(denied, f"still trusting {other}")


class Lab:
    def __init__(self, directory, binary, transport, lease, hosts, access):
        self.binary = Path(binary).resolve(strict=True)
        self.directory = directory
        self.root = directory / "nodes"
        self.root.mkdir(mode=0o700)
        self.store = directory / "controller"
        self.hosts = hosts or dict.fromkeys("abcd", LOCAL)
        self.secrets = []
        self.process = None
        self.log = directory / "controller.log"
        self.name = "control serve"
        (port,) = ports(socket.SOCK_STREAM, 1)
        self.url = f"https://{LOCAL}:{port}"
        # Reserve disjoint slot ranges without keeping 256 sockets open at once.
        self.bases = {}
        excluded = [port]
        for name in self.hosts:
            (base,) = reserve(1, 31, excluded)
            self.bases[name] = base
            excluded.extend(range(base, base + 32))
        self.owner(
            "init",
            *(["--access", access] if access else []),
            "--url",
            self.url,
            "--ipv4",
            "100.80.0.0/24",
            "--ipv6",
            "fd42:1234::/64",
            "--transport",
            transport,
            "--lease",
            str(lease),
            "--mtu",
            "1280",
        )

    def public(self, text):
        check(
            not any(secret in text for secret in self.secrets), "secret in CLI output"
        )
        check("PRIVATE KEY-----" not in text, "TLS key in CLI output")

    def run(self, *args, success=True, data=None):
        proc = subprocess.run(
            [self.binary, *args],
            input=data,
            capture_output=True,
            text=True,
            check=False,
            timeout=15,
        )
        self.public(proc.stdout + proc.stderr)
        check(
            proc.returncode == 0 if success else proc.returncode > 0,
            f"unexpected result {proc.returncode} from {args[0]}: {proc.stderr}",
        )
        return proc.stdout

    def owner(self, action, *args, **kwargs):
        return self.run("control", action, self.store, *args, **kwargs)

    def start(self):
        check(self.process is None, "controller already started")
        with self.log.open("w") as output:
            self.process = subprocess.Popen(
                [self.binary, "control", "serve", self.store],
                stdout=output,
                stderr=subprocess.STDOUT,
            )
        Child.wait(self, "ready", timeout=10)

    def stop(self):
        if self.process is None:
            return
        proc, self.process = self.process, None
        check(proc.poll() is None, "controller exited early")
        proc.terminate()
        try:
            proc.wait(timeout=6)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            raise
        self.public(self.log.read_text())
        check(proc.returncode in (0, -signal.SIGTERM), "controller failed during stop")

    def invite(self, name, *, auto=True, links=()):
        target = self.directory / f"{name}-{len(self.secrets)}.invite"
        output = self.owner(
            "invite",
            name,
            f"{self.hosts[name]}:{self.bases[name]}",
            target,
            "--slot",
            str(ord(name) - ord("a") + 1),
            *(item for endpoint in links for item in ("--link", endpoint)),
            *(["--auto"] if auto else []),
        )
        check(target.stat().st_mode & 0o077 == 0, "invitation is not private")
        token = json.loads(target.read_text())["token"]
        check(len(token) == 64, "invalid invitation length")
        self.secrets.append(token)
        self.public(output)
        return target

    def enroll(self, name, *, auto=True, links=()):
        self.join(name, self.invite(name, auto=auto, links=links))

    def join(self, name, invitation, *, stdin=False):
        folder = self.root / name
        if stdin:
            output = self.run("join", "-", folder, data=invitation.read_text())
        else:
            output = self.run("join", invitation, folder)
        key = folder / "device.key"
        client = folder / "client.json"
        for path in (folder, key, client):
            check(path.stat().st_mode & 0o077 == 0, "device credentials not private")
        self.secrets.append(json.loads(client.read_text())["secret"])
        self.secrets.append(key.read_bytes()[8:40].hex())
        self.public(output)

    def record(self, name):
        return json.loads(self.owner("show", name, "--json"))

    def sync(self, name, **kwargs):
        return self.run("sync", self.root / name, **kwargs)

    def status(self, name):
        return json.loads(self.run("status", self.root / name, "--json"))

    def show(self, name):
        return json.loads(self.run("network", "show", self.root / name, "--json"))


@contextlib.contextmanager
def control(binary, *, transport="udp", lease=120, hosts=None, access="allow"):
    with tempfile.TemporaryDirectory() as tmp:
        lab = Lab(
            Path(tmp).resolve(strict=True), binary, transport, lease, hosts, access
        )
        try:
            lab.start()
            yield lab
        finally:
            lab.stop()
