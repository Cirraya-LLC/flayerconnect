"""Ordinary TCP clients, live relay handover and DNS admission on loopback."""

import contextlib
import os
import socket
import socketserver
import stat
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

from integration import LOCAL, Lab, check, read_exact


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        self.server.visits += 1
        if self.server.socket_type == socket.SOCK_DGRAM:
            packet, sock = self.request
            sock.sendto(b"bad" if self.server.corrupt else packet, self.client_address)
            return
        self.request.settimeout(4)
        while data := self.request.recv(8192):
            self.request.sendall(data[:3])
            self.request.sendall(data[3:])


def echo(stack, port=0, udp=False):
    cls = socketserver.ThreadingUDPServer if udp else socketserver.ThreadingTCPServer
    server = stack.enter_context(cls((LOCAL, port), Echo))
    server.visits, server.corrupt = 0, False
    thread = threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True)
    thread.start()
    stack.callback(thread.join, 2)
    stack.callback(server.shutdown)
    return server


def exercise(root, stack, lab):
    binary = lab.binary
    config, checks, status = (root / name for name in ("dns.conf", "checks", "status"))
    quota = root / "transit.quota"
    origin = echo(stack, lab.origin)
    standby = echo(stack, udp=True)
    lab.start(f"rule {LOCAL}/32 auto 1,2")
    config.write_text("""zone edge.example
ns ns.example
health status
endpoint near 127.0.0.1 10 20000 0
endpoint wide 192.0.2.2 60 80000 1
name play.edge.example game all
""")
    rules = f"""near tcp-echo {LOCAL} {lab.app} quota=transit.quota
wide udp-echo {LOCAL} {standby.server_address[1]} kbps=40000 load=25
"""
    checks.write_text(rules)

    def run(*args, ok=True):
        result = subprocess.run(
            [binary, *args], capture_output=True, timeout=6, text=True, check=False
        )
        check((result.returncode == 0) == ok, (args, result.stdout, result.stderr))
        return result.stdout

    def publish(*args, ok=True):
        return run("dns", "health", checks, status, *args, ok=ok)

    def lookup(ok=True):
        return run("dns", "lookup", config, "play.edge.example", "A", LOCAL, ok=ok)

    run("quota", "create", quota, "1MB", "--day", "0")
    assert "up=2" in publish()
    assert stat.S_IMODE(status.stat().st_mode) == 0o600
    assert status.read_text().splitlines()[1].endswith(" 40000 25 1")
    assert "endpoints=2 health=2" in run("dns", "check", config)
    selected = lookup()
    assert "id=near" in selected
    host = selected.split()[4]
    assert host == LOCAL
    with socket.create_connection((host, lab.app), timeout=4) as client:

        def exchange(text):
            client.sendall(text)
            check(read_exact(client, len(text)) == text, "changed echo")

        exchange(b"connected with plain TCP")
        before = origin.visits
        lab.a.stop(crash=True)
        lab.entry.wait("path-down id=1")
        exchange(b"survived loss of relay")
        assert origin.visits == before
        # The health publisher uses this quota for new admissions only.
        run("quota", "update", quota, "--used", "1MB")
        assert "up=1" in publish("--group-readable")
        assert stat.S_IMODE(status.stat().st_mode) == 0o640
        assert status.read_text().splitlines()[0].endswith(" 0")
        assert "id=wide" in lookup()
        exchange(b"DNS updates do not move an established TCP session")
        assert origin.visits == before
        standby.corrupt = True
        assert "up=0" in publish()
        lookup(ok=False)
        run("quota", "update", quota, "--used", "0")
        assert "up=1" in publish()
        assert "id=near" in lookup()
        standby.corrupt = False
        exchange(b"restored original entry")
        assert origin.visits == before + 1
    # Validation precedes all network operations and preserves a complete prior file.
    original, visits = status.read_bytes(), standby.visits
    for bad in (
        rules + rules,
        "all tcp 127.0.0.1 80",
        "a tcp example.org 80",
        "a tcp 0.0.0.0 80",
        "a udp 127.0.0.1 80",
        "a tcp 127.0.0.1 0",
        "a tcp 127.0.0.1 80 load=101",
        "a tcp ::1 80 quota=status",
        "a tcp ::1 80 budget=1 budget=0",
        "a tcp ::1 80 kbps=1000000001",
        "",
    ):
        checks.write_text(bad)
        publish(ok=False)
        assert status.read_bytes() == original
    assert standby.visits == visits
    checks.write_text(rules.replace("transit.quota", "unknown.quota"))
    assert "up=1" in publish()
    assert "id=wide" in lookup()
    before = standby.visits
    checks.write_text(rules.replace("load=25", "budget=0").replace("tcp-echo", "tcp"))
    assert "up=1" in publish()
    assert standby.visits == before
    run("dns", "health", checks, checks, ok=False)
    publish("--interval", "2", "--valid-for", "2", ok=False)
    publish("--timeout", "nan", ok=False)
    status.unlink()
    status.symlink_to(checks)
    publish(ok=False)
    status.unlink()
    checks.write_text(rules)
    process = subprocess.Popen(
        [
            binary,
            "dns",
            "health",
            checks,
            status,
            "--interval",
            "1",
            "--valid-for",
            "5",
        ],
        stdout=subprocess.DEVNULL,
    )
    try:
        deadline = time.monotonic() + 5
        while not status.exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        first = os.stat(status).st_ino
        assert "id=near" in lookup()
        checks.write_text(rules.replace("quota=transit.quota", "budget=0"))
        while os.stat(status).st_ino == first and time.monotonic() < deadline:
            time.sleep(0.05)
        assert "id=wide" in lookup()
    finally:
        process.terminate()
        process.wait(timeout=3)
    lab.finish()


def main(binary):
    with tempfile.TemporaryDirectory() as temp, contextlib.ExitStack() as stack:
        root = Path(temp)
        lab = Lab(root, "tcp", binary)
        failed = True
        try:
            exercise(root, stack, lab)
            failed = False
        finally:
            lab.cleanup(failed)


if __name__ == "__main__":
    main(sys.argv[1])
