"""An isolated, real six-process deployment for the optional demo."""

import contextlib
import os
import socket
import subprocess
import threading
import time

from validation import Problem

LOCAL = "127.0.0.1"


class Demo:
    def __init__(self, root, binary):
        self.listener = socket.socket()
        self.listener.bind((LOCAL, 0))
        self.listener.listen()
        self.listener.settimeout(0.3)
        self.stopping = threading.Event()
        self.lock = threading.Lock()
        self.client = None
        self.connections = 0
        self.received = 0
        self.passed = 0
        self.failed = 0
        self.elapsed = 0
        self.server = threading.Thread(target=self.echo, daemon=True)
        try:
            with contextlib.ExitStack() as reserved:

                def port():
                    s = reserved.enter_context(socket.socket())
                    s.bind((LOCAL, 0))
                    return s.getsockname()[1]

                self.port = port()
                manifest = root / "demo.local.conf"
                manifest.write_text(f"""access-ip {LOCAL}
origin-ip {LOCAL}
protocol tcp
service 1 {LOCAL}:{self.port} {LOCAL}:{self.listener.getsockname()[1]}
rule 1 {LOCAL}/32 duplicate all
probe-ms 150
gateway 1 west {LOCAL}:{port()} {LOCAL}:{port()} {port()}
gateway 2 east {LOCAL}:{port()} {LOCAL}:{port()} {port()} 15
""")
                self.bundle = root / "stack"
                subprocess.run(
                    [binary, "protect", manifest, self.bundle],
                    stdout=subprocess.DEVNULL,
                    check=True,
                    timeout=5,
                )
            self.server.start()
        except (OSError, subprocess.SubprocessError):
            self.listener.close()
            raise

    def echo(self):
        while not self.stopping.is_set():
            try:
                conn, _ = self.listener.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            self.connections += 1
            with conn, contextlib.suppress(OSError):
                conn.settimeout(0.3)
                while not self.stopping.is_set():
                    try:
                        data = conn.recv(16384)
                    except TimeoutError:
                        continue
                    if not data:
                        break
                    conn.sendall(data)

    def test(self, count):
        with self.lock:
            started = time.monotonic()
            try:
                if self.client is None:
                    self.client = socket.create_connection(
                        (LOCAL, self.port), timeout=2
                    )
                    self.client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                for _ in range(count):
                    data = os.urandom(512 + 512 * (self.passed % 7))
                    self.client.sendall(data)
                    reply = b""
                    while len(reply) < len(data):
                        more = self.client.recv(len(data) - len(reply))
                        if not more:
                            raise ConnectionError
                        reply += more
                    if reply != data:
                        raise ConnectionError
                    self.passed += 1
                    self.received += len(reply)
            except OSError as error:
                self.failed += 1
                self.disconnect()
                raise Problem("回环收发失败，请查看两侧的可用线路") from error
            self.elapsed = round(1000 * (time.monotonic() - started), 1)
            return {
                "count": count,
                "elapsed": self.elapsed,
                "connections": self.connections,
            }

    def describe(self):
        return {
            "connections": self.connections,
            "passed": self.passed,
            "failed": self.failed,
            "elapsed": self.elapsed,
            "received": self.received,
            "port": self.port,
        }

    def disconnect(self):
        if self.client:
            self.client.close()
            self.client = None

    def close(self):
        self.stopping.set()
        with self.lock:
            self.disconnect()
            self.listener.close()
        self.server.join(timeout=2)
