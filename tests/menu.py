"""Drive the terminal menu through pipes, a PTY, and real loopback sockets."""

import contextlib
import os
import select
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from integration import LOCAL, check

from panel import Session


class Menu:
    def __init__(self, stack, binary, *args):
        self.child = subprocess.Popen(
            [binary, "menu", *args],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            cwd=binary.parent,
        )
        stack.callback(self.cleanup)
        self.buffer = b""

    def cleanup(self):
        if self.child.poll() is None:
            self.child.terminate()
            try:
                self.child.wait(timeout=6)
            except subprocess.TimeoutExpired:
                self.child.kill()
                self.child.wait()

    def send(self, *answers):
        self.child.stdin.write(("\n".join(str(x) for x in answers) + "\n").encode())
        self.child.stdin.flush()

    def wait(self, text, timeout=12):
        end = time.monotonic() + timeout
        needle = text.encode()
        while needle not in self.buffer and time.monotonic() < end:
            if not select.select([self.child.stdout], [], [], 0.1)[0]:
                continue
            chunk = os.read(self.child.stdout.fileno(), 16384)
            if not chunk:
                break
            self.buffer += chunk
        before, sep, self.buffer = self.buffer.partition(needle)
        check(sep, f"missing {text}: {before[-450:].decode(errors='replace')}")
        check(
            b"http://" not in before and b"Traceback" not in before,
            "unexpected server or exception",
        )
        return before.decode()

    def finish(self):
        self.wait("本次启动的进程已清理")
        check(self.child.wait(timeout=6) == 0, "menu failed to exit")


def ports():
    # Reserve UDP and TCP on the same two loopback ports.
    with contextlib.ExitStack() as stack:
        result = []
        for _ in range(32):
            tcp = stack.enter_context(socket.socket())
            udp = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
            tcp.bind((LOCAL, 0))
            try:
                udp.bind(tcp.getsockname())
            except OSError:
                continue
            result.append(tcp.getsockname()[1])
            if len(result) == 2:
                return result
        raise AssertionError("loopback ports unavailable")


def direct(binary, root):
    with contextlib.ExitStack() as stack:
        app, target = ports()
        listener = stack.enter_context(socket.socket())
        listener.bind((LOCAL, target))
        listener.listen()
        listener.settimeout(3)
        server = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
        server.bind((LOCAL, target))
        server.settimeout(3)
        ui = Menu(stack, binary, "--sessions", root)
        ui.wait("新建端口转发")
        ui.send(1, 65536, "q", 1, app, target, "bad-ip", "", "3", "n", 2, "临时服务")
        ui.wait("请输入 1 到 65535")
        ui.wait("已取消")
        ui.wait("具体的数字 IP")
        ui.wait("已打开 临时服务")
        data = os.urandom(32)
        client = stack.enter_context(socket.create_connection((LOCAL, app), timeout=3))
        backend = stack.enter_context(listener.accept()[0])
        backend.settimeout(3)
        client.sendall(data)
        check(backend.recv(32, socket.MSG_WAITALL) == data, "terminal TCP path")
        udp = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
        udp.settimeout(3)
        udp.sendto(data, (LOCAL, app))
        payload, peer = server.recvfrom(64)
        check(payload == data, "terminal UDP path")
        server.sendto(data, peer)
        check(udp.recv(64) == data, "terminal UDP response")
        ui.send(3, "r", 2, 4, 5, "w")
        ui.wait("进程已就绪")
        ui.wait("每 2 秒更新")
        ui.send("", 7, "n")
        ui.wait("操作 [r]")
        backend.sendall(data)
        check(
            client.recv(32, socket.MSG_WAITALL) == data,
            "cancel closed the original session",
        )
        ui.send(7, "y", 0)
        ui.finish()

        web = Session(stack, binary, "--sessions", root)
        check(web.request()["sessions"]["names"] == ["临时服务"], "session not shared")
        values = web.command("load", name="临时服务")["values"]
        check(
            values["protocol"] == "both" and int(values["port"]) == app,
            "incorrect mapping",
        )
        web.command(
            "save",
            revision=web.request()["sessions"]["revision"],
            name="网页保存",
            values={**values, "protocol": "udp"},
        )
        other = Menu(stack, binary, "--sessions", root)
        other.send(2, 2, 1)
        other.wait("已打开 网页保存")
        udp.sendto(data, (LOCAL, app))
        check(server.recv(64) == data, "reopened mapping")
        other.child.send_signal(signal.SIGTERM)
        other.finish()
        verify = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
        verify.bind((LOCAL, app))
        remove = Menu(stack, binary, "--sessions", root)
        remove.send(2, 2, 3, "y", 0)
        remove.wait("已删除 网页保存")
        remove.finish()
        web.command("refresh", node="")
        check(
            web.request()["sessions"]["names"] == ["临时服务"],
            "stale saved sessions after refresh",
        )


def demo(binary):
    with contextlib.ExitStack() as stack:
        ui = Menu(stack, binary, "--demo")
        ui.wait("可用线路 2/2")
        ui.send(8, "y", 9, 8)
        ui.wait("可用线路 1/2")
        ui.wait("8 次往返校验通过")
        ui.wait("后端连接 1 条")
        ui.wait("可用线路 2/2")
        ui.send(3, 1, 42, 3, "-", "n", "y", 3, 1, "q", 6, 1, 2, "h", 9, 0)
        ui.wait("线路设置已生效")
        ui.wait("惩罚 42 ms  权重 3")
        ui.wait("配置已重载")
        ui.wait("业务端 (origin)")
        ui.wait("处理器配置")
        ui.wait("8 次往返校验通过")
        ui.wait("后端连接 1 条")
        ui.finish()


def wizard(binary, root):
    with contextlib.ExitStack() as stack:
        ui = Menu(stack, binary, "--sessions", root)
        bundle = root / "home-setup"
        ui.send(
            "5",
            "n",
            18080,
            "",
            8080,
            1,
            3,
            24101,
            bundle,
            "y",
            "n",
            "6",
            "3",
            bundle / "access" / "flayer.local.conf",
            "0",
        )
        ui.wait("已创建")
        ui.wait("配置检查通过")
        ui.finish()
        check(
            len(list(bundle.glob("*/flayer.local.conf"))) == 6, "gateway set incomplete"
        )
        check(
            "duplicate all" in (bundle / "access" / "flayer.local.conf").read_text(),
            "bad mode",
        )
        ui = Menu(stack, binary, "--sessions", root)
        ui.send(4)
        ui.wait("可用线路 2/2")
        ui.send("q", 7, 0)
        ui.wait("处理器配置")
        ui.finish()


def interactive(binary, root):
    try:
        master, slave = os.openpty()
    except OSError:
        print("no PTY device, skipping only the implicit menu entry")
        return
    with contextlib.ExitStack() as stack:
        stack.callback(os.close, master)
        stack.callback(os.close, slave)
        p = subprocess.Popen(
            [binary],
            stdin=slave,
            stdout=slave,
            stderr=slave,
            cwd=root,
            env={**os.environ, "XDG_CONFIG_HOME": str(root)},
        )
        try:
            check(
                select.select([master], [], [], 8)[0], "default terminal did not start"
            )
            os.write(master, b"7\n0\n")
            check(p.wait(timeout=6) == 0, "implicit terminal failed")
            report = b""
            while select.select([master], [], [], 0.05)[0]:
                report += os.read(master, 4096)
            check(
                "处理器配置".encode() in report and b"http://" not in report,
                "default was not the local menu",
            )
        finally:
            if p.poll() is None:
                p.kill()
                p.wait()


if __name__ == "__main__":
    binary = Path(sys.argv[1]).resolve()
    with tempfile.TemporaryDirectory(prefix="flayer-terminal-") as folder:
        base = Path(folder)
        direct(binary, base)
        print("TCP, UDP, cancellation, shared sessions, signals OK")
        demo(binary)
        print("gateway failure and live edits OK")
        wizard(binary, base)
        interactive(binary, base)
        print("wizard and terminal startup OK")
