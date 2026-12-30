"""Drive the terminal menu through pipes, a PTY, and real loopback sockets."""

import contextlib
import io
import json
import os
import select
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from unittest.mock import patch

from direct import free_range
from integration import LOCAL, check

from panel import Session


def action_visibility():
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "panel"))
    try:
        from terminal_ui.operations import available_actions
    finally:
        sys.path.pop(0)

    node = {
        "role": "entry",
        "status": "running",
        "subscribed": False,
        "paths": [{"id": 1}],
        "ip_pool": True,
        "replace_ip": True,
        "quota_edit": True,
    }
    state = {"current": node, "sessions": None, "demo": False}
    actions = available_actions(state, standalone=True)
    check({"3", "6", "i", "a", "b"} <= actions.keys(), "missing live entry actions")
    check({"8", "9", "s", "p", "u"}.isdisjoint(actions), "unavailable actions shown")
    check(actions["0"] == "退出" and actions["7"] == "停止进程", "workspace controls")

    node.update(subscribed=True, ip_pool=False, replace_ip=False)
    actions = available_actions(state)
    check("p" in actions and "u" not in actions, "updates without a source")
    node["pool"] = {"sources": ["local"]}
    check("u" in available_actions(state), "missing subscription update")
    node["status"] = "stopped"
    actions = available_actions(state)
    check({"3", "6", "b", "p", "u"}.isdisjoint(actions), "live edits after stop")
    check(actions["7"] == "启动进程", "missing restart")

    state["sessions"] = {}
    node.update(status="running", tunnel="demo", subscribed=False, ip_pool=True)
    actions = available_actions(state)
    check("s" in actions and "6" not in actions, "saved tunnel controls")
    check(actions["0"] == "返回" and actions["7"] == "关闭会话", "session controls")


def worker_interrupt():
    # Leave stdin open. Only a signal delivered to a non-main thread may
    # unblock the prompt. Exercise piped read-ahead before the final wait.
    script = r"""
import signal
import threading
from terminal import terminal_input

def interrupt():
    signal.pthread_kill(threading.get_ident(), signal.SIGTERM)

with terminal_input.listen():
    if terminal_input.line(2) != "one" or terminal_input.line(1) != "two":
        raise SystemExit("lost queued input")
    try:
        threading.Timer(0.1, interrupt).start()
        terminal_input.line()
    except KeyboardInterrupt:
        pass
    else:
        raise SystemExit("prompt returned without an interrupt")
"""
    with subprocess.Popen(
        [sys.executable, "-B", "-c", script],
        cwd=Path(__file__).resolve().parents[1] / "panel",
        stdin=subprocess.PIPE,
    ) as child:
        try:
            child.stdin.write(b"one\r\ntwo\n")
            child.stdin.flush()
            check(child.wait(timeout=5) == 0, "worker signal did not end prompt")
        finally:
            if child.poll() is None:
                child.kill()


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
        ui.send("", 7, "q", "q")
        ui.wait("已取消。")
        ui.wait("管理运行中的进程")
        ui.send(3, 7, "n")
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


def ranges(binary, root):
    with contextlib.ExitStack() as stack:
        start = free_range(6)
        app = f"{start}-{start + 2}"
        dest = f"{start + 3}-{start + 5}"
        ui = Menu(stack, binary, "--sessions", root)
        ui.send(1, "80-79", app, "8000-8001", dest, "", 3, "n", 3, "range", 0)
        ui.wait("端口范围须从小到大")
        ui.wait("本地和目标的端口数量必须相同")
        ui.wait(f"{LOCAL}:{app} → {LOCAL}:{dest}")
        ui.wait("端口映射 6 条")
        ui.wait("已保存 range")
        ui.finish()

        listener = stack.enter_context(socket.socket())
        listener.bind((LOCAL, start + 3))
        listener.listen()
        listener.settimeout(3)
        server = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
        server.bind((LOCAL, start + 5))
        server.settimeout(3)
        # The panel's ephemeral HTTP listener can otherwise take start + 1.
        with contextlib.ExitStack() as reserve:
            for port in range(start, start + 3):
                reserve.enter_context(socket.socket()).bind((LOCAL, port))
            web = Session(stack, binary, "--sessions", root)
            values = web.command("load", name="range")["values"]
            check(
                values["port"] == app and values["destination"] == dest,
                "saved session lost its ranges",
            )
        web.command("open", name="range", values=values)
        current = web.request()["current"]
        check(
            current["summary"]["maps"] == 6
            and {
                (row["protocol"], row["listen_port"], row["target_port"])
                for row in current["map"]
            }
            == {
                (proto, start + i, start + 3 + i)
                for proto in ("tcp", "udp")
                for i in range(3)
            },
            "incorrect protocol or port expansion",
        )
        # Cross-session conflicts and cycles can involve interior ports.
        for local, target in ((start + 1, start + 4), (start + 4, start + 1)):
            web.command(
                "open",
                expected=409,
                name="conflict",
                values={**values, "port": str(local), "destination": str(target)},
            )
        client = stack.enter_context(
            socket.create_connection((LOCAL, start), timeout=3)
        )
        backend = stack.enter_context(listener.accept()[0])
        backend.settimeout(3)
        client.sendall(b"tcp")
        check(backend.recv(3, socket.MSG_WAITALL) == b"tcp", "first TCP port failed")
        udp = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
        udp.sendto(b"udp", (LOCAL, start + 2))
        check(server.recv(32) == b"udp", "last UDP port failed")
        web.command("stop", "range")


def first_report(binary, cfg):
    """Request services before the node's first snapshot reaches the menu."""
    with patch.object(
        sys, "path", [str(Path(__file__).resolve().parents[1] / "panel"), *sys.path]
    ):
        from terminal_ui.operations import _perform_action

        from control import Console

    with contextlib.ExitStack() as stack:
        console = Console(binary, {"ports": cfg}, None, False)
        stack.callback(console.close)
        node = console.nodes["ports"]
        # Hold back the startup request. No background poller is running.
        with patch.object(node, "request"):
            node.start()
        state = console.state("ports")
        check(not state["current"]["stamp"], "expected an unsampled process")
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            _perform_action(console, state, "2")
            # A sample may have arrived while the user was reading the prompt.
            with patch.object(
                node, "request", side_effect=AssertionError("extra sample")
            ):
                _perform_action(console, state, "4")
        text = output.getvalue()
        check("只负责中继" not in text, "misidentified an unsampled forwarder")
        check("TCP 目标" in text and "UDP 目标" in text, "missing first service report")
        check("发送 " in text and "接收 " in text, "missing first traffic report")


def target_status(binary, root):
    with contextlib.ExitStack() as stack:
        port = free_range(3)
        cfg = root / "status.conf"
        cfg.write_text(
            f"role forward\nmap both {LOCAL}:{port} {LOCAL}:{port + 1}\n"
            f"backend {LOCAL}:{port} {LOCAL}:{port + 2}\n"
            f"udp-pool {LOCAL}:{port} targets.status east west={LOCAL}:{port + 2}\n"
        )
        health = root / "targets.status"
        health.write_text(f"west up {int(time.time()) + 120}\n")
        health.chmod(0o600)
        first_report(binary, cfg)
        ui = Menu(stack, binary, f"ports={cfg}")
        ui.wait("回车刷新")
        ui.send("r", 2, 0)
        ui.wait("TCP 目标（1 为主目标）")
        ui.wait("UDP 目标（1 为主目标）")
        ui.wait("目标 1  暂不可用")
        ui.wait("目标 2  可接收新映射")
        ui.finish()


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


def device_tunnel(binary, root):
    info = json.loads(subprocess.check_output([binary, "version", "--json"]))
    if not info["device_tls"]:
        return
    with contextlib.ExitStack() as stack:
        app, target = ports()
        ui = Menu(stack, binary, "--sessions", root)
        ui.wait("选择 [8]")
        ui.send(8, app, target, "", 1, 3, "4", "91", "", "", "配对测试", "")
        ui.wait("请输入 5 到 86400 之间的整数")
        ui.wait("设备身份 · TLS 1.3")
        ui.wait("已通过探测")
        ui.send(3)
        ui.wait("设备身份  已配对")
        ui.wait("每 91 秒轮换")
        ui.send(0, 0, "y")
        ui.finish()
        folder = root / "tunnels" / "配对测试"
        for side in ("entry", "exit"):
            config = (folder / side / "flayer.local.conf").read_text()
            check(
                "device-key device.key" in config and "rekey-seconds 91" in config,
                "device menu",
            )
            check(
                not (folder / side / "tunnel.key").exists(),
                "device generated static key",
            )


def device_protection(binary, root):
    if not json.loads(subprocess.check_output([binary, "version", "--json"]))[
        "device_tls"
    ]:
        return
    with contextlib.ExitStack() as stack:
        bundle = root / "device-gateways"
        ui = Menu(stack, binary, "--sessions", root)
        ui.send(5, "n", 18080, "", 8080, 4, 79, 4, 1, 3, 24101, bundle, "y", "n", 0)
        ui.wait("设备身份 · TLS 1.3")
        ui.wait("可选项为")
        ui.wait("已创建")
        ui.finish()
        configs = list(bundle.glob("*/flayer.local.conf"))
        check(len(configs) == 6, "device gateway set incomplete")
        for path in configs:
            config = path.read_text()
            check(
                "rekey-seconds 79" in config and "device-key " in config, "gateway keys"
            )
            check(
                "cipher none" not in config and "key-file " not in config,
                "gateway fallback",
            )


def tunnels(binary, root):
    with contextlib.ExitStack() as stack:
        app, target = ports()
        echo = stack.enter_context(socket.socket())
        echo.bind((LOCAL, target))
        echo.listen()
        echo.settimeout(4)
        ui = Menu(stack, binary, "--sessions", root)
        ui.wait("选择 [8]")
        ui.send("", app, target, "", "", "", "", "", "加密会话", "")
        ui.wait("XChaCha20-Poly1305")
        ui.wait("自动智能")
        ui.wait("已创建私有目录")
        ui.wait("已通过探测")
        ui.send(3, "i")
        ui.wait("本机地址 → 对端地址")
        client = stack.enter_context(socket.create_connection((LOCAL, app), timeout=4))
        backend = stack.enter_context(echo.accept()[0])
        backend.settimeout(4)
        backend.sendall(b"keep")
        check(client.recv(4, socket.MSG_WAITALL) == b"keep", "new terminal tunnel")
        ui.send("r", 2)
        ui.wait("发送需求")
        ui.wait("分类变化")
        ui.send(3, 1, "", "b", 7, 80000, 12, "-", "n", 2, "y", "y")
        ui.wait("线路设置已生效")
        client.sendall(b"same")
        check(backend.recv(4, socket.MSG_WAITALL) == b"same", "live tunnel edit")
        replacement, _ = ports()
        ui.send("a", 1, "", f"{LOCAL}:{replacement}", "y", "y")
        ui.wait("地址已更换")
        client.sendall(b"bind")
        check(backend.recv(4, socket.MSG_WAITALL) == b"bind", "live tunnel rebind")
        ui.send(
            "b",
            1,
            1,
            "monthly",
            "1",
            "2TB",
            "20GB",
            "300GB",
            "tx",
            5,
            "+08:00",
            "n",
            "y",
        )
        ui.wait("流量包已应用  monthly")
        ui.send(4)
        ui.wait("线路 1   生效中")
        ui.wait("仅发送")
        ui.wait("UTC+08:00 重置")
        ui.wait("参考带宽 80000 kbit/s")
        ui.send("b", 1, 2, "y")
        ui.wait("已解除流量包")
        ui.send("b", 1, 2, "monthly", "1", "y")
        ui.wait("流量包已应用  monthly")
        backend.sendall(b"bill")
        check(
            client.recv(4, socket.MSG_WAITALL) == b"bill",
            "terminal quota interrupted stream",
        )
        folder = root / "tunnels" / "加密会话"
        check(
            (folder / "entry" / "monthly.quota").exists()
            and not (folder / "exit" / "monthly.quota").exists(),
            "unexpected second meter",
        )
        for role in ("entry", "exit"):
            text = (folder / role / "flayer.local.conf").read_text()
            check("pin 1\n" in text and "weight 1 7" in text, "paired changes")
            check(
                "capacity 1 80000\n" in text and "cost 1 12\n" in text,
                "paired path hints",
            )
        ui.send(0, 0, "y")
        ui.finish()
        other = Menu(stack, binary, "--sessions", root)
        other.send(9, 1, 1)
        other.wait("选路策略  自动智能")
        other.wait("已通过探测")
        other.send(0, "y")
        other.finish()
        web = Session(stack, binary, "--sessions", root)
        check("加密会话" in web.request()["tunnels"], "tunnel not shared across UIs")
        # Independent address pairs and an opt-in cipher.
        ui = Menu(stack, binary, "--sessions", root)
        ui.send(
            8,
            app,
            target,
            "",
            2,
            2,
            "y",
            2,
            4,
            "",
            "",
            "",
            "",
            "127.0.0.1",
            "127.0.0.1",
            23001,
            23002,
            3,
            1,
            "main",
            "y",
            "::1",
            "::1",
            23003,
            23004,
            1,
            2,
            "backup",
            "n",
            0,
            "双地址",
            4,
        )
        ui.wait("已创建私有目录")
        ui.send(0)
        ui.finish()
        path = root / "tunnels" / "双地址" / "entry" / "flayer.local.conf"
        text = path.read_text()
        for tag in (
            "cipher xsalsa20-poly1305",
            "weight 1 3",
            "standby 2",
            "stripe all",
            "[::1]:23003",
        ):
            check(tag in text, "missing tunnel wizard parameter " + tag)
        ui = Menu(stack, binary, "--sessions", root)
        ui.send(
            8,
            app,
            target,
            "",
            2,
            2,
            "y",
            1,
            "g",
            "",
            "",
            "",
            "",
            "192.0.2.1，192.0.2.2",
            "198.51.100.1",
            24001,
            24002,
            "b",
            5,
            100000,
            6,
            1,
            "shared",
            "n",
            0,
            "批量配置",
            4,
            0,
        )
        ui.wait("将添加 2 条线路")
        ui.wait("已创建私有目录")
        ui.finish()
        folder = root / "tunnels" / "批量配置"
        check(
            "game all" in (folder / "entry" / "flayer.local.conf").read_text(),
            "shortcut did not select gaming mode",
        )
        for side, part in (
            ("entry", "192.0.2.2:24004 198.51.100.1:24003"),
            ("exit", "198.51.100.1:24003 192.0.2.2:24004"),
        ):
            text = (folder / side / "flayer.local.conf").read_text()
            check(part in text and "weight 2 5" in text, "wrong batch deployment")
            check(
                "capacity 2 100000\n" in text and "cost 2 6\n" in text,
                "batch path hints missing",
            )
        ui = Menu(stack, binary, "--sessions", root)
        ui.send(
            8,
            app,
            target,
            "",
            1,
            1,
            "y",
            4,
            1,
            "",
            "",
            "",
            "",
            "n",
            "取消明文",
            4,
            "n",
            0,
        )
        ui.finish()
        check(
            not (root / "tunnels" / "取消明文").exists(), "cancelled plaintext written"
        )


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
            1,
            3,
            "b",
            24101,
            30000,
            4,
            "-",
            0,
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
        for side in ("access", "origin"):
            text = (bundle / side / "flayer.local.conf").read_text()
            check(
                "capacity 1 30000\n" in text and "cost 1 4\n" in text,
                "gateway path hints missing",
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
            # A PTY may become readable while the welcome text is still
            # being written. Wait for each prompt and keep draining output
            # so a small terminal buffer cannot stall the child on exit.
            report = bytearray()
            for command in (b"7\n", b"0\n", None):
                offset = len(report)
                end = time.monotonic() + 8
                while time.monotonic() < end:
                    if select.select([master], [], [], 0.1)[0]:
                        report.extend(os.read(master, 4096))
                    elif p.poll() is not None:
                        break
                    if command and b" > " in report[offset:]:
                        break
                if command:
                    check(b" > " in report[offset:], "missing terminal prompt")
                    os.write(master, command)
            check(p.wait(timeout=1) == 0, "implicit terminal failed")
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
    action_visibility()
    worker_interrupt()
    with tempfile.TemporaryDirectory(prefix="flayer-terminal-") as folder:
        base = Path(folder)
        direct(binary, base)
        ranges(binary, base / "ranges")
        target_status(binary, base)
        print("TCP, UDP, cancellation, shared sessions, signals OK")
        demo(binary)
        print("gateway failure and live edits OK")
        wizard(binary, base)
        tunnels(binary, base)
        device_tunnel(binary, base / "devices")
        device_protection(binary, base / "devices")
        interactive(binary, base)
        print("wizard and terminal startup OK")
