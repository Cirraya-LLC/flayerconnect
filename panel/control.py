"""Shared process ownership and control for the terminal and browser."""

import argparse
import contextlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

from demo import Demo
from monitor import NAME, Node, Problem
from sessions import Sessions

HERE = Path(__file__).resolve().parent


class Console:
    def __init__(self, binary, files, demo, edit, sessions=None, bundle=False):
        self.binary = binary
        self.sessions = sessions
        self.bundle = bundle
        self.nodes = {
            name: Node(binary, name, path, edit) for name, path in files.items()
        }
        self.demo = demo
        self.mutex = threading.Lock()
        self.closing = threading.Event()
        self.poller = threading.Thread(target=self.sample, daemon=True)
        self.hardware = {}
        report = subprocess.run(
            [binary, "hardware"], capture_output=True, text=True, check=True, timeout=5
        )
        for part in report.stdout.split():
            k, _, v = part.partition("=")
            if k in (
                "profile",
                "rank",
                "l2_kib",
                "cache_line",
                "buffers_per_class",
                "udp_relay_batch",
            ):
                self.hardware[k] = v

    def start(self):
        for node in self.nodes.values():
            try:
                node.start()
            except (Problem, OSError, subprocess.SubprocessError) as exc:
                if self.demo:
                    raise Problem("无法启动本机演示") from exc
                print(
                    f"{node.name} 启动失败。请用 flayer check 核对配置。",
                    file=sys.stderr,
                )
        if self.demo:
            with contextlib.suppress(Problem):
                self.demo.test(1)
            self.nodes["access"].refresh()
        self.poller.start()

    def sample(self):
        while not self.closing.is_set():
            if self.demo and self.nodes["access"].describe()["live"]:
                with contextlib.suppress(Problem):
                    self.demo.test(1)
            for node in list(self.nodes.values()):
                if self.closing.is_set():
                    return
                node.request()
            self.closing.wait(2)

    def close(self):
        self.closing.set()
        if self.poller.is_alive():
            self.poller.join(timeout=3)
        with self.mutex:
            for node in reversed(list(self.nodes.values())):
                node.stop()

    def state(self, selected):
        with self.mutex:
            current = self.nodes.get(selected) or next(iter(self.nodes.values()), None)
            return {
                "nodes": [node.describe() for node in self.nodes.values()],
                "current": current.describe(True) if current else None,
                "hardware": self.hardware,
                "demo": self.demo.describe() if self.demo else None,
                "sessions": self.sessions.catalog() if self.sessions else None,
                "bundle": self.bundle,
            }

    def open_session(self, body):
        if len(self.nodes) >= 66:
            raise Problem("已达到同时打开的会话上限")
        with self.sessions.prepare(body) as (name, path):
            node = Node(self.binary, name, path)
            try:
                node.start()
                node.refresh()
            except BaseException:
                node.stop()
                raise
            self.nodes[name] = node
        return {"name": name}

    def action(self, body):
        if not isinstance(body, dict):
            raise Problem("无效操作")
        with self.mutex:
            if self.closing.is_set():
                raise Problem("面板即将退出")
            action = body.get("action")
            if self.sessions:
                if action == "refresh":
                    self.sessions.refresh()
                    if not body.get("node"):
                        return {"ok": True}
                if action == "open":
                    return self.open_session(body)
                if action in ("save", "delete"):
                    return self.sessions.update(action, body)
                if action == "load":
                    return self.sessions.get(body.get("name"))
            name = body.get("node")
            if not isinstance(name, str) or name not in self.nodes:
                raise Problem("找不到节点")
            node = self.nodes[name]
            if action == "start":
                node.start()
            elif action == "stop":
                node.stop()
                if self.sessions:
                    self.sessions.running.pop(name)
                    del self.nodes[name]
                    node.path.unlink(missing_ok=True)
            elif action == "reload" and not self.sessions:
                node.reload()
            elif action == "refresh":
                node.refresh()
            elif action == "path":
                node.change(body.get("revision"), body.get("settings"))
            elif action == "test" and self.demo:
                if not self.nodes["access"].describe()["live"]:
                    raise Problem("演示线路暂不可用")
                result = self.demo.test(8)
                self.nodes["access"].refresh()
                return result
            else:
                raise Problem("无效操作")
            return {"ok": True}


def deployment(root):
    members = [
        entry
        for entry in root.iterdir()
        if re.fullmatch(r"(entry|exit|access|origin|in-[0-9]+|out-[0-9]+)", entry.name)
    ]
    return {
        entry.name: entry / "flayer.local.conf"
        for entry in sorted(
            members, key=lambda p: (p.name != "access", p.name != "origin", p.name)
        )
    }


def options(web=False):
    parser = argparse.ArgumentParser(
        prog="flayer gui" if web else "flayer menu",
        description="FlayerConnect 本机图形控制台"
        if web
        else "FlayerConnect 交互式终端",
    )
    parser.add_argument(
        "configs",
        nargs="*",
        metavar="NAME=CONFIG",
        help="本机进程名和配置路径，可设置多份",
    )
    parser.add_argument("--sessions", type=Path, help="保存端口会话的私有目录")
    parser.add_argument("--demo", action="store_true", help="启动本机双线路故障演示")
    parser.add_argument("--bundle", type=Path, help="用 pair 或 protect 生成的本机部署目录")
    parser.add_argument("--binary", type=Path, help="指定 flayer 可执行文件")
    parser.add_argument("--edit", action="store_true", help="允许修改本机手工线路配置")
    if web:
        parser.add_argument(
            "--open", action=argparse.BooleanOptionalAction, help="在浏览器中打开"
        )
        parser.add_argument(
            "--port", type=int, default=0, help="本机控制台端口，默认自动分配"
        )
    args = parser.parse_args()
    if sum((args.demo, bool(args.bundle), bool(args.configs), bool(args.sessions))) > 1:
        parser.error("--sessions、--demo、--bundle 和命名配置只能选择一种")
    if web and not 0 <= args.port <= 65535:
        parser.error("端口超出范围")
    if args.binary is None:
        local = HERE.parent / "build" / "flayer"
        installed = HERE.parent.parent.parent / "bin" / "flayer"
        if local.is_file():
            args.binary = local
        elif installed.is_file() and HERE.parent.name == "flayer":
            args.binary = installed
        elif command := shutil.which("flayer"):
            args.binary = Path(command)
        else:
            parser.error("请先构建 flayer 或用 --binary 指定程序位置")
    args.binary = args.binary.resolve()
    if not args.binary.is_file() or not os.access(args.binary, os.X_OK):
        parser.error("请先构建 flayer 或用 --binary 指定程序位置")
    return args


@contextlib.contextmanager
def workspace(args):
    with contextlib.ExitStack() as stack:
        demo = None
        sessions = None
        if args.demo:
            temp = Path(
                stack.enter_context(tempfile.TemporaryDirectory(prefix="flayer-panel-"))
            )
            demo = Demo(temp, args.binary)
            stack.callback(demo.close)
            files = deployment(demo.bundle)
        elif args.bundle:
            files = deployment(args.bundle)
        elif args.configs:
            files = {}
            for item in args.configs:
                name, sep, path = item.partition("=")
                if not NAME.fullmatch(name) or not sep or name in files:
                    raise Problem("请使用唯一的 NAME=CONFIG 参数")
                files[name] = Path(path)
        else:
            files = {}
            home = Path(os.environ.get("XDG_CONFIG_HOME") or (Path.home() / ".config"))
            root = args.sessions or (home / "flayerconnect")
            temp = Path(
                stack.enter_context(tempfile.TemporaryDirectory(prefix="flayer-ports-"))
            )
            sessions = Sessions(root, temp, args.binary)
        if (
            (not sessions and not files)
            or len(files) > 66
            or len({p.resolve() for p in files.values()}) != len(files)
        ):
            raise Problem("请指定 1 到 66 份不同的配置")
        if any(not p.is_file() or p.is_symlink() for p in files.values()):
            raise Problem("请指定常规配置文件")
        console = Console(
            args.binary,
            files,
            demo,
            args.edit or args.demo,
            sessions,
            bool(demo or args.bundle),
        )
        stack.callback(console.close)
        console.start()
        yield console
