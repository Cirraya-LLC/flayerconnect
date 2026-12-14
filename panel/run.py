#!/usr/bin/env python3
"""Local-only web console for explicitly named FlayerConnect processes."""

import argparse
import contextlib
import hmac
import json
import os
import re
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from demo import Demo
from monitor import NAME, Node, Problem
from sessions import Sessions

HERE = Path(__file__).resolve().parent
FILES = {
    "/": (HERE / "index.html", "text/html; charset=utf-8"),
    "/app.js": (HERE / "app.js", "text/javascript; charset=utf-8"),
    "/style.css": (HERE / "style.css", "text/css; charset=utf-8"),
    "/icon.svg": (HERE.parent / "assets" / "icon.svg", "image/svg+xml"),
}
CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
    "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
)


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
            if k in ("profile", "rank", "l2_kib", "cache_line", "buffers_per_class"):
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


class Handler(BaseHTTPRequestHandler):
    server_version = "FlayerConnect"
    sys_version = ""

    def log_message(self, *_args):
        # Do not persist request paths, bearer credentials or config contents.
        pass

    def send_body(self, code, content, mime):
        self.send_response(code)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", CSP)
        self.end_headers()
        self.wfile.write(content)

    def respond(self, code, body):
        self.send_body(
            code,
            json.dumps(body, ensure_ascii=False, allow_nan=False).encode("utf-8"),
            "application/json; charset=utf-8",
        )

    def reject(self, code, message="请求未获授权"):
        self.respond(code, {"error": message})

    def route(self, post):
        server = self.server
        if self.headers.get_all("Host") != [server.authority]:
            return self.reject(403)
        origin = self.headers.get_all("Origin")
        if origin and origin != ["http://" + server.authority]:
            return self.reject(403)
        if self.headers.get("Sec-Fetch-Site") not in (None, "same-origin", "none"):
            return self.reject(403)
        if not post and self.path in FILES:
            path, mime = FILES[self.path]
            return self.send_body(200, path.read_bytes(), mime)
        token = self.headers.get("Authorization", "").encode("latin1")
        if not hmac.compare_digest(token, server.bearer):
            return self.reject(401)
        url = urlsplit(self.path)
        if url.scheme or url.netloc or url.fragment:
            return self.reject(400)
        if not post and url.path == "/api/state":
            params = parse_qs(url.query, max_num_fields=1)
            return self.respond(200, server.console.state(params.get("node", [""])[0]))
        if post and self.path == "/api/action":
            lengths = self.headers.get_all("Content-Length") or []
            if (
                self.headers.get("Transfer-Encoding")
                or len(lengths) != 1
                or not re.fullmatch("[0-9]{1,5}", lengths[0])
                or int(lengths[0]) > 4096
            ):
                return self.reject(413, "请求过大")
            if self.headers.get_content_type() != "application/json":
                return self.reject(415, "需要 JSON 请求")
            body = json.loads(self.rfile.read(int(lengths[0])).decode("utf-8"))
            return self.respond(200, server.console.action(body))
        return self.reject(404, "未知路径")

    def dispatch(self, post=False):
        try:
            self.route(post)
        except Problem as error:
            self.reject(409, str(error))
        except (ValueError, RecursionError):
            self.reject(400, "无效请求")
        except (OSError, subprocess.SubprocessError):
            self.reject(500, "无法操作本机文件或进程")

    def do_GET(self):
        self.dispatch()

    def do_POST(self):
        self.dispatch(True)


class Server(ThreadingHTTPServer):
    address_family = socket.AF_INET
    daemon_threads = True

    def __init__(self, port, console):
        super().__init__(("127.0.0.1", port), Handler)
        self.timeout = 0.25
        self.authority = f"127.0.0.1:{self.server_port}"
        self.console = console
        self.bearer = ("Bearer " + secrets.token_urlsafe(32)).encode("ascii")

    def get_request(self):
        sock, peer = super().get_request()
        sock.settimeout(6)
        return sock, peer

    def handle_error(self, request, client_address):
        # Clients can leave while a response is being serialized.
        if not isinstance(
            sys.exc_info()[1], (BrokenPipeError, ConnectionResetError, TimeoutError)
        ):
            print("本机请求未完成", file=sys.stderr)


def deployment(root):
    members = [
        entry
        for entry in root.iterdir()
        if re.fullmatch(r"(access|origin|in-[0-9]+|out-[0-9]+)", entry.name)
    ]
    return {
        entry.name: entry / "flayer.local.conf"
        for entry in sorted(
            members, key=lambda p: (p.name != "access", p.name != "origin", p.name)
        )
    }


def options():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("configs", nargs="*", metavar="NAME=CONFIG")
    parser.add_argument(
        "--sessions", type=Path, help="Saved local port session directory"
    )
    parser.add_argument(
        "--open", action="store_true", help="Open the local URL in your browser"
    )
    parser.add_argument(
        "--demo", action="store_true", help="Use private loopback demo processes"
    )
    parser.add_argument(
        "--bundle", type=Path, help="Directory created with flayer protect"
    )
    parser.add_argument("--binary", type=Path, help="Path to flayer")
    parser.add_argument(
        "--edit", action="store_true", help="Enable manual path settings on disk"
    )
    parser.add_argument(
        "--port", type=int, default=0, help="Loopback port, default automatic"
    )
    args = parser.parse_args()
    if sum((args.demo, bool(args.bundle), bool(args.configs), bool(args.sessions))) > 1:
        parser.error(
            "Select one of --sessions, --demo, --bundle or NAME=CONFIG arguments"
        )
    if not 0 <= args.port <= 65535:
        parser.error("Invalid port")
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
            parser.error("Build flayer first or specify --binary")
    args.binary = args.binary.resolve()
    if not args.binary.is_file() or not os.access(args.binary, os.X_OK):
        parser.error("Build flayer first or specify --binary")
    return args


def main():
    args = options()
    stopped = threading.Event()
    for signum in (signal.SIGINT, signal.SIGTERM):
        signal.signal(signum, lambda *_: stopped.set())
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
        server = stack.enter_context(Server(args.port, console))
        console.start()
        url = f"http://{server.authority}/#{server.bearer[7:].decode('ascii')}"
        print(url, flush=True)
        if args.open:
            import webbrowser

            webbrowser.open(url)
        while not stopped.is_set():
            server.handle_request()


if __name__ == "__main__":
    try:
        main()
    except (OSError, Problem, subprocess.SubprocessError) as exc:
        sys.exit(
            str(exc)
            if isinstance(exc, Problem)
            else "无法启动面板，请检查端口、配置和可执行文件"
        )
