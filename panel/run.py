#!/usr/bin/env python3
"""Local-only web console for FlayerConnect processes."""

import hmac
import json
import re
import secrets
import signal
import socket
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from socketserver import TCPServer
from urllib.parse import parse_qs, urlsplit

from translations import english
from validation import Problem

from control import HERE, options, workspace

FILES = {
    "/": (HERE / "index.html", "text/html; charset=utf-8"),
    "/budget.js": (HERE / "budget.js", "text/javascript; charset=utf-8"),
    "/i18n.js": (HERE / "i18n.js", "text/javascript; charset=utf-8"),
    "/app.js": (HERE / "app.js", "text/javascript; charset=utf-8"),
    "/subscriptions.js": (HERE / "subscriptions.js", "text/javascript; charset=utf-8"),
    "/tunnels.js": (HERE / "tunnels.js", "text/javascript; charset=utf-8"),
    "/style.css": (HERE / "style.css", "text/css; charset=utf-8"),
    "/icon.svg": (HERE.parent / "assets" / "icon.svg", "image/svg+xml"),
}
CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
    "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
)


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
        self.respond(code, {"error": self.translate(message)})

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
            params = parse_qs(url.query, max_num_fields=2)
            return self.respond(
                200,
                server.console.state(
                    params.get("node", [""])[0],
                    network=params.get("network") == ["1"],
                    tr=self.translate,
                ),
            )
        if post and self.path == "/api/action":
            lengths = self.headers.get_all("Content-Length") or []
            if (
                self.headers.get("Transfer-Encoding")
                or len(lengths) != 1
                or not re.fullmatch("[0-9]{1,5}", lengths[0])
                or int(lengths[0]) > 65536
            ):
                return self.reject(413, "请求过大")
            if self.headers.get_content_type() != "application/json":
                return self.reject(415, "需要 JSON 请求")
            body = json.loads(self.rfile.read(int(lengths[0])).decode("utf-8"))
            if int(lengths[0]) > 4096 and (
                not isinstance(body, dict) or body.get("action") != "tunnel-create"
            ):
                return self.reject(413, "请求过大")
            return self.respond(200, server.console.action(body))
        return self.reject(404, "未知路径")

    def dispatch(self, post=False):
        # Keep the language on this request, independent of other tabs and the terminal.
        language = self.headers.get("Accept-Language", "").split(",")[0].split(";")[0]
        self.language = (
            "en" if language.strip().lower().split("-")[0] == "en" else "zh-CN"
        )
        self.translate = english if self.language == "en" else str
        try:
            self.route(post)
        except Problem as error:
            messages = {"zh-CN": str(error), "en": error.localized(english)}
            self.respond(409, {"error": messages[self.language], "messages": messages})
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

    def server_bind(self):
        # The console only advertises numeric loopback. HTTPServer's reverse
        # lookup can stall startup when the machine has no working resolver.
        TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address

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


def main():
    args = options(web=True)
    stopped = threading.Event()
    for signum in (signal.SIGINT, signal.SIGTERM):
        signal.signal(signum, lambda *_: stopped.set())
    with workspace(args) as console, Server(args.port, console) as server:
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
