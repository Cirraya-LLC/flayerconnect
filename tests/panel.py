"""Loopback-only process, HTTP authorization and atomic-edit integration checks."""

import contextlib
import http.client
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
from urllib.parse import urlsplit

from direct import free_ports
from integration import LOCAL, check, ports

PANEL = Path(__file__).resolve().parents[1] / "panel" / "run.py"


class Session:
    def __init__(self, stack, binary, *args):
        self.process = subprocess.Popen(
            [sys.executable, PANEL, "--binary", binary, *args],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            text=True,
        )
        stack.callback(self.close)
        check(
            select.select([self.process.stdout], [], [], 15)[0], "no panel startup URL"
        )
        url = urlsplit(self.process.stdout.readline().strip())
        check(
            url.hostname == LOCAL and url.scheme == "http" and len(url.fragment) > 32,
            "bad panel URL",
        )
        self.port = url.port
        self.token = url.fragment

    def close(self):
        self.process.terminate()
        try:
            check(self.process.wait(timeout=10) == 0, "failed panel shutdown")
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()
            raise

    def request(self, path="/api/state", expected=200, body=None, **headers):
        cfg = {
            "Authorization": "Bearer " + self.token,
            "Content-Type": "application/json",
            **headers,
        }
        with contextlib.closing(
            http.client.HTTPConnection(LOCAL, self.port, timeout=8)
        ) as conn:
            conn.request(
                "POST" if body is not None else "GET",
                path,
                body=json.dumps(body) if body is not None else None,
                headers=cfg,
            )
            response = conn.getresponse()
            check(
                response.status == expected,
                f"HTTP {response.status}, expected {expected}",
            )
            check(
                response.getheader("Cache-Control") == "no-store",
                "cacheable control response",
            )
            check(
                "frame-ancestors 'none'"
                in response.getheader("Content-Security-Policy", ""),
                "framing allowed",
            )
            check(
                response.getheader("Access-Control-Allow-Origin") is None,
                "unexpected CORS",
            )
            data = response.read().decode()
            check(self.token not in data, "token was returned")
            if response.getheader("Content-Type").startswith("application/json"):
                private = ("tunnel.key", "flayer.local.conf")
                if not body or body.get("action") not in (
                    "tunnel-create",
                    "tunnel-info",
                ):
                    private += ("/tmp/",)
                if not body or body.get("action") not in (
                    "load",
                    "ips",
                    "ip-pairs",
                    "path-addresses",
                    "tunnel-services",
                ):
                    private += (LOCAL,)
                check(
                    all(v not in data for v in private),
                    "host or private file in response",
                )
                return json.loads(data)
            return data

    def command(self, action, node="access", expected=200, **extra):
        return self.request(
            "/api/action", expected, {"node": node, "action": action, **extra}
        )

    def wait_paths(self, n):
        end = time.monotonic() + 10
        while time.monotonic() < end:
            self.command("refresh")
            info = self.request()["current"]
            if info["live"] == n:
                return info
            time.sleep(0.1)
        raise AssertionError("path count did not converge")


def demo(binary):
    with contextlib.ExitStack() as stack:
        ui = Session(stack, binary, "--demo")
        shell = ui.request("/", Authorization="")
        app = ui.request("/app.js")
        labels = ui.request("/i18n.js")
        check("FlayerConnect" in shell, "no public shell")
        check("api/" in app, "missing JS")
        check("setupLanguage" in labels, "missing language support")
        policy = shell.split('id="t-policy"', 1)[1].split("</select>", 1)[0]
        check(
            policy.split("<option", 1)[1].startswith(' value="auto"'),
            "unexpected GUI default",
        )
        for mode, title in (
            ("auto", "自动智能"),
            ("game", "游戏优先"),
            ("bandwidth", "极速带宽"),
            ("stable", "极致稳定"),
            ("cost", "最低成本"),
        ):
            check(
                f'value="{mode}">{title}<' in policy
                and title in app
                and title in labels,
                f"missing GUI labels for {mode}",
            )
        for key in ("capacity", "cost"):
            check(
                f'id="ip-{key}"' in shell and f'name="{key}"' in shell,
                "path hint input missing",
            )
        editor = ui.request("/tunnels.js")
        for key in ("numbered", "add-service", "edit-service", "remove-service"):
            check(f'id="t-{key}"' in shell, "missing numbered service control")
        for key in ("upload", "download", "source_rate", "backups"):
            check(
                shell.count(f'id="service-{key}"') == 1 and f'"{key}"' in editor,
                "service rate or backup field missing",
            )
        for action in (
            "tunnel-add",
            "tunnel-edit",
            "tunnel-remove",
            "tunnel-services",
            "tunnel-check-row",
        ):
            check(f'"{action}"' in editor, "missing tunnel editor action")
        for title in (
            "添加服务…",
            "限速与 TCP 备用目标",
            "每个来源 IP 上传",
            "查看服务…",
        ):
            check(title in shell and title in labels, "missing service translation")
        ui.request("/translations.py", 404)
        english = {"Accept-Language": "en-US,en;q=0.9"}
        error = ui.request(
            "/api/action", 409, {"node": "access", "action": "unknown"}, **english
        )
        check(error["error"] == "Invalid action.", "untranslated server error")
        check(
            ui.command("unknown", expected=409)["error"] == "无效操作",
            "language leaked",
        )
        check("@media" in ui.request("/style.css"), "missing CSS")
        check("<svg" in ui.request("/icon.svg"), "missing icon")
        for bad in ("", "Bearer other"):
            ui.request(expected=401, Authorization=bad)
        ui.request(expected=403, Host="localhost")
        ui.request(expected=403, Origin="https://invalid.example")
        ui.request(expected=403, **{"Sec-Fetch-Site": "cross-site"})
        ui.request("/../AGENTS.md", 404)
        ui.request("/run.py", 404)
        ui.request("/api/action", 415, {}, **{"Content-Type": "text/plain"})
        ui.request("/api/action", 413, {"padded": "x" * 4096})
        ui.command("start", "../", 409)
        ui.command("restart-all", expected=409)
        current = ui.wait_paths(2)
        check(current["role"] == "entry" and current["edit"], "wrong demo mode")
        check(len(ui.request()["nodes"]) == 6, "missing gateway")
        localized = ui.request(**english)["current"]
        check(
            localized["name"] == current["name"]
            and localized["revision"] == current["revision"],
            "localization changed the node or configuration",
        )
        check(
            any(r["item"] == "Connectivity" for r in localized["diagnostics"])
            and any(r["cause"] == "Path" for r in localized["drills"]),
            "untranslated diagnostics or failure drill",
        )
        check(
            ui.command("test")["connections"] == 1,
            "no sustained application connection",
        )
        ui.command("stop", "in-1")
        ui.wait_paths(1)
        check(ui.command("test")["connections"] == 1, "demo reconnected during outage")
        ui.command("start", "in-1")
        ui.wait_paths(2)
        ui.command("reload")
        check(ui.command("test")["connections"] == 1, "demo reconnected on reload")
        info = ui.request()["current"]
        check(
            info["summary"]["opened"] == 1
            and info["session"][0]["mode"] == "duplicate",
            "missing session data",
        )
        demo_port = ui.request()["demo"]["port"]
    with socket.socket() as sock:
        sock.settimeout(1)
        check(sock.connect_ex((LOCAL, demo_port)) != 0, "orphaned listener")


def edit(binary):
    with (
        tempfile.TemporaryDirectory(prefix="flayer-panel-edit-") as root,
        contextlib.ExitStack() as stack,
    ):
        path = Path(root) / "entry.conf"
        key = Path(root) / "data.key"
        subprocess.run([binary, "keygen", key], check=True)
        original = key.read_bytes()
        app, left, right, peer1, peer2 = ports(socket.SOCK_DGRAM, 5)
        baseline = f"""role entry
protocol udp
service {LOCAL}:{app}
key-file data.key
probe-ms 500
path 1 west {LOCAL}:{left} {LOCAL}:{peer1} 25 999999 # preserve
path 2 east {LOCAL}:{right} {LOCAL}:{peer2} # keep
standby 1,2
weight 1 10
capacity 1 50000 # keep capacity
cost 1 24
cost 2 12
rule {LOCAL}/32 stripe all
"""
        path.write_text(baseline)
        path.chmod(0o600)
        ui = Session(stack, binary, "--edit", f"one={path}")
        settings = {
            "id": 1,
            "weight": "3",
            "limit": "0",
            "standby": False,
            "penalty": "42",
        }
        revision = ui.request()["current"]["revision"]

        def change(config, status):
            ui.command("path", "one", status, settings=config, revision=revision)

        change({**settings, "weight": "1\nrule"}, 409)
        change({**settings, "limit": "18446744073709551616"}, 409)
        change({**settings, "capacity": "0"}, 409)
        change({**settings, "capacity": "1000000001"}, 409)
        change({**settings, "cost": "1000001"}, 409)
        change({**settings, "cost": "0\nrule"}, 409)
        check(path.read_text() == baseline, "invalid edit changed file")
        original_conf = path.with_suffix(".original")
        path.rename(original_conf)
        path.symlink_to(original_conf)
        change(settings, 409)
        check(original_conf.read_text() == baseline, "wrote through a symlink")
        path.unlink()
        original_conf.rename(path)
        key.write_bytes(os.urandom(32))
        change(settings, 409)
        check(path.read_text() == baseline, "failed live reload was not rolled back")
        key.write_bytes(original)
        change(settings, 200)
        current = ui.request()["current"]
        first, second = current["paths"]
        check(
            first["penalty_ms"] == 42 and first["exhausted"] and first["weight"] == 3,
            "change not live",
        )
        check(first["limit"] == "0", "zero byte limit was lost")
        check(
            first["capacity_kbps"] == 50000
            and first["cost"] == 24
            and "capacity 1 50000 # keep capacity" in path.read_text(),
            "unrelated edit replaced path hints",
        )
        check(
            second["standby"] and not first["standby"],
            "standby mask changed other path",
        )
        check(
            path.stat().st_mode & 0o777 == 0o600 and "# preserve" in path.read_text(),
            "permissions or comments lost",
        )
        change(settings, 409)
        revision = current["revision"]
        change(
            {**settings, "limit": None, "capacity": "1000000000", "cost": "1000000"},
            200,
        )
        first = ui.request()["current"]["paths"][0]
        check(
            first["exhausted"] == 0
            and first["capacity_kbps"] == 1000000000
            and first["cost"] == 1000000,
            "limit did not clear or path hints did not update",
        )
        revision = ui.request()["current"]["revision"]
        change(
            {**settings, "limit": "18446744073709551615", "capacity": "", "cost": None},
            200,
        )
        maximum = ui.request()["current"]
        check(
            maximum["paths"][0]["limit"] == "18446744073709551615",
            "byte limit lost precision",
        )
        check(
            maximum["paths"][0]["capacity_kbps"] == 0
            and maximum["paths"][0]["cost"] == 0
            and maximum["paths"][1]["cost"] == 12
            and "# keep capacity" in path.read_text(),
            "clearing path hints changed the other path or dropped a comment",
        )
        revision = maximum["revision"]
        external = path.read_text() + "# external\n"
        path.write_text(external)
        change(settings, 409)
        check(path.read_text() == external, "lost concurrent modification")
        ui.command("reload", "one")
        ui.command("stop", "one")
        ui.command("start", "one")


def mapping(binary):
    with (
        tempfile.TemporaryDirectory(prefix="flayer-panel-port-") as root,
        contextlib.ExitStack() as stack,
    ):
        port, target, backup = free_ports(3)
        path = Path(root) / "mapping.conf"
        health = path.with_suffix(".status")
        expires = int(time.time()) + 120
        health.write_text(f"east down {expires}\nwest up {expires}\n")
        health.chmod(0o600)
        path.write_text(
            f"role forward\nmap both {LOCAL}:{port} {LOCAL}:{target}\n"
            f"backend {LOCAL}:{port} {LOCAL}:{backup}\n"
            f"udp-pool {LOCAL}:{port} {health.name} east west={LOCAL}:{backup}\n"
        )
        ui = Session(stack, binary, f"ports={path}")
        ui.command("refresh", "ports")
        current = ui.request()["current"]
        check(
            current["status"] == "running" and current.get("map"),
            f"missing port snapshot, status={current['status']} stamp={current['stamp']}",
        )
        check(current["map"][0]["target_port"] == target, "forward metadata")
        check(
            [(r["listen_port"], r["slot"], r["state"]) for r in current["backend"]]
            == [(port, 1, "unknown"), (port, 2, "unknown")],
            "direct TCP target metadata",
        )
        check(
            [
                (r["listen_port"], r["slot"], r["eligible"])
                for r in current["udp-backend"]
            ]
            == [(port, 1, 0), (port, 2, 1)],
            "direct UDP eligibility or slot order",
        )
        check(
            all(
                word not in json.dumps(current)
                for word in (health.name, "east", "west")
            ),
            "private UDP target metadata",
        )
        check(not current["edit"], "unexpected file editing permission")
        ui.command("path", "ports", 409, settings={}, revision=current["revision"])


def numeric_listener(_binary):
    with patch.object(sys, "path", [str(PANEL.parent), *sys.path]):
        from run import Server

    with (
        patch.object(socket, "getfqdn", side_effect=AssertionError("reverse DNS")),
        Server(0, None) as server,
    ):
        host, port = server.server_address
        check(host == LOCAL and port > 0, "invalid loopback binding")
        check(server.authority == f"{LOCAL}:{port}", "wrong console authority")


def delayed_snapshot(binary):
    sys.path.insert(0, str(PANEL.parent))
    try:
        from monitor import Problem

        from control import Console
    finally:
        sys.path.pop(0)
    with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as stack:
        port, target = ports(socket.SOCK_STREAM, 2)
        path = Path(tmp) / "ports"
        path.write_text(f"role forward\nmap tcp {LOCAL}:{port} {LOCAL}:{target}\n")
        console = Console(binary, {"ports": path}, None, False)
        stack.callback(console.close)
        node = console.nodes["ports"]
        send = node.request
        calls = 0

        def delayed():
            nonlocal calls
            calls += 1
            if calls > 2:  # Skip the startup request and the first manual request.
                send()

        action = {"node": "ports", "action": "refresh"}
        node.request = delayed
        node.start()
        console.action(action)
        node.request = send
        check(calls == 3 and node.samples == 1, "missed initial snapshot")
        check(node.describe(True)["map"][0]["target_port"] == target, "wrong port")
        node.process.send_signal(signal.SIGSTOP)
        try:
            os.waitpid(node.process.pid, os.WUNTRACED)
            try:
                console.action(action)
            except Problem as exc:
                check("未收到新的进程状态" in str(exc), "wrong refresh diagnostic")
            else:
                raise AssertionError("stale snapshot reported as fresh")
            check(node.samples == 1 and node.describe(True)["map"], "lost prior sample")
        finally:
            node.process.send_signal(signal.SIGCONT)
        console.action(action)
        check(node.samples > 1, "no sample after resume")


def relays(binary):
    with (
        tempfile.TemporaryDirectory(prefix="flayer-panel-status-") as root,
        contextlib.ExitStack() as stack,
    ):
        left, right, relay, register = ports(socket.SOCK_DGRAM, 4)
        endpoints = []
        for port in (left, right):
            endpoint = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
            endpoint.bind((LOCAL, port))
            endpoint.settimeout(2)
            endpoints.append(endpoint)
        a, b = endpoints
        bridge = Path(root) / "relay.conf"
        bridge.write_text(f"""role relay
protocol udp
listen {LOCAL}:{relay}
left {LOCAL}:{left}
right {LOCAL}:{right}
""")
        rv = Path(root) / "registry.conf"
        subprocess.run([binary, "keygen", Path(root) / "rv.key"], check=True)
        rv.write_text(f"""role rendezvous
protocol udp
listen {LOCAL}:{register}
key-file rv.key
relay-paths 1
relay-limit 12345
""")
        ui = Session(stack, binary, f"bridge={bridge}", f"registry={rv}")
        packet = os.urandom(256)
        for source, target in ((a, b), (b, a)):
            source.sendto(packet, (LOCAL, relay))
            check(target.recv(512) == packet, "monitored relay was not usable")
        ui.command("refresh", "bridge")
        node = ui.request()["current"]
        check(node["summary"]["relayed"] == 2 and node["tx"] == 512, "relay totals")
        ui.command("reload", "bridge", 409)
        ui.command("quota-info", "bridge", 409, id=0, revision=node["revision"])
        ui.command("refresh", "registry")
        node = ui.request("/api/state?node=registry")["current"]
        check(node["summary"]["relay_limit"] == 12345, "missing relay limit")
        check(node["summary"]["active"] == 0, "unexpected active registration")


def server_quotas(binary):
    with tempfile.TemporaryDirectory() as d, contextlib.ExitStack() as stack:
        root = Path(d)
        left, right, relay, reg = ports(socket.SOCK_DGRAM, 4)
        bridge, registry = root / "bridge.conf", root / "registry.conf"
        subprocess.run([binary, "keygen", root / "reg.key"], check=True)
        bridge.write_text(
            f"role relay\nprotocol udp\nlisten {LOCAL}:{relay}\nleft {LOCAL}:{left}\nright {LOCAL}:{right}\n"
        )
        registry.write_text(
            f"role rendezvous\nprotocol udp\nlisten {LOCAL}:{reg}\nkey-file reg.key\n"
        )
        ui = Session(
            stack, binary, "--edit", f"bridge={bridge}", f"registry={registry}"
        )

        def state(name):
            ui.command("refresh", name)
            return ui.request("/api/state?node=" + name)["current"]

        settings = {
            "limit": "2048",
            "used": "1024",
            "reserve": "0",
            "day": "0",
            "offset": "+00:00",
            "interface": "",
            "direction": "both",
        }
        ui.command(
            "quota-save",
            "bridge",
            revision=state("bridge")["revision"],
            id=0,
            name="server",
            paths="all",
            settings=settings,
        )
        ui.command(
            "quota-attach",
            "registry",
            revision=state("registry")["revision"],
            id=0,
            name="server",
            paths="all",
        )
        a, b = [
            stack.enter_context(socket.socket(type=socket.SOCK_DGRAM)) for _ in range(2)
        ]
        a.bind((LOCAL, left))
        b.bind((LOCAL, right))
        b.settimeout(2)
        for _ in range(2):
            a.sendto(bytes(256), (LOCAL, relay))
            check(b.recv(512) == bytes(256), "relay did not forward within quota")
        a.sendto(bytes(256), (LOCAL, relay))
        check(
            not select.select([b], [], [], 0.15)[0],
            "relay ignored newly attached quota",
        )
        for name in ("bridge", "registry"):
            allowance = state(name)["quota"][0]
            check(
                allowance["used"] == 2048 and allowance["blocked"] == 1,
                "shared relay quota",
            )


def quick(binary):
    with tempfile.TemporaryDirectory(prefix="flayer-panel-saved-") as folder:
        root = Path(folder) / "sessions"
        file = root / "port-sessions.json"
        name = "开发服务器 1"
        with contextlib.ExitStack() as stack:
            ui = Session(stack, binary, "--sessions", root)
            state = ui.request()
            check(state["current"] is None and not root.exists(), "unexpected start")
            mismatch = {
                "action": "ip-pairs",
                "protocol": "tcp",
                "row": {"entry": LOCAL, "exit": "::1", "port": ""},
            }
            for lang, message in [
                ("en", "Both addresses in pair 1 must use the same IP version."),
                ("zh-CN", "第 1 对 IP 应同为 IPv4 或同为 IPv6"),
            ]:
                error = ui.request(
                    "/api/action", 409, mismatch, **{"Accept-Language": lang}
                )
                check(
                    error["error"] == error["messages"][lang] == message,
                    "wrong address validation message",
                )
            revision = state["sessions"]["revision"]
            app, dest = ports(socket.SOCK_STREAM, 2)
            values = {
                "protocol": "tcp",
                "listen": LOCAL,
                "target": LOCAL,
                "port": str(app),
                "connect-ms": "5000",
                "udp-idle-ms": "60000",
                "max-flows": "100",
                "destination": str(dest),
                "sources": "",
            }
            for invalid in (
                {"listen": "192.0.2.1"},
                {"port": "0"},
                {"max-flows": "65536"},
                {"connect-ms": "49"},
                {"target": "host\nrole relay"},
                {"protocol": "tcp\nrule"},
                {"sources": "::1/128"},
                {"destination": str(app)},
            ):
                ui.command(
                    "open", expected=409, name=name, values={**values, **invalid}
                )
            ui.command(
                "save", expected=409, name="../etc", values=values, revision=revision
            )
            ui.command("save", name=name, values=values, revision=revision)
            check(file.stat().st_mode & 0o777 == 0o600, "profile permissions")
            ui.command(
                "save",
                expected=409,
                name=name,
                values=values,
                revision=revision,
                replace=True,
            )
            revision = ui.request()["sessions"]["revision"]
            ui.command(
                "save", expected=409, name=name, values=values, revision=revision
            )
            check(
                ui.command("load", name=name)["values"] == values, "saved data changed"
            )
            check(ui.request()["current"] is None, "saving launched a process")

        with contextlib.ExitStack() as stack:
            ui = Session(stack, binary, "--sessions", root)
            state = ui.request()
            check(
                state["current"] is None and state["sessions"]["names"] == [name],
                "session did not persist",
            )
            listener = stack.enter_context(socket.socket())
            listener.bind((LOCAL, dest))
            listener.listen()
            listener.settimeout(3)
            ui.command(
                "open", name=name, values=ui.command("load", name=name)["values"]
            )
            ui.command("open", expected=409, name=name, values=values)
            ui.command(
                "open",
                expected=409,
                name="chain",
                values={**values, "port": str(dest), "destination": str(app)},
            )
            client = stack.enter_context(
                socket.create_connection((LOCAL, app), timeout=3)
            )
            backend = stack.enter_context(listener.accept()[0])
            backend.settimeout(3)
            ui.command("delete", name=name, revision=revision)
            client.sendall(b"ping")
            check(
                backend.recv(4) == b"ping", "profile deletion closed an open connection"
            )
            backend.sendall(b"pong")
            check(client.recv(4) == b"pong", "quick mapping reply failed")
            ui.command("stop", name)
            state = ui.request()
            check(
                not state["nodes"] and not state["sessions"]["names"], "cleanup failed"
            )


def range_validation(binary):
    with (
        tempfile.TemporaryDirectory(prefix="flayer-range-") as root,
        contextlib.ExitStack() as stack,
    ):
        ui = Session(stack, binary, "--sessions", root)
        revision = ui.request()["sessions"]["revision"]
        values = {
            "listen": "[::1]",
            "target": "::1",
            "port": "1-256",
            "destination": "65280-65535",
            "sources": "::1/128",
            "protocol": "both",
        }
        for invalid in (
            {"port": "0-255"},
            {"port": "256-1"},
            {"port": "1-257", "destination": "400-656"},
            {"port": "1-2-3"},
            {"port": "1-"},
            {"port": "1-256\nmap udp"},
            {"destination": "65281-65536"},
            {"destination": "8080"},
            {"destination": "256-511"},
            {"listen": "2001:db8::1", "sources": ""},
        ):
            error = ui.command(
                "save",
                expected=409,
                name="invalid",
                values={**values, **invalid},
                revision=revision,
            )
            check(error["messages"]["en"].isascii(), "missing English range error")
        ui.command("save", name="bounds", values=values, revision=revision)
        loaded = ui.command("load", name="bounds")["values"]
        check(
            loaded["listen"] == "::1"
            and loaded["port"] == "1-256"
            and loaded["destination"] == "65280-65535",
            "IPv6 or range boundaries changed",
        )
        check(ui.request()["current"] is None, "saving a range started a listener")


if __name__ == "__main__":
    for test in (
        numeric_listener,
        quick,
        range_validation,
        demo,
        edit,
        mapping,
        delayed_snapshot,
        relays,
        server_quotas,
    ):
        test(Path(sys.argv[1]).resolve())
        print(test.__name__, "OK")
