"""Shared process ownership and control for the terminal and browser."""

import argparse
import contextlib
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

import budget
import service_rows
from demo import Demo
from experiment import Experiment
from monitor import Node
from network import Network
from node_config import atomic_write
from sessions import Sessions
from tunnels import (
    SIDES,
    Tunnels,
    expand_paths,
    interfaces,
    replacement_pair,
)
from validation import NAME, Problem, number

HERE = Path(__file__).resolve().parent


class Console:
    def __init__(self, binary, files, demo, edit, sessions=None, bundle=False):
        self.binary = binary
        self.sessions = sessions
        self.tunnels = Tunnels(sessions) if sessions else None
        self.tunnel_maps = {}
        self.bundle = bundle
        self.nodes = {
            name: Node(binary, name, path, edit) for name, path in files.items()
        }
        self.demo = demo
        self.mutex = threading.Lock()
        self.closing = threading.Event()
        self.poller = threading.Thread(target=self.sample, daemon=True)
        self.hardware = {}
        self.network = Network(binary)
        self.experiment = Experiment(binary) if sessions else None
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
                "aes256gcm",
                "bpf",
                "pool_https",
                "device_tls",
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
            if self.experiment:
                self.experiment.close()
            for node in reversed(list(self.nodes.values())):
                node.stop()

    def state(self, selected, network=False, tr=str):
        with self.mutex:
            current = self.nodes.get(selected) or next(iter(self.nodes.values()), None)
            detail = current.describe(True, tr) if current else None
            if current and (other := self.partner(current)):
                detail["partner"] = {"name": other.name, "revision": other.revision}
            if (
                current
                and self.tunnels
                and current.meta.get("ip_pool")
                and not current.meta.get("subscribed")
            ):
                detail["tunnel"] = current.path.parent.parent.name
            result = {
                "nodes": [node.describe() for node in self.nodes.values()],
                "current": detail,
                "hardware": self.hardware,
                "demo": self.demo.describe() if self.demo else None,
                "sessions": self.sessions.catalog() if self.sessions else None,
                "tunnels": self.tunnels.names() if self.tunnels else [],
                "subscriptions": self.subscriptions(),
                "bundle": self.bundle,
            }
            if self.experiment:
                result["experiment"] = self.experiment.snapshot(tr)
            if network:
                try:
                    result["network"] = self.network.read()
                except Problem as exc:
                    result["network_error"] = exc.localized(tr)
            return result

    def partner(self, node):
        if (
            not (self.tunnels or self.bundle)
            or not node.edit
            or not node.meta.get("ip_pool")
            or node.status != "running"
        ):
            return None
        for other in self.nodes.values():
            if (
                other is not node
                and other.status == "running"
                and other.edit
                and other.meta.get("ip_pool")
                and other.meta["role"] != node.meta["role"]
                and other.path.parent.parent == node.path.parent.parent
                and other.path.parent.name == other.meta["role"]
                and node.path.parent.name == node.meta["role"]
            ):
                return other
        return None

    def change_path(self, node, body):
        settings = body.get("settings")
        pair = (
            replacement_pair(body.get("addresses"))
            if body["action"] == "replace-ip"
            else None
        )
        changes = [(node, *node.prepare_change(body.get("revision"), settings, pair))]
        if "partner" in body:
            other = self.partner(node)
            if other is None:
                raise Problem("本机对端已停止或已变更，请刷新")
            changes.append(
                (
                    other,
                    *other.prepare_change(
                        body["partner"], settings, pair[::-1] if pair else None
                    ),
                )
            )
        if self.tunnels:
            # Saved pairs must still pass the same checks when reopened.
            for _, _, updated in changes:
                service_rows.check_size(updated)
            local = self.tunnel_maps.get(node.path.parent.parent.name)
            if pair and local:
                bindings = pair if "partner" in body else pair[:1]
                service_rows.check_targets(
                    local, {service_rows.split_address(addr) for addr in bindings}
                )
        self.commit_changes(changes, int(settings["id"]))

    @staticmethod
    def commit_changes(changes, path=None):
        # Validate both revisions before writing. If a later change fails,
        # restore earlier files and reload those processes with the old data.
        committed = []
        try:
            for current, previous, updated in changes:
                current.commit_change(previous, updated, path)
                committed.append((current, updated, previous))
        except (OSError, Problem, subprocess.SubprocessError):
            for current, updated, previous in reversed(committed):
                try:
                    current.commit_change(updated, previous, path)
                except (OSError, Problem, subprocess.SubprocessError) as exc:
                    raise Problem("本机两端部分更新，请检查两个配置文件并重载") from exc
            raise

    def local_maps(self, exclude=None):
        return [
            row
            for name, mappings in self.tunnel_maps.items()
            if name != exclude
            for row in mappings
        ]

    def open_tunnel(self, body):
        info, configs, services = self.tunnels.inspect(body.get("name"))
        name = info["name"]
        if info["cipher"] == "none" and body.get("plaintext") is not True:
            raise Problem("该隧道未加密，确认后才能打开")
        side = body.get("side")
        if side not in ("both", "entry", "exit"):
            raise Problem("请选择要打开的本机端点")
        roles = ["entry", "exit"] if side == "both" else [side]
        chosen = {}
        for role in roles:
            label = name + "·" + SIDES[role]
            if role not in configs:
                raise Problem("本机缺少所选端点的配置")
            if label in self.nodes:
                raise Problem("所选端点已经打开")
            chosen[label] = Node(self.binary, label, configs[role][0], True)
        if len(self.nodes) + len(chosen) > 66:
            raise Problem("已达到同时打开的进程上限")
        both = all(name + "·" + SIDES[r] in self.nodes or r in roles for r in SIDES)
        if both:
            if len(configs) != 2:
                raise Problem("本机缺少隧道配置")
            for role in SIDES:
                if role not in roles:
                    active = self.nodes[name + "·" + SIDES[role]]
                    active.editable_config(active.revision)
            local = service_rows.local_maps(services, info["protocol"], configs)
            self.sessions.check_maps([*self.local_maps(), *local])
        try:
            for node in reversed(list(chosen.values())):
                node.start()
                node.refresh()
        except BaseException:
            for node in chosen.values():
                node.stop()
            raise
        if both:
            self.tunnel_maps[name] = local
        self.nodes.update(chosen)
        return {"name": next(iter(chosen))}

    def tunnel_services(self, body):
        info, configs, services = self.tunnels.inspect(body.get("name"))
        name = info["name"]
        paths = {int(row[0]) for row in next(iter(configs.values()))[1]["path"]}
        nodes = {
            side: self.nodes.get(name + "·" + label) for side, label in SIDES.items()
        }
        # An unscoped rule in a manually edited file could grant access to a
        # newly appended ID. Such files can be inspected but never edited here.
        editable = (
            info["numbered"]
            and len(configs) == 2
            and name in self.tunnel_maps
            and all(
                node and node.edit and node.status == "running"
                for node in nodes.values()
            )
            and all(len(rule) == 4 for rule in configs["entry"][1]["rule"])
            and all(
                {int(r[0]) for r in data["path"]} == paths
                for _, data in configs.values()
            )
        )
        if body["action"] == "tunnel-services":
            if editable:
                for node in nodes.values():
                    node.editable_config(node.revision)
            return {
                "name": name,
                "protocol": info["protocol"],
                "cipher": info["cipher"],
                "numbered": info["numbered"],
                "services": services,
                "paths": sorted(paths),
                "revisions": {role: node.revision for role, node in nodes.items()}
                if editable
                else None,
            }
        if not editable:
            raise Problem(
                "请在同一控制台打开编号隧道的两端，且每条来源规则都须指定服务编号"
            )
        fields = {
            "tunnel-add": {"service"},
            "tunnel-edit": {"id", "service", "confirm"},
            "tunnel-remove": {"id", "confirm"},
        }[body["action"]]
        if body.keys() - {"action", "node", "name", "revisions"} != fields:
            raise Problem("无效操作")
        revisions = body.get("revisions")
        if not isinstance(revisions, dict) or revisions.keys() != SIDES.keys():
            raise Problem("节点或配置已更新，请刷新后再试")
        previous = {
            side: node.editable_config(revisions[side]) for side, node in nodes.items()
        }
        highest = max(node.highest_service for node in nodes.values())
        services, drafts = service_rows.plan(
            body, services, info["protocol"], paths, highest, previous
        )
        local = service_rows.local_maps(services, info["protocol"], configs)
        self.sessions.check_maps([*self.local_maps(name), *local])
        changes = []
        staged = previous.copy()
        for side, updated in drafts:
            node = nodes[side]
            # Every preflight checks the unmodified on-disk original. During
            # commit a second reload of the entry must match its staged bytes.
            atomic_write(
                node.path, previous[side], updated, self.binary, check_only=True
            )
            changes.append((node, staged[side], updated))
            staged[side] = updated
        self.commit_changes(changes)
        self.tunnel_maps[name] = local
        return {"service_count": len(services)}

    def subscriptions(self):
        if not self.sessions:
            return []
        root = self.sessions.root / "pools"

        def private(path, directory=True):
            try:
                st = path.lstat()
            except OSError:
                return False
            kind = stat.S_ISDIR if directory else stat.S_ISREG
            return (
                kind(st.st_mode)
                and st.st_uid == os.geteuid()
                and not st.st_mode & 0o077
            )

        if not private(root):
            return []
        return sorted(
            d.name
            for d in root.iterdir()
            if NAME.fullmatch(d.name)
            and private(d)
            and private(d / "flayer.local.conf", False)
        )

    def install_subscription(self, body):
        if self.hardware.get("pool_https") != "1":
            raise Problem("此程序缺少 HTTPS 订阅功能，请使用带 libcurl 的版本。")
        name, source = body.get("name"), body.get("source")
        if not isinstance(name, str) or not NAME.fullmatch(name):
            raise Problem("名称限 1 到 40 个英文字母、数字、短横线或下划线。")
        if (
            not isinstance(source, str)
            or len(source) > 2048
            or not source.isprintable()
            or not source.startswith(("/", "~/"))
            or ".." in Path(source).parts
        ):
            raise Problem("请填写本机客户目录的完整路径，可用 ~/ 代表主目录。")
        if name in self.subscriptions():
            raise Problem("订阅名称已使用，请换一个名称。")
        # Native install accepts only the fixed client files and checks the
        # signed seed. Never send package contents or native logs to the page.
        try:
            self.sessions.root.mkdir(parents=True, mode=0o700, exist_ok=True)
            result = subprocess.run(
                [
                    self.binary,
                    "pool",
                    "install",
                    Path(source).expanduser(),
                    name,
                    self.sessions.root,
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=10,
                check=False,
            )
        except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
            raise Problem("无法安装订阅，请检查本机目录权限。") from exc
        if result.returncode:
            raise Problem(
                "安装失败，请核对 entry 目录、文件权限、签名和 HTTPS 更新地址。"
            )
        return {"name": name}

    def open_subscription(self, body):
        name = body.get("name")
        if not isinstance(name, str) or name not in self.subscriptions():
            raise Problem("找不到已安装的订阅")
        label = name + "·订阅"
        if label in self.nodes:
            raise Problem("这份订阅已在运行")
        if len(self.nodes) >= 66:
            raise Problem("已达到同时打开的进程上限")
        path = self.sessions.root / "pools" / name / "flayer.local.conf"
        node = Node(self.binary, label, path)
        try:
            node.start(subscription=True)
            node.refresh()
            self.nodes[label] = node
        except BaseException:
            node.stop()
            raise
        return {"name": label}

    def open_session(self, body):
        if len(self.nodes) >= 66:
            raise Problem("已达到同时打开的会话上限")
        with self.sessions.prepare(body, self.local_maps()) as (name, path):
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
            if action == "ips":
                return {"addresses": interfaces(self.binary)}
            if self.experiment and action in ("lab-start", "lab-stop"):
                if body.keys() - {"node", "action", "protocol"}:
                    raise Problem("本机实验仅接受协议选项")
                if action == "lab-start":
                    self.experiment.start(body.get("protocol"))
                else:
                    self.experiment.stop.set()
                return {}
            if self.sessions:
                if action == "subscription-install":
                    return self.install_subscription(body)
                if action == "subscription-open":
                    return self.open_subscription(body)
                if action == "ip-pairs":
                    return {
                        "paths": expand_paths(body.get("row"), body.get("protocol"))
                    }
                if action == "tunnel-create":
                    name = self.tunnels.create(body, self.hardware)
                    return self.tunnels.inspect(name)[0]
                if action == "tunnel-info":
                    return self.tunnels.inspect(body.get("name"))[0]
                if action == "tunnel-open":
                    return self.open_tunnel(body)
                if action in (
                    "tunnel-services",
                    "tunnel-add",
                    "tunnel-edit",
                    "tunnel-remove",
                ):
                    return self.tunnel_services(body)
                if action == "tunnel-check-row":
                    count = number(str(body.get("paths")), 1, 32)
                    rows = service_rows.expand(
                        [body.get("service")],
                        body.get("protocol"),
                        set(range(1, count + 1)),
                    )
                    return {"service_count": len(rows)}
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
                    if name in self.sessions.running:
                        self.sessions.running.pop(name)
                        node.path.unlink(missing_ok=True)
                    elif not node.meta.get("subscribed"):
                        self.tunnel_maps.pop(name.split("·")[0], None)
                    del self.nodes[name]
            elif action == "pool-refresh":
                node.refresh_pool()
            elif action == "reload" and not self.sessions:
                node.reload()
            elif action == "refresh":
                node.refresh(require_sample=True)
            elif action in ("path", "replace-ip"):
                self.change_path(node, body)
            elif action in ("quota-save", "quota-attach", "quota-info", "quota-remove"):
                return budget.handle(
                    node,
                    body,
                    check_size=service_rows.check_size if self.tunnels else None,
                )
            elif action == "path-addresses":
                return {"addresses": node.addresses()}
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
    if root.is_symlink():
        raise Problem("部署目录不能使用链接")
    if (root / "flayer.local.conf").is_file():
        name = (
            root.name
            if root.name in SIDES
            or re.fullmatch(r"node-[a-zA-Z0-9_.-]{1,64}", root.name)
            else "node-1"
        )
        return {name: root / "flayer.local.conf"}
    members = [
        entry
        for entry in root.iterdir()
        if re.fullmatch(
            r"(entry|exit|access|origin|in-[0-9]+|out-[0-9]+|node-[a-zA-Z0-9_.-]{1,64})",
            entry.name,
        )
    ]
    if any(member.is_symlink() for member in members):
        raise Problem("部署子目录不能使用链接")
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
    parser.add_argument("--sessions", type=Path, help="保存隧道和端口会话的私有目录")
    parser.add_argument("--demo", action="store_true", help="启动本机双线路故障演示")
    parser.add_argument(
        "--bundle", type=Path, help="由 pair、protect 或 pool 生成的本机部署目录"
    )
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
