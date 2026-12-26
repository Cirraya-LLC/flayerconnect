"""Own the selected local processes and expose structured, address-free snapshots."""

import contextlib
import hashlib
import math
import os
import re
import secrets
import signal
import stat
import subprocess
import tempfile
import threading
import time
from collections import deque
from pathlib import Path

from diagnostics import Trends, diagnose, explain_event, simulate, topology, usable


class Problem(RuntimeError):
    """A message that can be shown in the local UI."""

    def __init__(self, source, **values):
        self.source = source
        self.values = values
        super().__init__(self.localized(str))

    def localized(self, tr):
        text = tr(self.source)
        return text.format(**self.values) if self.values else text


NAME = re.compile(r"[a-zA-Z0-9_-]{1,40}")
PATH_HINTS = {"capacity": (1, 1_000_000_000), "cost": (0, 1_000_000)}
TEXT_FIELDS = {
    "mode",
    "state",
    "class",
    "class_reason",
    "reason",
    "protocol",
    "chain",
    "carrier",
    "node",
    "limit",
    "flow",
    "direction",
    "source",
    "group",
    "from",
    "to",
    "uplink",
    "device",
    "local",
    "revision",
}
MULTIPLE = {
    "quota",
    "health",
    "risk",
    "traffic",
    "session",
    "map",
    "service",
    "backend",
    "udp-backend",
    "rate",
    "transit",
    "segment",
    "kernel-meter",
    "access",
}
SINGLE = {
    "mesh",
    "buffers",
    "summary",
    "pool",
    "kernel",
    "xdp",
    "link-transport",
    "session_keys",
}
EVENTS = {
    "path-up",
    "path-down",
    "path-replaced",
    "budget-exhausted",
    "quota-paused",
    "quota-restored",
    "peer-quota",
    "peer-restarted",
    "device-session",
    "device-session-expired",
    "permit-expired",
    "node-up",
    "node-down",
    "mesh-updated",
    "pool-refresh",
    "pool-updated",
    "pool-expired",
    "pool-retired",
    "pool-rejected",
    "uplink-found",
    "uplink-missing",
    "access-ready",
    "kernel-fallback",
    "xdp-fallback",
    "punch-peer",
    "via-peer",
    "relay-budget-exhausted",
    "reload-rejected",
    "reloaded",
    "ready",
    "path-bind-failed",
    "ip-list-failed",
    "ip-found",
    "ip-missing",
}


def number(text, low, high):
    if not re.fullmatch(r"[0-9]{1,20}", text) or not low <= int(text) <= high:
        raise Problem("数值超出允许范围")
    return int(text)


def path_hints(path, settings):
    for name, bounds in PATH_HINTS.items():
        if settings.get(name) not in ("", None):
            yield f"{name} {path} {number(str(settings[name]), *bounds)}"


def fields(words):
    row = {}
    for word in words:
        name, sep, value = word.partition("=")
        if not sep:
            continue
        if name in {"listen", "target"}:
            value = value.rsplit(":", 1)[-1]
            name += "_port"
        if name in TEXT_FIELDS:
            row[name] = value[:256]
        elif (
            name == "offset"
            and re.fullmatch(r"-?[0-9]{1,4}", value)
            or value.isascii()
            and value.isdecimal()
            and len(value) <= 20
        ):
            row[name] = int(value)
        elif name in {
            "score",
            "loss",
            "rtt_ms",
            "client_rtt_ms",
            "preference_ms",
            "jitter_ms",
            "goodput_kbps",
            "kernel_rtt_ms",
            "kernel_penalty_ms",
            "segment_penalty_ms",
            "segment_loss",
        }:
            with contextlib.suppress(ValueError):
                n = float(value)
                if math.isfinite(n):
                    row[name] = n
    return row


def rows(text):
    for line in text.splitlines():
        words = line.partition("#")[0].split()
        if words:
            yield words[0], words[1:]


def describe(text):
    meta = {"role": "unknown", "protocol": "", "paths": {}, "ports": {}, "mesh": False}
    for key, args in rows(text):
        if key in ("role", "protocol", "transport", "cipher") and len(args) == 1:
            meta[key] = args[0]
        elif key == "ip-pool":
            meta["ip_pool"] = True
        elif key == "pool-trust":
            meta["subscribed"] = True
        elif key == "kernel" and args:
            meta["kernel_mode"] = args[0]
        elif key == "xdp" and args:
            meta["xdp_mode"] = args[0]
        elif key == "mesh-file":
            meta["mesh"] = True
        elif key == "service" and args:
            service = int(args[0]) if len(args) == 2 else 0
            meta["ports"][service] = int(args[-1].rsplit(":", 1)[-1])
        elif key in {"path", "reverse-path"} and len(args) >= 4:
            if key == "reverse-path":
                meta["reverse_path"] = True
            path = meta["paths"].setdefault(int(args[0]), {})
            path["domain"] = args[1][:64]
            if len(args) == 6:
                path["limit"] = args[5]
        elif key in PATH_HINTS and len(args) == 2:
            path = meta["paths"].setdefault(int(args[0]), {})
            path["capacity_kbps" if key == "capacity" else key] = int(args[1])
        elif key in ("limit", "punch", "via") and len(args) >= 2:
            path = meta["paths"].setdefault(int(args[0]), {})
            if key == "limit":
                path["limit"] = args[1]
            else:
                path["type"] = key
        elif key == "permit":
            meta["permit"] = True
    return meta


def update_pool(text, path, include, pin):
    ids = set()
    pool = None
    fixed = 0
    kept = []
    for original in text.splitlines(keepends=True):
        line, _, comment = original.rstrip("\r\n").partition("#")
        words = line.split()
        if words and words[0] == "path":
            ids.add(int(words[1]))
        if not words or words[0] not in ("ip-pool", "pin"):
            kept.append(original)
            continue
        if words[0] == "pin":
            fixed = int(words[1])
        else:
            pool = words[1]
        if comment:
            kept.append("#" + comment + "\n")
    if pool is None or path not in ids:
        raise Problem("当前线路不在手工 IP 池中")
    allowed = ids.copy() if pool == "all" else {int(s) for s in pool.split(",")}
    if include:
        allowed.add(path)
    else:
        allowed.discard(path)
    if not allowed:
        raise Problem("至少保留一条已启用的 IP 线路")
    if pin and not include:
        raise Problem("不能固定到已禁用的地址")
    if pin:
        fixed = path
    elif path == fixed:
        fixed = 0
    value = (
        "all"
        if pool == "all" and allowed == ids
        else ",".join(map(str, sorted(allowed)))
    )
    result = "".join(kept).rstrip("\r\n") + f"\nip-pool {value}\n"
    if fixed:
        result += f"pin {fixed}\n"
    return result


def update_addresses(text, settings, pair):
    if not isinstance(settings, dict) or settings.keys() != {"id"}:
        raise Problem("请指定要更换的线路编号")
    path = number(str(settings["id"]), 1, 32)
    lines = text.splitlines(keepends=True)
    for i, original in enumerate(lines):
        line, marker, comment = original.rstrip("\r\n").partition("#")
        words = line.split()
        if words and words[0] == "path" and int(words[1]) == path:
            words[3:5] = pair
            lines[i] = " ".join(words) + (" #" + comment if marker else "") + "\n"
            return "".join(lines)
    raise Problem("找不到该线路")


def update_path(text, settings):
    required = {"id", "penalty", "standby", "weight", "limit"}
    if (
        not isinstance(settings, dict)
        or set(settings).difference(PATH_HINTS)
        not in (required, required | {"in_pool", "pinned"})
        or type(settings["standby"]) is not bool
    ):
        raise Problem("线路参数不完整")
    path = number(str(settings["id"]), 1, 32)
    if "in_pool" in settings:
        if (
            type(settings["in_pool"]) is not bool
            or type(settings["pinned"]) is not bool
        ):
            raise Problem("请确认 IP 池选项")
        text = update_pool(text, path, settings["in_pool"], settings["pinned"])
    penalty = number(str(settings["penalty"]), 0, 60000)
    weight = number(str(settings["weight"]), 1, 1000)
    limit = settings["limit"]
    if limit is not None:
        limit = number(str(limit), 0, 2**64 - 1)

    result = []
    found = False
    standby = set()
    # Editing another field must not overwrite a different hint on the peer.
    edited = {"standby", "limit", "weight", "path"} | (
        settings.keys() & PATH_HINTS.keys()
    )
    for original in text.splitlines(keepends=True):
        line, _, comment = original.rstrip("\r\n").partition("#")
        words = line.split()
        if not words or words[0] not in edited:
            result.append(original)
            continue
        tail = " #" + comment if "#" in original else ""
        if words[0] == "standby":
            standby.update(int(i) for i in words[1].split(","))
        elif int(words[1]) != path:
            result.append(original)
            continue
        elif words[0] == "path":
            found = True
            result.append(" ".join([*words[:5], str(penalty)]) + tail + "\n")
            continue
        if tail:
            result.append(tail.strip() + "\n")
    if not found:
        raise Problem("这条线路不支持直接编辑")
    if settings["standby"]:
        standby.add(path)
    else:
        standby.discard(path)
    suffix = []
    if standby:
        suffix.append("standby " + ",".join(map(str, sorted(standby))))
    if weight != 1:
        suffix.append(f"weight {path} {weight}")
    suffix.extend(path_hints(path, settings))
    if limit is not None:
        suffix.append(f"limit {path} {limit}")
    return "".join(result).rstrip("\r\n") + "\n" + "".join(row + "\n" for row in suffix)


def digest(content):
    return hashlib.sha256(content).digest()


def atomic_write(path, old, updated, binary=None, *, check_only=False):
    # Only rewrite an explicitly supplied, private, regular file belonging
    # to the operator. Preserve comments on other paths, never follow a link.
    info = path.lstat()
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_nlink != 1
        or info.st_uid != os.geteuid()
        or info.st_mode & 0o022
    ):
        raise Problem("请检查配置文件的所有者、写权限和链接")
    with tempfile.NamedTemporaryFile(
        dir=path.parent, prefix=".flayer-", delete=False
    ) as f:
        draft = Path(f.name)
        try:
            f.write(updated)
            f.flush()
            os.fsync(f.fileno())
            os.fchmod(f.fileno(), info.st_mode & 0o777)
            if binary:
                result = subprocess.run(
                    [binary, "check", draft],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=5,
                    check=False,
                )
                if result.returncode:
                    raise Problem("配置检查失败，原文件已保留")
            latest = path.lstat()
            if (latest.st_ino, latest.st_dev, latest.st_mtime_ns) != (
                info.st_ino,
                info.st_dev,
                info.st_mtime_ns,
            ) or path.read_bytes() != old:
                raise Problem("配置已在外部变更，请先重载")
            if not check_only:
                os.replace(draft, path)
        finally:
            draft.unlink(missing_ok=True)


def counters(snapshot):
    if "traffic" in snapshot:
        return tuple(
            sum(r.get(key, 0) for r in snapshot["traffic"])
            for key in ("tx_bytes", "rx_bytes")
        )
    if "map" in snapshot:
        return tuple(
            sum(r.get(key, 0) for r in snapshot["map"])
            for key in ("up_bytes", "down_bytes")
        )
    s = snapshot.get("summary", {})
    return s.get("bytes", s.get("relay_bytes", 0)), 0


class Node:
    def __init__(self, binary, name, path, edit=False):
        self.binary = binary
        self.name = name
        self.path = path
        self.edit = edit
        self.cv = threading.Condition()
        self.process = None
        self.reader = None
        self.events = deque(maxlen=100)
        self.serial = 0
        self.status = "stopped"
        self.meta = describe("")
        self.content_hash = None
        self.revision = ""
        self.highest_service = 0
        self.ack = None
        self.clear()

    def clear(self):
        self.snapshot = {}
        self.history = deque(maxlen=60)
        self.prior = None
        self.stamp = 0
        self.started = 0
        self.samples = 0
        self.trends = Trends()
        self.last_route = None

    def event(self, kind, path=0, description=""):
        self.serial += 1
        self.events.appendleft(
            {
                "serial": self.serial,
                "time": int(time.time() * 1000),
                "kind": kind,
                "id": path,
                "description": description,
            }
        )

    def accept_config(self, content):
        self.trends = Trends()
        self.meta = describe(content.decode("utf-8", errors="replace"))
        # Retired IDs can still occur in delayed frames from this pairing.
        self.highest_service = max(
            self.highest_service, max(self.meta["ports"], default=0)
        )
        self.content_hash = digest(content)
        self.revision = secrets.token_hex(8)

    def start(self, *, subscription=False):
        with self.cv:
            if self.process and self.process.poll() is None:
                raise Problem("进程已在运行")
        if self.reader:
            self.reader.join(timeout=2)
            if self.reader.is_alive():
                raise Problem("上次进程仍在退出")
        content = self.path.read_bytes()
        if subscription:
            try:
                meta = describe(content.decode())
            except ValueError as exc:
                raise Problem("客户订阅配置无效") from exc
            if (
                meta["role"] != "entry"
                or not meta.get("subscribed")
                or not meta["mesh"]
                or meta.get("cipher") == "none"
                or meta.get("kernel_mode", "off") != "off"
                or meta.get("xdp_mode", "off") != "off"
            ):
                raise Problem("只可打开已安装的加密客户订阅")
        with self.cv:
            self.clear()
            self.status = "starting"
            self.process = subprocess.Popen(
                [self.binary, "run", self.path],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                encoding="utf-8",
                errors="replace",
            )
            self.reader = threading.Thread(
                target=self.consume, args=(self.process,), daemon=True
            )
            self.reader.start()
            self.cv.wait_for(lambda: self.status != "starting", timeout=5)
            if self.status == "running":
                self.accept_config(content)
                self.request()
                return
        self.stop()
        raise Problem("启动失败，请检查配置、密钥和端口占用")

    def consume(self, process):
        sample = {}
        with process.stdout as pipe:
            for line in pipe:
                words = line.split()
                if not words:
                    continue
                kind = words[0]
                if kind == "transport":
                    # "transport" already names the TCP or UDP carrier in status.
                    sample["transport_limits"] = fields(words[1:])
                    continue
                if kind in MULTIPLE:
                    sample.setdefault(kind, []).append(fields(words[1:]))
                    continue
                if kind in SINGLE:
                    sample[kind] = fields(words[1:])
                    if kind != "summary":
                        continue
                    with self.cv:
                        self.record(sample)
                    sample = {}
                elif kind == "route":
                    row = fields(words[1:])
                    if "from_path" in row and "primary" in row:
                        with self.cv:
                            self.last_route = (
                                row["from_path"],
                                row["primary"],
                                row.get("reason"),
                            )
                            self.event(kind, row["primary"], self.last_route)
                elif kind in EVENTS:
                    with self.cv:
                        self.event(kind, fields(words[1:]).get("id", 0))
                        if kind == "ready":
                            self.status = "running"
                            self.started = time.monotonic()
                        if kind in {"reloaded", "reload-rejected"}:
                            self.ack = kind
                        self.cv.notify_all()
        result = process.wait()
        with self.cv:
            self.status = (
                "stopped" if self.status == "stopping" or result == 0 else "failed"
            )
            self.event(self.status)
            self.cv.notify_all()

    def record(self, sample):
        now = time.monotonic()
        tx, rx = counters(sample)
        if self.prior:
            before, up, down = self.prior
            seconds = now - before
            if seconds >= 0.4:
                self.history.append(
                    {
                        "time": int(time.time() * 1000),
                        "tx": round(max(0, tx - up) / seconds),
                        "rx": round(max(0, rx - down) / seconds),
                    }
                )
                self.prior = None
        if not self.prior:
            self.prior = (now, tx, rx)
        self.trends.observe(sample, now)
        self.snapshot = sample
        self.stamp = int(time.time() * 1000)
        self.samples += 1
        self.cv.notify_all()

    def request(self):
        with self.cv:
            if self.status == "running" and self.process.poll() is None:
                self.process.send_signal(signal.SIGUSR1)

    def refresh_pool(self):
        with self.cv:
            if not self.meta.get("subscribed"):
                raise Problem("当前进程没有订阅节点池")
            if self.status != "running" or self.process.poll() is not None:
                raise Problem("请先启动进程")
            self.process.send_signal(signal.SIGHUP)

    def refresh(self, *, require_sample=False):
        with self.cv:
            if self.status != "running":
                if require_sample and self.status == "failed":
                    raise Problem("进程已退出，请检查事件记录后重新启动")
                return
            before = self.samples
            # Startup, polling and manual requests can coalesce into a single
            # SIGUSR1. Retry once within the original one-second wait budget.
            for _ in range(2):
                self.request()
                if self.cv.wait_for(
                    lambda: self.samples > before or self.status != "running",
                    timeout=0.5,
                ):
                    break
            # A post-reload sample is best effort. A late snapshot must not
            # turn a successful configuration change into a rollback.
            if require_sample:
                if self.status != "running":
                    raise Problem("进程已退出，请检查事件记录后重新启动")
                if self.samples == before:
                    raise Problem("未收到新的进程状态，请检查进程或稍后刷新")

    def stop(self):
        with self.cv:
            if not self.process:
                return
            p = self.process
            if p.poll() is None:
                self.status = "stopping"
                p.terminate()
        try:
            p.wait(timeout=3)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait(timeout=2)
        self.reader.join(timeout=2)

    def reload(self, content=None):
        if content is None:
            content = self.path.read_bytes()
        with self.cv:
            if self.status != "running":
                raise Problem("请先启动节点")
            if self.meta["role"] not in {
                "forward",
                "entry",
                "exit",
                "transit",
            } and not (self.edit and self.meta["role"] in {"relay", "rendezvous"}):
                raise Problem("该角色的配置变更需要重启")
            self.ack = None
            self.process.send_signal(signal.SIGUSR2)
            self.cv.wait_for(
                lambda: self.ack is not None or self.status != "running", timeout=4
            )
            if self.ack != "reloaded":
                raise Problem("重载没有成功，请核对端口和配置")
            self.accept_config(content)
        self.refresh()

    def addresses(self):
        if not self.meta.get("ip_pool"):
            raise Problem("该节点没有手工 IP 池")
        data = self.path.read_bytes()
        if self.content_hash != digest(data):
            raise Problem("配置已从外部更改，请先重载")
        return {
            str(int(v[0])): {"local": v[2], "peer": v[3]}
            for k, v in rows(data.decode("utf-8"))
            if k in {"path", "reverse-path"}
        }

    def editable_config(self, revision):
        if not self.edit:
            raise Problem("当前为只读。请在启动时加 --edit")
        if revision != self.revision or self.status != "running":
            raise Problem("节点或配置已更新，请刷新后再试")
        previous = self.path.read_bytes()
        if digest(previous) != self.content_hash:
            raise Problem("配置已在外部变更，请先重载")
        return previous

    def prepare_change(self, revision, settings, pair=None):
        if self.meta.get("reverse_path"):
            raise Problem("包含反向线路的节点请用原生配置修改线路")
        if self.meta["role"] not in {"entry", "exit"} or self.meta["mesh"]:
            raise Problem("未开启手工线路编辑")
        previous = self.editable_config(revision)
        try:
            text = previous.decode("utf-8")
            if pair:
                if not self.meta.get("ip_pool") or self.meta.get("permit"):
                    raise Problem("仅未配置签名许可的手工 IP 池可在线更换地址")
                updated = update_addresses(text, settings, pair).encode()
            else:
                updated = update_path(text, settings).encode()
        except (UnicodeError, ValueError, IndexError) as error:
            raise Problem("配置需要使用有效的 UTF-8 格式") from error
        return previous, updated

    def commit_change(self, previous, updated, path):
        atomic_write(self.path, previous, updated, self.binary)
        try:
            self.reload(updated)
        except (OSError, Problem, subprocess.SubprocessError):
            atomic_write(self.path, updated, previous)
            if self.status == "running" and self.ack is None:
                self.reload(previous)
            raise
        with self.cv:
            self.event("services-changed" if path is None else "settings", path or 0)

    def describe(self, detail=False, tr=str):
        with self.cv:
            paths = {
                p["id"]: {**self.meta["paths"].get(p["id"], {}), **p}
                for p in self.snapshot.get("health", [])
            }
            for row in self.snapshot.get("traffic", []):
                if row["id"] in paths:
                    paths[row["id"]].update(row)
            up = self.status == "running"
            for path in paths.values():
                path["usable"] = up and bool(usable(path))
            live = sum(path["usable"] for path in paths.values())
            info = {
                "name": self.name,
                "role": self.meta["role"],
                "cipher": self.meta.get("cipher", "xchacha20-poly1305")
                if self.meta["role"] in ("entry", "exit")
                else "",
                "ip_pool": bool(self.meta.get("ip_pool")),
                "protocol": self.meta["protocol"],
                "subscribed": bool(self.meta.get("subscribed")),
                "kernel_mode": self.meta.get("kernel_mode", "off"),
                "xdp_mode": self.meta.get("xdp_mode", "off"),
                "status": self.status,
                "live": live,
                "total": len(paths),
                "active": len(self.snapshot.get("session", [])) if up else 0,
            }
            if detail:
                edit_paths = self.edit and not self.meta.get("reverse_path")
                # A single path may be serving multiple demand classes at once.
                selected = {}
                for session in self.snapshot.get("session", []):
                    if kind := session.get("class"):
                        selected[kind] = (
                            selected.get(kind, 0) | session["selected_mask"]
                        )
                if selected:
                    for path in paths.values():
                        bit = 1 << (path["id"] - 1)
                        path["classes"] = [
                            kind
                            for kind in ("interactive", "balanced", "bulk")
                            if selected.get(kind, 0) & bit
                        ]
                info.update(self.snapshot)
                tx, rx = counters(self.snapshot)
                info.update(
                    {
                        "paths": list(paths.values()),
                        "ports": self.meta["ports"],
                        "transport": self.snapshot.get("link-transport", {}).get(
                            "mode", self.meta.get("transport", info["protocol"])
                        ),
                        "roaming": bool(
                            self.snapshot.get("link-transport", {}).get("roaming")
                        ),
                        "events": [
                            {
                                **event,
                                "description": explain_event(
                                    *event["description"], tr=tr
                                ),
                            }
                            if event["kind"] == "route" and event["description"]
                            else event
                            for event in self.events
                        ],
                        "last_route": explain_event(*self.last_route, tr=tr)
                        if self.last_route
                        else "",
                        "uptime": int(time.monotonic() - self.started) if up else 0,
                        "stamp": self.stamp,
                        "history": list(self.history),
                        "tx": tx,
                        "rx": rx,
                        "edit": edit_paths and not self.meta["mesh"],
                        "quota_edit": self.edit
                        and self.meta["role"]
                        in {"entry", "exit", "relay", "transit", "rendezvous"},
                        "replace_ip": edit_paths
                        and info["ip_pool"]
                        and not self.meta.get("permit"),
                        "revision": self.revision,
                    }
                )
                info.pop("traffic", None)
                info.pop("health", None)
            if up and self.meta["role"] == "forward":
                s = self.snapshot.get("summary", {})
                info["active"] = s.get("tcp", 0) + s.get("udp", 0)
            if detail:
                info["layers"] = topology(info) if up else []
                info["drills"] = simulate(info, tr) if up else []
                info["diagnostics"] = diagnose(info, tr=tr)
            return info
