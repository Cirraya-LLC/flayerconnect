"""Saved port sessions. Only numeric, fixed mappings can become configurations."""

import contextlib
import fcntl
import ipaddress
import json
import os
import re
import stat
import subprocess
import tempfile
import unicodedata
from pathlib import Path

from node_config import atomic_write, digest
from validation import Problem, number

PARAMETERS = {"protocol", "listen", "port", "target", "destination", "sources"}
LIMITS = {
    "connect-ms": ("10000", 50, 60000),
    "udp-idle-ms": ("60000", 100, 86400000),
    "max-flows": ("512", 1, 65535),
}


def session_name(value):
    if not isinstance(value, str) or not re.fullmatch(r"[\w -]{1,40}", value.strip()):
        raise Problem("名称可用 1 到 40 个汉字、字母、数字、空格、下划线或短横线")
    return unicodedata.normalize("NFC", value.strip())


def unicast(text):
    if text.startswith("[") and text.endswith("]") and ":" in text:
        text = text[1:-1]
    ip = ipaddress.ip_address(text)
    if ip.is_unspecified or ip.is_multicast or "%" in text:
        raise ValueError
    return str(ip)


def port_range(text, *, count=None):
    first, dash, last = text.partition("-")
    try:
        start = number(first, 1, 65535)
        end = number(last, 1, 65535) if dash else start
    except Problem as exc:
        raise Problem("请输入 1 到 65535 之间的端口或范围，例如 8080-8082") from exc
    ports = range(start, end + 1)
    if not 1 <= len(ports) <= 256:
        raise Problem("端口范围须从小到大，最多 256 个端口")
    if count is not None and len(ports) != count:
        raise Problem("本地和目标的端口数量必须相同")
    return ports


def port_text(ports):
    return str(ports[0]) if len(ports) == 1 else f"{ports[0]}-{ports[-1]}"


def mapping(values, *, tunnel=False):
    if (
        not isinstance(values, dict)
        or not PARAMETERS <= values.keys() <= PARAMETERS.union(LIMITS)
        or not all(isinstance(v, str) for v in values.values())
        or values["protocol"] not in ("tcp", "udp", "both")
    ):
        raise Problem("请填写完整的转发参数")
    result = {k: v.strip() for k, v in values.items()}
    for key, (default, low, high) in LIMITS.items():
        result[key] = str(number(result.get(key, default), low, high))
    try:
        for key in ("listen", "target"):
            result[key] = unicast(result[key])
    except ValueError as exc:
        raise Problem("请填写具体的 IPv4 或 IPv6 单播地址") from exc
    listen = port_range(result["port"])
    target = port_range(result["destination"], count=len(listen))
    # A tunnel can have matching loopback endpoints on two different machines.
    # Check those for loops only when both ends will run on the same host.
    if (
        not tunnel
        and result["listen"] == result["target"]
        and (listen[0] in target or target[0] in listen)
    ):
        if len(listen) == 1:
            raise Problem("转发目标不能指向当前监听端口")
        raise Problem("同一地址的本地和目标端口范围不能重叠")
    result["port"] = port_text(listen)
    result["destination"] = port_text(target)
    local = ipaddress.ip_address(result["listen"])
    if not result["sources"] and not local.is_loopback:
        raise Problem("监听非回环地址时必须明确指定允许的来源网段")
    if result["sources"]:
        try:
            nets = [
                ipaddress.ip_network(x.strip()) for x in result["sources"].split(",")
            ]
            if len(nets) > 32 or any(
                net.version != local.version or "%" in str(net) for net in nets
            ):
                raise ValueError
            result["sources"] = ",".join(map(str, nets))
        except ValueError as exc:
            raise Problem("请用逗号分隔与监听地址同类型的来源网段，最多 32 个") from exc
    return result


def endpoint(ip, port):
    return f"[{ip}]:{port}" if ":" in str(ip) else f"{ip}:{port}"


def command(values):
    left = endpoint(values["listen"], values["port"])
    right = endpoint(values["target"], values["destination"])
    return f"map {values['protocol']} {left} {right} {values['sources']}".rstrip()


class Sessions:
    """The only persistent state is a private versioned JSON file, never auto-started."""

    def __init__(self, root, temp, binary):
        self.root = root
        self.file = root / "port-sessions.json"
        self.temp = temp
        self.binary = binary
        self.running = {}
        self.content, self.entries = self.read()

    def read(self):
        try:
            folder = self.root.lstat()
        except FileNotFoundError:
            return b"", {}
        if (
            not stat.S_ISDIR(folder.st_mode)
            or folder.st_uid != os.geteuid()
            or folder.st_mode & 0o022
        ):
            raise Problem("请使用自己所有且其他用户不可写的会话目录")
        try:
            fd = os.open(self.file, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            return b"", {}
        with os.fdopen(fd, "rb") as source:
            info = os.fstat(fd)
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.geteuid()
                or info.st_mode & 0o077
                or info.st_nlink != 1
                or info.st_size > 512 * 1024
            ):
                raise Problem("请检查会话文件的所有者、大小和权限")
            content = source.read(512 * 1024 + 1)
        try:
            data = json.loads(content)
            if (
                not isinstance(data, dict)
                or set(data) != {"flayer_ports", "entries"}
                or data["flayer_ports"] != 1
            ):
                raise ValueError
            entries = data["entries"]
            if (
                not isinstance(entries, dict)
                or len(entries) > 128
                or any(session_name(k) != k for k in entries)
            ):
                raise ValueError
            return content, {k: mapping(v) for k, v in entries.items()}
        except (ValueError, RecursionError, Problem) as exc:
            raise Problem("会话文件格式有误，已保留原文件") from exc

    def catalog(self):
        return {"names": sorted(self.entries), "revision": digest(self.content).hex()}

    def refresh(self):
        # Do not replace a client's draft when another console makes an edit.
        # Fetch the current catalog explicitly before the next user selection.
        self.content, self.entries = self.read()

    def get(self, name):
        key = session_name(name)
        if key not in self.entries:
            raise Problem("未找到已保存的会话")
        return {"name": key, "values": self.entries[key]}

    def update(self, action, body):
        name = session_name(body.get("name"))
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        directory = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.content, self.entries = self.read()
            if body.get("revision") != self.catalog()["revision"]:
                raise Problem("会话列表已变化，请重新载入后再试")
            entries = self.entries.copy()
            if action == "delete":
                self.get(name)
                del entries[name]
            else:
                if name in entries and body.get("replace") is not True:
                    raise Problem("名称已存在，请确认覆盖或改用其他名称")
                entries[name] = mapping(body.get("values"))
                if len(entries) > 128:
                    raise Problem("最多保存 128 个会话")
            data = json.dumps(
                {"flayer_ports": 1, "entries": entries}, ensure_ascii=False, indent=2
            )
            updated = (data + "\n").encode()
            if self.content:
                atomic_write(self.file, self.content, updated)
            else:
                with tempfile.NamedTemporaryFile(dir=self.root) as draft:
                    draft.write(updated)
                    draft.flush()
                    os.fsync(draft.fileno())
                    os.link(draft.name, self.file)
            self.content, self.entries = updated, entries
        finally:
            os.close(directory)
        return {"name": name}

    def check_maps(self, additional):
        # Let the native parser check the entire live set for duplicate
        # listeners and loops, including cycles through a different session.
        with tempfile.NamedTemporaryFile(mode="w", dir=self.temp) as draft:
            draft.write("role forward\n")
            for item in [*self.running.values(), *additional]:
                draft.write(command(item) + "\n")
                # Every fallback is another edge in the local forwarding graph.
                for backup in item.get("backups", ()):
                    draft.write(
                        f"backend {endpoint(item['listen'], item['port'])} {backup}\n"
                    )
            draft.flush()
            check = subprocess.run(
                [self.binary, "check", draft.name],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
                timeout=5,
            )
            if check.returncode:
                raise Problem("请检查地址、端口冲突和转发回路")

    @contextlib.contextmanager
    def prepare(self, body, extra=()):
        values = mapping(body.get("values"))
        name = session_name(
            body.get("name") or f"{values['protocol']}-{values['port']}"
        )
        if name in self.running:
            raise Problem("同名会话已打开，请先停止或更换名称")
        self.check_maps([*extra, values])
        with tempfile.NamedTemporaryFile(mode="w", dir=self.temp, delete=False) as conf:
            conf.write(f"role forward\n{command(values)}\n")
            for key in LIMITS:
                conf.write(f"{key} {values[key]}\n")
        path = Path(conf.name)
        try:
            yield name, path
        except BaseException:
            path.unlink(missing_ok=True)
            raise
        self.running[name] = values
