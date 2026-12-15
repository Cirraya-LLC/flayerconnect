"""Private, paired tunnel deployments shared by both local consoles."""

import ipaddress
import os
import re
import socket
import stat
import subprocess
import tempfile

from budget import FILENAME
from monitor import PATH_HINTS, Problem, number, path_hints, rows
from sessions import PARAMETERS, endpoint, mapping, session_name

DEFAULT_CIPHER = "xchacha20-poly1305"
CIPHERS = {
    DEFAULT_CIPHER: "XChaCha20-Poly1305",
    "xsalsa20-poly1305": "XSalsa20-Poly1305",
    "aes-256-gcm": "AES-256-GCM",
    "none": "明文，仅认证",
}
SIDES = {"entry": "入口", "exit": "出口"}
MODE = {
    "auto": "自动智能",
    "game": "游戏优先",
    "bandwidth": "极速带宽",
    "stable": "极致稳定",
    "cost": "最低成本",
    "best": "优选",
    "adaptive": "自适应",
    "duplicate": "双发",
    "stripe": "分流",
    "economy": "省流补发",
}
FIELDS = {"entry", "exit", "port", "entry_port", "weight", "use", "domain", *PATH_HINTS}
# Only adjacent private key and quota files are allowed in a saved tunnel.
DIRECTIVES = {
    "role",
    "protocol",
    "cipher",
    "key-file",
    "ip-pool",
    "pin",
    "standby",
    "weight",
    *PATH_HINTS,
    "path",
    "limit",
    "quota",
    "probe-ms",
    "idle-probe-ms",
    "rule",
    "service",
}


def interfaces(binary):
    process = subprocess.run(
        [binary, "ips"],
        capture_output=True,
        text=True,
        check=False,
        timeout=5,
    )
    if process.returncode:
        raise Problem("无法读取本机网卡，仍可手工输入地址")
    result = []
    for line in process.stdout.splitlines():
        fields = dict(word.split("=", 1) for word in line.split())
        result.append(
            {
                "device": fields["interface"],
                "ip": fields["address"],
                "loopback": fields["loopback"] == "1",
            }
        )
    return result


def path_ip(value):
    try:
        ip = ipaddress.ip_address(value.strip())
        if (
            ip.is_unspecified
            or ip.is_multicast
            or "%" in value
            or (ip.version == 6 and (ip.is_link_local or ip.ipv4_mapped))
            or str(ip) == "255.255.255.255"
        ):
            raise ValueError
        return ip
    except ValueError as error:
        raise Problem(
            "线路需要具体的单播 IPv4 或 IPv6 地址，不支持链路本地 IPv6"
        ) from error


def address_list(text):
    if not isinstance(text, str):
        raise Problem("请填写 IP 地址")
    parts = text.replace("，", ",").split(",")
    if len(parts) > 32:
        raise Problem("一次最多选择 32 个地址")
    return [path_ip(value) for value in parts]


def replacement_pair(addresses):
    if not isinstance(addresses, dict) or addresses.keys() != {"local", "peer"}:
        raise Problem("需要一对本机和对端地址")
    result = []
    for key in ("local", "peer"):
        text = addresses[key]
        if not isinstance(text, str) or ":" not in text:
            raise Problem("请填写 IP 和端口，IPv6 地址加方括号")
        host, port = text.strip().rsplit(":", 1)
        if host.startswith("[") and host.endswith("]"):
            host = host[1:-1]
        result.append(endpoint(path_ip(host), number(port, 0, 65535)))
    return tuple(result)


def address_pairs(left, right):
    entries, exits = address_list(left), address_list(right)
    count = max(len(entries), len(exits))
    if len(entries) not in (1, count) or len(exits) not in (1, count):
        raise Problem("多地址按顺序配对。请填相同数量，或将其中一侧设为单个 IP")
    if len(entries) == 1:
        entries *= count
    if len(exits) == 1:
        exits *= count
    pairs = list(zip(entries, exits))
    if len(set(pairs)) != len(pairs):
        raise Problem("同一批线路里有重复的地址组合")
    for i, (a, b) in enumerate(pairs, 1):
        if a.version != b.version:
            raise Problem("第 {i} 对 IP 应同为 IPv4 或同为 IPv6", i=i)
    return pairs


def expand_paths(row, protocol):
    if (
        not isinstance(row, dict)
        or protocol not in ("tcp", "udp")
        or not {"entry", "exit", "port"} <= row.keys() <= FIELDS
        or not all(isinstance(v, str) for v in row.values())
    ):
        raise Problem("请填写入口、出口和端口")
    pairs = address_pairs(row["entry"], row["exit"])
    loopback = all(a.is_loopback and b.is_loopback for a, b in pairs)
    maximum = 65535 - 2 * (len(pairs) - 1)

    def first(key):
        if not row.get(key):
            if loopback:
                return None
            raise Problem("跨机线路需要出口端口，UDP 还要填写入口端口")
        return number(row[key], 1, maximum)

    start = first("port")
    local = first("entry_port") if protocol == "udp" else None
    return [
        {
            "entry": str(left),
            "exit": str(right),
            "port": str(start + 2 * i) if start else "",
            "entry_port": str(local + 2 * i) if local else "",
        }
        for i, (left, right) in enumerate(pairs)
    ]


def loopback_port(host, protocol, taken):
    family = socket.AF_INET6 if host.version == 6 else socket.AF_INET
    kind = socket.SOCK_DGRAM if protocol == "udp" else socket.SOCK_STREAM
    for _ in range(32):
        with socket.socket(family, kind) as sock:
            sock.bind((str(host), 0))
            port = sock.getsockname()[1]
        if port not in taken:
            taken.add(port)
            return port
    raise Problem("未找到可用的本机回环端口")


def manifest(values, hardware, plaintext):
    if not isinstance(values, dict) or not PARAMETERS <= values.keys() <= PARAMETERS | {
        "cipher",
        "policy",
        "paths",
        "pin",
        "probe",
        "idle",
    }:
        raise Problem("请填写隧道两端的端口和地址")
    app = mapping({k: values[k] for k in PARAMETERS}, allow_same=True)
    protocol = app["protocol"]
    if protocol == "both":
        raise Problem("每个隧道选择一个应用协议")
    cipher = values.get("cipher", DEFAULT_CIPHER)
    if not isinstance(cipher, str) or cipher not in CIPHERS:
        raise Problem("请选择支持的流量保护方式")
    if cipher == "aes-256-gcm" and hardware.get("aes256gcm") != "1":
        raise Problem("本机不支持 AES-256-GCM，请使用默认加密")
    if cipher == "none" and plaintext is not True:
        raise Problem("关闭加密后内容可被读取，需要明确确认")
    policy = values.get("policy", "auto")
    if not isinstance(policy, str) or policy not in MODE:
        raise Problem("请指定选路策略")
    probe = number(str(values.get("probe", "250")), 50, 5000)
    idle = number(str(values.get("idle", "10000")), probe, 60000)
    source = app["sources"] or (
        "127.0.0.0/8" if ":" not in app["listen"] else "::1/128"
    )
    lines = [
        f"protocol {protocol}",
        f"cipher {cipher}",
        f"service {endpoint(app['listen'], app['port'])} {endpoint(app['target'], app['destination'])}",
        f"probe-ms {probe}",
        f"idle-probe-ms {idle}",
        *(f"rule {cidr} {policy} all" for cidr in source.split(",")),
    ]
    paths = values.get("paths")
    if not isinstance(paths, list) or not 1 <= len(paths) <= 32:
        raise Problem("IP 池需要 1 到 32 条线路")
    pool, standby = [], []
    taken = {int(app["port"]), int(app["destination"])}
    for row in paths:
        if isinstance(row, dict):
            for field in ("port", "entry_port"):
                if row.get(field):
                    taken.add(number(str(row[field]), 1, 65535))
    for i, row in enumerate(paths, 1):
        if (
            not isinstance(row, dict)
            or not {"entry", "exit", "port"} <= row.keys() <= FIELDS
            or not all(isinstance(x, str) for x in row.values())
        ):
            raise Problem("请填写每条线路的入口 IP、出口 IP 和端口")
        left, right = path_ip(row["entry"]), path_ip(row["exit"])
        if left.version != right.version:
            raise Problem("线路 {i} 两端应同为 IPv4 或同为 IPv6", i=i)
        domain = row.get("domain", "").strip() or f"ip-{i}"
        if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,64}", domain):
            raise Problem("故障域只支持英文、数字、点、短横线或下划线，最多 64 个字符")
        loopback = left.is_loopback and right.is_loopback
        if not row["port"] and not loopback:
            raise Problem("跨机器的线路需要指定出口端口")
        port = (
            number(row["port"], 1, 65535)
            if row["port"]
            else loopback_port(right, protocol, taken)
        )
        local = 0
        if protocol == "udp":
            if not row.get("entry_port") and not loopback:
                raise Problem("跨机器的 UDP 线路需要指定入口端口")
            local = (
                number(row["entry_port"], 1, 65535)
                if row.get("entry_port")
                else loopback_port(left, protocol, taken)
            )
        lines.append(
            f"path {i} {domain} {endpoint(left, local)} {endpoint(right, port)}"
        )
        weight = number(row.get("weight", "1"), 1, 1000)
        if weight != 1:
            lines.append(f"weight {i} {weight}")
        lines.extend(path_hints(i, row))
        use = row.get("use", "auto")
        if use not in ("auto", "standby", "off"):
            raise Problem("请选择自动、备用或禁用")
        if use != "off":
            pool.append(str(i))
        if use == "standby":
            standby.append(str(i))
    if not pool:
        raise Problem("至少保留一条自动或备用线路")
    lines.append("ip-pool " + ",".join(pool))
    if standby:
        lines.append("standby " + ",".join(standby))
    pin = str(values.get("pin", "0"))
    if pin != "0":
        if pin not in pool:
            raise Problem("只能固定到已启用的线路")
        lines.append("pin " + pin)
    return "\n".join(lines) + "\n"


def private(item, *, directory=False):
    info = item.lstat()
    if (
        info.st_uid != os.geteuid()
        or info.st_mode & 0o077
        or (directory and not stat.S_ISDIR(info.st_mode))
        or (
            not directory
            and (
                not stat.S_ISREG(info.st_mode)
                or info.st_nlink != 1
                or info.st_size > 65536
            )
        )
    ):
        raise Problem("请检查隧道目录和文件的所有者、私有权限及链接")


def read_endpoint(root, side):
    directory = root / side
    private(directory, directory=True)
    config = directory / "flayer.local.conf"
    private(config)
    private(directory / "tunnel.key")
    parsed = {}
    for key, args in rows(config.read_text(encoding="utf-8")):
        if key not in DIRECTIVES:
            raise Problem("该配置需要以命名节点方式打开")
        if key == "quota":
            if len(args) != 2 or not FILENAME.fullmatch(args[1]):
                raise Problem("保存的流量包需要位于当前端点目录")
            private(directory / args[1])
        parsed.setdefault(key, []).append(args)
    if (
        parsed.get("role") != [[side]]
        or parsed.get("key-file") != [["tunnel.key"]]
        or len(parsed.get("service", [])) != 1
        or len(parsed["service"][0]) != 1
        or not parsed.get("ip-pool")
        or not parsed.get("path")
    ):
        raise Problem("隧道配置有误，请检查端点和配对密钥")
    return config, parsed


def local_mapping(entry, exit):
    def split(value):
        ip, port = value.rsplit(":", 1)
        return ip.strip("[]"), port

    listen, port = split(entry["service"][0][0])
    target, destination = split(exit["service"][0][0])
    return mapping(
        {
            "listen": listen,
            "port": port,
            "target": target,
            "destination": destination,
            "protocol": entry["protocol"][0][0],
            "sources": ",".join(parts[0] for parts in entry.get("rule", [])),
        }
    )


class Tunnels:
    def __init__(self, sessions):
        self.sessions = sessions
        self.root = sessions.root / "tunnels"

    def names(self):
        try:
            private(self.root, directory=True)
        except FileNotFoundError:
            return []
        names = []
        for folder in self.root.iterdir():
            if not re.fullmatch(r"[\w -]{1,40}", folder.name):
                continue
            if not folder.is_symlink() and folder.is_dir():
                names.append(folder.name)
        return sorted(names)

    def create(self, body, hardware):
        name = session_name(body.get("name"))
        text = manifest(body.get("values"), hardware, body.get("plaintext"))
        self.sessions.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.sessions.read()
        self.root.mkdir(mode=0o700, exist_ok=True)
        names = self.names()
        if name in names:
            raise Problem("隧道名称已存在，可直接打开已保存的隧道或换名创建")
        if len(names) >= 128:
            raise Problem("当前目录已保存 128 个隧道")
        with tempfile.NamedTemporaryFile(
            mode="w", dir=self.sessions.temp, encoding="utf-8"
        ) as draft:
            draft.write(text)
            draft.flush()
            r = subprocess.run(
                [self.sessions.binary, "pair", draft.name, self.root / name],
                capture_output=True,
                timeout=8,
                check=False,
            )
        if r.returncode:
            raise Problem("生成失败，请检查端口冲突、转发回路、目录和线路地址")
        return name

    def inspect(self, name):
        name = session_name(name)
        if name not in self.names():
            raise Problem("找不到已保存的隧道")
        root = self.root / name
        private(root, directory=True)
        configs = {}
        for side in SIDES:
            if (root / side).is_symlink():
                raise Problem("隧道目录不能使用链接")
            if (root / side).exists():
                path, data = read_endpoint(root, side)
                proc = subprocess.run(
                    [self.sessions.binary, "check", path],
                    capture_output=True,
                    check=False,
                    timeout=5,
                )
                if proc.returncode:
                    raise Problem("端点配置或密钥不可用，请用 flayer check 核对")
                configs[side] = (path, data)
        if not configs:
            raise Problem("找不到入口或出口配置")
        if len(configs) == 2:
            identities = set()
            for path, _ in configs.values():
                identity = subprocess.run(
                    [self.sessions.binary, "id", path.with_name("tunnel.key")],
                    capture_output=True,
                    check=False,
                    timeout=5,
                )
                if identity.returncode or not identity.stdout.strip():
                    raise Problem("无法验证两端的配对密钥")
                identities.add(identity.stdout.strip())
            if len(identities) != 1:
                raise Problem("两端的配对密钥不一致，请核对入口与出口的私有目录")
        roles = list(configs)
        data = configs[roles[0]][1]
        cipher = data.get("cipher", [[DEFAULT_CIPHER]])[0][0]
        protocol = data["protocol"][0][0]
        for _, cfg in configs.values():
            if (
                cfg.get("cipher", [[DEFAULT_CIPHER]])[0][0] != cipher
                or cfg["protocol"][0][0] != protocol
            ):
                raise Problem("两端的加密方式和应用协议必须一致")
        policies = {args[-2] for args in data.get("rule", [])}
        return {
            "name": name,
            "directory": str(root.absolute()),
            "sides": roles,
            "cipher": cipher,
            "protocol": protocol,
            "policy": policies.pop() if len(policies) == 1 else None,
            "paths": len(data["path"]),
        }, configs
