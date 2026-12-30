"""Private, paired tunnel deployments shared by both local consoles."""

import ipaddress
import os
import re
import socket
import stat
import subprocess
import tempfile

import service_rows
from budget import FILENAME
from node_config import PATH_HINTS, path_hints, rows
from sessions import endpoint, session_name
from validation import Problem, number

DEFAULT_CIPHER = "xchacha20-poly1305"
CIPHERS = {
    DEFAULT_CIPHER: "XChaCha20-Poly1305",
    "xsalsa20-poly1305": "XSalsa20-Poly1305",
    "aes-256-gcm": "AES-256-GCM",
    "none": "明文，仅认证",
}
SIDES = {"entry": "入口", "exit": "出口"}
FIELDS = {"entry", "exit", "port", "entry_port", "weight", "use", "domain", *PATH_HINTS}
# Only adjacent private key and quota files are allowed in a saved tunnel.
DIRECTIVES = {
    "role",
    "protocol",
    "cipher",
    "key-file",
    "device-key",
    "peer-key",
    "rekey-seconds",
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
    "tcp-window",
    "path-mtu",
    "rule",
    "service",
    "rate",
    "source-rate",
    "backend",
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
    common = {"protocol", "cipher", "auth", "rekey", "paths", "pin", "probe", "idle"}
    if not isinstance(values, dict) or "protocol" not in values:
        raise Problem("请填写隧道两端的端口和地址")
    protocol = values["protocol"]
    paths = values.get("paths")
    if not isinstance(paths, list) or not 1 <= len(paths) <= 32:
        raise Problem("IP 池需要 1 到 32 条线路")
    fields = values.keys() - common
    if fields == {"services"}:
        rows = values["services"]
    elif service_rows.REQUIRED <= fields <= service_rows.FIELDS:
        rows = [{key: values[key] for key in fields}]
    else:
        raise Problem("请填写隧道两端的端口和地址")
    services = service_rows.expand(rows, protocol, set(range(1, len(paths) + 1)))
    if "services" not in values and len(services) == 1:
        services[0]["id"] = 0
    cipher = values.get("cipher", DEFAULT_CIPHER)
    if not isinstance(cipher, str) or cipher not in CIPHERS:
        raise Problem("请选择支持的流量保护方式")
    auth = values.get("auth", "psk")
    if auth not in ("device", "psk"):
        raise Problem("请选择设备身份或预共享密钥")
    if auth == "device" and cipher == "none":
        raise Problem("设备身份模式要求加密")
    if cipher == "aes-256-gcm" and hardware.get("aes256gcm") != "1":
        raise Problem("本机不支持 AES-256-GCM，请使用默认加密")
    if cipher == "none" and plaintext is not True:
        raise Problem("关闭加密后内容可被读取，需要明确确认")
    probe = number(str(values.get("probe", "250")), 50, 5000)
    idle = number(str(values.get("idle", "10000")), probe, 60000)
    lines = [
        f"protocol {protocol}",
        f"cipher {cipher}",
        *service_rows.directives(services),
        f"probe-ms {probe}",
        f"idle-probe-ms {idle}",
    ]
    if auth == "device":
        lines.append("auth device")
    if "rekey" in values:
        rekey = values["rekey"]
        if auth != "device" or not isinstance(rekey, str):
            raise Problem("密钥轮换仅适用于设备身份，间隔为 5 到 86400 秒")
        lines.append(f"rekey-seconds {number(rekey, 5, 86400)}")
    pool, standby = [], []
    taken = {int(s[k]) for s in services for k in ("port", "destination")}
    taken.update(
        int(address.rsplit(":", 1)[1])
        for row in services
        for address in service_rows.backups(row)
    )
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
    text = "\n".join(lines) + "\n"
    # Neither generated endpoint may exceed the saved-config read limit.
    keys = (
        b"device-key device.key\npeer-key " + b"0" * 64 + b"\n"
        if auth == "device"
        else b"key-file tunnel.key\n"
    )
    service_rows.check_size(text.encode() + b"role entry\n" + keys)
    return text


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
                or info.st_size > service_rows.MAX_CONFIG
            )
        )
    ):
        raise Problem("请检查隧道目录和文件的所有者、私有权限及链接")


def read_endpoint(root, side):
    directory = root / side
    private(directory, directory=True)
    config = directory / "flayer.local.conf"
    private(config)
    parsed = {}
    for key, args in rows(config.read_text(encoding="utf-8")):
        if key not in DIRECTIVES:
            raise Problem("该配置需要以命名节点方式打开")
        if key == "quota":
            if len(args) != 2 or not FILENAME.fullmatch(args[1]):
                raise Problem("保存的流量包需要位于当前端点目录")
            private(directory / args[1])
        parsed.setdefault(key, []).append(args)
    if "device-key" in parsed:
        key, other = "device.key", "tunnel.key"
        # The native commands check the pin and derive the pair ID. Keep the
        # pin out of the parsed metadata passed to other console operations.
        peer = parsed.pop("peer-key", None)
        if peer == [["revoked"]]:
            raise Problem("设备配对已撤销，请改用命名节点管理")
        valid = peer and parsed["device-key"] == [[key]] and "key-file" not in parsed
    else:
        key, other = "tunnel.key", "device.key"
        valid = (
            parsed.get("key-file") == [[key]]
            and "peer-key" not in parsed
            and "rekey-seconds" not in parsed
        )
    if (
        parsed.get("role") != [[side]]
        or not parsed.get("service")
        or not parsed.get("ip-pool")
        or not parsed.get("path")
        or not valid
        or os.path.lexists(directory / other)
    ):
        raise Problem("隧道配置有误，请检查端点和配对密钥")
    try:
        private(directory / key)
    except FileNotFoundError as error:
        raise Problem("端点配置或密钥不可用，请用 flayer check 核对") from error
    return config, parsed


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
        modes = {
            "device" if "device-key" in data else "psk" for _, data in configs.values()
        }
        if len(modes) != 1:
            raise Problem("两端的配对密钥不一致，请核对入口与出口的私有目录")
        auth = modes.pop()
        if auth == "device" or len(configs) == 2:
            identities = set()
            for path, _ in configs.values():
                args = (
                    ("device-id", path)
                    if auth == "device"
                    else ("id", path.with_name("tunnel.key"))
                )
                identity = subprocess.run(
                    [self.sessions.binary, *args],
                    capture_output=True,
                    check=False,
                    timeout=5,
                )
                if identity.returncode or not re.fullmatch(
                    rb"[0-9a-f]{32}", identity.stdout.strip()
                ):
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
        services = service_rows.read(configs)
        policies = {args[-2] for args in data.get("rule", [])}
        # A pair negotiates the shorter interval, including a defaulted side.
        rekey = 0
        if auth == "device":
            rekey = min(
                int(cfg.get("rekey-seconds", [["3600"]])[0][0])
                for _, cfg in configs.values()
            )
        return (
            {
                "name": name,
                "directory": str(root.absolute()),
                "sides": roles,
                "cipher": cipher,
                "auth": auth,
                "rekey": rekey,
                "protocol": protocol,
                "policy": policies.pop() if len(policies) == 1 else None,
                "paths": len(data["path"]),
                "service_count": len(services),
                "numbered": services[0]["id"] != 0,
            },
            configs,
            services,
        )
