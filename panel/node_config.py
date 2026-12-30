"""Read and edit node settings. Native flayer check validates the complete draft."""

import hashlib
import os
import stat
import subprocess
import tempfile
from pathlib import Path

from validation import Problem, number

PATH_HINTS = {"capacity": (1, 1_000_000_000), "cost": (0, 1_000_000)}


def path_hints(path, settings):
    for name, bounds in PATH_HINTS.items():
        if settings.get(name) not in ("", None):
            yield f"{name} {path} {number(str(settings[name]), *bounds)}"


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
