"""Edit a local quota without copying its counter or sending it to the peer."""

import re
import secrets
import socket
import subprocess

from validation import Problem, number

FILENAME = re.compile(r"[A-Za-z0-9_-]{1,40}\.quota")
SERVERS = ("relay", "transit", "rendezvous")
SIZES = re.compile(r"[0-9]{1,16}(?:B|[KMGTP]i?B)?")


def command(node, *args):
    result = subprocess.run(
        [node.binary, "quota", *args],
        capture_output=True,
        text=True,
        check=False,
        timeout=5,
    )
    if result.returncode:
        if "billing cycle changed" in result.stderr:
            raise Problem("流量包或账期已经更新。请重新打开后再试")
        if "interface counters" in result.stderr:
            raise Problem("读取网卡计数失败，请确认名称和系统权限")
        if args[0] == "show":
            raise Problem("无法读取流量包，请检查文件和私有权限")
        raise Problem("请检查总量、预留量、账单日与时区。新建时请使用未占用的名称")
    return dict(word.split("=", 1) for word in result.stdout.split()[1:])


def arguments(settings):
    if (
        not isinstance(settings, dict)
        or set(settings)
        != {"limit", "reserve", "used", "day", "direction", "offset", "interface"}
        or not all(isinstance(s, str) and len(s) <= 32 for s in settings.values())
    ):
        raise Problem("请完整填写流量包设置")
    for field in ("limit", "reserve", "used"):
        if field == "used" and not settings[field]:
            continue
        if not SIZES.fullmatch(settings[field]):
            raise Problem("容量请填整数，可加单位，例如 500GB 或 1TiB")
    number(settings["day"], 0, 31)
    if settings["direction"] not in ("tx", "rx", "both"):
        raise Problem("请选择计量方向")
    if not re.fullmatch(r"[+-][0-9]{2}:[0-9]{2}", settings["offset"]):
        raise Problem("请输入 UTC 时差，例如 +08:00")
    if not re.fullmatch(r"[a-zA-Z0-9_.:-]{0,31}", settings["interface"]):
        raise Problem("请检查网卡名称")
    args = [
        "--reserve",
        settings["reserve"],
        "--day",
        settings["day"],
        "--direction",
        settings["direction"],
        "--utc-offset",
        settings["offset"],
        "--interface",
        settings["interface"] or "-",
    ]
    if settings["used"]:
        args.extend(["--used", settings["used"]])
    return args


def parse_group(text, available):
    if text == "all":
        return available
    if not isinstance(text, str) or not re.fullmatch(
        r"[0-9]{1,2}(?:,[0-9]{1,2}){0,31}", text
    ):
        raise Problem("请用英文逗号分隔线路编号，例如 1,2")
    ids = text.split(",")
    selected = {number(i, 1, 32) for i in ids}
    if len(selected) != len(ids) or not selected <= available:
        raise Problem("有重复或不存在的线路编号")
    return selected


def handle(node, body, *, check_size=None):
    role = node.meta["role"]
    if role not in ("entry", "exit", *SERVERS):
        raise Problem("此进程没有可切换的隧道线路")
    previous = node.editable_config(body.get("revision"))
    server = role in SERVERS
    available = {0} if server else {p["id"] for p in node.describe(True)["paths"]}
    selected = number(str(body.get("id")), 0, 32)
    if selected not in available:
        raise Problem("请先选择运行中的线路")
    try:
        lines = previous.decode().splitlines(keepends=True)
    except UnicodeError as exc:
        raise Problem("配置需要使用有效的 UTF-8 格式") from exc
    position = None
    occupied = set()
    current = {selected}
    filename = None
    for index, line in enumerate(lines):
        words = line.partition("#")[0].split()
        if words[:1] != ["quota"]:
            continue
        group = parse_group(words[1], available)
        if selected in group:
            position = index
            current = group
            filename = words[2]
            if not FILENAME.fullmatch(filename):
                raise Problem("该流量包由外部文件管理。请使用 flayer quota update 调整")
        else:
            occupied.update(group)
    action = body["action"]

    def names(group):
        return "all" if server else ",".join(map(str, sorted(group)))

    if action == "quota-info":
        existing = (
            command(node, "show", node.path.with_name(filename)) if filename else None
        )
        return {
            "name": filename[:-6] if filename else "",
            "profile": existing,
            "paths": names(current),
            "available": names(available - occupied),
            "devices": [
                dev
                for _, dev in socket.if_nameindex()
                if re.fullmatch(r"[a-zA-Z0-9_.:-]{1,31}", dev)
            ],
        }
    remove = action == "quota-remove"
    attach = action == "quota-attach"
    if remove:
        if not filename or body.get("confirm") is not True:
            raise Problem("请确认要解除整组线路的限制")
        del lines[position]
        node.commit_change(previous, "".join(lines).encode(), selected)
        return {"ok": True}
    paths = parse_group(body.get("paths"), available)
    if selected not in paths or paths & occupied:
        raise Problem("需包含当前线路，并且每条线路只能绑定一个流量包")
    new = not filename
    if new:
        label = body.get("name")
        if not label and not attach:
            label = "pool-" + secrets.token_hex(4)
        if not isinstance(label, str) or not FILENAME.fullmatch(label + ".quota"):
            raise Problem("包名请使用 1 到 40 位英文字母、数字、短横线或下划线")
        filename = label + ".quota"
    elif attach:
        raise Problem("请先解除旧流量包")
    file = node.path.with_name(filename)
    if attach:
        command(node, "show", file)
    else:
        settings = body.get("settings")
        args = arguments(settings)
        if not new:
            revision = str(number(str(body.get("profile_revision")), 1, 2**53 - 1))
            args = ["--expect-revision", revision, "--limit", settings["limit"], *args]
    changed = new or current != paths
    if changed:
        if new:
            if lines and not lines[-1].endswith("\n"):
                lines[-1] += "\n"
            lines.append(f"quota {names(paths)} {filename}\n")
        else:
            comment = lines[position].partition("#")
            suffix = " #" + comment[-1].rstrip("\r\n") if comment[1] else ""
            lines[position] = f"quota {names(paths)} {filename}{suffix}\n"
        updated = "".join(lines).encode()
        if check_size:
            check_size(updated)
        if new and not attach:
            command(node, "create", file, settings["limit"], *args)
        node.commit_change(previous, updated, selected)
    if not new:
        try:
            command(node, "update", file, *args)
        except (OSError, Problem, subprocess.SubprocessError):
            if changed:
                node.commit_change(updated, previous, selected)
            raise
        node.refresh()
    return {"ok": True, "name": filename[:-6]}
