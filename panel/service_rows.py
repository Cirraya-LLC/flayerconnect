"""One tunnel service model for both wizards, saved pairs and live changes."""

import ipaddress

from budget import parse_group
from sessions import PARAMETERS, endpoint, mapping, port_range, unicast
from validation import Problem, number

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
REQUIRED = PARAMETERS - {"protocol"}
RATES = ("upload", "download", "source_rate")
FIELDS = REQUIRED | {"policy", "allowed", "backups", *RATES}
MAX_SERVICES = 256
MAX_CONFIG = 65536
MAX_RATE = 1_000_000_000


def check_size(content):
    if len(content) > MAX_CONFIG:
        raise Problem("隧道配置超过 64 KiB，请减少端口、来源规则或注释")


def rates(row):
    result = {}
    for field in RATES:
        value = row.get(field, "")
        try:
            if not isinstance(value, str):
                raise TypeError
            rate = number(value or "0", 0, MAX_RATE)
        except (TypeError, Problem) as exc:
            raise Problem("限速须填写 0 到 1000000000 之间的整数，单位 KiB/s") from exc
        if rate:
            result[field] = str(rate)
    return result


def backup_ranges(text, protocol, count):
    if text == "":
        return []
    if protocol != "tcp" or not isinstance(text, str) or len(text.split(",")) > 7:
        raise Problem("只有 TCP 服务可以填写备用目标，每个服务最多 7 个")
    result = []
    for item in text.split(","):
        try:
            host, ports = item.strip().rsplit(":", 1)
            if ":" in host and not (host.startswith("[") and host.endswith("]")):
                raise ValueError
            result.append((unicast(host), port_range(ports, count=count)))
        except (ValueError, Problem) as exc:
            raise Problem("备用目标需要 IP 和等长端口范围，IPv6 地址加方括号") from exc
    return result


def backups(row):
    return row["backups"].split(",") if row.get("backups") else []


def expand(services, protocol, paths, *, first=1):
    """Assign IDs per port. ID zero is reserved for the legacy wire format."""
    if protocol not in ("tcp", "udp"):
        raise Problem("每个隧道选择一个应用协议")
    if not isinstance(services, list) or not services:
        raise Problem("请至少填写一条服务映射")
    expanded = []
    listeners = set()
    for row in services:
        if not isinstance(row, dict) or not REQUIRED <= row.keys() <= FIELDS:
            raise Problem("请填写完整的转发参数")
        app = mapping(
            {"protocol": protocol, **{k: row[k] for k in REQUIRED}}, tunnel=True
        )
        policy = row.get("policy", "auto")
        if not isinstance(policy, str) or policy not in MODE:
            raise Problem("请指定选路策略")
        allowed = row.get("allowed", "")
        if allowed == "":
            allowed = "all"
        if allowed != "all":
            ids = parse_group(allowed, paths)
            allowed = ",".join(map(str, sorted(ids)))
        local = port_range(app["port"])
        remote = port_range(app["destination"])
        if len(expanded) + len(local) > MAX_SERVICES:
            raise Problem("每个隧道展开后最多 256 个服务端口")
        sources = app["sources"] or (
            "::1/128" if ":" in app["listen"] else "127.0.0.0/8"
        )
        limits = rates(row)
        fallback = backup_ranges(row.get("backups", ""), protocol, len(local))
        for offset, (port, destination) in enumerate(zip(local, remote, strict=True)):
            listener = app["listen"], port
            if listener in listeners:
                raise Problem("不同服务不能使用相同的监听地址和端口")
            listeners.add(listener)
            identifier = first + len(expanded)
            if identifier > 65535:
                raise Problem("服务编号已用尽，无法继续在线添加")
            targets = [endpoint(host, ports[offset]) for host, ports in fallback]
            if (
                len(set(targets)) != len(targets)
                or endpoint(app["target"], destination) in targets
            ):
                raise Problem("主目标和备用目标的地址端口组合不能重复")
            expanded.append(
                {
                    "id": identifier,
                    "listen": app["listen"],
                    "port": str(port),
                    "target": app["target"],
                    "destination": str(destination),
                    "sources": sources,
                    "policy": policy,
                    "allowed": allowed,
                    **limits,
                    **({"backups": ",".join(targets)} if targets else {}),
                }
            )
    return expanded


def directives(services, side=None):
    """Emit the pair manifest, or just one side for an incremental reload."""
    for row in services:
        prefix = f"{row['id']} " if row["id"] else ""
        left = endpoint(row["listen"], row["port"])
        right = endpoint(row["target"], row["destination"])
        address = {"entry": left, "exit": right, None: f"{left} {right}"}[side]
        yield f"service {prefix}{address}"
        if row.get("upload") or row.get("download"):
            yield f"rate {prefix}{row.get('upload', '0')} {row.get('download', '0')}"
        if side != "entry":
            for target in backups(row):
                yield f"backend {prefix}{target}"
        if side != "exit":
            if row.get("source_rate"):
                yield f"source-rate {prefix}{row['source_rate']}"
            for source in row["sources"].split(","):
                yield f"rule {prefix}{source} {row['policy']} {row['allowed']}"


def split_address(value):
    address, port = value.rsplit(":", 1)
    return str(ipaddress.ip_address(address.strip("[]"))), str(int(port))


def read(configs):
    """Join native, checked files by ID, never by their physical line order."""
    result = {}
    limits = None
    for side, (_, data) in configs.items():
        if len(data["service"]) > MAX_SERVICES:
            raise Problem("每个隧道展开后最多 256 个服务端口")
        host, port = (
            ("listen", "port") if side == "entry" else ("target", "destination")
        )
        for parts in data["service"]:
            identifier = int(parts[0]) if len(parts) == 2 else 0
            row = result.setdefault(identifier, {"id": identifier})
            row[host], row[port] = split_address(parts[-1])
        accepted = {
            int(args[0]) if len(args) == 3 else 0: rates(
                {"upload": args[-2], "download": args[-1]}
            )
            for args in data.get("rate", [])
        }
        if limits is not None and limits != accepted:
            raise Problem("两端的服务限速不一致，请核对入口和出口配置")
        limits = accepted
        for identifier, values in accepted.items():
            result[identifier].update(values)
        for args in data.get("source-rate", []):
            identifier = int(args[0]) if len(args) == 2 else 0
            result[identifier].update(rates({"source_rate": args[-1]}))
        for args in data.get("backend", []):
            row = result[int(args[0]) if len(args) == 2 else 0]
            row["backups"] = ",".join(
                [*backups(row), endpoint(*split_address(args[-1]))]
            )
    if len(configs) == 2 and any(
        "listen" not in row or "target" not in row for row in result.values()
    ):
        raise Problem("两端的服务编号不一致，请检查入口和出口配置")
    if "entry" in configs:
        rules = configs["entry"][1]["rule"]
        for identifier, row in result.items():
            matched = [
                args[-3:]
                for args in rules
                if len(args) == 3 or int(args[0]) == identifier
            ]
            row["sources"] = ",".join(parts[0] for parts in matched)
            if len({tuple(parts[1:]) for parts in matched}) == 1:
                row["policy"], row["allowed"] = matched[0][1:]
            else:
                # Do not flatten a manually written, source-specific policy.
                row["rules"] = matched
    return [result[key] for key in sorted(result)]


def check_targets(mappings, listeners):
    """A local target must not feed a service or transport listener."""
    for app in mappings:
        targets = [
            (app["target"], app["destination"]),
            *map(split_address, app["backups"]),
        ]
        if listeners.intersection(targets):
            raise Problem("请检查地址、端口冲突和转发回路")


def local_maps(services, protocol, configs):
    """Validate the same-host mapping graph, including ordinary port sessions."""
    listeners = {(row["listen"], row["port"]) for row in services}
    # In particular a UDP target must not send back into the entry path bind.
    listeners.update(
        split_address(path[2]) for _, data in configs.values() for path in data["path"]
    )
    result = []
    for row in services:
        app = mapping({"protocol": protocol, **{k: row[k] for k in REQUIRED}})
        app["backups"] = backups(row)
        result.append(app)
    check_targets(result, listeners)
    return result


def revise(previous, side, additions, remove, *, pause=False):
    """Replace directives scoped to one ID. Preserve unrelated lines and comments."""
    changes = list(directives(additions, side))
    if pause:
        changes = [line for line in changes if not line.startswith("rule ")]
    updated = previous
    if remove is not None:
        kept = []
        for line in previous.splitlines(keepends=True):
            text, marker, comment = line.partition(b"#")
            parts = text.split()
            if (
                parts
                and parts[0]
                in (b"service", b"rule", b"rate", b"source-rate", b"backend")
                and int(parts[1]) == remove
            ):
                if marker:
                    kept.append(marker + comment)
            else:
                kept.append(line)
        updated = b"".join(kept)
    if changes:
        updated += (b"" if updated.endswith(b"\n") else b"\n") + (
            "\n".join(changes) + "\n"
        ).encode()
    check_size(updated)
    return updated


def edit(previous, patch, protocol, paths):
    if "policy" not in previous:
        raise Problem("此服务有手工来源规则，请用原生配置修改")
    if not isinstance(patch, dict) or not patch.keys() <= FIELDS:
        raise Problem("请填写完整的转发参数")
    if any(
        isinstance(patch.get(key), str) and "-" in patch[key]
        for key in ("port", "destination", "backups")
    ):
        raise Problem("修改时每个编号只对应一个端口。要添加范围，请新增服务")
    row = {k: v for k, v in previous.items() if k in FIELDS}
    row.update(patch)
    return expand([row], protocol, paths, first=previous["id"])[0]


def plan(body, services, protocol, paths, highest, previous):
    """Validate a live change and prepare ordered reloads before any write."""
    action = body["action"]
    remove, additions = None, []
    order = ("exit", "entry")
    pause = False
    if action == "tunnel-add":
        additions = expand([body["service"]], protocol, paths, first=highest + 1)
        services = [*services, *additions]
        if len(services) > MAX_SERVICES:
            raise Problem("每个隧道展开后最多 256 个服务端口")
    else:
        remove = number(str(body["id"]), 1, 65535)
        old = next((row for row in services if row["id"] == remove), None)
        if old is None or body["confirm"] is not True:
            raise Problem("请选择并确认要修改或移除的服务编号")
        services = [row for row in services if row["id"] != remove]
        order = ("entry", "exit")
        if action == "tunnel-edit":
            new = edit(old, body["service"], protocol, paths)
            additions = [new]
            # A source allowed by just one version must never gain access to
            # the other target while the two processes reload separately.
            access = ("listen", "port", "sources")
            target = ("target", "destination", "backups")
            pause = any(old[k] != new[k] for k in access) and any(
                old.get(k) != new.get(k) for k in target
            )
            if pause and not any(row["sources"] for row in services):
                # An entry must have at least one rule. Never synthesize a
                # permissive catch-all rule just to keep the config valid.
                raise Problem("此隧道只有一个授权服务，请分开修改监听或来源与目标")
            services.append(new)
            order = tuple(
                side
                for side in order
                if list(directives([old], side)) != list(directives([new], side))
            )
        elif not services:
            raise Problem("请确认要移除的服务编号，并至少保留一个服务")
    drafts = {side: revise(previous[side], side, additions, remove) for side in order}
    if pause:
        # Bind the requested listener before changing the exit. Removing
        # scoped rules denies all traffic to this ID until the final reload.
        paused = revise(previous["entry"], "entry", additions, remove, pause=True)
        return services, [
            ("entry", paused),
            ("exit", drafts["exit"]),
            ("entry", drafts["entry"]),
        ]
    return services, list(drafts.items())
