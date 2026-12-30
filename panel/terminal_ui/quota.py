"""Display quota usage and build confirmed changes to a local package."""

import time

from validation import Problem

from .prompts import choice, integer, prompt, yes

DIRECTIONS = {"both": "收发合计", "tx": "仅发送", "rx": "仅接收"}


def timezone_offset(minutes):
    hours, rest = divmod(abs(int(minutes)), 60)
    return ("-" if int(minutes) < 0 else "+") + f"{hours:02d}:{rest:02d}"


def quota_amount(value, *, exact=False):
    if value is None:
        return None
    n = int(value)
    if exact:
        for base in (1000, 1024):
            for power in range(5, 0, -1):
                unit = base**power
                if n and n % unit == 0:
                    return f"{n // unit}{'BKMGTP'[power]}{'i' if base == 1024 else ''}B"
        return str(n)
    for suffix in ("B", "KB", "MB", "GB", "TB", "PB"):
        if n < 1000:
            return f"{n:.2f}".rstrip("0").rstrip(".") + " " + suffix
        n /= 1000


def quota_status(node):
    for row in node.get("quota", []):
        paths = ",".join(
            str(p["id"]) for p in node["paths"] if row["paths"] & (1 << (p["id"] - 1))
        )
        target = f"线路 {paths}" if paths else "全部中继流量"
        state = (
            "计量不可用"
            if row["unavailable"]
            else "已暂停"
            if row["blocked"]
            else "生效中"
        )
        mode = "整张网卡" if row["source"] == "interface" else "节点转发"
        reset = "不重置"
        if row["next_reset"]:
            stamp = time.gmtime(row["next_reset"] + row["offset"] * 60)
            reset = (
                time.strftime("%Y-%m-%d %H:%M", stamp)
                + " UTC"
                + timezone_offset(row["offset"])
                + " 重置"
            )
        print(f"流量包 · {target}   {state}   {mode} · {DIRECTIONS[row['direction']]}")
        print(
            f"  已用 {quota_amount(row['used'])} / {quota_amount(row['limit'])}   预留 {quota_amount(row['reserve'])}   可用 {quota_amount(0 if row['blocked'] else row['remaining'])}"
        )
        print(f"  {reset}   {row['used']:,} / {int(row['limit']):,} B")


def change_quota(console, node):
    quota_status(node)
    ids = [str(p["id"]) for p in node["paths"]]
    selected = int(choice("选择线路编号", ids, ids[0])) if ids else 0
    params = {"node": node["name"], "id": selected, "revision": node["revision"]}
    info = console.action({**params, "action": "quota-info"})
    profile = info["profile"] or {}
    if profile:
        print(
            f"流量包 {info['name']}   已用 {quota_amount(profile['used'])}，修改会影响共用此包的本机进程。"
        )
        if choice("1 调整流量包   2 解除整组限制", ("1", "2"), "1") == "2":
            if yes("解除后这组线路不再受此流量包限制。保留计数文件，确认解除？"):
                console.action({**params, "action": "quota-remove", "confirm": True})
                print("已解除流量包，原计数仍保留。")
            return
    attach = (
        not profile
        and choice("1 新建流量包   2 使用同目录的已有包", ("1", "2"), "1") == "2"
    )
    if not profile:
        params["name"] = prompt(
            "已有包名（不含后缀）"
            if attach
            else "包名（字母、数字、短横线或下划线，留空自动命名）"
        )
    params["paths"] = (
        prompt("共享线路编号，用逗号分隔。可选 " + info["available"], info["paths"])
        if ids
        else "all"
    )
    if attach:
        params["action"] = "quota-attach"
    else:
        print("容量用整数，可加 GB、TB 或 GiB。请为采样延迟和在途流量留出预留量。")
        limit = prompt(
            "套餐总量，例如 1TB", quota_amount(profile.get("limit"), exact=True)
        )
        reserve = prompt(
            "预留量", quota_amount(profile.get("reserve", "0"), exact=True)
        )
        used = prompt("按服务商校准已用量，留空保持实时计数")
        direction = choice(
            "both 收发合计   tx 仅发送   rx 仅接收",
            DIRECTIONS,
            profile.get("direction", "both"),
        )
        day = integer("每月几号重置（0 不重置）", 0, 31, profile.get("day", 1))
        offset = (
            prompt("账单 UTC 时差", timezone_offset(profile.get("offset", 0)))
            if int(day)
            else "+00:00"
        )
        device = ""
        if yes(
            "按本机网卡计量？会计入其他程序流量", profile.get("source") == "interface"
        ):
            print("可用网卡  " + "  ".join(info["devices"]))
            device = prompt("网卡名称", profile.get("interface"))
            if device not in info["devices"]:
                raise Problem("请从本机网卡列表中选择")
        params.update(
            action="quota-save",
            profile_revision=profile.get("revision"),
            settings={
                "limit": limit,
                "reserve": reserve,
                "used": used,
                "direction": direction,
                "day": str(day),
                "offset": offset,
                "interface": device,
            },
        )
    print("只修改当前节点。到限后会暂停整组线路，只有授权且健康的其他线路可以接管。")
    if yes("现在应用？", True):
        result = console.action(params)
        print("流量包已应用  " + result["name"])
        quota_status(console.state(node["name"])["current"])
