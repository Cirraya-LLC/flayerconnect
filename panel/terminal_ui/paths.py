"""Choose tunnel addresses, edit path preferences and replace endpoints."""

from node_config import PATH_HINTS
from sessions import endpoint
from tunnels import address_list, address_pairs, expand_paths, interfaces
from validation import Problem, number

from .prompts import LOCAL, choice, integer, prompt, safe, yes
from .topology import amount, hint_summary, status


def path_number(label, lo, hi, default):
    """Keep the usual numeric shortcut while offering optional path settings."""
    while True:
        raw = prompt(label + "，输入 b 可设置带宽和成本", default)
        if raw.lower() == "b":
            return integer(label, lo, hi, default), True
        try:
            return str(number(raw, lo, hi)), False
        except Problem:
            print(f"请输入 {lo} 到 {hi} 之间的整数。")


def edit_hints(path=None):
    path = path or {}
    hints = {}
    for key, field, label in (
        (
            "capacity",
            "capacity_kbps",
            "参考带宽 kbit/s，1 Mbit/s = 1000 kbit/s，- 表示未知",
        ),
        ("cost", "cost", "相对成本，越小越便宜，默认 0"),
    ):
        original = path.get(field, 0)
        while True:
            raw = prompt(label, "-" if key == "capacity" and not original else original)
            try:
                value = (
                    0
                    if key == "capacity" and raw == "-"
                    else number(raw, *PATH_HINTS[key])
                )
                if value != original:
                    hints[key] = str(value) if value else ""
                break
            except Problem:
                lo, hi = PATH_HINTS[key]
                print(f"请输入 {lo} 到 {hi} 之间的整数。")
    return hints


def show_interfaces(binary):
    result = interfaces(binary)
    if not result:
        print("没有可用的本机 IP，可手工填写。")
    for i, item in enumerate(result, 1):
        local = "（回环）" if item["loopback"] else ""
        print(f"  {i}  {item['device']}   {item['ip']}{local}")
    return result


def pool_address(binary, label, default, remaining):
    while True:
        value = prompt(label + "，? 查看本机地址", default)
        try:
            if value == "?":
                items = show_interfaces(binary)
                if not items:
                    continue
                key = prompt("选择编号，可用逗号分隔，0 返回手填")
                if key == "0":
                    continue
                chosen = key.replace("，", ",").split(",")
                value = ",".join(
                    items[number(i.strip(), 1, len(items)) - 1]["ip"] for i in chosen
                )
            addresses = address_list(value)
            if len(addresses) > remaining:
                raise Problem(f"当前还可添加 {remaining} 条线路")
            return ",".join(map(str, addresses))
        except Problem as error:
            print(error)


def pool_wizard(console, protocol, remote):
    paths = []
    print("多个 IP 用逗号分隔，按顺序配对。只填一个 IP 的一侧会重复使用。")
    while len(paths) < 32:
        i = len(paths) + 1
        print(f"线路 {i}")
        default = paths[-1]["entry"] if paths else ("?" if remote else LOCAL)
        left = pool_address(console.binary, "入口 IP", default, 32 - len(paths))
        default = paths[-1]["exit"] if paths else (None if remote else left)
        while True:
            right = pool_address(console.binary, "出口 IP", default, 32 - len(paths))
            try:
                count = len(address_pairs(left, right))
                break
            except Problem as error:
                print(error)
                default = None
        if count > 1:
            print(f"将添加 {count} 条线路，从填写的端口开始，每条递增 2。")
        highest = 65535 - 2 * (count - 1)
        port = integer("出口隧道端口", 1, highest, 24001 + 2 * (i - 1))
        local = (
            integer("入口隧道端口", 1, highest, 24002 + 2 * (i - 1))
            if protocol == "udp"
            else ""
        )
        weight, custom = path_number("权重，越大越优先", 1, 1000, 1)
        hints = edit_hints() if custom else {}
        use = {"1": "auto", "2": "standby", "3": "off"}[
            choice("1 自动    2 只作备用    3 排除并停止探测", list("123"), "1")
        ]
        domain = prompt("故障域，同一物理线路可填相同英文名，留空按编号区分")
        row = {"entry": left, "exit": right, "port": port, "entry_port": local}
        for item in expand_paths(row, protocol):
            if count > 1:
                print(
                    f"  {len(paths) + 1}  {endpoint(item['entry'], item['entry_port'] or 0)} → {endpoint(item['exit'], item['port'])}"
                )
            paths.append(
                {**item, "weight": weight, "use": use, "domain": domain, **hints}
            )
        if len(paths) == 32 or not yes("继续添加 IP 线路？"):
            break
    enabled = [str(i) for i, p in enumerate(paths, 1) if p["use"] != "off"]
    if not enabled:
        raise Problem("至少保留一条自动或备用线路")
    pin = (
        choice("固定到线路编号，0 自动选择", ["0", *enabled], "0")
        if len(enabled) > 1
        else "0"
    )
    return paths, pin


def show_addresses(console, n):
    addresses = console.action({"action": "path-addresses", "node": n["name"]})[
        "addresses"
    ]
    print("IP 池   本机地址 → 对端地址    TCP 动态源端口记作 0")
    for p in n["paths"]:
        item = addresses[str(p["id"])]
        fixed = " 固定" if p.get("pinned") else ""
        print(f"  {p['id']}  {safe(item['local'])} → {safe(item['peer'])}")
        print(
            f"     {status(p, n)}{fixed}   权重 {p['weight']}   评分 {p['score']:.2f}"
        )
    return addresses


def change_path(console, n):
    if not n["paths"]:
        print("这个进程没有可设置的隧道线路。")
        return
    if n["ip_pool"]:
        show_addresses(console, n)
    paths = {str(p["id"]): p for p in n["paths"]}
    p = paths[choice("选择要查看的线路编号", paths, next(iter(paths)))]
    print(
        f"线路 {p['id']}  惩罚 {p['penalty_ms']} ms  权重 {p['weight']}  已用 {p['tx_bytes']} B / {p.get('limit', '不限')}"
    )
    print(
        "仅作备用" if p["standby"] else "普通线路",
        hint_summary(p.get("capacity_kbps"), p.get("cost")),
    )
    if not n["edit"]:
        print(
            "该线路由组网文件管理。"
            if n.get("mesh")
            else "当前为只读，重新启动菜单时加 --edit 可编辑手工线路。"
        )
        return
    penalty = integer("惩罚毫秒数，越大越不优先", 0, 60000, p["penalty_ms"])
    weight, custom = path_number(
        "优选和分流权重" if n["ip_pool"] else "分流时的相对权重", 1, 1000, p["weight"]
    )
    hints = edit_hints(p) if custom else {}
    raw = prompt("累计发送上限，单位 B。- 表示不限，0 表示停发", p.get("limit", "-"))
    limit = None if raw == "-" else str(number(raw, 0, 2**64 - 1))
    standby = yes("仅在普通线路全部不可用时启用？", bool(p["standby"]))
    options = {}
    partner = {}
    if n["ip_pool"]:
        initial = "2" if p["pinned"] else ("1" if p["in_pool"] else "3")
        use = choice(
            "1 参与自动选择    2 只用此 IP    3 排除并停止探测", list("123"), initial
        )
        options = {"in_pool": use != "3", "pinned": use == "2"}
        if use == "2":
            print("固定后其他线路停止探测，该 IP 故障时不会自动切换。")
        if "partner" in n and yes("同时应用到本机运行的配对端点？", True):
            partner = {"partner": n["partner"]["revision"]}
    if limit is not None and int(limit) <= p["tx_bytes"]:
        print("上限已达到，应用后会停止这条线路的发送和探测。")
    print(
        f"惩罚 {penalty} ms　权重 {weight}　上限 {amount(limit)}　{'仅作备用' if standby else '普通线路'}"
    )
    if hints:
        print(
            hint_summary(
                hints.get("capacity", p.get("capacity_kbps")),
                hints.get("cost", p.get("cost")),
            )
        )
    if yes("写入本机配置并立即应用？"):
        console.action(
            {
                "node": n["name"],
                "action": "path",
                "revision": n["revision"],
                **partner,
                "settings": {
                    "id": p["id"],
                    "penalty": penalty,
                    "weight": weight,
                    "limit": limit,
                    "standby": standby,
                    **hints,
                    **options,
                },
            }
        )
        print("线路设置已生效。")


def replace_ip(console, node):
    addresses = show_addresses(console, node)
    selected = choice("更换哪条线路的地址", addresses, next(iter(addresses)))
    original = addresses[selected]
    print("请填 IP 和端口。IPv6 用方括号包围，TCP 主动连接一侧保留端口 0。")
    new = {
        "local": prompt("本机地址", original["local"]),
        "peer": prompt("对端地址", original["peer"]),
    }
    if new == original:
        print("地址没有变化。")
        return
    params = {
        "action": "replace-ip",
        "node": node["name"],
        "revision": node["revision"],
        "settings": {"id": int(selected)},
        "addresses": new,
    }
    if "partner" in node and yes("同时更新本机对端？", True):
        params["partner"] = node["partner"]["revision"]
    print("线路将重新探测。请确保有其他可用线路，或允许业务短暂中断。")
    if yes("确认更换 IP？"):
        console.action(params)
        print("地址已更换，请等待探测。")
