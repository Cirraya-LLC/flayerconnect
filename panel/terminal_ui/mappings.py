"""Create, save, open and delete single-host port mappings."""

from sessions import LIMITS, endpoint, mapping, port_range, port_text, session_name

from .prompts import LOCAL, address, ask_ports, choice, integer, prompt, yes


def edit_mapping(previous=None):
    values = dict(previous or {})
    print("可填单个端口或等长范围，例如 18080-18082 → 8080-8082，最多 256 个端口。")
    local = ask_ports("本地端口（客户端要连接的端口）", values.get("port"))
    dest = ask_ports(
        "目标端口（服务实际监听的端口）", values.get("destination"), len(local)
    )
    values["port"] = port_text(local)
    values["destination"] = port_text(dest)
    values["target"] = address("目标 IP", values.get("target", LOCAL))
    protocols = {"1": "tcp", "2": "udp", "3": "both"}
    default = next(
        k for k, v in protocols.items() if v == values.get("protocol", "tcp")
    )
    values["protocol"] = protocols[
        choice("1 TCP   2 UDP   3 同时使用", protocols, default)
    ]
    values.setdefault("listen", LOCAL)
    values.setdefault("sources", "")
    if yes("设置监听 IP、来源限制、超时和并发数？"):
        values["listen"] = address("监听 IP", values["listen"])
        scope = prompt(
            "允许的来源网段，逗号分隔。回环地址可用 - 清空", values["sources"] or "-"
        )
        values["sources"] = "" if scope == "-" else scope
        for k, label in zip(
            LIMITS,
            ("TCP 连接超时 (ms)", "UDP 空闲超时 (ms)", "最大并发数"),
            strict=True,
        ):
            default, lo, hi = LIMITS[k]
            values[k] = integer(label, lo, hi, values.get(k, default))
    return mapping(values)


def show_mapping(values):
    listen = endpoint(values["listen"], values["port"])
    target = endpoint(values["target"], values["destination"])
    proto = "TCP + UDP" if values["protocol"] == "both" else values["protocol"].upper()
    print(f"\n  {proto}  {listen} → {target}")
    count = len(port_range(values["port"]))
    if count > 1:
        print(f"  端口映射 {count * (2 if values['protocol'] == 'both' else 1)} 条")
    print(
        "  允许来源 "
        + (values["sources"] or "仅本机回环")
        + "   固定转发，不附加加密。"
    )


def saved(console):
    console.action({"action": "refresh"})
    catalog = console.state("")["sessions"]
    names = catalog["names"]
    if not names:
        print("尚无已保存的会话。新建转发时可选择保存。")
        return
    for i, name in enumerate(names, 1):
        print(f"  {i}. {name}")
    i = int(integer("选择会话编号，0 返回", 0, len(names)))
    if not i:
        return
    name = names[i - 1]
    values = console.action({"action": "load", "name": name})["values"]
    show_mapping(values)
    key = choice("1 打开   2 修改或另存   3 删除   0 返回", list("1230"), "1")
    if key == "3":
        if yes(f"删除已保存的 {name}？运行中的连接不受影响。"):
            console.action(
                {"action": "delete", "name": name, "revision": catalog["revision"]}
            )
            print("已删除 " + name)
    elif key == "2":
        new_mapping(console, name, values)
    elif key == "1":
        open_mapping(console, name, values)


def open_mapping(console, name, values):
    result = console.action({"action": "open", "name": name, "values": values})
    print(
        f"已打开 {result['name']}。请在另一窗口访问 {endpoint(values['listen'], values['port'])}。"
    )
    print("此进程持续运行，选 3 管理连接，退出控制台将结束转发。")


def new_mapping(console, name="", previous=None):
    print("\n端口转发　直接回车接受方括号内的值，输入 q 可取消。")
    while True:
        values = edit_mapping(previous)
        show_mapping(values)
        action = choice(
            "1 立即打开   2 保存并打开   3 只保存   4 修改   0 返回", list("12340"), "1"
        )
        if action == "4":
            previous = values
            continue
        if action == "0":
            return
        if action in {"2", "3"}:
            name = session_name(
                prompt("会话名称", name or f"{values['protocol']}-{values['port']}")
            )
            catalog = console.state("")["sessions"]
            if name in catalog["names"] and not yes("覆盖已保存的同名会话？"):
                return
            console.action(
                {
                    "action": "save",
                    "name": name,
                    "values": values,
                    "revision": catalog["revision"],
                    "replace": name in catalog["names"],
                }
            )
            print("已保存 " + name)
        if action != "3":
            open_mapping(console, name, values)
        return
