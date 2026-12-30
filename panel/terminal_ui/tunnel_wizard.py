"""Create a tunnel or open an existing pair of endpoints."""

import time

import service_rows
from service_rows import MODE
from sessions import port_range, port_text, session_name
from tunnels import CIPHERS, DEFAULT_CIPHER, SIDES, path_ip
from validation import Problem

from .paths import pool_wizard
from .prompts import (
    LOCAL,
    address,
    ask_ports,
    choice,
    choose_cipher,
    choose_policy,
    integer,
    prompt,
    safe,
    yes,
)
from .services import (
    external_service,
    manage_services,
    service_form,
    service_options,
    show_service,
)


def activate_tunnel(console, info, key, plaintext=False):
    if info["cipher"] == "none" and not plaintext:
        if not yes("该隧道会传输可读的明文，仍要打开？"):
            return
        plaintext = True
    side = {"1": "both", "2": "entry", "3": "exit"}[key]
    result = console.action(
        {
            "action": "tunnel-open",
            "name": info["name"],
            "side": side,
            "plaintext": plaintext,
        }
    )
    name = result["name"]
    print(
        "已打开 "
        + info["name"]
        + "  "
        + ("本机两端" if side == "both" else SIDES[side])
    )
    if side == "both":
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            console.action({"action": "refresh", "node": name})
            current = console.state(name)["current"]
            if current["live"]:
                print(f"已通过探测，当前可用 {current['live']} 条线路。")
                break
            time.sleep(0.06)
        else:
            print("尚未测通，请检查 IP 池、端口和对端地址。")
    print("选 3 管理进程和查看拓扑。")


def saved_tunnel(console):
    names = console.state("")["tunnels"]
    if not names:
        print("还没有隧道。按 8 新建，默认启用加密。")
        return
    for i, name in enumerate(names, 1):
        print(f"{i}  {name}")
    name = names[int(integer("选择已保存的隧道", 1, len(names))) - 1]
    info = console.action({"action": "tunnel-info", "name": name})
    print(
        f"{name}   {info['protocol'].upper()}   {CIPHERS[info['cipher']]}   {info['paths']} 条线路"
    )
    if info.get("auth") == "device":
        print(f"设备身份 · TLS 1.3   每 {info['rekey']} 秒轮换")
    if info.get("policy") in MODE:
        print("选路策略  " + MODE[info["policy"]])
    print("私有目录  " + safe(info["directory"]))
    options = {}
    if len(info["sides"]) == 2:
        options["1"] = "本机两端"
    for k, side in (("2", "entry"), ("3", "exit")):
        if side in info["sides"]:
            options[k] = "仅" + SIDES[side]
    options["s"] = f"查看服务端口（{info['service_count']} 个）"
    options["0"] = "返回"
    key = choice("    ".join(k + " " + v for k, v in options.items()), options, "0")
    if key == "s":
        manage_services(console, name)
    elif key != "0":
        activate_tunnel(console, info, key)


def new_tunnel(console):
    print("\n新建隧道   入口 → 加密线路 → 出口 → 目标服务")
    print("客户免安装时，选择自定义设置，填写客户可达的入口 IP 和允许的来源网段。")
    while True:
        raw = prompt("应用连接的本地端口或范围，输入 m 可分行添加服务并在线增删")
        multiple = raw.lower() == "m"
        if multiple:
            break
        try:
            local = port_range(raw)
            break
        except Problem as error:
            print(error)
    values = {"cipher": DEFAULT_CIPHER}
    if not multiple:
        dest = ask_ports("出口侧目标服务端口", None, len(local))
        values.update(
            listen=LOCAL,
            port=port_text(local),
            target=address("出口侧目标 IP"),
            destination=port_text(dest),
            sources="",
            policy="auto",
        )
    protocol = {"1": "tcp", "2": "udp"}[choice("1 TCP    2 UDP", list("12"), "1")]
    values["protocol"] = protocol
    if console.hardware.get("device_tls") == "1":
        print("预共享密钥    1 本机两端试用    2 两台机器部署")
        where = choice(
            "设备身份      3 本机两端试用    4 两台机器部署", list("1234"), "1"
        )
        if where in ("3", "4"):
            values["auth"] = "device"
            values["rekey"] = integer("会话密钥轮换间隔，秒", 5, 86400, 3600)
            print("两端各用自己的私钥。部署时只交付对应端的目录。")
    else:
        where = choice("1 本机两端试用    2 两台机器部署", list("12"), "1")
    remote = where in ("2", "4")
    custom = yes(
        "设置加密方式和探测间隔？"
        if multiple
        else "设置加密方式、策略、来源和探测间隔？"
    )
    if custom:
        values["cipher"] = choose_cipher(
            console.binary, encrypted=values.get("auth") == "device"
        )
        if not multiple:
            values["policy"] = choose_policy(
                "best", "adaptive", "duplicate", "stripe", "economy"
            )
            values["listen"] = address("入口监听 IP")
            values.update(service_options(protocol))
        values["probe"] = integer("探测间隔，毫秒", 50, 5000, 250)
        values["idle"] = integer(
            "空闲探测间隔，毫秒", int(values["probe"]), 60000, 10000
        )
    if remote or yes("手动设置 IP 池、权重、带宽、成本或固定线路？"):
        values["paths"], values["pin"] = pool_wizard(console, protocol, remote)
    else:
        values["paths"] = [{"entry": LOCAL, "exit": LOCAL, "port": ""}]
    if multiple:
        services = []
        paths = range(1, len(values["paths"]) + 1)
        while True:
            try:
                row = service_form(protocol, paths)
                expanded = service_rows.expand([*services, row], protocol, set(paths))
            except Problem as exc:
                print(exc)
                continue
            services.append(row)
            print(f"已填写 {len(expanded)} 个服务端口。")
            if len(expanded) == service_rows.MAX_SERVICES or not yes("继续添加服务？"):
                break
        values["services"] = services
    else:
        services = [values]
    name = session_name(prompt("隧道名称", f"{protocol}-{services[0]['port']}"))
    print(
        f"{name}   {protocol.upper()}   {CIPHERS[values['cipher']]}   {len(values['paths'])} 条线路"
    )
    if values.get("auth") == "device":
        print(f"设备身份 · TLS 1.3   每 {values['rekey']} 秒轮换")
    for row in services:
        show_service(row)
    print("隧道的范围是入口到出口。应用到入口、出口到目标沿用原协议。")
    key = choice(
        "1 创建并启动两端    2 启动入口    3 启动出口    4 只生成配置    0 取消",
        list("12340"),
        "4" if remote else "1",
    )
    if key == "0":
        return
    clear = values["cipher"] == "none"
    if clear and not yes("流量内容会以明文发送，仍要关闭加密？"):
        return
    if (
        not clear
        and any(external_service(row, protocol) for row in services)
        and all(
            path_ip(p[k]).is_loopback
            for p in values["paths"]
            if p.get("use") != "off"
            for k in ("entry", "exit")
        )
        and not yes("两端都在本机，跨机传输的应用数据不受隧道加密保护，仍要创建？")
    ):
        return
    info = console.action(
        {"action": "tunnel-create", "name": name, "values": values, "plaintext": clear}
    )
    print("已创建私有目录 " + safe(info["directory"]))
    print("跨机时将 entry 和 exit 子目录分别安全交给对应机器，配置和密钥要一起保管。")
    if key != "4":
        activate_tunnel(console, info, key, clear)
