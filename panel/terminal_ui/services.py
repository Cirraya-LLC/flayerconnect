"""Edit the service rows of a tunnel using the same validators as the web console."""

import ipaddress

import service_rows
from service_rows import MODE
from sessions import endpoint, port_range, port_text
from tunnels import CIPHERS

from .prompts import (
    LOCAL,
    address,
    ask_ports,
    choice,
    choose_policy,
    integer,
    prompt,
    safe,
    yes,
)


def show_service(row):
    left = endpoint(row["listen"], row["port"]) if "listen" in row else "—"
    right = endpoint(row["target"], row["destination"]) if "target" in row else "—"
    label = (str(row["id"] or "默认") + "  ") if "id" in row else ""
    print(f"  {label}{left} → {right}")
    if "policy" in row:
        policy = MODE[row["policy"]]
        print(
            f"    {policy}  来源 {safe(row['sources']) or '本机回环'}  线路 {row.get('allowed') or 'all'}"
        )
    elif "rules" in row:
        for source, policy, allowed in row["rules"]:
            print(f"    {MODE[policy]}  来源 {source}  线路 {allowed}")
        if not row["rules"]:
            print("    没有匹配的来源规则。")
    if limits := service_rows.rates(row):
        rates = [limits.get(key, "不限") for key in service_rows.RATES]
        if "listen" not in row:
            rates[2] = "—"
        print(
            f"    KiB/s  上传 {rates[0]}  下载 {rates[1]}  每个来源 IP 上传 {rates[2]}"
        )
    if row.get("backups"):
        print("    TCP 备用目标  " + safe(row["backups"]))


def service_options(protocol, previous=None):
    label = "允许的来源网段，回环可留空，多个用逗号分隔"
    extra = "限速和备用目标" if protocol == "tcp" else "限速"
    previous = previous or {}
    if previous:
        label = "允许的来源网段，输入 - 恢复回环默认值"
    sources = prompt(f"{label}，输入 + 可设置{extra}", previous.get("sources"))
    advanced = sources == "+"
    if advanced:
        sources = prompt(label, previous.get("sources"))
    values = {"sources": "" if sources == "-" and previous else sources}
    if not advanced:
        for key in (*service_rows.RATES, "backups"):
            if key in previous:
                values[key] = previous[key]
        return values
    print("每个端口分别限速，单位 KiB/s，0 表示不限。")
    for key, direction in zip(
        service_rows.RATES, ("上传", "下载", "每个来源 IP 上传"), strict=True
    ):
        values[key] = integer(direction, 0, service_rows.MAX_RATE, previous.get(key, 0))
    if protocol == "tcp":
        label = (
            "备用目标 IP:端口，输入 - 清空"
            if previous
            else "备用目标 IP:端口或等长范围"
        )
        targets = prompt(
            label + "，IPv6 加方括号，最多 7 个，逗号分隔", previous.get("backups")
        )
        values["backups"] = "" if targets == "-" and previous else targets
    return values


def service_form(protocol, paths, previous=None):
    previous = previous or {}
    if previous:
        print(f"修改服务 {previous['id']}。按回车保留原值，每个编号只对应一个端口。")
        local = integer("入口监听端口", 1, 65535, previous["port"])
        remote = integer("出口目标端口", 1, 65535, previous["destination"])
    else:
        print(
            f"{protocol.upper()} 服务，端口可填等长范围，例如 18080-18082 → 8080-8082。"
        )
        ports = ask_ports("入口监听端口", None)
        local = port_text(ports)
        remote = port_text(ask_ports("出口目标端口", None, len(ports)))
    return {
        "port": local,
        "destination": remote,
        "target": address("出口侧目标 IP", previous.get("target", LOCAL)),
        "listen": address("入口监听 IP", previous.get("listen", LOCAL)),
        **service_options(protocol, previous),
        "policy": choose_policy(
            "best",
            "adaptive",
            "duplicate",
            "stripe",
            "economy",
            default=previous.get("policy", "auto"),
        ),
        "allowed": prompt(
            f"允许的线路编号（{','.join(map(str, paths))}），多个用逗号分隔",
            previous.get("allowed", "all"),
        ),
    }


def external_service(row, protocol):
    backups = service_rows.backup_ranges(
        row.get("backups", ""), protocol, len(port_range(row["port"]))
    )
    hosts = [row["listen"], row["target"], *(host for host, _ in backups)]
    return any(not ipaddress.ip_address(host).is_loopback for host in hosts)


def service_choice(info, page):
    services = info["services"]
    page_size = 8
    pages = (len(services) - 1) // page_size + 1
    page = pages - 1 if page is None else min(page, pages - 1)
    while True:
        suffix = f"   第 {page + 1}/{pages} 页" if pages > 1 else ""
        print(
            f"{info['name']}   {info['protocol'].upper()}   {CIPHERS[info['cipher']]}   {len(services)} 个服务端口{suffix}"
        )
        for row in services[page * page_size : (page + 1) * page_size]:
            show_service(row)
        if not info["numbered"]:
            print("未编号的单服务隧道不能在线增删端口。新建时输入 m 选择编号服务。")
            return "0", page
        actions = {}
        if info["revisions"]:
            if len(services) < service_rows.MAX_SERVICES:
                actions["1"] = "添加端口或范围"
            if len(services) > 1:
                actions["2"] = "移除服务"
            actions["3"] = "修改服务"
        else:
            print("在线管理需在同一控制台打开两端，且每条来源规则都须指定服务编号。")
            if pages == 1:
                return "0", page
        if page:
            actions["p"] = "上一页"
        if page + 1 < pages:
            actions["n"] = "下一页"
        if pages > 1:
            actions["j"] = "跳到编号"
        actions["0"] = "返回"
        key = choice("    ".join(f"{k} {v}" for k, v in actions.items()), actions, "0")
        if key == "j":
            identifier = int(integer("服务编号", 1, 65535))
            for i, row in enumerate(services):
                if row["id"] == identifier:
                    page = i // page_size
                    break
            else:
                print("没有这个服务编号。")
        elif key in ("p", "n"):
            page += 1 if key == "n" else -1
        else:
            return key, page


def manage_services(console, name):
    page = 0
    while True:
        info = console.action({"action": "tunnel-services", "name": name})
        services = info["services"]
        key, page = service_choice(info, page)
        if key == "0":
            return
        params = {"name": name, "revisions": info["revisions"]}
        by_id = {str(row["id"]): row for row in services}
        if key in ("1", "3"):
            previous = None
            if key == "3":
                selected = choice("要修改的服务编号", by_id)
                previous = by_id[selected]
                if "policy" not in previous:
                    print("此服务有手工来源规则，请用原生配置修改。")
                    continue
            service = service_form(info["protocol"], info["paths"], previous)
            if previous:
                updated = service_rows.edit(
                    previous, service, info["protocol"], set(info["paths"])
                )
                if updated == previous:
                    print("设置没有变化。")
                    continue
                show_service(updated)
                print(
                    "仅修改限速会保留原连接。更换监听、来源、策略或目标时，受影响的连接可能中断。"
                )
                question = f"在本机两端更新服务 {selected}？"
                params.update(
                    action="tunnel-edit", id=selected, service=service, confirm=True
                )
            else:
                service_rows.expand([service], info["protocol"], set(info["paths"]))
                show_service(service)
                question = "在本机两端保存并立即启用这些端口？"
                params.update(action="tunnel-add", service=service)
            print(
                "本隧道仅做认证，流量内容可见。"
                if info["cipher"] == "none"
                else "加密只覆盖隧道两端。应用两侧沿用原协议。"
            )
            if not yes(question):
                continue
        else:
            selected = choice("要移除的服务编号", by_id)
            show_service(by_id[selected])
            if not yes(f"移除服务 {selected} 并关闭它的现有连接？"):
                continue
            params.update(action="tunnel-remove", id=selected, confirm=True)
        console.action(params)
        if key == "1":
            page = None
        print("服务端口已更新。")
