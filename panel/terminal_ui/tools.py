"""Run local diagnostics or set up a pair of protected gateways."""

import tempfile

from node_config import path_hints
from service_rows import MODE
from sessions import endpoint

from .operations import sub_console
from .paths import edit_hints, path_number, show_interfaces
from .prompts import (
    LOCAL,
    address,
    choice,
    choose_cipher,
    choose_policy,
    integer,
    local_path,
    profile_protocol,
    run_tool,
    safe,
    safe_lines,
    yes,
)


def offline_drill(binary):
    path = local_path("入口配置文件或部署目录")
    ip = address("要预演的客户来源 IP")
    service = integer("指定服务编号，0 预演全部", 0, 65535, 0)
    result = run_tool(binary, "drill", path, ip, *([service] if service != "0" else []))
    print("离线故障预演    按配置假设各路健康且额度充足，不发探测。")
    kinds = {"path": "单条线路", "domain": "同一故障域", "quota": "共享流量包"}
    tiers = {"regular": "普通", "standby": "备用", "none": "无路"}
    for line in result.splitlines():
        key, *values = line.split()
        row = dict(v.split("=", 1) for v in values if "=" in v)
        if key == "service":
            mode = MODE.get(row["mode"], "来源未获授权")
            print(f"服务 {int(row['id']) or '默认'}  端口 {row['port']}  {mode}")
        elif key == "fail":
            choices = row["candidates"]
            tier = tiers[row["use"]]
            print(
                f"  停用{kinds[row['cause']]} {row['remove']}    {tier} {choices if choices != 'none' else ''}"
            )
        elif key == "coverage":
            if row["state"] == "blocked":
                print("  无符合来源规则和授权范围的可用路径。")
            else:
                print(f"  共 {row['trials']} 种情况，{row['no_path']} 种无路可走。")


def protected_wizard(binary):
    print("\n创建两条独立的加密线路。客户端连接本机端口，两端常驻进程保留业务会话。")
    print("只在本机体验可直接用故障演示。此处将生成包含密钥的私有目录。")
    lan = yes("两组网关分别部署在不同机器上？")
    access = address("客户端一侧接入机的 IP") if lan else LOCAL
    origin = address("业务一侧常驻机的 IP") if lan else LOCAL
    listen = integer("客户端连接的本地端口", 1, 65535)
    target = address("业务侧的目标 IP")
    dest = integer("业务侧的目标端口", 1, 65535)
    proto, credentials = profile_protocol(binary, numbered=True)
    cipher = choose_cipher(binary, encrypted=bool(credentials))
    if cipher == "none" and not yes("两层流量都会明文传输，仍要关闭加密？"):
        return
    policy = choose_policy(
        "best", "adaptive", "duplicate", "stripe", "standby", "economy"
    )
    mode = "best" if policy == "standby" else policy
    lines = [
        f"access-ip {access}",
        f"origin-ip {origin}",
        f"protocol {proto}",
        *credentials,
        f"cipher {cipher}",
        f"service 1 {LOCAL}:{listen} {endpoint(target, dest)}",
        f"rule 1 {LOCAL}/32 {mode} all",
        "idle-probe-ms 10000",
    ]
    if policy == "standby":
        lines.append("standby 2")
    port, custom = path_number(
        "网关端口起点，连续使用 6 个 TCP 端口", 1024, 65530, 24101
    )
    base = int(port)
    for i in (1, 2):
        front = address(f"第 {i} 组入口网关 IP", access) if lan else LOCAL
        back = address(f"第 {i} 组出口网关 IP", origin) if lan else LOCAL
        lines.append(
            f"gateway {i} route-{i} {endpoint(front, base)} {endpoint(back, base + 1)} {base + 2}"
        )
        if custom:
            print(f"第 {i} 组网关")
            lines.extend(path_hints(i, edit_hints()))
        base += 3
    folder = local_path("新目录路径（使用仓库外尚不存在的目录）")
    print(
        f"{proto.upper()}  {LOCAL}:{listen} → {endpoint(target, dest)}   {MODE[mode]}"
    )
    print("双发会增加线路消耗，备用线路仍有探测流量。请让两组网关使用独立故障域。")
    if not yes("生成配置和密钥？"):
        return
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8") as manifest:
        manifest.write("\n".join(lines) + "\n")
        manifest.flush()
        run_tool(binary, "protect", manifest.name, folder)
    print(f"已创建 {safe(folder)}。请保管好密钥，每台机器仅部署自己的子目录。")
    if not lan and yes("现在在本机启动并管理这组进程？"):
        sub_console(binary, bundle=folder, edit=True)


def tools_menu(binary):
    print("\n1 启动配置文件    2 启动本机部署目录    3 检查配置")
    print(
        "4 计算多跳路径    5 查看来源选路规则    6 生成业务密钥    7 本机 IP    0 返回"
    )
    print("8 离线故障预演")
    key = choice("选择", list("123456780"))
    if key == "0":
        return
    if key == "2":
        folder = local_path("pair 或 protect 生成的本机部署目录")
        sub_console(binary, bundle=folder, edit=yes("允许编辑手工线路？"))
    elif key == "4":
        print(safe_lines(run_tool(binary, "plan", local_path("组网文件路径"))))
    elif key == "6":
        run_tool(binary, "keygen", local_path("业务密钥的新文件路径"))
        print("已创建密钥。请在仓库外保管，只交给对应的两端。")
    elif key == "7":
        show_interfaces(binary)
    elif key == "8":
        offline_drill(binary)
    else:
        path = local_path("配置文件路径")
        run_tool(binary, "check", path)
        print("配置检查通过。")
        if key == "1":
            configs = [f"node-1={path}"]
            while len(configs) < 66 and yes("追加一份本机配置？"):
                extra = local_path("配置文件路径")
                run_tool(binary, "check", extra)
                configs.append(f"node-{len(configs) + 1}={extra}")
            sub_console(binary, configs=configs, edit=yes("允许编辑手工线路？"))
        elif key == "5":
            ip = address("来源 IP")
            service = integer("服务编号，未编号填 0", 0, 65535, 0)
            print(
                safe_lines(
                    run_tool(
                        binary,
                        "explain",
                        path,
                        ip,
                        *([service] if service != "0" else []),
                    )
                )
            )
