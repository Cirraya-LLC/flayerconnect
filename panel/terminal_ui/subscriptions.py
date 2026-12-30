"""Install a subscription or publish a new signed pool revision."""

import os
import re
import tempfile
from pathlib import Path

from sessions import endpoint
from validation import Problem, number

from .operations import manage
from .prompts import (
    LOCAL,
    address,
    choice,
    choose_policy,
    integer,
    local_path,
    profile_protocol,
    prompt,
    run_tool,
    safe_lines,
    yes,
)


def pool_label(label, default):
    while True:
        value = prompt(label, default)
        if re.fullmatch("[a-zA-Z0-9_-]{1,40}", value):
            return value
        print("请用 1 到 40 个英文字母、数字、短横线或下划线。")


def initial_profile(binary):
    group = pool_label("池名称", "home")
    protocol, credentials = profile_protocol(binary, numbered=False)
    authentication = "".join(line + "\n" for line in credentials)
    local = integer("客户应用要连的本地端口", 1, 65535, 10801)
    remote = address("从业务端访问的目标 IP")
    port = integer("目标端口", 1, 65535)
    mode = choose_policy("adaptive", "best", "duplicate", "stripe", "economy")
    print("只有本机演练可选 local。跨机器时请填固定的 HTTPS 清单地址。")
    while True:
        feed = prompt("清单地址", "local")
        if feed == "local" or re.fullmatch(r"https://[^@#\s]+", feed):
            break
        print("请使用 HTTPS 地址，不要包含登录信息。")
    return (
        f"group {group}\nprotocol {protocol}\n{authentication}"
        f"service {LOCAL}:{local} {endpoint(remote, port)}\n"
        f"rule {LOCAL}/32 {mode} all\nidle-probe-ms 10000\npool-source {feed}\n"
    )


def initial_mesh():
    print("向导采用 IPv4，客户主动登记。先给各层留好位置，后面可逐个启用。")
    level_count = int(
        integer("中继层数（同一池为 1，入口、中转、出口分开为 3）", 1, 6, 1)
    )
    widths, slots = [], 1
    for level in range(1, level_count + 1):
        width = int(
            integer(f"第 {level} 层容量（含预留）", 1, 32 // slots, min(2, 32 // slots))
        )
        widths.append(str(width))
        slots *= width
    print(
        f"共 {slots} 个线路位置。每个节点需预留从基准端口起连续 {slots + 1} 个 UDP 端口。"
    )

    def base(label, default):
        host = address(label)
        if ":" in host:
            raise Problem("多种地址族请用配置文件，向导只生成 IPv4 拓扑。")
        return endpoint(host, integer("基准端口", 1, 65535 - slots, default))

    client = integer("客户本地线路基准端口", 1, 65535 - slots, 41000)
    origin = base("常驻业务端的 IP", 42000)
    lines = [f"client 0.0.0.0:{client}", f"exit {origin}", "layers " + " ".join(widths)]
    for level, width in enumerate(widths, 1):
        count = int(integer(f"第 {level} 层现在启用几个节点", 1, int(width), 1))
        for pos in range(1, count + 1):
            name = pool_label(f"第 {level} 层第 {pos} 个节点名", f"n{level}-{pos}")
            addr = base("节点 IP", 43000 + 1000 * level + 40 * pos)
            domain = pool_label("故障域（同机或同一故障源填相同名称）", name)
            lines.append(f"member {level} {pos} {name} {addr} {domain}")
    return "\n".join(lines) + "\n"


def create_pool(binary):
    simple = choice("1 填写向导   2 使用已有项目配置", ("1", "2"), "1") == "1"
    with tempfile.TemporaryDirectory(prefix="flayer-pool-") as work:
        if simple:
            profile = Path(work) / "profile"
            profile.write_text(initial_profile(binary), encoding="utf-8")
            mesh = Path(work) / "graph"
            mesh.write_text(initial_mesh(), encoding="utf-8")
            print(safe_lines(mesh.read_text(encoding="utf-8")))
        else:
            profile = local_path("项目配置文件")
            mesh = local_path("分层拓扑文件")
        owner = local_path("新建私有发布目录")
        print(safe_lines(run_tool(binary, "pool", "init", profile, mesh, owner)))
        if simple:
            with open(
                owner / "topology.local.conf",
                "x",
                encoding="utf-8",
                opener=lambda path, flags: os.open(path, flags, 0o600),
            ) as dest:
                dest.write(mesh.read_text(encoding="utf-8"))
            print(
                "拓扑草稿已保存到发布目录的 topology.local.conf，修改副本后可准备新版。"
            )
    print(
        "将 v1 内各子目录分别私下交给对应节点。客户只收 entry。签名私钥由发布者保管。"
    )
    print("使用 HTTPS 时，仅同步 public/latest.pool 到设置的清单地址。")


def pool_menu(console):
    print("客户   1 安装订阅    2 打开订阅    7 查看本地版本")
    print("发布   3 新建节点池  4 准备新版    5 发布新版    6 续期")
    print("诊断   8 检查内核能力    0 返回")
    saved_names = console.subscriptions()
    key = choice("节点池操作", list("123456780"), "2" if saved_names else "1")
    if key == "0":
        return
    if key == "1":
        if console.hardware.get("pool_https") != "1":
            raise Problem("此程序缺少 HTTPS 订阅功能，请使用带 libcurl 的版本。")
        print("只安装可信发布者私下交给你的 entry 目录，首次安装会固定发布者公钥。")
        source = local_path("客户目录")
        name = pool_label("本地订阅名称", "home")
        console.action(
            {
                "action": "subscription-install",
                "name": name,
                "source": os.path.abspath(source),
            }
        )
        if not yes("已安装，立即打开？", True):
            return
    elif key == "2":
        if not saved_names:
            print("还没有订阅，请先安装。")
            return
        for pos, candidate in enumerate(saved_names, 1):
            print(f"{pos}  {candidate}")
        name = saved_names[int(integer("选择订阅", 1, len(saved_names), 1)) - 1]
    elif key == "3":
        create_pool(console.binary)
        return
    elif key in ("4", "5", "6"):
        owner = local_path("私有发布目录")
        if key == "4":
            mesh = local_path("更新后的拓扑文件")
            version = prompt("指定新版号，留空自动递增")
            args = ["stage", owner, mesh]
            if version:
                args.append(str(number(version, 1, 2**64 - 1)))
        elif key == "5":
            args = ["publish", owner, integer("已准备的新版号", 2, 2**64 - 1)]
            if not yes("已部署新增节点，确认替换本地发布清单？"):
                return
        else:
            args = ["renew", owner]
        print(safe_lines(run_tool(console.binary, "pool", *args)))
        if key == "4":
            print("尚未发布。先部署新节点，确认至少一条原线路可用，再选 5。")
        else:
            print(
                "本地清单已替换。使用 HTTPS 时，仅同步 public/latest.pool 到清单地址。"
            )
        return
    elif key == "7":
        print(
            safe_lines(
                run_tool(
                    console.binary, "pool", "status", local_path("配置文件或部署目录")
                )
            )
        )
        return
    else:
        print(safe_lines(run_tool(console.binary, "kernel")))
        return
    current = name + "·订阅"
    if current not in console.nodes:
        console.action({"action": "subscription-open", "name": name})
    manage(console, current=current)
