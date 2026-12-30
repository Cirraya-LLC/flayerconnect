"""Operate a running workspace, watch snapshots and manage nested workspaces."""

import argparse
import os
import shutil
import subprocess
import sys
import time

from experiment import MEASUREMENT_NOTE
from experiment import report as lab_report
from validation import Problem

from control import workspace

from .paths import change_path, replace_ip, show_addresses
from .prompts import Cancel, choice, integer, show_error, terminal_input, yes
from .quota import change_quota
from .reports import diagnosis, events, hardware, services, traffic
from .services import manage_services
from .topology import STATUS, amount, segment_info, title, topology

_SHORTCUT_ORDER = ("i", "a", "s", "b", "p", "u", "d", "n", "h", "w")


def select_node(state):
    for i, node in enumerate(state["nodes"], 1):
        print(
            f"  {i}. {title(state, node)}   {STATUS[node['status']]}   线路 {node['live']}/{node['total']}   会话 {node['active']}"
        )
    i = int(integer("输入编号，0 返回", 0, len(state["nodes"])))
    return state["nodes"][i - 1]["name"] if i else state["current"]["name"]


def watch_experiment(console):
    print("只用本机回环对照 30 和 300 毫秒两条线路，约 27 秒。")
    protocol = choice("实验协议（tcp / udp）", ["tcp", "udp"], "tcp")
    experiment = console.experiment
    experiment.start(protocol)
    print("正在测试 省流补发、持续双发。按回车提前停止实验并返回菜单。", flush=True)
    stage, seen = "", 0
    while True:
        lab = experiment.snapshot()
        if lab["stage"] != stage:
            stage = lab["stage"]
            print(stage, flush=True)
        for row in lab["rows"][seen:]:
            print(lab_report(row), flush=True)
            seen += 1
        if not lab["running"]:
            if lab["summary"]:
                print(lab["summary"])
                print(MEASUREMENT_NOTE)
            return
        if terminal_input.line(0.1) is not None:
            experiment.close()
            print("本机实验已停止。")
            return


def watch_network(console):
    while True:
        rows = console.network.read()
        if sys.stdout.isatty() and os.environ.get("TERM") not in (None, "dumb"):
            print("\033[2J\033[H", end="")
        print("本机网络    网卡计入所有程序，回环、虚拟和物理接口可能重复计数。")
        print(
            "网卡             状态   MTU      发送/秒    接收/秒    累计发送    累计接收"
        )
        for row in rows:
            status = "回环" if row["loopback"] else "运行"
            if not row["up"] or not row["running"]:
                status = "停用" if not row["up"] else "未就绪"
            rate = row["history"][-1] if row["history"] else {}
            counts = [
                rate.get("tx"),
                rate.get("rx"),
                row.get("tx_bytes"),
                row.get("rx_bytes"),
            ]
            print(
                f"{row['name']:<16} {status} {row['mtu'] or '—':>6} "
                + " ".join(f"{amount(v) if v is not None else '—':>10}" for v in counts)
            )
            if row.get("errors") or row.get("drops"):
                print(f"  本轮新增收发错误 {row['errors']}，接收丢弃 {row['drops']}。")
        print("每 2 秒更新，按回车返回。", flush=True)
        if terminal_input.line(2) is not None:
            return


def watch(console, name):
    while True:
        state = console.state(name)
        if sys.stdout.isatty() and os.environ.get("TERM") not in (None, "dumb"):
            print("\033[2J\033[H", end="")
        topology(state)
        traffic(state["current"])
        print("每 2 秒更新，按回车返回。", flush=True)
        if terminal_input.line(2) is not None:
            return


def wait_demo(console, count):
    until = time.monotonic() + 6
    while time.monotonic() < until:
        console.action({"node": "access", "action": "refresh"})
        if console.state("access")["current"]["live"] == count:
            return
        time.sleep(0.08)
    print("线路仍在探测，稍后按回车刷新。")


def _first_entry_running(state):
    first = next(node for node in state["nodes"] if node["name"] == "in-1")
    return first["status"] == "running"


def available_actions(state, standalone=False):
    """Build both the displayed labels and accepted keys from one snapshot."""
    n = state["current"]
    active = n["status"] == "running"
    quick = state["sessions"] is not None
    reloadable = (
        active and not quick and n["role"] in {"forward", "entry", "exit", "transit"}
    )
    actions = {"1": "选择进程", "2": "服务与会话", "4": "流量统计", "5": "事件记录"}
    if active and (n["subscribed"] or n.get("segment")):
        actions["p"] = "订阅与分段质量"
        if n.get("pool", {}).get("sources"):
            actions["u"] = "检查更新"
    if n["paths"] and active:
        actions["3"] = "线路设置"
        if n["ip_pool"]:
            actions["i"] = "查看 IP 池"
        if n["replace_ip"]:
            actions["a"] = "更换 IP"
    if n.get("tunnel"):
        actions["s"] = "管理服务端口"
    if n["quota_edit"] and active:
        actions["b"] = "流量包"
    if reloadable:
        actions["6"] = "重载配置"
    actions["7"] = "关闭会话" if quick else ("停止进程" if active else "启动进程")
    if state["demo"]:
        stop_first = _first_entry_running(state)
        actions["8"] = "停用入口 A" if stop_first else "恢复入口 A"
        actions["9"] = "校验 8 次"
    actions.update(
        {
            "d": "运行诊断与预演",
            "n": "本机网络",
            "h": "硬件信息",
            "w": "实时观察",
            "r": "刷新",
            "0": "退出" if standalone else "返回",
        }
    )
    return actions


def _print_actions(actions):
    print()
    items = [f"{k} {actions[k]}" for k in sorted(actions) if k.isdigit() and k != "0"]
    cols = 3 if shutil.get_terminal_size().columns >= 52 else 2
    for i in range(0, len(items), cols):
        print("    ".join(items[i : i + cols]))
    shortcuts = [f"{key} {actions[key]}" for key in _SHORTCUT_ORDER if key in actions]
    print("    ".join([*shortcuts, "回车" + actions["r"], "0 " + actions["0"]]))


def _report_node(console, node):
    if node["stamp"]:
        return node
    # The prompt may have outlived its snapshot. Check the reader's cache
    # before asking the process for a sample within the normal refresh budget.
    name = node["name"]
    current = console.state(name)["current"]
    if not current or current["name"] != name or current["status"] != "running":
        raise Problem("请先启动进程")
    if not current["stamp"]:
        console.action({"node": name, "action": "refresh"})
        current = console.state(name)["current"]
    if not current or current["name"] != name or not current["stamp"]:
        raise Problem("未收到新的进程状态，请检查进程或稍后刷新")
    return current


def _perform_action(console, state, key):
    """Return the node to show next, or None to leave this workspace."""
    n = state["current"]
    current = n["name"]
    if key == "0":
        return None
    if key == "1":
        return select_node(state)
    elif key == "2":
        services(_report_node(console, n))
    elif key == "3":
        change_path(console, n)
    elif key == "a":
        replace_ip(console, n)
    elif key == "s":
        manage_services(console, n["tunnel"])
    elif key == "b":
        change_quota(console, n)
    elif key == "4":
        traffic(_report_node(console, n))
    elif key == "5":
        events(n)
    elif key == "d":
        diagnosis(n)
    elif key == "6":
        console.action({"node": current, "action": "reload"})
        print("配置已重载。")
    elif key == "7":
        quick = state["sessions"] is not None
        if not quick and n["status"] != "running":
            console.action({"node": current, "action": "start"})
        elif yes(
            "停止当前进程？现有连接可能中断，重启会清零进程计数，保留流量包用量。"
        ):
            console.action({"node": current, "action": "stop"})
            if quick:
                return None
    elif key == "8":
        stop_first = _first_entry_running(state)
        if not stop_first or yes("停用入口 A 并观察接管？"):
            console.action(
                {"node": "in-1", "action": "stop" if stop_first else "start"}
            )
            wait_demo(console, 2 if not stop_first else 1)
            current = "access"
    elif key == "9":
        result = console.action({"node": "access", "action": "test"})
        print(
            f"8 次往返校验通过，用时 {result['elapsed']} ms，后端连接 {result['connections']} 条。"
        )
    elif key == "h":
        hardware(state["hardware"])
    elif key == "n":
        watch_network(console)
    elif key == "p":
        segment_info(n)
    elif key == "u":
        console.action({"node": current, "action": "pool-refresh"})
        print("已请求检查节点池。按回车刷新或按 p 查看结果。")
    elif key == "i":
        show_addresses(console, n)
    elif key == "w":
        watch(console, current)
    elif key == "r":
        console.action({"node": current, "action": "refresh"})
    return current


def manage(console, standalone=False, current=""):
    while True:
        state = console.state(current)
        if not state["current"]:
            print("还没有活动会话。选 1 新建转发。")
            return
        current = state["current"]["name"]
        actions = available_actions(state, standalone)
        topology(state)
        _print_actions(actions)
        key = None
        try:
            key = choice("操作", actions, "r")
            current = _perform_action(console, state, key)
            if current is None:
                return
        except Cancel:
            if key is None:
                return
            print("已取消。")
        except (Problem, OSError, subprocess.SubprocessError) as exc:
            show_error(exc)


def sub_console(binary, *, demo=False, bundle=None, configs=None, edit=False):
    args = argparse.Namespace(
        binary=binary,
        demo=demo,
        bundle=bundle,
        configs=configs or [],
        edit=edit,
        sessions=None,
    )
    with workspace(args) as nested:
        if demo:
            wait_demo(nested, 2)
            print("先选 8 停用入口 A，再选 9 校验。后端连接保持 1 条表示沿用了原连接。")
        print("在子菜单输入 0 会停止本组进程并返回。")
        manage(nested)
