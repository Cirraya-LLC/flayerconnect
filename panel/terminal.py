#!/usr/bin/env python3
"""A line-oriented local console. No browser, HTTP listener or terminal library."""

import subprocess
import sys

from control import options, workspace
from terminal_ui.mappings import new_mapping, saved
from terminal_ui.operations import (
    manage,
    sub_console,
    wait_demo,
    watch_experiment,
    watch_network,
)
from terminal_ui.prompts import Cancel, choice, show_error, terminal_input, yes
from terminal_ui.reports import hardware
from terminal_ui.subscriptions import pool_menu
from terminal_ui.tools import protected_wizard, tools_menu
from terminal_ui.tunnel_wizard import new_tunnel, saved_tunnel
from validation import Problem


def home(console):
    while True:
        state = console.state("")
        count = len(state["nodes"])
        print(
            f"\nFlayerConnect    运行 {count}    隧道 {len(state['tunnels'])}"
            f"    普通会话 {len(state['sessions']['names'])}"
        )
        print("8 新建隧道（默认加密） 9 已保存的隧道")
        print("1 新建端口转发（普通） 2 已保存的会话")
        print("3 管理运行中的进程     4 双线路故障演示")
        print("5 创建双线路网关       6 配置与诊断")
        print("7 处理器和缓存         p 节点池订阅与发布")
        print("n 本机网络             l 双线路对照实验")
        print("0 退出")
        try:
            key = choice("选择", list("1234567890pnl"), "3" if count else "8")
        except Cancel:
            key = "0"
        try:
            if key == "0":
                if not count or yes(f"退出将关闭 {count} 个会话，确定退出？"):
                    return
            elif key == "1":
                new_mapping(console)
            elif key == "2":
                saved(console)
            elif key == "3":
                manage(console)
            elif key == "4":
                sub_console(console.binary, demo=True)
            elif key == "5":
                protected_wizard(console.binary)
            elif key == "6":
                tools_menu(console.binary)
            elif key == "7":
                hardware(console.hardware)
            elif key == "8":
                new_tunnel(console)
            elif key == "9":
                saved_tunnel(console)
            elif key == "p":
                pool_menu(console)
            elif key == "l":
                watch_experiment(console)
            elif key == "n":
                watch_network(console)
        except Cancel:
            print("已取消。")
        except (Problem, OSError, subprocess.SubprocessError) as exc:
            show_error(exc)


def main():
    args = options()
    print("FlayerConnect 中文终端   回车采用默认值，q 返回，Ctrl+C 退出。")
    with terminal_input.listen(), workspace(args) as console:
        if console.sessions:
            home(console)
        else:
            if args.demo:
                wait_demo(console, 2)
                print("先选 8 停用入口 A，再选 9 校验，观察后端连接数。")
            print("退出会停止本组进程。")
            manage(console, standalone=True)


if __name__ == "__main__":
    try:
        main()
    except (EOFError, KeyboardInterrupt):
        print()
    except (Problem, OSError, subprocess.SubprocessError) as error:
        show_error(error)
        sys.exit(1)
    print("本次启动的进程已清理。")
