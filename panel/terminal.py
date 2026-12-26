#!/usr/bin/env python3
"""A line-oriented local console. No browser, HTTP listener or terminal library."""

import argparse
import contextlib
import ipaddress
import os
import re
import select
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import service_rows
from control import options, workspace
from experiment import MEASUREMENT_NOTE
from experiment import report as lab_report
from monitor import PATH_HINTS, Problem, number, path_hints
from service_rows import MODE
from sessions import (
    LIMITS,
    endpoint,
    mapping,
    port_range,
    port_text,
    session_name,
    unicast,
)
from tunnels import (
    CIPHERS,
    DEFAULT_CIPHER,
    SIDES,
    address_list,
    address_pairs,
    expand_paths,
    interfaces,
    path_ip,
)

ROLE = {
    "entry": "入口",
    "exit": "出口",
    "transit": "组网中继",
    "forward": "端口映射",
    "relay": "固定中继",
    "rendezvous": "地址登记",
}
STATUS = {
    "running": "运行中",
    "stopped": "已停止",
    "stopping": "停止中",
    "starting": "启动中",
    "failed": "启动或运行失败",
}
DEMAND = {"interactive": "交互", "balanced": "均衡", "bulk": "大流量"}
DEMAND_REASON = {
    "startup": "等待首包",
    "idle": "暂时空闲",
    "small": "低负载",
    "mixed": "混合流量",
    "sustained": "持续传输",
    "manual": "手动策略",
}
DEMO = {
    "access": "接入端",
    "origin": "业务端",
    "in-1": "入口 A",
    "in-2": "入口 B",
    "out-1": "出口 A",
    "out-2": "出口 B",
}
EVENT = {
    "ready": "进程已就绪",
    "stopped": "进程已停止",
    "failed": "进程异常退出",
    "path-up": "线路上线",
    "path-down": "线路离线",
    "path-replaced": "线路已替换",
    "reloaded": "配置已重载",
    "reload-rejected": "配置重载失败",
    "settings": "线路设置已应用",
    "services-changed": "服务端口已更新",
    "budget-exhausted": "本次发送额度用尽",
    "quota-paused": "流量包暂停线路",
    "quota-restored": "流量包已恢复，重新探测",
    "peer-quota": "对端更新了可用线路",
    "relay-budget-exhausted": "中继额度已用尽",
    "permit-expired": "许可已过期",
    "peer-restarted": "已和重启的对端配对",
    "device-session": "已启用新会话密钥",
    "device-session-expired": "会话密钥已过期，等待重新配对",
    "mesh-updated": "组网已更新",
    "pool-refresh": "开始检查订阅",
    "pool-updated": "订阅已更新",
    "pool-rejected": "未接受本次订阅更新",
    "pool-retired": "本节点已撤下",
    "pool-expired": "订阅已过期，转发暂停",
    "access-ready": "客户已登记",
    "kernel-fallback": "内核观测不可用，沿用普通统计",
    "xdp-fallback": "XDP 不可用，改用普通转发",
    "uplink-found": "网卡已恢复",
    "uplink-missing": "指定网卡不可用",
    "path-bind-failed": "绑定线路失败",
    "ip-found": "本机 IP 恢复",
    "ip-missing": "本机 IP 已移除",
    "ip-list-failed": "暂时无法读取网卡",
    "node-up": "发现节点",
    "node-down": "节点失效",
    "via-peer": "中继已登记",
    "punch-peer": "已获得直连候选地址",
}
LOCAL = "127.0.0.1"


class Cancel(Exception):
    pass


class TerminalInput:
    """Wait for a line or an interrupt, including signals delivered to a worker."""

    def __init__(self):
        self.pending = bytearray()
        self.wakeup = None

    @contextlib.contextmanager
    def listen(self):
        # A worker may receive SIGTERM while the main thread is blocked in
        # read(). Wake that thread so Python can raise KeyboardInterrupt and
        # run the workspace's normal process cleanup without another keypress.
        with contextlib.ExitStack() as stack:
            reader, writer = os.pipe()
            stack.callback(os.close, reader)
            stack.callback(os.close, writer)
            os.set_blocking(writer, False)
            previous = signal.set_wakeup_fd(writer)
            stack.callback(signal.set_wakeup_fd, previous)
            for sig in (signal.SIGTERM, signal.SIGHUP):
                prior = signal.signal(sig, signal.default_int_handler)
                stack.callback(signal.signal, sig, prior)
            self.wakeup = reader
            try:
                yield
            finally:
                self.wakeup = None
                self.pending.clear()

    def line(self, timeout=None):
        deadline = None if timeout is None else time.monotonic() + timeout
        while b"\n" not in self.pending:
            wait = None if deadline is None else max(0, deadline - time.monotonic())
            ready = select.select([sys.stdin, self.wakeup], [], [], wait)[0]
            if not ready:
                return None
            if self.wakeup in ready:
                os.read(self.wakeup, 4096)
                continue
            if sys.stdin.isatty():
                return input()
            # Keep read-ahead visible to the next prompt and to watch modes.
            # TextIOWrapper can hide subsequent commands from select().
            chunk = os.read(sys.stdin.fileno(), 4096)
            if not chunk:
                if not self.pending:
                    raise EOFError
                break
            self.pending.extend(chunk)
        line, _, self.pending = self.pending.partition(b"\n")
        return line.rstrip(b"\r").decode(sys.stdin.encoding, sys.stdin.errors)


terminal_input = TerminalInput()


def safe(text):
    return "".join(c if c.isprintable() else "?" for c in str(text))


def prompt(label, default=None):
    suffix = f" [{default}]" if default is not None else ""
    print(f"{label}{suffix} > ", end="", flush=True)
    value = terminal_input.line().strip()
    if value.lower() in {"q", "返回"}:
        raise Cancel
    return value or (str(default) if default is not None else "")


def choice(label, options, default=None):
    while True:
        value = prompt(label, default).lower()
        if value in options:
            return value
        print("可选项为 " + "、".join(options) + "，输入 q 返回。")


def yes(label, default=False):
    return choice(
        label + " (y/n)", ("y", "n", "是", "否"), "y" if default else "n"
    ) in ("y", "是")


def integer(label, lo, hi, default=None):
    while True:
        try:
            return str(number(prompt(label, default), lo, hi))
        except Problem:
            print(f"请输入 {lo} 到 {hi} 之间的整数。")


def choose_policy(*legacy, default="auto"):
    # The existing wizards intentionally keep their original numeric shortcuts.
    options = dict(zip("agbsc", ("auto", "game", "bandwidth", "stable", "cost")))
    print("    ".join(f"{key} {MODE[mode]}" for key, mode in options.items()))
    print(
        "    ".join(
            f"{i} {MODE.get(mode, '仅故障备用')}" for i, mode in enumerate(legacy, 1)
        )
    )
    print("自动智能按会话的发送需求选择低延迟或高带宽。极致稳定尽量双发，会增加流量。")
    options.update({str(i): mode for i, mode in enumerate(legacy, 1)})
    current = next(k for k, mode in options.items() if mode == default)
    return options[choice("选路", options, current)]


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


def hint_summary(capacity, cost):
    speed = f"{capacity} kbit/s" if capacity else "未知"
    return f"参考带宽 {speed}  相对成本 {cost or 0}"


def address(label, default=LOCAL):
    while True:
        try:
            return unicast(prompt(label, default))
        except ValueError:
            pass
        print("请填写具体的数字 IP 地址，例如 127.0.0.1 或 ::1。")


def amount(value):
    if value is None:
        return "不限"
    value = int(value)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB", "PiB"):
        if value < 1024:
            return f"{value:.1f} {unit}" if unit != "B" else f"{value} B"
        value /= 1024
    return f"{value:.1f} EiB"


def title(state, node):
    name = node["name"]
    return f"{DEMO[name]} ({name})" if state["demo"] and name in DEMO else safe(name)


def status(path, node):
    if path.get("in_pool") == 0:
        return "已排除"
    if not path["enabled"] and any(p.get("pinned") for p in node["paths"]):
        return "未选中"
    if not path["enabled"]:
        return "未授权"
    if path.get("quota_blocked"):
        return "流量包暂停"
    if path.get("peer_blocked"):
        return "对端停用"
    if path["exhausted"]:
        return "额度用尽"
    if not path["available"]:
        return "本机无此 IP" if node["ip_pool"] else "等待发现"
    if not path["live"]:
        return "等待探测" if node["ip_pool"] else "离线"
    sessions = node.get("session", [])
    if any(
        not r["copy_path"]
        and r["selected_mask"].bit_count() > 1
        and r["selected_mask"] & (1 << (path["id"] - 1))
        for r in sessions
    ):
        return "分流"
    if any(r["main_path"] == path["id"] for r in sessions):
        return "主路"
    if any(r["copy_path"] == path["id"] for r in sessions):
        return "副本"
    if any(r.get("reserve_path") == path["id"] for r in sessions):
        return "补发候选"
    return "备用" if path["standby"] else "就绪"


def pool_time(value):
    if not value:
        return "尚无记录"
    try:
        return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(value))
    except (ValueError, OverflowError, OSError):
        return "超出日期范围"


def pool_info(p):
    if p["retired"]:
        status = "已撤下"
    elif p["expired"]:
        status = "已过期，暂停转发"
    elif p["pending"]:
        status = "正在检查"
    elif p["failures"]:
        status = "检查失败，沿用有效清单"
    elif p["expires"] - time.time() < 86400:
        status = "即将在 24 小时内到期，请联系发布者续期"
    else:
        status = "已验证"
    print(f"订阅 {safe(p['group'])}   版本 {p['revision']}   {status}")
    if p.get("result_ready"):
        print("本轮检查已完成，等待处理结果。")


def hop_name(n, value):
    if value == "entry":
        return "客户" if n["roaming"] else "接入"
    return "业务端" if value == "exit" else safe(value)


def session_key_info(n):
    keys = n.get("session_keys", {})
    if keys.get("mode") == "device":
        status = {
            "pending": "等待配对",
            "active": "已配对",
            "rotating": "正在轮换",
            "revoked": "已撤销",
        }
        print(
            f"设备身份  {status[keys['state']]}  代次 {keys['generation']}  已轮换 {keys['rotations']} 次"
            + (
                f"  每 {keys['rekey_seconds']} 秒轮换"
                if "rekey_seconds" in keys
                else ""
            )
        )


def segment_info(n):
    if p := n.get("pool"):
        pool_info(p)
        print(f"到期时间 {pool_time(p['expires'])}    更新来源 {p['sources']} 个")
        if p["sources"]:
            print(f"每 {p['interval']} 秒检查   连续失败 {p['failures']} 次")
            print(
                f"最近检查 {pool_time(p['checked'])}   最近成功 {pool_time(p['succeeded'])}"
            )
    if n.get("roaming"):
        print("客户主动登记，可在地址变化后重新登记。")
    for r in n.get("access", []):
        print(
            f"线路 {r['id']}  {'已登记' if r['registered'] else '等待客户'}  转发 {amount(r['bytes'])}  拒绝 {r['rejected']}"
        )
    if not n.get("segment"):
        print("尚无分段质量记录。")
        return
    print("分段质量    线路 / 区段 / 往返 / 抖动 / 探测丢失 / 较基线")
    for s in n["segment"]:
        link = hop_name(n, s["from"]) + " → " + hop_name(n, s["to"])
        stats = (
            f"{s['rtt_ms']:.1f} ms   {s['jitter_ms']:.1f} ms   {s['loss']:.1%}"
            if s["known"]
            else "待测"
        )
        if "delta_ms" in s:
            stats += f"   {s['delta_ms']:+.1f} ms"
        print(f"  {s['id']}.{s['hop']}   {link}   {stats}")


def topology(state):
    n = state["current"]
    if not n:
        print("尚未打开会话。")
        return
    print(f"\n{title(state, n)}  {ROLE.get(n['role'], '进程')}  {STATUS[n['status']]}")
    if n["cipher"]:
        print("隧道保护  " + CIPHERS[n["cipher"]])
    if n["status"] != "running":
        print("启动后可以查看实时状态。")
        return
    if not n["stamp"]:
        print("正在等待首次采样，请按回车刷新。")
        return
    session_key_info(n)
    if p := n.get("pool"):
        pool_info(p)
    if n["protocol"] and n["transport"] != n["protocol"]:
        print(f"{n['protocol'].upper()} 业务，外层 {n['transport'].upper()} 承载")
    if n["paths"]:
        print(f"可用线路 {n['live']}/{n['total']}    活跃会话 {n['active']}")
        if n.get("layers"):
            print("按节点汇总    可用线路 / 经过该节点的线路")
            for i, layer in enumerate(n["layers"], 1):
                members = "    ".join(
                    f"{safe(group['name'])} {group['live']}/{len(group['paths'])}"
                    for group in layer
                )
                print(f"  第 {i} 层  {members}")
        protected = state["bundle"] and n["name"] in {"access", "origin"}
        for p in n["paths"]:
            line = p["id"]
            if protected:
                a = ("A", "B")[line - 1] if state["demo"] else str(line)
                chain = f"接入端 → 入口 {a} → 出口 {a} → 业务端"
            elif p.get("chain"):
                chain = " → ".join(hop_name(n, v) for v in p["chain"].split(">"))
            elif p.get("type") == "punch":
                chain = "入口 → NAT 直连 → 出口"
            else:
                chain = "入口 → " + safe(p.get("domain", "线路")) + " → 出口"
            fixed = "（固定）" if p.get("pinned") else ""
            classes = " / ".join(DEMAND[c] for c in p.get("classes", []))
            use = status(p, n) + fixed + (f" · {classes}" if classes else "")
            print(f"  {line}. {use}  {chain}")
            if p["live"]:
                print(
                    f"     往返 {p['rtt_ms']:.2f} ms   探测丢失 {p['loss']:.1%}   已发送 {amount(p['tx_bytes'])}"
                )
    if n.get("map"):
        print(f"  端口映射 {len(n['map'])} 条")
    for row in n.get("map", []):
        print(
            f"  {row['protocol'].upper()}  本地 {row['listen_port']} → 目标 {row['target_port']}   活跃 {row['active']}   累计 {row['opened']}"
        )
    for row in n.get("transit", []):
        print(
            f"  线路 {row['id']}  {'已激活' if row['active'] else '未激活'}  中继 {amount(row['bytes'])}"
        )
    if n["role"] in ("relay", "transit", "rendezvous"):
        print("  累计转发 " + amount(n["tx"]))
        if n["role"] == "rendezvous":
            s = n["summary"]
            print(
                f"  有效登记 {s['active']}   地址应答 {s['answers']}   中继上限 {amount(s['relay_limit'])}"
            )
    if state["demo"]:
        d = state["demo"]
        print(
            f"回环校验通过 {d['passed']} 次，失败 {d['failed']} 次，后端连接 {d['connections']} 条。"
        )


def hardware(report):
    print(f"\n处理器配置 {report['profile']}   选路 {report['rank'].upper()}")
    print(
        f"L2 缓存 {report['l2_kib']} KiB   缓存行 {report['cache_line']} B   每档缓存 {report['buffers_per_class']} 块"
    )
    print(f"固定 UDP 中继每批最多 {report['udp_relay_batch']} 个包")
    print("AES-256-GCM  " + ("可用" if report["aes256gcm"] == "1" else "本机不支持"))
    print("HTTPS 订阅  " + ("可用" if report.get("pool_https") == "1" else "未编译"))
    print(
        "Linux eBPF 与 XDP  "
        + ("已编译，当前是否启用请看流量统计" if report.get("bpf") == "1" else "未编译")
    )


def backend_label(row):
    if "listen_port" in row:
        return f"端口 {row['listen_port']}"
    return f"服务 {row['service'] or '默认'}"


def services(n):
    for s in n.get("service", []):
        print(
            f"服务 {s['id'] or '默认'}  端口 {n['ports'].get(s['id'], '—')}  活跃 {s['active']}  已打开 {s['opened']}  已交付 {amount(s['delivered_bytes'])}"
        )
    for rate in n.get("rate", []):
        direction = "上传" if n["role"] == "entry" else "下载"
        print(
            f"服务 {rate['service'] or '默认'}  {direction}限速 {rate['send_kib_s'] or '不限'} KiB/s"
        )
        if rate["source_kib_s"]:
            print(
                f"    每个来源 IP 上传 {rate['source_kib_s']} KiB/s  来源表已满 {rate['source_overflow']} 次"
            )
        print(
            f"    TCP 等待 {rate['waits']} 次  UDP 丢弃 {rate['dropped']} 包  {amount(rate['dropped_bytes'])}"
        )
    for s in n.get("session", []):
        mode = MODE.get(s["mode"], "未知")
        paths = (
            ",".join(str(i + 1) for i in range(32) if s["selected_mask"] & (1 << i))
            or "无"
        )
        method = (
            "双发"
            if s["copy_path"]
            else "分流"
            if s["selected_mask"].bit_count() > 1
            else "使用"
        )
        print(
            f"  会话 {s['flow']}  服务 {s['service'] or '默认'}  {mode}  {method}线路 {paths}"
        )
        if "class" in s:
            demand = DEMAND.get(s["class"], "未知")
            reason = DEMAND_REASON.get(s.get("class_reason"), "未知")
            print(
                f"    发送需求 {demand}（{reason}）  分类变化 {s.get('class_changes', 0)} 次"
            )
        if "recovery_ms" in s:
            reserve = s.get("reserve_path") or "无"
            print(f"    补发候选 {reserve}  确认等待 {s['recovery_ms']} ms")
            if s.get("cooldown_ms"):
                print(f"    暂避线路 {s['deferred_path']}，还剩 {s['cooldown_ms']} ms")
        if "carrier" in s:
            quality = (
                f"客户端 {s['client_rtt_ms']:.1f} ms  重传 {s.get('client_retransmits', 0)}"
                if "client_rtt_ms" in s
                else ""
            )
            print("    来源 " + safe(s["carrier"]) + "  " + quality)
    for r in n.get("map", []):
        print(
            f"{r['protocol'].upper()} {r['listen_port']} → {r['target_port']}   上行 {amount(r['up_bytes'])}   下行 {amount(r['down_bytes'])}   错误 {r['errors']}"
        )
    if n.get("backend"):
        print("TCP 目标（1 为主目标）")
        states = {
            "unknown": "尚未尝试",
            "probing": "重试中",
            "ready": "最近成功",
            "retry": "可以重试",
        }
        for r in n["backend"]:
            label = backend_label(r)
            status = states.get(r["state"], f"暂避 {r['cooldown_ms']} ms")
            print(
                f"  {label}  目标 {r['slot']}  {status}  连接中 {r['pending']}  活跃 {r['active']}  "
                f"累计建立 {r['connected']}  失败 {r['failures']}  超时 {r['timeouts']}  跳过 {r['skipped']}"
            )
    if n.get("udp-backend"):
        print("UDP 目标（1 为主目标）")
        for r in n["udp-backend"]:
            status = "可接收新映射" if r["eligible"] else "暂不可用"
            print(
                f"  {backend_label(r)}  目标 {r['slot']}  {status}  活跃 {r['active']}  "
                f"累计建立 {r['opened']}  已撤回映射 {r['withdrawn']}"
            )
    if not n.get("service") and not n.get("map"):
        print("该进程只负责中继或登记，按 4 查看流量。")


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


def kernel_info(n):
    if x := n.get("xdp"):
        print(
            f"XDP  {'已挂载' if x['active'] else '普通套接字'}  快速转发 {x['packets']} 帧  {amount(x['bytes'])}"
        )
        print(
            f"  路由回退 {x['route_miss']}  转发未开启 {x['forwarding_off']}  校验回退 {x['checksum_miss']}"
        )
    if not n.get("kernel", {}).get("active"):
        if n["kernel_mode"] == "auto":
            print("内核观测不可用，使用普通统计。")
        return
    print("内核观测  仅本进程的三层统计，含可见包头")
    for p in n["paths"]:
        if "l3_tx" in p:
            print(
                f"线路 {p['id']}   网卡 {safe(p.get('uplink', '自动'))}   发 {amount(p['l3_tx'])}   收 {amount(p['l3_rx'])}"
            )
            print(
                f"  包头 {amount(p['headers_tx'])} / {amount(p['headers_rx'])}   {'计入套餐' if p['quota_headers'] else '单独显示'}"
            )
        if "kernel_rtt_ms" in p:
            print(
                f"  相邻 TCP 往返 {p['kernel_rtt_ms']:.2f} ms   重传 {p['kernel_retransmits']}   超时 {p['kernel_timeouts']}   惩罚 {p['kernel_penalty_ms']:.1f} ms"
            )
    for r in n.get("kernel-meter", []):
        proto = {6: "TCP", 17: "UDP"}.get(r["proto"], r["proto"])
        print(
            f"  线路 {r['id']}  {safe(r['device'])}  {safe(r['local'])} IPv{r['family']}  {proto} 端口 {r['port']}  发 {amount(r['tx'])} 收 {amount(r['rx'])}"
        )
    if n["kernel"]["full"]:
        print("端口明细已满，线路总计继续。")


def traffic(n):
    quota_status(n)
    kernel_info(n)
    combined = n["role"] in ("relay", "transit", "rendezvous")
    rows = n["history"][-30:]
    for field in ("tx",) if combined else ("tx", "rx"):
        label = "中继" if combined else "发送" if field == "tx" else "接收"
        values = [row[field] for row in rows]
        high = max([1, *values])
        pattern = " .:-=+*#%@"
        line = "".join(pattern[int(v * (len(pattern) - 1) / high)] for v in values)
        now = (
            f"{amount(values[-1])}/s  |{line}| 峰值 {amount(high)}/s"
            if values
            else "等待速率采样"
        )
        print(f"{label} {amount(n[field])}  {now}")
    for p in n["paths"]:
        print(
            f"线路 {p['id']}  已发 {amount(p['tx_bytes'])} / {amount(p.get('limit'))}  已收 {amount(p['rx_bytes'])}"
        )
        if "goodput_kbps" in p or p.get("capacity_kbps") or p.get("cost"):
            print(
                f"  发送有效吞吐 {p.get('goodput_kbps', '—')} kbit/s  "
                + hint_summary(p.get("capacity_kbps"), p.get("cost"))
            )
            if "jitter_ms" in p and "queue_bytes" in p:
                print(
                    f"  抖动 {p['jitter_ms']:.2f} ms  发送队列 {amount(p['queue_bytes'])}"
                )
        print(
            f"  探测 {amount(p['tx_probe_bytes'])}  登记 {amount(p['tx_punch_bytes'])}  握手发送 {amount(p.get('tx_handshake_bytes', 0))}  业务封装 {amount(p['tx_flow_bytes'])}  载荷 {amount(p['tx_payload_bytes'])}"
        )
        if p.get("feedback_bytes") or p.get("repairs") or p.get("probes_saved"):
            print(
                f"  缺包反馈 {amount(p['feedback_bytes'])}  随包确认 {p['piggybacks']} 次  补发 {p['repairs']} 帧 {amount(p['repair_bytes'])}  省去探测 {p['probes_saved']} 次"
            )
    s = n.get("summary", {})
    labels = {
        "early_switches": "确认超时换路",
        "peer_handoffs": "空闲回程换路",
        "cache_evictions": "补发缓存超限",
        "idle_ticks": "空闲跳过轮数",
        "duplicates": "去重",
        "retries": "重传",
        "unsent": "发送失败",
        "invalid": "无效",
        "rejected": "拒绝",
        "errors": "错误",
        "registrations": "登记",
        "relayed": "中继帧数",
        "batches": "接收批数",
        "batch_peak": "最大批量",
    }
    print("   ".join(f"{label} {s[key]}" for key, label in labels.items() if key in s))
    if b := n.get("buffers"):
        print(f"发送缓冲复用 {b['reused']} 次   分配 {b['allocated']} 次")
    if m := n.get("mesh"):
        print(
            f"候选 {m['routes']} 条  已发现节点 {m['learned']} 个   控制收发 {amount(m['control_tx_bytes'])} / {amount(m['control_rx_bytes'])}"
        )


def diagnosis(n):
    print("\n运行诊断    使用本机已有记录，不向线路发送测试数据。")
    for row in n["diagnostics"]:
        print(f"  {row['label']}  {row['item']}    {safe(row['detail'])}")
    if n["role"] not in ("entry", "exit") or n["status"] != "running":
        return
    print("\n故障预演    每次只停用一项，实际线路保持运行。")
    if not n["drills"]:
        print("  有正在选路的会话时显示预演结果。")
        return
    for case in n["drills"]:
        print(
            f"  {case['cause']} {case['paths']}    涉及 {case['affected']}  原路仍通 {case['staying']}  需备用 {case['standby']}  无路 {case['blocked']}"
        )
        if case["candidates"]:
            print(f"    剩余候选合计 {case['candidates']}")
        if case["services"]:
            print(f"    存在断路风险的服务 {case['services']}")
    print("  只计算当前授权和在线状态。未验证切换速度、目标服务或备用带宽。")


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


def events(n):
    for row in reversed(n["events"]):
        stamp = time.strftime("%H:%M:%S", time.localtime(row["time"] / 1000))
        line = f"   线路 {row['id']}" if row["id"] else ""
        description = row.get("description")
        print(
            stamp
            + "  "
            + (
                safe(description)
                if description
                else EVENT.get(row["kind"], safe(row["kind"])) + line
            )
        )
    if not n["events"]:
        print("尚无事件。")


def ask_ports(label, default, count=None):
    while True:
        try:
            return port_range(prompt(label, default), count=count)
        except Problem as exc:
            print(exc)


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


def manage(console, standalone=False, current=""):
    while True:
        state = console.state(current)
        n = state["current"]
        if not n:
            print("还没有活动会话。选 1 新建转发。")
            return
        current = n["name"]
        active = n["status"] == "running"
        quick = state["sessions"] is not None
        reloadable = (
            active
            and not quick
            and n["role"] in {"forward", "entry", "exit", "transit"}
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
            first = next(node for node in state["nodes"] if node["name"] == "in-1")
            stop_first = first["status"] == "running"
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
        topology(state)
        print()
        items = [
            f"{k} {actions[k]}" for k in sorted(actions) if k.isdigit() and k != "0"
        ]
        cols = 3 if shutil.get_terminal_size().columns >= 52 else 2
        for i in range(0, len(items), cols):
            print("    ".join(items[i : i + cols]))
        print(
            ("i 查看 IP 池    " if "i" in actions else "")
            + ("a 更换 IP    " if "a" in actions else "")
            + ("s 管理服务端口    " if "s" in actions else "")
            + ("b 流量包    " if "b" in actions else "")
            + ("p 订阅与分段质量    " if "p" in actions else "")
            + ("u 检查更新    " if "u" in actions else "")
            + "d 运行诊断与预演    n 本机网络    h 硬件信息    w 实时观察    回车刷新    0 "
            + actions["0"]
        )
        key = None
        try:
            key = choice("操作", actions, "r")
            if key == "0":
                return
            if key == "1":
                current = select_node(state)
            elif key == "2":
                services(n)
            elif key == "3":
                change_path(console, n)
            elif key == "a":
                replace_ip(console, n)
            elif key == "s":
                manage_services(console, n["tunnel"])
            elif key == "b":
                change_quota(console, n)
            elif key == "4":
                traffic(n)
            elif key == "5":
                events(n)
            elif key == "d":
                diagnosis(n)
            elif key == "6":
                console.action({"node": current, "action": "reload"})
                print("配置已重载。")
            elif key == "7":
                if not (quick or active):
                    console.action({"node": current, "action": "start"})
                elif yes(
                    "停止当前进程？现有连接可能中断，重启会清零进程计数，保留流量包用量。"
                ):
                    console.action({"node": current, "action": "stop"})
                    if quick:
                        return
            elif key == "8":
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
            else:
                console.action({"node": current, "action": "refresh"})
        except Cancel:
            if key is None:
                return
            print("已取消。")
        except (Problem, OSError, subprocess.SubprocessError) as exc:
            show_error(exc)


def wait_demo(console, count):
    until = time.monotonic() + 6
    while time.monotonic() < until:
        console.action({"node": "access", "action": "refresh"})
        if console.state("access")["current"]["live"] == count:
            return
        time.sleep(0.08)
    print("线路仍在探测，稍后按回车刷新。")


def local_path(question):
    text = prompt(question)
    if not text:
        raise Cancel
    return Path(text).expanduser().absolute()


def run_tool(binary, *args):
    result = subprocess.run(
        [binary, *args],
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=10,
        check=False,
    )
    if result.returncode:
        detail = safe(result.stderr.strip())[:350]
        raise Problem(f"操作失败，请核对配置、路径和文件权限。{detail}")
    return result.stdout.strip()


def choose_cipher(binary, *, encrypted=False):
    report = run_tool(binary, "hardware").split()
    choices = {"1": DEFAULT_CIPHER, "2": "xsalsa20-poly1305"}
    if "aes256gcm=1" in report:
        choices["3"] = "aes-256-gcm"
    if not encrypted:
        choices["4"] = "none"
    print("仅保护入口与出口之间的连接。两端需使用相同算法。")
    label = "   ".join(k + " " + CIPHERS[c] for k, c in choices.items())
    return choices[choice(label, choices, "1")]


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


def profile_protocol(binary, *, numbered):
    tls = "device_tls=1" in run_tool(binary, "hardware").split()
    if numbered:
        options = {"1": "tcp", "2": "udp"}
        label = "应用协议  1 TCP   2 UDP"
        device = {"3": "tcp", "4": "udp"}
        extra = "   3 TCP 设备身份   4 UDP 设备身份"
    else:
        options = {"tcp": "tcp", "udp": "udp"}
        label = "业务协议 tcp / udp"
        device = {"tcp-device": "tcp", "udp-device": "udp"}
        extra = "，设备身份用 tcp-device / udp-device"
    if tls:
        options.update(device)
        label += extra
    selected = choice(label, options, next(iter(options)))
    if selected not in device:
        return options[selected], []
    period = integer("会话密钥轮换间隔，秒", 5, 86400, 3600)
    print("设备身份 · TLS 1.3。每端各用自己的私钥，只部署对应子目录。")
    return options[selected], ["auth device", f"rekey-seconds {period}"]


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


def safe_lines(value):
    return "\n".join(safe(row) for row in value.splitlines())


def show_error(exc):
    if isinstance(exc, Problem):
        print("未完成。" + safe(exc))
    else:
        print("未完成。请检查文件路径、权限和本机端口是否可用。")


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
