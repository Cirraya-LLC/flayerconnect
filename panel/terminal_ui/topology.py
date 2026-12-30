"""Read-only topology, path status and subscription views from a Console snapshot."""

import time

from tunnels import CIPHERS

from .prompts import safe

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


DEMO = {
    "access": "接入端",
    "origin": "业务端",
    "in-1": "入口 A",
    "in-2": "入口 B",
    "out-1": "出口 A",
    "out-2": "出口 B",
}


def amount(value):
    if value is None:
        return "不限"
    value = int(value)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB", "PiB"):
        if value < 1024:
            return f"{value:.1f} {unit}" if unit != "B" else f"{value} B"
        value /= 1024
    return f"{value:.1f} EiB"


def hint_summary(capacity, cost):
    speed = f"{capacity} kbit/s" if capacity else "未知"
    return f"参考带宽 {speed}  相对成本 {cost or 0}"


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
