"""Format service counters, bandwidth, kernel activity, diagnostics and events."""

import time

from service_rows import MODE

from .prompts import safe
from .quota import quota_status
from .topology import DEMAND, amount, hint_summary

DEMAND_REASON = {
    "startup": "等待首包",
    "idle": "暂时空闲",
    "small": "低负载",
    "mixed": "混合流量",
    "sustained": "持续传输",
    "manual": "手动策略",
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
    if n["role"] in ("relay", "transit", "rendezvous"):
        print("该进程只负责中继或登记，按 4 查看流量。")
    elif not n.get("service") and not n.get("map"):
        print("当前没有服务或端口映射记录。")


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
