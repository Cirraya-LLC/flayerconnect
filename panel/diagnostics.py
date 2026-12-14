"""Local analysis of already collected process snapshots. No sockets or files."""

import time
from collections import Counter, deque

REASON = {
    "feedback": "业务确认超时",
    "peer-feedback": "收到对端的换路补发",
    "offline": "探测离线",
    "quota": "本机流量包暂停",
    "peer-quota": "对端流量包暂停",
    "limit": "线路发送额度用尽",
    "unavailable": "本地地址或节点不可用",
    "policy": "授权或 IP 策略变更",
    "preferred": "优先使用普通线路",
    "quality": "线路评分或优先级变化",
    "restored": "线路恢复可用",
}
LEVEL = {"error": "需处理", "warn": "留意", "info": "信息", "good": "正常"}


def names(mask):
    return ",".join(str(i + 1) for i in range(32) if mask & (1 << i))


def size(value):
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if value < 1024 or unit == "TiB":
            return f"{value} B" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024


def duration(seconds):
    if seconds < 60:
        return "不足 1 分钟"
    if seconds < 3600:
        return f"约 {seconds // 60} 分钟"
    if seconds < 86400:
        return f"约 {seconds / 3600:.1f} 小时"
    if seconds > 365 * 86400:
        return "超过一年"
    return f"约 {seconds / 86400:.1f} 天"


class Trends:
    """A bounded minute of process-local evidence, reset across reconfiguration."""

    def __init__(self):
        self.windows = {}

    def observe(self, snapshot, now):
        fresh = {}

        def window(key, value):
            samples = self.windows.get(key, deque(maxlen=61))
            fresh[key] = samples
            while samples and now - samples[0][0] > 60:
                samples.popleft()
            if not samples or now - samples[-1][0] >= 1:
                samples.append((now, value))
            return samples

        revision = snapshot.get("pool", {}).get("revision")
        for s in snapshot.get("segment", []):
            if not s["known"]:
                continue
            key = ("hop", revision, s["id"], s["hop"], s["from"], s["to"])
            values = window(key, s["rtt_ms"])
            if len(values) >= 4:
                # A low quartile is less sensitive to a single fast sample.
                baseline = sorted(x for _, x in values)[len(values) // 4]
                s["baseline_ms"] = baseline
                s["delta_ms"] = round(s["rtt_ms"] - baseline, 2)

        for q in snapshot.get("quota", []):
            if q["blocked"] or q["unavailable"]:
                continue
            key = ("quota", q.get("paths"), q.get("revision"), q["next_reset"])
            values = window(key, q["used"])
            if q["used"] < max(x for _, x in values):
                values.clear()
                values.append((now, q["used"]))
                continue
            start, used = values[0]
            if now - start < 10 or len({x for _, x in values}) < 3:
                continue
            delta = q["used"] - used
            if delta > 0:
                q["sample_seconds"] = int(now - start)
                q["runway_seconds"] = int(q["remaining"] * (now - start) / delta)
        self.windows = fresh


def usable(path):
    return (
        path["enabled"]
        and path["available"]
        and path["live"]
        and not (path["exhausted"] or path["quota_blocked"] or path["peer_blocked"])
    )


def topology(node):
    """Group only configured layers. A dead route alone cannot identify a dead hop."""
    mesh = node.get("mesh")
    count = mesh.get("layers", 0) if isinstance(mesh, dict) else 0
    if not 2 <= count <= 6:
        return []
    layers = [{} for _ in range(count)]
    routes = 0
    for path in node["paths"]:
        if not path.get("chain"):
            continue
        names = path["chain"].split(">")
        if len(names) != count + 2 or names[0] != "entry" or names[-1] != "exit":
            return []
        routes += 1
        for layer, name in zip(layers, names[1:-1], strict=True):
            group = layer.setdefault(name, {"name": name, "paths": [], "live": 0})
            group["paths"].append(path["id"])
            group["live"] += int(usable(path))
    if routes < 3:
        return []
    return [list(layer.values()) for layer in layers]


def simulate(node):
    """Remove one cause at a time. Never rank paths that a flow cannot use."""
    live = spare = 0
    cases = []
    for p in node["paths"]:
        if not usable(p):
            continue
        bit = 1 << (p["id"] - 1)
        live |= bit
        if p["standby"]:
            spare |= bit
        cases.append(("线路", bit))
    for group in node.get("risk", []):
        if (group["paths"] & live).bit_count() > 1:
            cases.append(("同一故障域", group["paths"] & live))
    for q in node.get("quota", []):
        if q.get("paths", 0) & live:
            cases.append(("流量包", q["paths"] & live))

    # Count equivalent flows once even when many customers share a service.
    groups = Counter(
        (s["service"], s["selected_mask"] & live, s["allowed_mask"] & live)
        for s in node.get("session", [])
        if (s["selected_mask"] & live) and "allowed_mask" in s
    )
    results = []
    if not groups:
        return results
    for cause, removed in dict.fromkeys(cases):
        blocked = affected = candidates = fallback = staying = 0
        services = set()
        for (service, current, allowed), count in groups.items():
            if not current & removed:
                continue
            affected += count
            rest = allowed & ~removed
            if not rest:
                blocked += count
                services.add(service)
                continue
            regular = rest & ~spare
            if not regular:
                fallback += count
            if current & rest:
                staying += count
            candidates |= regular or rest
        if affected:
            results.append(
                {
                    "cause": cause,
                    "paths": names(removed),
                    "affected": affected,
                    "blocked": blocked,
                    "standby": fallback,
                    "staying": staying,
                    "candidates": names(candidates),
                    "services": "、".join(str(s or "默认") for s in sorted(services)),
                }
            )
    return results


def explain_event(old, new, reason):
    before = f"线路 {old}" if old else "无可用线路"
    after = f"线路 {new}" if new else "无可用线路"
    return f"{before} → {after}，{REASON.get(reason, '选路变化')}"


def diagnose(node, now=None):
    """Use fixed labels and numeric counters. Never echo a raw log line."""
    now = time.time() if now is None else now
    findings = []

    def add(level, item, detail):
        findings.append(
            {"level": level, "label": LEVEL[level], "item": item, "detail": detail}
        )

    if node["status"] != "running":
        if node["status"] == "failed":
            add(
                "error",
                "进程",
                "启动或运行失败。先检查配置、密钥、端口占用和设备权限。",
            )
        else:
            add("info", "进程", "当前没有运行。启动后再查看实时数据。")
        return findings
    if not node["stamp"]:
        add("info", "进程", "正在等待首份状态。")
        return findings

    paths = node["paths"]
    sessions = node.get("session", [])
    summary = node.get("summary", {})
    if node["role"] in ("entry", "exit"):
        if node["cipher"] == "none":
            add(
                "warn",
                "保护方式",
                "当前仅做认证，线路上的内容可见。需要保密时，在两端启用同一种加密方式。",
            )
        if not node["live"]:
            add(
                "error",
                "连通性",
                "没有可用线路。核对两端版本、密钥、节点池、流量包和对端是否启动。",
            )
        elif any(not s["selected_mask"] for s in sessions):
            add("error", "选路", "部分会话无路可走。检查来源授权、固定 IP 和剩余流量。")
        else:
            add(
                "good",
                "连通性",
                f"{node['live']}/{len(paths)} 条线路在线，当前 {len(sessions)} 个会话。",
            )
    elif node["role"] == "forward":
        errors = sum(m.get("errors", 0) for m in node.get("map", []))
        add(
            "warn" if errors else "info",
            "普通映射",
            f"{len(node.get('map', []))} 条映射，累计 {errors} 次错误。普通映射沿用应用协议，没有线路池。",
        )
    else:
        add("good", "进程", "进程运行中。单个节点的状态不能确认整条链路可用。")

    pool = node.get("pool")
    if pool:
        version = f"版本 {pool['revision']}"
        if pool["retired"]:
            add("warn", "节点池", version + " 已将本节点撤下。请核对部署目录。")
        elif pool["expired"] or pool["expires"] <= now:
            add(
                "error",
                "节点池",
                version + " 已过期。请发布者续签并更新，客户端再检查一次。",
            )
        elif pool["failures"]:
            add(
                "warn",
                "节点池",
                f"连续 {pool['failures']} 次检查失败，沿用有效的{version}。请核对更新源、时钟和签名。",
            )
        elif pool["expires"] - now < 86400:
            add("warn", "节点池", version + " 不足一天到期。请发布者尽快续期。")
        else:
            add("good", "节点池", version + " 在有效期内。")

    for flag, label in (
        ("peer_blocked", "对端流量包暂停"),
        ("exhausted", "本进程发送额度用尽"),
    ):
        ids = [str(p["id"]) for p in paths if p.get(flag)]
        if ids:
            add("warn", "线路限制", f"线路 {','.join(ids)} 暂不可用，{label}。")
    for q in node.get("quota", []):
        scope = "线路 " + names(q["paths"]) if paths and q.get("paths") else "本节点"
        if q["unavailable"]:
            add("error", "流量包", scope + " 计量不可用，检查计量网卡和共享计数文件。")
        elif q["blocked"]:
            add("warn", "流量包", scope + " 的流量包暂停，请核对用量、预留和续费时间。")
        elif "runway_seconds" in q:
            left = q["runway_seconds"]
            before = not q["next_reset"] or now + left < q["next_reset"]
            ending = "，早于重置" if before and q["next_reset"] else ""
            add(
                "warn" if before and left < 86400 else "info",
                "流量预估",
                f"{scope} 可用 {size(q['remaining'])}。按最近 {q['sample_seconds']} 秒的消耗，距暂停{duration(left)}{ending}。",
            )
        elif q["remaining"] <= (int(q["limit"]) - q["reserve"]) // 10:
            add(
                "warn",
                "流量包",
                f"{scope} 可用量不超过 10%，剩余 {size(q['remaining'])}。",
            )

    if node.get("last_route"):
        add("info", "最近换路", node["last_route"])

    known = [s for s in node.get("segment", []) if s["known"]]
    if known:
        jumps = [
            s
            for s in known
            if s.get("delta_ms", 0) > max(5, s.get("baseline_ms", 0) / 4)
        ]
        if jumps:
            s = max(jumps, key=lambda v: v["delta_ms"])
            add(
                "warn",
                "分段变慢",
                f"线路 {s['id']} 第 {s['hop']} 段往返 {s['rtt_ms']:.1f} ms，比近期基线高 {s['delta_ms']:.1f} ms。",
            )
        else:
            s = max(known, key=lambda v: v["rtt_ms"])
            add(
                "info",
                "分段测量",
                f"已测区段里，线路 {s['id']} 第 {s['hop']} 段的往返时间最长，为 {s['rtt_ms']:.1f} ms。",
            )
        lossy = max(known, key=lambda v: v["loss"])
        if lossy["loss"] >= 0.05:
            add(
                "warn",
                "探测丢失",
                f"线路 {lossy['id']} 第 {lossy['hop']} 段的探测丢失率为 {lossy['loss']:.1%}。",
            )

    gaps = [r for r in node["drills"] if r["blocked"]]
    if gaps:
        bad = max(gaps, key=lambda r: r["blocked"])
        add(
            "warn",
            "故障预演",
            f"停用线路 {bad['paths']} 后，{bad['blocked']} 个会话没有接替线路。请核对授权和故障域。",
        )
    elif node["drills"]:
        add(
            "good",
            "故障预演",
            "逐项模拟停用，当前已选路的会话均有接替线路。",
        )
    shared = max(
        sessions,
        key=lambda s: s.get("shared_domains", int(s.get("independent") == 0)),
        default={},
    )
    if shared.get("independent") == 0:
        overlap = shared.get("shared_domains")
        description = "补发候选和主路共用故障域。"
        if overlap:
            description = f"主路 {shared['main_path']} 和补发候选 {shared['reserve_path']} 共用 {overlap} 个故障域。"
        add(
            "warn",
            "故障域",
            description + "同一机房或同一中继失效时，可能一起离线。",
        )
    if any(s["mode"] == "economy" for s in sessions):
        repair = sum(p["repair_bytes"] for p in paths)
        feedback = sum(p["feedback_bytes"] for p in paths)
        saved = sum(p["probes_saved"] for p in paths)
        add(
            "info",
            "省流补发",
            f"本进程累计补发 {size(repair)}，反馈 {size(feedback)}，省去 {saved} 次探测。",
        )
        reserves = {s.get("reserve_path") for s in sessions}
        for p in paths:
            if p["id"] in reserves or p["standby"]:
                add(
                    "info",
                    f"线路 {p['id']}",
                    f"进程累计发送 {size(p['tx_bytes'])}，其中探测 {size(p['tx_probe_bytes'])}、补发 {size(p['repair_bytes'])}。含过去承载业务的用量。",
                )
    if summary.get("idle_probe"):
        add(
            "info",
            "空闲探测",
            f"当前每 {summary['probe_ms']} ms 检查一次线路。新业务到来后自动恢复活跃频率，登记与续租单独运行。",
        )
    if summary.get("cache_evictions"):
        add(
            "warn",
            "补发缓存",
            "缓存已触及上限，部分 UDP 报文没有补发保障。请检查拥塞或降低发送速率。",
        )
    if node["kernel_mode"] != "off" and not node.get("kernel", {}).get("active"):
        add(
            "info",
            "内核观测",
            "当前未使用 eBPF。可用 flayer kernel 检查构建和系统支持。",
        )
    if node["xdp_mode"] != "off" and not node.get("xdp", {}).get("active"):
        add("info", "中继", "当前使用普通套接字。请核对原生 XDP 支持和流量包设置。")
    if node.get("xdp", {}).get("route_miss"):
        add(
            "warn",
            "中继",
            "部分报文未命中内核转发表，请检查专用接口的转发设置、路由和邻居。",
        )
    order = {"error": 0, "warn": 1, "good": 2, "info": 3}
    return sorted(findings, key=lambda r: order[r["level"]])
