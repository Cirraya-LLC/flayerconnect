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
    "demand": "发送需求变化",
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


def duration(seconds, tr=str):
    if seconds < 60:
        return tr("不足 1 分钟")
    if seconds < 3600:
        return tr("约 {0} 分钟").format(seconds // 60)
    if seconds < 86400:
        return tr("约 {0:.1f} 小时").format(seconds / 3600)
    if seconds > 365 * 86400:
        return tr("超过一年")
    return tr("约 {0:.1f} 天").format(seconds / 86400)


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


def simulate(node, tr=str):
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
        cases.append((tr("线路"), bit))
    for group in node.get("risk", []):
        if (group["paths"] & live).bit_count() > 1:
            cases.append((tr("同一故障域"), group["paths"] & live))
    for q in node.get("quota", []):
        if q.get("paths", 0) & live:
            cases.append((tr("流量包"), q["paths"] & live))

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
                    "services": tr("、").join(
                        str(s or tr("默认")) for s in sorted(services)
                    ),
                }
            )
    return results


def explain_event(old, new, reason, tr=str):
    before = tr("线路 {0}").format(old) if old else tr("无可用线路")
    after = tr("线路 {0}").format(new) if new else tr("无可用线路")
    return tr("{0} → {1}，{2}").format(
        before, after, tr(REASON.get(reason, "选路变化"))
    )


def diagnose(node, now=None, tr=str):
    """Use fixed labels and numeric counters. Never echo a raw log line."""
    now = time.time() if now is None else now
    findings = []

    def add(level, item, detail):
        findings.append(
            {"level": level, "label": tr(LEVEL[level]), "item": item, "detail": detail}
        )

    if node["status"] != "running":
        if node["status"] == "failed":
            add(
                "error",
                tr("进程"),
                tr("启动或运行失败。先检查配置、密钥、端口占用和设备权限。"),
            )
        else:
            add("info", tr("进程"), tr("当前没有运行。启动后再查看实时数据。"))
        return findings
    if not node["stamp"]:
        add("info", tr("进程"), tr("正在等待首份状态。"))
        return findings

    paths = node["paths"]
    sessions = node.get("session", [])
    summary = node.get("summary", {})
    if node["role"] in ("entry", "exit"):
        if node["cipher"] == "none":
            add(
                "warn",
                tr("保护方式"),
                tr(
                    "当前仅做认证，线路上的内容可见。需要保密时，在两端启用同一种加密方式。"
                ),
            )
        if not node["live"]:
            add(
                "error",
                tr("连通性"),
                tr("没有可用线路。核对两端版本、密钥、节点池、流量包和对端是否启动。"),
            )
        elif any(not s["selected_mask"] for s in sessions):
            add(
                "error",
                tr("选路"),
                tr("部分会话无路可走。检查来源授权、固定 IP 和剩余流量。"),
            )
        else:
            add(
                "good",
                tr("连通性"),
                tr("{0}/{1} 条线路在线，当前 {2} 个会话。").format(
                    node["live"], len(paths), len(sessions)
                ),
            )
    elif node["role"] == "forward":
        errors = sum(m.get("errors", 0) for m in node.get("map", []))
        add(
            "warn" if errors else "info",
            tr("普通映射"),
            tr(
                "{0} 条映射，累计 {1} 次错误。普通映射沿用应用协议，没有线路池。"
            ).format(len(node.get("map", [])), errors),
        )
    else:
        add("good", tr("进程"), tr("进程运行中。单个节点的状态不能确认整条链路可用。"))

    pool = node.get("pool")
    if pool:
        version = tr("版本 {0}").format(pool["revision"])
        if pool["retired"]:
            add(
                "warn",
                tr("节点池"),
                tr("{0} 已将本节点撤下。请核对部署目录。").format(version),
            )
        elif pool["expired"] or pool["expires"] <= now:
            add(
                "error",
                tr("节点池"),
                tr("{0} 已过期。请发布者续签并更新，客户端再检查一次。").format(
                    version
                ),
            )
        elif pool["failures"]:
            add(
                "warn",
                tr("节点池"),
                tr(
                    "连续 {0} 次检查失败，沿用有效的{1}。请核对更新源、时钟和签名。"
                ).format(pool["failures"], version),
            )
        elif pool["expires"] - now < 86400:
            add(
                "warn",
                tr("节点池"),
                tr("{0} 不足一天到期。请发布者尽快续期。").format(version),
            )
        else:
            add("good", tr("节点池"), tr("{0} 在有效期内。").format(version))

    for flag, label in (
        ("peer_blocked", tr("对端流量包暂停")),
        ("exhausted", tr("本进程发送额度用尽")),
    ):
        ids = [str(p["id"]) for p in paths if p.get(flag)]
        if ids:
            add(
                "warn",
                tr("线路限制"),
                tr("线路 {0} 暂不可用，{1}。").format(",".join(ids), label),
            )
    for q in node.get("quota", []):
        scope = (
            tr("线路 ") + names(q["paths"])
            if paths and q.get("paths")
            else tr("本节点")
        )
        if q["unavailable"]:
            add(
                "error",
                tr("流量包"),
                tr("{0} 计量不可用，检查计量网卡和共享计数文件。").format(scope),
            )
        elif q["blocked"]:
            add(
                "warn",
                tr("流量包"),
                tr("{0} 的流量包暂停，请核对用量、预留和续费时间。").format(scope),
            )
        elif "runway_seconds" in q:
            left = q["runway_seconds"]
            before = not q["next_reset"] or now + left < q["next_reset"]
            ending = tr("，早于重置") if before and q["next_reset"] else ""
            add(
                "warn" if before and left < 86400 else "info",
                tr("流量预估"),
                tr("{0} 可用 {1}。按最近 {2} 秒的消耗，距暂停{3}{4}。").format(
                    scope,
                    size(q["remaining"]),
                    q["sample_seconds"],
                    duration(left, tr),
                    ending,
                ),
            )
        elif q["remaining"] <= (int(q["limit"]) - q["reserve"]) // 10:
            add(
                "warn",
                tr("流量包"),
                tr("{0} 可用量不超过 10%，剩余 {1}。").format(
                    scope, size(q["remaining"])
                ),
            )

    if node.get("last_route"):
        add("info", tr("最近换路"), node["last_route"])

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
                tr("分段变慢"),
                tr(
                    "线路 {0} 第 {1} 段往返 {2:.1f} ms，比近期基线高 {3:.1f} ms。"
                ).format(s["id"], s["hop"], s["rtt_ms"], s["delta_ms"]),
            )
        else:
            s = max(known, key=lambda v: v["rtt_ms"])
            add(
                "info",
                tr("分段测量"),
                tr(
                    "已测区段里，线路 {0} 第 {1} 段的往返时间最长，为 {2:.1f} ms。"
                ).format(s["id"], s["hop"], s["rtt_ms"]),
            )
        lossy = max(known, key=lambda v: v["loss"])
        if lossy["loss"] >= 0.05:
            add(
                "warn",
                tr("探测丢失"),
                tr("线路 {0} 第 {1} 段的探测丢失率为 {2:.1%}。").format(
                    lossy["id"], lossy["hop"], lossy["loss"]
                ),
            )

    gaps = [r for r in node["drills"] if r["blocked"]]
    if gaps:
        bad = max(gaps, key=lambda r: r["blocked"])
        add(
            "warn",
            tr("故障预演"),
            tr("停用线路 {0} 后，{1} 个会话没有接替线路。请核对授权和故障域。").format(
                bad["paths"], bad["blocked"]
            ),
        )
    elif node["drills"]:
        add(
            "good",
            tr("故障预演"),
            tr("逐项模拟停用，当前已选路的会话均有接替线路。"),
        )
    shared = max(
        sessions,
        key=lambda s: s.get("shared_domains", int(s.get("independent") == 0)),
        default={},
    )
    if shared.get("independent") == 0:
        overlap = shared.get("shared_domains")
        description = tr("补发候选和主路共用故障域。")
        if overlap:
            description = tr("主路 {0} 和补发候选 {1} 共用 {2} 个故障域。").format(
                shared["main_path"], shared["reserve_path"], overlap
            )
        add(
            "warn",
            tr("故障域"),
            description + tr("同一机房或同一中继失效时，可能一起离线。"),
        )
    demand = Counter(
        s["class"] for s in sessions if s["mode"] == "auto" and "class" in s
    )
    if demand:
        add(
            "info",
            tr("自动智能"),
            tr(
                "本端发送需求为交互 {0} 个、均衡 {1} 个、大流量 {2} 个。两端分别判断。"
            ).format(demand["interactive"], demand["balanced"], demand["bulk"]),
        )
    feedback_modes = {
        s["mode"] for s in sessions if "recovery_ms" in s or s["mode"] == "economy"
    }
    if feedback_modes:
        repair = sum(p["repair_bytes"] for p in paths)
        feedback = sum(p["feedback_bytes"] for p in paths)
        saved = sum(p["probes_saved"] for p in paths)
        add(
            "info",
            tr("省流补发") if feedback_modes == {"economy"} else tr("补发与确认"),
            tr("本进程累计补发 {0}，反馈 {1}，省去 {2} 次探测。").format(
                size(repair), size(feedback), saved
            ),
        )
        reserves = {s.get("reserve_path") for s in sessions}
        for p in paths:
            if p["id"] in reserves or p["standby"]:
                add(
                    "info",
                    tr("线路 {0}").format(p["id"]),
                    tr(
                        "进程累计发送 {0}，其中探测 {1}、补发 {2}。含过去承载业务的用量。"
                    ).format(
                        size(p["tx_bytes"]),
                        size(p["tx_probe_bytes"]),
                        size(p["repair_bytes"]),
                    ),
                )
    if summary.get("idle_probe"):
        add(
            "info",
            tr("空闲探测"),
            tr(
                "当前每 {0} ms 检查一次线路。新业务到来后自动恢复活跃频率，登记与续租单独运行。"
            ).format(summary["probe_ms"]),
        )
    if summary.get("cache_evictions"):
        add(
            "warn",
            tr("补发缓存"),
            tr("缓存已触及上限，部分 UDP 报文没有补发保障。请检查拥塞或降低发送速率。"),
        )
    if node["kernel_mode"] != "off" and not node.get("kernel", {}).get("active"):
        add(
            "info",
            tr("内核观测"),
            tr("当前未使用 eBPF。可用 flayer kernel 检查构建和系统支持。"),
        )
    if node["xdp_mode"] != "off" and not node.get("xdp", {}).get("active"):
        add(
            "info",
            tr("中继"),
            tr("当前使用普通套接字。请核对原生 XDP 支持和流量包设置。"),
        )
    if node.get("xdp", {}).get("route_miss"):
        add(
            "warn",
            tr("中继"),
            tr("部分报文未命中内核转发表，请检查专用接口的转发设置、路由和邻居。"),
        )
    order = {"error": 0, "warn": 1, "good": 2, "info": 3}
    return sorted(findings, key=lambda r: order[r["level"]])
