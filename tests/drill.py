"""Live and offline failure drills, counters and trend windows. Loopback only."""

import contextlib
import importlib.util
import socket
import subprocess
import sys
import tempfile
from pathlib import Path

from integration import LOCAL, Lab, check, udp_roundtrip
from menu import Menu
from quotas import quota
from subscriptions import sample

from panel import Session

BINARY = Path(sys.argv[1]).resolve()


def trends():
    path = Path(__file__).resolve().parents[1] / "panel/diagnostics.py"
    spec = importlib.util.spec_from_file_location("diagnostics", path)
    tools = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tools)
    history = tools.Trends()

    def record(now, rtt, used, revision="1", version="1", known=1):
        segment = {
            "id": 1,
            "hop": 2,
            "from": "a",
            "to": "b",
            "known": known,
            "rtt_ms": rtt,
            "loss": 0,
        }
        budget = {
            "paths": 1,
            "limit": "2000",
            "used": used,
            "remaining": 2000 - used,
            "reserve": 0,
            "next_reset": 0,
            "revision": revision,
            "blocked": 0,
            "unavailable": 0,
        }
        history.observe(
            {"pool": {"revision": version}, "segment": [segment], "quota": [budget]},
            now,
        )
        return segment, budget

    for now in range(0, 11, 2):
        segment, budget = record(now, 30 if now < 10 else 100, now * 100)
    check(
        segment["delta_ms"] == 70 and budget["runway_seconds"] == 10, "incorrect trend"
    )
    n = {
        "role": "entry",
        "status": "running",
        "stamp": 1,
        "paths": [],
        "live": 0,
        "cipher": "none",
        "quota": [budget],
        "drills": [],
        "kernel_mode": "auto",
        "xdp_mode": "off",
        "segment": [segment],
        "pool": {"retired": 0, "revision": "3", "expired": 1, "expires": 1},
    }
    report = tools.diagnose(n)
    check(
        {"分段变慢", "内核观测", "节点池", "流量预估", "保护方式", "连通性"}
        <= {r["item"] for r in report},
        "missing warning",
    )
    jump, reset = record(12, 45, 1500, "2", "2")
    check(
        "runway_seconds" not in reset and "delta_ms" not in jump,
        "stale baseline after edit",
    )
    for t in (14, 16, 18, 20, 22):
        record(t, 47, 1500, "2", "2")
    unknown, idle = record(24, 45, 1500, "2", "2", 0)
    check(
        "runway_seconds" not in idle and "baseline_ms" not in unknown,
        "projected idle activity",
    )
    check("baseline_ms" not in record(26, 120, 1500, "2", "2")[0], "kept unknown hop")
    check("runway_seconds" not in record(28, 120, 20, "2", "2")[1], "missed reset")
    check("baseline_ms" not in record(100, 50, 40, "2", "2")[0], "unbounded history")


def offline(entry, meter, app):
    files = {p: p.read_bytes() for p in (entry, meter, entry.parent / "test.key")}
    command = [BINARY, "drill", entry, LOCAL]
    data = subprocess.check_output(command, text=True, timeout=4)
    for phrase in [
        "scope=configuration probes=0 health=assumed credit=assumed",
        f"service id=7 port={app} mode=economy paths=1,2,32 standby=32",
        "service=7 cause=path remove=1 use=regular candidates=2",
        "service=7 cause=domain remove=1,2 use=standby candidates=32",
        "service=7 cause=quota remove=1,2,32 use=none candidates=none",
        "coverage service=7 trials=5 no_path=1 state=exposed",
        "coverage service=8 trials=4 no_path=2 state=exposed",
        "coverage service=9 trials=0 no_path=0 state=blocked",
    ]:
        check(phrase in data, "missing drill " + phrase)
    check(LOCAL not in data and ".quota" not in data, "private details")
    narrowed = subprocess.check_output([*command, "7"], text=True, timeout=4)
    check("service=8" not in narrowed, "selector ignored")
    for service in ("0", "22", "65536", "bad"):
        check(
            subprocess.run(
                [*command, service], capture_output=True, timeout=4, check=False
            ).returncode,
            "invalid selector",
        )
    with contextlib.ExitStack() as stack:
        menu = Menu(stack, BINARY, "--sessions", entry.parent / "saved")
        menu.send(6, 8, entry, LOCAL, "7")
        menu.wait("停用同一故障域 1,2    备用 32")
        menu.wait("共 5 种情况，1 种无路可走")
        menu.send(0)
        menu.finish()
    check(
        all(p.read_bytes() == v for p, v in files.items()),
        "offline drill wrote configuration or quota state",
    )


def live(lab, entry, origin, meter):
    with contextlib.ExitStack() as stack:
        target = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
        target.bind((LOCAL, lab.origin))
        target.settimeout(3)
        ui = Session(stack, BINARY, f"entry={entry}", f"origin={origin}")
        sample(ui, "entry", lambda n: n["live"] == 3)
        clients = []
        for port in (lab.app, lab.extra[0]):
            c = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
            c.connect((LOCAL, port))
            c.settimeout(3)
            clients.append((c, udp_roundtrip(c, target, b"hi")))
        state = sample(ui, "entry", lambda n: len(n["drills"]) >= 3)
        cases = {c["cause"]: c for c in state["drills"]}
        check(cases["线路"]["blocked"] == 0, "single cut should survive")
        check(
            cases["同一故障域"]
            == {
                "cause": "同一故障域",
                "paths": "1,2",
                "affected": 2,
                "blocked": 1,
                "standby": 1,
                "staying": 0,
                "candidates": "32",
                "services": "8",
            },
            "domain risk did not respect service ACL",
        )
        check(cases["流量包"]["blocked"] == 2, "did not detect common quota")
        check("省流补发" in {r["item"] for r in state["diagnostics"]}, "no counters")
        check(all(s["main_path"] == 1 for s in state["session"]), "misranked primary")
        # Repeated reads cannot move either session to a different route.
        for _ in range(3):
            fresh = ui.request("/api/state?node=entry")["current"]
            check(fresh["drills"] == state["drills"], "changed on read")
            check(not fresh["last_route"], "drill moved a flow")
        for c, peer in clients:
            check(udp_roundtrip(c, target, b"unchanged") == peer, "lost original flow")
        quota("update", meter, "--used", "1GB")
        blocked = sample(
            ui,
            "entry",
            lambda n: (
                n["quota"][0]["blocked"]
                and not n["live"]
                and "流量包" in n["last_route"]
            ),
        )
        check(
            not blocked["drills"]
            and any(e["kind"] == "route" for e in blocked["events"]),
            "missing suspension",
        )
        check(
            any(r["level"] == "error" for r in blocked["diagnostics"]),
            "no outage notice",
        )
        quota("update", meter, "--used", "0")
        sample(ui, "entry", lambda n: n["live"] == 3 and n["drills"])
        for c, peer in clients:
            check(udp_roundtrip(c, target, b"restored") == peer, "new target mapping")
    with contextlib.ExitStack() as stack:
        menu = Menu(stack, BINARY, "--demo")
        menu.send("d")
        menu.wait("使用本机已有记录")
        menu.wait("实际线路保持运行")
        menu.send(0)
        menu.finish()


def run():
    trends()
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        lab = Lab(root, "udp", BINARY, extra=2, path_count=3)
        meter = root / "shared.quota"
        quota("create", meter, "1GB")
        entry, origin = root / "a.conf", root / "b.conf"
        common = "protocol udp\nkey-file test.key\nprobe-ms 65\nstandby 32\n"
        e = "role entry\n" + common + "quota 1,2,32 shared.quota\n"
        o = "role exit\n" + common
        for i, (idx, domain) in enumerate(((1, "west"), (2, "west"), (32, "east"))):
            a, _, b = lab.links[3 * i : 3 * i + 3]
            e += f"path {idx} {domain} {LOCAL}:{a} {LOCAL}:{b} {i * 100}\n"
            o += f"path {idx} {domain} {LOCAL}:{b} {LOCAL}:{a} {i * 100}\n"
        for idx, port in enumerate([lab.app, *lab.extra], 7):
            e += f"service {idx} {LOCAL}:{port}\n"
            o += f"service {idx} {LOCAL}:{lab.origin}\n"
        e += f"rule 7 {LOCAL}/32 economy all\nrule 8 {LOCAL}/32 best 1,2\nrule 9 127.0.0.2/32 best all\n"
        entry.write_text(e)
        origin.write_text(o)
        offline(entry, meter, lab.app)
        live(lab, entry, origin, meter)
    print("Live and offline coverage, service isolation, shared caps and trends passed")


if __name__ == "__main__":
    run()
