"""The installed comparison uses private, short-lived loopback endpoints only."""

import json
import os
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path

from integration import LOCAL, check
from menu import Menu

from panel import Session

BINARY = Path(sys.argv[1]).resolve()


def wait_until(predicate):
    end = time.monotonic() + 6
    while time.monotonic() < end:
        if predicate():
            return
        time.sleep(0.04)
    raise AssertionError("experiment did not change state")


def test(root):
    os.environ["TMPDIR"] = str(root)
    for args in [
        ["--mode", "bogus"],
        ["udp", "--binary", "custom"],
        ["--target", LOCAL],
    ]:
        proc = subprocess.run(
            [BINARY, "lab", *args], capture_output=True, timeout=4, check=False
        )
        check(proc.returncode == 2, "unexpected experiment input accepted")
    row = json.loads(
        subprocess.check_output(
            [BINARY, "lab", "udp", "--mode", "economy", "--json"], timeout=24
        )
    )
    # CTest retains stdout on failure, including the measured cost and timing.
    print("LAB " + json.dumps(row, sort_keys=True), flush=True)
    check(row["protocol"] == "udp" and row["mode"] == "economy", "wrong mode")
    check(
        row["sent"] == 484 and row["up_missing"] == row["echo_missing"] == 0,
        "missing UDP records",
    )
    check(
        0 < row["backup_bytes"] < row["steady_payload"] // 10, "unexpected backup cost"
    )
    check(
        row["steady_payload"]
        < row["steady_total_bytes"]
        == row["fast_bytes"] + row["backup_bytes"],
        "inconsistent steady-state cost",
    )
    check(
        row["steady_max_rtt_ms"] >= row["rtt_ms"]
        and row["steady_max_send_lag_ms"] >= 0
        and 0 < row["steady_backup_max_frame_bytes"] <= row["backup_bytes"],
        "inconsistent steady-state diagnostics",
    )
    check(row["slow_rtt_ms"] > 240 and row["rtt_ms"] < 100, "delays were not applied")
    check(
        row["reply_gap_ms"] > 0 and row["gap_ms"] > 0,
        "missing client or target interval",
    )

    def active():
        return any(root.glob("flayer-lab-*/entry.conf"))

    def clean():
        check(not list(root.glob("flayer-lab-*")), "lab directory left behind")

    clean()
    with ExitStack() as stack:
        menu = Menu(stack, BINARY, "--sessions", root / "saved")
        menu.wait("双线路对照实验")
        menu.send("l", "q", "l", "tcp")
        menu.wait("正在测试 省流补发")
        wait_until(active)
        menu.send("")
        menu.wait("本机实验已停止")
        clean()
        menu.send("l", "udp")
        menu.wait("正在测试 省流补发")
        wait_until(active)
        time.sleep(0.5)
        menu.child.terminate()
        menu.finish()
    clean()
    with ExitStack() as stack:
        panel = Session(stack, BINARY, "--sessions", root / "saved")

        def trial():
            return panel.request()["experiment"]

        check(not trial()["running"] and not trial()["rows"], "automatic start")
        panel.command("lab-start", protocol="sctp", expected=409)
        panel.command("lab-start", protocol="udp", target=LOCAL, expected=409)
        panel.command("lab-start", protocol="udp")
        panel.command("lab-start", protocol="tcp", expected=409)
        wait_until(lambda: trial()["progress"] > 0)
        check(not panel.request()["nodes"], "lab leaked into saved sessions")
        panel.command("lab-stop")
        wait_until(lambda: not trial()["running"])
        check(trial()["stage"] == "已停止" and not trial()["rows"], "cancel failed")
        clean()
        panel.command("lab-start", protocol="tcp")
        wait_until(active)
    clean()
    print(
        "CLI, menu interrupt, panel cancellation and shutdown cleaned all temporary sessions"
    )


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        test(Path(directory))
