"""Read local interface counters without a forwarding configuration."""

import contextlib
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from integration import LOCAL, check
from menu import Menu

from panel import Session

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "panel"))
from network import Network, interfaces

BINARY = Path(sys.argv[1]).resolve()


def read_sample(*args):
    result = subprocess.check_output([BINARY, "net", *args], text=True, timeout=5)
    check("address=" not in result and LOCAL not in result, "unexpected address")
    for line in result.splitlines():
        data = dict(item.split("=", 1) for item in line.split())
        if data["loopback"] == "1" and int(data["ipv4"]):
            return data
    raise AssertionError("missing loopback interface")


def exercise():
    old = read_sample()
    check(int(old["mtu"]) > 0 and "sample_ms" not in old, "wrong snapshot")
    with socket.socket(type=socket.SOCK_DGRAM) as sock:
        sock.settimeout(2)
        sock.bind((LOCAL, 0))
        for _ in range(64):
            data = os.urandom(1024)
            sock.sendto(data, sock.getsockname())
            check(sock.recv(2048) == data, "loopback echo failed")
    after = read_sample()
    for key in ("rx_bytes", "tx_bytes"):
        change = int(after[key]) - int(old[key])
        check(change >= 64 * 1024, "traffic was not observed")
        if "--isolated" in sys.argv:
            check(change == 64 * (1024 + 28), "wrong loopback IP + UDP accounting")
    sample = read_sample("--sample-ms", "150")
    check(int(sample["sample_ms"]) >= 150, "sample ended early")
    for key in ("tx_delta", "rx_delta", "tx_Bps", "rx_Bps"):
        check(int(sample[key]) >= 0, "invalid delta")
        if "--isolated" in sys.argv:
            check(sample[key] == "0", "monitor generated traffic")
    for invalid in ("0", "-1", "99", "60001", "100x", "1.1", "18446744073709551616"):
        p = subprocess.run(
            [BINARY, "net", "--sample-ms", invalid],
            capture_output=True,
            timeout=2,
            check=False,
        )
        check(p.returncode != 0, "invalid interval accepted")
    if "--isolated" in sys.argv:
        print("private loopback: 67328 bytes each way, idle delta 0")


def windows():
    meter = Network(BINARY)
    line = "interface=demo index=1 up=1 running=1 loopback=0 mtu=1500 ipv4=1 ipv6=2 tx_bytes=45 rx_bytes=100 tx_errors=1 rx_errors=1 rx_drops=2"
    check(not list(interfaces(line.replace("demo", "a/b"))), "bad interface name")
    example = next(interfaces(line + " unsupported=extra"))
    check("unsupported" not in example, "unrecognised field")

    def push(now, **overrides):
        return meter.record([example | overrides], now, now * 1000)[0]

    check(not push(0)["history"], "baseline counted as traffic")
    row = push(2, tx_bytes=55, rx_bytes=500, rx_errors=2, rx_drops=4)
    check(row["history"] == [{"time": 2000, "tx": 5, "rx": 200}], "wrong rates")
    check(row["errors"] == 1 and row["drops"] == 2, "wrong error delta")
    check(not push(3)["history"], "decreasing counters became rates")
    check(not push(4, index=3)["history"], "replaced interface inherited history")
    check(not push(5, index=3, running=0)["history"], "lost carrier left stale history")
    check(not push(20, index=3, running=0)["history"], "old observation reused")
    for n in range(21, 63):
        row = push(n, tx_bytes=2**55 + n)
    check(
        len(row["history"]) == 30 and row["history"][-1]["tx"] == 1,
        "counter precision or history",
    )
    meter.record([], 64, 64000)
    check(not push(65)["history"], "missing interface inherited rates")


def consoles():
    with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as stack:
        root = Path(tmp) / "saved"
        ui = Session(stack, BINARY, "--sessions", root)
        check("network" not in ui.request(), "unsolicited local metrics")
        url = "/api/state?network=1"
        ui.request(url, 401, Authorization="Bearer wrong")
        snapshot = ui.request(url)
        check(not snapshot["nodes"], "monitor launched a forwarder")
        check(
            any(r["loopback"] for r in snapshot["network"]), "missing local interface"
        )
        time.sleep(1.1)
        again = ui.request(url)["network"]
        check(any(r["loopback"] and r["history"] for r in again), "no live rates")
        check("network" not in ui.request(), "interface list left in regular state")
        menu = Menu(stack, BINARY, "--sessions", root)
        menu.send("n")
        menu.wait("网卡计入所有程序")
        menu.wait("每 2 秒更新")
        menu.send("", "0")
        menu.finish()


if __name__ == "__main__":
    if "--isolated" in sys.argv:
        from ip_events import isolate

        isolate()
    exercise()
    windows()
    consoles()
