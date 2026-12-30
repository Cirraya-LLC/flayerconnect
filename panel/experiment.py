"""Bounded loopback trials with real encrypted endpoints and two delayed UDP links."""

import argparse
import contextlib
import heapq
import itertools
import json
import os
import select
import selectors
import signal
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

from monitor import Node
from validation import Problem

LOCAL = "127.0.0.1"
MODES = {
    "auto": "自动智能",
    "economy": "省流补发",
    "duplicate": "持续双发",
    "best": "单路优选",
    "adaptive": "自适应双发",
}
COMPARE = ("economy", "duplicate")
PROBE = 60
MEASUREMENT_NOTE = "用量含探测，只计中继收到的封装字节。最长间隔取断路前后相邻记录的到达时间差，客户回显还要走回程。结果只代表本机。"


def check(condition, message):
    if not condition:
        raise Problem(message)


def cancelled(stop):
    if stop is not None and stop.is_set():
        raise InterruptedError("实验已停止")


SIZE = 800
PERIOD = 0.025
BEGIN, END, DROP, FAIL, RETURN, STOP = 100, 260, 272, 312, 388, 484


class Delay:
    """Opaque bidirectional relay. Delay each direction independently."""

    def __init__(self, stack, ports, ms, *, ipv6=False):
        left, port, right = ports
        a, b = (("::1", p, 0, 0) if ipv6 else (LOCAL, p) for p in (left, right))
        self.peers = {a: b, b: a}
        self.left = left
        family = socket.AF_INET6 if ipv6 else socket.AF_INET
        self.sock = stack.enter_context(socket.socket(family, socket.SOCK_DGRAM))
        self.sock.bind((a[0], port))
        # Use kqueue/epoll for short deadlines. macOS can coalesce select()
        # timeouts enough to turn a healthy simulated path into a slow one.
        # ExitStack joins the worker before closing the selector and socket.
        self.readable = stack.enter_context(selectors.DefaultSelector())
        self.readable.register(self.sock, selectors.EVENT_READ)
        self.delay = ms / 2000
        self.return_lag = 0.0
        self.dark = self.skip = self.data_only_outage = False
        self.events = []
        self.errors = []
        self.stop = threading.Event()
        self.worker = threading.Thread(target=self.run)
        self.worker.start()
        stack.callback(self.close)

    def close(self):
        self.stop.set()
        self.worker.join(1)
        check(not self.worker.is_alive() and not self.errors, "本机延迟线路异常")

    def run(self):
        queue = []
        try:
            while not self.stop.is_set():
                now = time.monotonic()
                while queue and queue[0][0] <= now:
                    _, packet, dest = heapq.heappop(queue)
                    self.sock.sendto(packet, dest)
                wait = min(0.01, queue[0][0] - now) if queue else 0.01
                if not self.readable.select(wait):
                    continue
                data, peer = self.sock.recvfrom(2048)
                if peer not in self.peers:
                    continue
                now = time.monotonic()
                self.events.append((now, len(data)))
                if self.dark or (self.data_only_outage and len(data) > 94):
                    continue
                if self.skip and peer[1] == self.left and len(data) > SIZE:
                    self.skip = False
                    continue
                lag = self.return_lag if peer[1] != self.left else 0.0
                heapq.heappush(queue, (now + self.delay + lag, data, self.peers[peer]))
        except OSError as err:
            self.errors.append(err)


def links(stack, bases, app, origin, mode, probe, settings="", allowed="all"):
    fast, slow = Delay(stack, bases[:3], 30), Delay(stack, bases[3:], 300)

    def config(name, offset, port):
        cfg = f"role {name}\ntransport udp\nkey-file test.key\nprobe-ms {probe}\n{settings}service {LOCAL}:{port}\n"
        for index in (0, 1):
            cfg += f"path {index + 1} via{index} {LOCAL}:{bases[3 * index + offset]} {LOCAL}:{bases[3 * index + 1]} 0\n"
        if not offset:
            cfg += f"rule {LOCAL}/32 {mode} {allowed}\n"
        return cfg

    return (
        fast,
        slow,
        {"exit": config("exit", 2, origin), "entry": config("entry", 0, app)},
    )


def measure(
    stack, protocol, app, target, fast, slow, mode, probe, stop=None, progress=None
):
    tcp = protocol == "tcp"
    if tcp:
        client = stack.enter_context(socket.create_connection((LOCAL, app), timeout=3))
        origin = stack.enter_context(target.accept()[0])
        origin.settimeout(3)
        for s in (client, origin):
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    else:
        client = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
        client.settimeout(3)
        client.connect((LOCAL, app))
        token = os.urandom(16)
        client.send(token)
        data, addr = target.recvfrom(2048)
        check(data == token and addr[0] == LOCAL, "回环应用握手失败")
        target.sendto(data, addr)
        check(client.recv(2048) == token, "回环应用没有收到正确的应答")
        origin = target
    content = os.urandom(SIZE - 4)
    starts, delivered, replies = {}, {}, {}
    buffers = {origin: bytearray(), client: bytearray()}
    # Keep the application on the same clock as the relays. A coalesced
    # timeout after the isolated drop can delay the next send long enough to
    # simulate a full outage instead of a single missing record.
    readable = stack.enter_context(selectors.DefaultSelector())
    for stream in buffers:
        readable.register(stream, selectors.EVENT_READ)
    begin = time.monotonic()
    issued = 0
    while time.monotonic() < begin + PERIOD * STOP + 1.8:
        cancelled(stop)
        if issued == STOP and len(replies) == STOP:
            break
        due = begin + issued * PERIOD
        if issued < STOP and time.monotonic() >= due:
            if progress and issued % 4 == 0:
                progress(issued)
            if issued == DROP:
                fast.skip = True
            if issued in (FAIL, RETURN):
                fast.dark = issued == FAIL
            starts[issued] = time.monotonic()
            client.sendall(issued.to_bytes(4, "big") + content)
            issued += 1
            continue
        wait = max(0, min(0.05, due - time.monotonic())) if issued < STOP else 0.05
        for key, _ in readable.select(wait):
            s = key.fileobj
            if s is origin and not tcp:
                part, peer = s.recvfrom(2048)
                check(peer == addr, "UDP 目标映射发生变化")
            else:
                part = s.recv(65536)
            check(part and (tcp or len(part) == SIZE), "连接提前结束或数据长度异常")
            buf = buffers[s]
            buf.extend(part)
            while len(buf) >= SIZE:
                item = bytes(buf[:SIZE])
                del buf[:SIZE]
                seq = int.from_bytes(item[:4], "big")
                seen = delivered if s is origin else replies
                check(
                    seq in starts and seq not in seen and item[4:] == content,
                    "收到重复或损坏的应用记录",
                )
                if tcp:
                    check(seq == len(seen), "TCP 记录乱序")
                seen[seq] = time.monotonic()
                if s is origin:
                    if tcp:
                        s.sendall(item)
                    else:
                        s.sendto(item, addr)
    if stop is None:
        time.sleep(0.37)
    else:
        stop.wait(0.37)
        cancelled(stop)
    check(issued == STOP, "系统调度停顿过长，请稍后重试")
    for s in (origin, client):
        check(
            not select.select([s], [], [], 0)[0] and not buffers[s],
            "停止发送后仍有多余数据",
        )
    check(not fast.skip, "未能注入单包丢失")
    before = starts[BEGIN]
    after = starts[END]

    def cost(link, lo=before, hi=after):
        return sum(n for t, n in link.events if lo <= t < hi)

    def latency(lo, hi, statistic=statistics.median):
        samples = [1000 * (t - starts[n]) for n, t in replies.items() if lo <= n < hi]
        check(samples, "该阶段没有收到应答")
        return round(statistic(samples), 2)

    def gap(seen):
        # Arrival order is intentional. A live UDP stream may deliver
        # packets out of order when the faster path comes back.
        t = sorted(t for n, t in seen.items() if FAIL - 6 <= n < RETURN)
        check(len(t) >= 2, "断路阶段样本不足")
        return round(1000 * max(b - a for a, b in itertools.pairwise(t)), 2)

    fast_bytes, backup_bytes = cost(fast), cost(slow)
    return {
        "mode": mode,
        "protocol": protocol,
        "probe": probe,
        "rtt_ms": latency(BEGIN, END),
        # Compute diagnostics after the trial, outside the timed relay loop.
        # A median can hide a single stall followed by a path change.
        "steady_max_rtt_ms": latency(BEGIN, END, max),
        "steady_max_send_lag_ms": round(
            1000 * max(starts[i] - (begin + i * PERIOD) for i in range(BEGIN, END)), 2
        ),
        "steady_backup_max_frame_bytes": max(
            (n for t, n in slow.events if before <= t < after), default=0
        ),
        "slow_rtt_ms": latency(FAIL + 32, RETURN - 6),
        "restored_ms": latency(STOP - 20, STOP),
        "fast_bytes": fast_bytes,
        "backup_bytes": backup_bytes,
        "steady_total_bytes": fast_bytes + backup_bytes,
        "total_bytes": cost(fast, begin, starts[STOP - 1])
        + cost(slow, begin, starts[STOP - 1]),
        "failover_bytes": cost(slow, starts[FAIL], starts[RETURN]),
        "sent": issued,
        "steady_seconds": round(after - before, 3),
        "steady_payload": 2 * SIZE * (END - BEGIN),
        "drop_ms": round(1000 * (delivered[DROP] - starts[DROP]), 2)
        if DROP in delivered
        else None,
        "gap_ms": gap(delivered),
        "reply_gap_ms": gap(replies),
        "up_missing": STOP - len(delivered),
        "echo_missing": STOP - len(replies),
    }


def phase(issued):
    if issued < BEGIN:
        return "预热线路"
    if issued < DROP:
        return "正常传输"
    if issued < FAIL:
        return "丢弃一个上行包"
    if issued < RETURN:
        return "快线中断"
    return "快线恢复"


def run_once(binary, protocol, mode, stop, progress):
    """The caller selects labels only. Never accept an address or a config."""
    check(protocol in ("tcp", "udp") and mode in MODES, "未知实验协议或策略")
    cancelled(stop)
    progress(0)
    with (
        tempfile.TemporaryDirectory(prefix="flayer-lab-") as temp,
        contextlib.ExitStack() as stack,
    ):
        root = Path(temp)
        subprocess.run(
            [binary, "keygen", root / "test.key"],
            check=True,
            timeout=4,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        kind = socket.SOCK_STREAM if protocol == "tcp" else socket.SOCK_DGRAM
        target = stack.enter_context(socket.socket(type=kind))
        target.bind((LOCAL, 0))
        origin = target.getsockname()[1]
        target.settimeout(3)
        if protocol == "tcp":
            target.listen(1)
        with contextlib.ExitStack() as reserved:

            def port(socktype):
                item = reserved.enter_context(socket.socket(type=socktype))
                item.bind((LOCAL, 0))
                return item.getsockname()[1]

            app = port(kind)
            bases = [port(socket.SOCK_DGRAM) for _ in range(6)]
        fast, slow, configs = links(stack, bases, app, origin, mode, PROBE)
        nodes = []
        for name, config in configs.items():
            cancelled(stop)
            path = root / (name + ".conf")
            path.write_text(f"protocol {protocol}\n{config}")
            node = Node(binary, name, path)
            stack.callback(node.stop)
            node.start()
            nodes.append(node)
        deadline = time.monotonic() + 4
        while True:
            cancelled(stop)
            for node in nodes:
                node.refresh()
            if all(node.describe()["live"] == 2 for node in nodes):
                break
            check(
                time.monotonic() < deadline, "本机双线路未能就绪，请检查端口和系统负载"
            )
            stop.wait(0.04)
        result = measure(
            stack, protocol, app, target, fast, slow, mode, PROBE, stop, progress
        )
        if protocol == "tcp":
            check(not select.select([target], [], [], 0)[0], "后端收到额外连接")
        return result


def report(row):
    gap = f"{row['drop_ms']:.1f} 毫秒" if row["drop_ms"] is not None else "未收到"
    return (
        f"{row['protocol'].upper()} · {MODES[row['mode']]}　"
        f"稳定往返 {row['rtt_ms']:.1f} 毫秒\n"
        f"  稳定期 {row['steady_seconds']:.2f} 秒　备路 {row['backup_bytes']:,} 字节　两路合计 {row['steady_total_bytes']:,} 字节\n"
        f"  客户回显最长间隔 {row['reply_gap_ms']:.1f} 毫秒　目标收包最长间隔 {row['gap_ms']:.1f} 毫秒\n"
        f"  单包到达 {gap}　"
        f"仅慢线往返 {row['slow_rtt_ms']:.1f} 毫秒　恢复后 {row['restored_ms']:.1f} 毫秒\n"
        f"  发出 {row['sent']} 条　目标缺 {row['up_missing']} 条　未回显 {row['echo_missing']} 条"
    )


def comparison(rows, tr=str):
    if len(rows) != 2 or not rows[1]["backup_bytes"]:
        return ""
    economy, duplicate = rows
    ratio = economy["backup_bytes"] / duplicate["backup_bytes"] * 100
    saved = 100 * (1 - economy["steady_total_bytes"] / duplicate["steady_total_bytes"])
    traffic = (
        tr("少用 {0:.1f}%" if saved > 0 else "多用 {0:.1f}%").format(abs(saved))
        if abs(saved) >= 0.05
        else tr("用量相同")
    )
    diff = economy["reply_gap_ms"] - duplicate["reply_gap_ms"]
    gap = (
        tr("多 {0:.1f} 毫秒" if diff > 0 else "少 {0:.1f} 毫秒").format(abs(diff))
        if abs(diff) >= 0.05
        else tr("相同")
    )
    return tr(
        "本次省流补发的备路用量为持续双发的 {0:.2f}%，稳定期两路合计{1}。断路时客户回显最长间隔{2}。"
    ).format(ratio, traffic, gap)


def run_interactive(binary, protocol, mode="compare", as_json=False, stop=None):
    stop = stop or threading.Event()
    if not as_json:
        print(
            "只用本机回环。模拟往返 30 和 300 毫秒，快线中断 1.9 秒，每种策略约 13 秒。",
            flush=True,
        )
    rows = []
    for strategy in COMPARE if mode == "compare" else [mode]:
        if not as_json:
            print(f"正在测试 {MODES[strategy]}…", flush=True)
        row = run_once(binary, protocol, strategy, stop, lambda _: None)
        rows.append(row)
        print(json.dumps(row) if as_json else report(row), flush=True)
    if not as_json:
        if summary := comparison(rows):
            print(summary)
        print(MEASUREMENT_NOTE)


class Experiment:
    """One cancellable comparison owned and reaped by the local console."""

    def __init__(self, binary):
        self.binary = binary
        self.worker = None
        self.stop = threading.Event()
        self.lock = threading.Lock()
        self.view = {"running": False, "rows": []}

    def snapshot(self, tr=str):
        with self.lock:
            result = dict(self.view)
        if "stage" in result:
            stage = result["stage"]
            result["stage"] = (
                " · ".join(map(tr, stage)) if isinstance(stage, tuple) else tr(stage)
            )
            result["summary"] = comparison(result["rows"], tr)
        return result

    def update(self, **values):
        with self.lock:
            self.view.update(values)

    def start(self, protocol):
        check(protocol in ("tcp", "udp"), "请选择 TCP 或 UDP")
        check(not self.worker or not self.worker.is_alive(), "已有本机实验正在进行")
        self.stop.clear()
        self.update(
            protocol=protocol,
            running=True,
            rows=[],
            stage="准备线路",
            progress=0,
        )
        self.worker = threading.Thread(
            target=self.run, args=(protocol,), name="flayer-lab"
        )
        self.worker.start()

    def run(self, protocol):
        rows = []
        stage = "实验未能完成"
        try:
            for index, mode in enumerate(COMPARE):

                def progress(issued, index=index, mode=mode):
                    self.update(
                        stage=(MODES[mode], phase(issued)),
                        progress=100 * (index * STOP + issued) // (STOP * len(COMPARE)),
                    )

                rows.append(run_once(self.binary, protocol, mode, self.stop, progress))
                self.update(rows=rows.copy())
            self.update(progress=100)
            stage = "已完成"
        except InterruptedError:
            stage = "已停止"
        except Problem as exc:
            stage = str(exc)
        except (OSError, subprocess.SubprocessError):
            stage = "本机实验未能完成，请检查回环端口和系统负载"
        finally:
            self.update(running=False, stage=stage)

    def close(self):
        self.stop.set()
        if self.worker and self.worker.is_alive():
            self.worker.join()


def main():
    parser = argparse.ArgumentParser(
        prog="flayer lab",
        description="只使用回环的双线路实测，默认对照省流和持续双发。",
    )
    if sys.argv[1:2] != ["--binary"] or len(sys.argv) < 3:
        parser.error("请使用 flayer lab 启动")
    binary = Path(sys.argv[2])
    parser.add_argument("protocol", choices=("tcp", "udp"), nargs="?", default="tcp")
    parser.add_argument("--mode", choices=(*MODES, "compare"), default="compare")
    parser.add_argument("--json", action="store_true", help="每种策略输出一行 JSON")
    args = parser.parse_args(sys.argv[3:])
    stop = threading.Event()
    for sig in (signal.SIGINT, signal.SIGHUP, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.set())
    try:
        run_interactive(binary, args.protocol, args.mode, args.json, stop)
    except InterruptedError:
        print("本机实验已停止", file=sys.stderr)
        return 130
    except (Problem, OSError, subprocess.SubprocessError) as exc:
        print(f"本机实验未完成，{exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
