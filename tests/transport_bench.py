"""Measure verified TCP uploads through one or two delayed loopback paths."""

import argparse
import hashlib
import json
import math
import os
import platform
import resource
import select
import selectors
import signal
import socket
import statistics
import subprocess
import tempfile
import threading
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, suppress
from pathlib import Path

from integration import LOCAL, Lab, check, ports, read_exact
from reconfigure import exchange, pair
from services import backend


def relay(stop, listener, links, tcp, rtt, rate):
    """Model two independent FIFO directions. Queue time and propagation overlap."""
    entry, _, exit_port = links
    with ExitStack() as stack:
        if tcp:
            left = stack.enter_context(listener.accept()[0])
            right = stack.enter_context(
                socket.create_connection((LOCAL, exit_port), timeout=5)
            )
            inputs = (left, right)
            for stream in inputs:
                stream.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                stream.settimeout(5)
        else:
            inputs = (listener,)
            peers = ((LOCAL, entry), (LOCAL, exit_port))

        selector = stack.enter_context(selectors.DefaultSelector())
        for i, stream in enumerate(inputs):
            selector.register(stream, selectors.EVENT_READ, i)
        pending = (deque(), deque())
        available = [0.0, 0.0]
        queued = 0
        while not stop.is_set():
            now = time.monotonic()
            deadline = now + 0.02
            for i, queue in enumerate(pending):
                while queue and queue[0][0] <= now:
                    _, data = queue.popleft()
                    if tcp:
                        inputs[1 - i].sendall(data)
                    else:
                        listener.sendto(data, peers[1 - i])
                    queued -= len(data)
                if queue:
                    deadline = min(deadline, queue[0][0])
            for key, _ in selector.select(max(0, deadline - time.monotonic())):
                if tcp:
                    data = key.fileobj.recv(16384)
                    if not data:
                        raise AssertionError("unexpected relay EOF")
                    i = key.data
                else:
                    data, sender = listener.recvfrom(65535)
                    if sender not in peers:
                        continue
                    i = peers.index(sender)
                now = time.monotonic()
                duration = 8 * len(data) / (rate * 1e6) if rate else 0
                available[i] = max(now, available[i]) + duration
                pending[i].append((available[i] + rtt / 2000, data))
                queued += len(data)
                check(queued <= 16 * 1024 * 1024, "relay queue exceeded 16 MiB")


def start(lab, stack, transport, mode, profile, options):
    tcp = transport == "tcp"
    if not tcp:
        lab.links = ports(socket.SOCK_DGRAM, 3 * lab.path_count)
    entry = [
        "role entry",
        f"service {LOCAL}:{lab.app}",
        f"rule {LOCAL}/32 {mode} all",
    ]
    exit_cfg = ["role exit", f"service {LOCAL}:{lab.origin}"]
    for config in (entry, exit_cfg):
        config.extend([f"transport {transport}", "key-file test.key", *options])
    legs = []
    for i, (rtt, rate) in enumerate(profile):
        links = lab.links[3 * i : 3 * i + 3]
        a, port, b = links
        prefix = f"path {i + 1} leg-{i} {LOCAL}:"
        entry.append(f"{prefix}{0 if tcp else a} {LOCAL}:{port} 0")
        exit_cfg.append(f"{prefix}{b} {LOCAL}:{0 if tcp else port} 0")
        if tcp:
            listener = backend(stack, lab, port)
        else:
            listener = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
            listener.bind((LOCAL, port))
            listener.settimeout(5)
        legs.append((listener, links, tcp, rtt, rate))

    # Bind every listener first. A bind error must not leave an earlier worker
    # waiting indefinitely. Stop and join the workers before closing sockets.
    stop = threading.Event()
    workers = stack.enter_context(ThreadPoolExecutor(lab.path_count))
    stack.callback(stop.set)
    futures = [workers.submit(relay, stop, *leg) for leg in legs]
    lab.exit = lab.child("exit", "\n".join(exit_cfg))
    lab.entry = lab.child("entry", "\n".join(entry))
    lab.wait_paths()
    return stop, futures


def snapshot(child):
    child.traffic(1)  # One SIGUSR1 captures every path and the service together.
    rows = child.log.read_text().rsplit("snapshot version=", 1)[-1].splitlines()
    traffic = {}
    services = []
    for line in rows:
        if line.startswith(("traffic ", "service ")):
            fields = dict(part.split("=") for part in line.split()[1:])
            if line.startswith("traffic "):
                traffic[int(fields["id"])] = fields
            else:
                services.append(fields)
    (service,) = services
    return traffic, service, child.stats()


def accounting(nodes, before, profile, streams, size):
    paths = []
    for i, (delay, rate) in enumerate(profile, 1):
        paths.append({"id": i, "rtt_ms": delay, "rate_mbps": rate})
    totals = dict.fromkeys(
        ("tx_bytes", "tx_probe_bytes", "repairs", "repair_bytes", "retries", "unsent"),
        0,
    )
    for node, (initial, service, summary) in zip(nodes, before, strict=True):
        final, after, stats = snapshot(node)
        check(stats["opened"] == streams, "unexpected connection count")
        check(not stats["invalid"] and not stats["rejected"], "bad or rejected frame")
        field = "input_bytes" if node.name == "entry" else "delivered_bytes"
        check(int(after[field]) - int(service[field]) == size, "service byte count")
        for key in ("retries", "unsent"):
            totals[key] += stats[key] - summary[key]
        for path in paths:
            i = path["id"]
            for key in (
                "tx_bytes",
                "tx_probe_bytes",
                "repairs",
                "repair_bytes",
                "tx_payload_bytes",
            ):
                delta = int(final[i][key]) - int(initial[i][key])
                if key in totals:
                    totals[key] += delta
                path[node.name + "_" + key] = delta
    check(all(p["entry_tx_payload_bytes"] > 0 for p in paths), "unused upload path")
    check(sum(p["entry_tx_payload_bytes"] for p in paths) >= size, "missing payload")
    extra = totals["tx_bytes"] - size
    check(extra >= totals["tx_probe_bytes"], "missing tunnel overhead")
    return {"app_bytes": size, "extra_bytes": extra, **totals, "paths": paths}


def upload(workers, pairs, size):
    # Payload generation and comparison are outside the goodput interval.
    payloads = [os.urandom(size) for _ in pairs]
    reads = [workers.submit(read_exact, right, size) for _, right in pairs]
    start_time = time.monotonic()
    writes = [
        workers.submit(left.sendall, data)
        for (left, _), data in zip(pairs, payloads, strict=True)
    ]
    received = [f.result() for f in reads]
    elapsed = time.monotonic() - start_time
    for write in writes:
        write.result()
    check(received == payloads, "TCP payload mismatch")
    return elapsed


def cpu():
    used = resource.getrusage(resource.RUSAGE_CHILDREN)
    return used.ru_utime + used.ru_stime


def run(args, transport, mode, profile):
    with (
        tempfile.TemporaryDirectory(prefix="flayer-bench-") as root,
        ExitStack() as stack,
    ):
        lab = Lab(root, "tcp", args.binary, path_count=len(profile))
        stack.callback(lab.cleanup, False)
        target = backend(stack, lab, lab.origin)
        started = time.monotonic()
        used = cpu()
        probe_ms = max(100, math.ceil(max(delay for delay, _ in profile)))
        # Keep the base configuration readable by the previous release.
        options = [f"probe-ms {probe_ms}"]
        if args.tcp_window is not None:
            options.append(f"tcp-window {args.tcp_window}")
        if args.path_mtu is not None:
            options.append(f"path-mtu {args.path_mtu}")
        stop, futures = start(lab, stack, transport, mode, profile, options)
        nodes = (lab.entry, lab.exit)
        pairs = [pair(stack, target, lab.app) for _ in range(args.streams)]
        for sockets in pairs:
            for stream in sockets:
                stream.settimeout(args.timeout)
                stream.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            exchange(sockets, b"warmup")
        rtts = []
        for i in range(5):
            t = time.monotonic()
            exchange(pairs[0], bytes([i]) * 48)
            rtts.append(round((time.monotonic() - t) * 1000, 3))

        before = [snapshot(node) for node in nodes]
        size = args.size_kib * 1024
        with ThreadPoolExecutor(2 * args.streams) as workers:
            try:
                times = [upload(workers, pairs, size) for _ in range(args.rounds)]
            except BaseException:
                # Interrupt a blocked send or receive before waiting on the pool.
                for sockets in pairs:
                    for stream in sockets:
                        with suppress(OSError):
                            stream.shutdown(socket.SHUT_RDWR)
                raise
        for left, right in pairs:
            left.shutdown(socket.SHUT_WR)
            check(not right.recv(1), "extra upload bytes")
            right.shutdown(socket.SHUT_WR)
            check(not left.recv(1), "extra download bytes")
        check(
            not select.select([target], [], [], 0)[0], "unexpected backend connection"
        )
        total = size * args.streams * args.rounds
        counts = accounting(nodes, before, profile, args.streams, total)
        stop.set()
        for future in futures:
            future.result()
        for node in nodes:
            node.stop()
        speeds = [8 * size * args.streams / t / 1e6 for t in times]
        return {
            "application": "tcp",
            "transport": transport,
            "mode": mode,
            "streams": args.streams,
            "bytes_per_stream_per_round": size,
            "rounds": args.rounds,
            "probe_ms": probe_ms,
            "tcp_window": args.tcp_window,
            "path_mtu": args.path_mtu,
            "timeout_seconds": args.timeout,
            "app_rtt_ms": rtts,
            "median_app_rtt_ms": statistics.median(rtts),
            "upload_seconds": [round(t, 6) for t in times],
            "goodput_mbps": [round(v, 3) for v in speeds],
            "median_goodput_mbps": round(statistics.median(speeds), 3),
            "endpoint_cpu_seconds": round(cpu() - used, 6),
            "case_seconds": round(time.monotonic() - started, 3),
            **counts,
        }


def numbers(value):
    try:
        values = [float(s) for s in value.split(",")]
    except ValueError:
        values = []
    if len(values) not in (1, 2) or not all(math.isfinite(x) for x in values):
        raise argparse.ArgumentTypeError(
            "expected one number or two separated by a comma"
        )
    return values if len(values) == 2 else values * 2


def arguments():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--smoke", action="store_true", help="short integrity checks")
    parser.add_argument("--transport", choices=("tcp", "udp", "both"), default="both")
    parser.add_argument("--mode", choices=("best", "stripe", "both"), default="both")
    parser.add_argument(
        "--rtt-ms", type=numbers, help="added RTT per path, e.g. 38 or 25,65"
    )
    parser.add_argument(
        "--rate-mbps", type=numbers, help="per direction per path, 0 for unlimited"
    )
    parser.add_argument("--tcp-window", type=int, help="sender cap in records (v0.2+)")
    parser.add_argument("--path-mtu", type=int, help="requires --transport udp (v0.2+)")
    parser.add_argument("--streams", type=int, default=1)
    parser.add_argument("--size-kib", type=int, help="per stream and round")
    parser.add_argument("--rounds", type=int)
    parser.add_argument(
        "--timeout", type=int, help="application socket timeout in seconds"
    )
    args = parser.parse_args()
    if args.rtt_ms is None:
        args.rtt_ms = [8 if args.smoke else 38] * 2
    if args.rounds is None:
        args.rounds = 1 if args.smoke else 3
    if args.size_kib is None:
        args.size_kib = 128 if args.smoke else 2048
    if args.timeout is None:
        args.timeout = 8 if args.smoke else 180
    if not all(0 <= x <= 500 for x in args.rtt_ms):
        parser.error("RTT must be between 0 and 500 ms")
    if args.rate_mbps and not all(x == 0 or 1 <= x <= 10000 for x in args.rate_mbps):
        parser.error("rate must be 0 or between 1 and 10000 Mbps")
    if args.tcp_window is not None and not 16 <= args.tcp_window <= 4096:
        parser.error("tcp-window must be between 16 and 4096 records")
    if args.path_mtu is not None:
        if args.transport != "udp":
            parser.error("path-mtu requires --transport udp")
        if not 576 <= args.path_mtu <= 65535:
            parser.error("path-mtu must be between 576 and 65535 bytes")
    if not (1 <= args.streams <= 16 and 1 <= args.rounds <= 100):
        parser.error("expected 1–16 streams and 1–100 rounds")
    if not (args.size_kib >= 64 and args.size_kib * args.streams <= 131072):
        parser.error("use at least 64 KiB per stream and at most 128 MiB per round")
    if not 1 <= args.timeout <= 3600:
        parser.error("timeout must be between 1 and 3600 seconds")
    return args


def main():
    args = arguments()
    metadata = {
        "schema_version": 1,
        "binary_sha256": hashlib.sha256(args.binary.read_bytes()).hexdigest(),
        "system": platform.system(),
        "machine": platform.machine(),
        "python": platform.python_version(),
    }
    rates = [args.rate_mbps] if args.rate_mbps else [[0, 0], [16, 16]]
    transports = ("udp", "tcp") if args.transport == "both" else [args.transport]
    modes = ("best", "stripe") if args.mode == "both" else [args.mode]
    for rate in rates:
        for transport in transports:
            for mode in modes:
                count = 1 if mode == "best" else 2
                profile = list(zip(args.rtt_ms, rate, strict=True))[:count]
                result = run(args, transport, mode, profile)
                print(json.dumps({**metadata, **result}), flush=True)


def interrupt(signum, _frame):
    raise SystemExit(128 + signum)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, interrupt)
    signal.signal(signal.SIGINT, interrupt)
    try:
        main()
    except (
        AssertionError,
        OSError,
        subprocess.SubprocessError,
        ValueError,
        KeyError,
    ) as exc:
        # Never dump the temporary endpoint configs, process logs or socket addresses.
        raise SystemExit(
            str(exc) if isinstance(exc, AssertionError) else type(exc).__name__
        ) from None
