"""Exercise one long-lived application session across repeated loopback relay faults."""

import argparse
import json
import math
import re
import select
import signal
import socket
import subprocess
import tempfile
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack

from integration import LOCAL, Lab, check, udp_roundtrip
from reconfigure import exchange, pair
from services import backend


def change(nodes, event, action, *args):
    before = [node.log.read_text().count(event) for node in nodes]
    result = action(*args)
    for node, previous in zip(nodes, before):
        node.wait(event, previous + 1)
    return result


def counters(nodes, records, size, udp):
    totals = Counter()
    for node in nodes:
        node.stop()
        stats = node.stats()
        check(stats["opened"] == 1 and stats["idle_ticks"] > 0, "session or idle count")
        check(stats["invalid"] == stats["rejected"] == 0, "invalid or rejected frames")
        if udp:
            check(stats["delivered"] == records, "UDP delivery count")
        totals["filtered_duplicates"] += stats["duplicates"]
        totals["unsent"] += stats["unsent"]
        report = node.log.read_text().rsplit("snapshot version=", 1)[-1].splitlines()
        (service,) = [line for line in report if line.startswith("service ")]
        row = dict(part.split("=") for part in service.split()[1:])
        check(
            int(row["input_bytes"]) == int(row["delivered_bytes"]) == size,
            "application byte count",
        )
        paths = [line for line in report if line.startswith("traffic ")]
        check(len(paths) == 2, "path count")
        for line in paths:
            row = dict(part.split("=") for part in line.split()[1:])
            for field in ("tx_bytes", "tx_probe_bytes", "repair_bytes"):
                totals[field] += int(row[field])
    totals["app_bytes"] = size * 2
    totals["extra_bytes"] = totals["tx_bytes"] - totals["app_bytes"]
    check(totals["extra_bytes"] >= totals["tx_probe_bytes"] > 0, "traffic accounting")
    return totals


def exercise(stack, lab, progress):
    started = time.monotonic()
    target = backend(stack, lab, lab.origin)
    lab.start(f"rule {LOCAL}/32 economy 1,2", idle=1000)
    nodes = lab.entry, lab.exit
    relays = [lab.a, lab.b]
    udp = lab.protocol == "udp"
    if udp:
        client = stack.enter_context(socket.socket(type=lab.kind))
        client.settimeout(4)
        client.connect((LOCAL, lab.app))
        sockets = [client, target]
    else:
        client, origin = pair(stack, target, lab.app)
        sockets = [client, origin, target]
    peer = None
    latencies = []
    size = 0

    def send():
        nonlocal size, peer
        seq = len(latencies)
        data = seq.to_bytes(8, "big") * (8, 64, 128)[seq % 3]
        start = time.monotonic_ns()
        if udp:
            current = udp_roundtrip(client, target, data)
            check(peer is None or peer == current, "UDP mapping changed")
            peer = current
        else:
            exchange((client, origin), data)
        latencies.append((time.monotonic_ns() - start) / 1e6)
        size += len(data)

    worker = stack.enter_context(ThreadPoolExecutor(max_workers=1))

    def during(action, *args):
        # Keep sending on the original sockets while the control operation
        # waits for both ends to acknowledge the changed path.
        pending = worker.submit(action, *args)
        while not pending.done():
            send()
            time.sleep(0.025)
        result = pending.result()
        send()
        return result

    send()
    for cycle, port in enumerate(lab.extra):
        progress.update(cycle=cycle + 1, stage="idle")
        change(nodes, "probe-mode idle ", time.sleep, 1)
        check(
            not select.select(sockets, [], [], 0.18)[0], "extra delivery or connection"
        )
        progress["stage"] = "wake"
        change(nodes, "probe-mode active ", send)
        index = cycle % 2
        relay = relays[index]
        progress["stage"] = "restart"
        during(change, nodes, f"path-down id={index + 1}", relay.stop, True)
        relays[index] = during(
            change,
            nodes,
            f"path-up id={index + 1} ",
            lab.relay,
            index,
            f"restart-{cycle}",
        )
        progress["stage"] = "replace"
        other = 1 - index
        relays[other] = during(lab.replace_relay, other, relays[other], port)
        for _ in range(12):
            time.sleep(0.025)
            send()
    progress["stage"] = "verify"
    check(not select.select(sockets, [], [], 0.18)[0], "extra delivery or connection")
    totals = counters(nodes, len(latencies), size, udp)
    for relay in relays:
        relay.stop()
    latencies.sort()
    return {
        "protocol": lab.protocol,
        "cycles": len(lab.extra),
        "seconds": round(time.monotonic() - started, 2),
        "roundtrips": len(latencies),
        "rtt_ms": {
            f"p{p}": round(latencies[math.ceil(p * len(latencies) / 100) - 1], 3)
            for p in (50, 95, 99, 100)
        },
        **totals,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary")
    parser.add_argument("--protocol", choices=("tcp", "udp", "both"), default="both")
    length = parser.add_mutually_exclusive_group()
    length.add_argument("--quick", action="store_true", help="one cycle per protocol")
    length.add_argument(
        "--cycles", type=int, default=4, help="1–120 per protocol (default 4)"
    )
    args = parser.parse_args()
    if not 1 <= args.cycles <= 120:
        parser.error("cycles must be between 1 and 120")
    for protocol in ("tcp", "udp") if args.protocol == "both" else (args.protocol,):
        progress = {"protocol": protocol, "stage": "start"}
        try:
            with (
                tempfile.TemporaryDirectory(prefix="flayer-soak-") as root,
                ExitStack() as stack,
            ):
                lab = Lab(
                    root, protocol, args.binary, extra=1 if args.quick else args.cycles
                )
                stack.callback(lab.cleanup, False)
                result = exercise(stack, lab, progress)
            print(json.dumps(result), flush=True)
        except (
            AssertionError,
            OSError,
            subprocess.SubprocessError,
            KeyError,
            ValueError,
        ) as exc:
            # Only test assertions are safe to print. Drop the temporary port
            # from the replacement process name and never dump child logs.
            progress["error"] = (
                re.sub(r"replacement-\d+", "replacement", str(exc))
                if isinstance(exc, AssertionError)
                else type(exc).__name__
            )
            raise SystemExit(json.dumps(progress)) from None


def interrupt(signum, _frame):
    raise SystemExit(128 + signum)


if __name__ == "__main__":
    signal.signal(signal.SIGINT, interrupt)
    signal.signal(signal.SIGTERM, interrupt)
    main()
