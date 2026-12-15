"""Compare one application stream on 30 and 300 ms RTT paths. No external traffic."""

import argparse
import contextlib
import json
import os
import sys
import tempfile
from pathlib import Path

from integration import Lab, check
from mesh import reserve
from services import backend

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "panel"))
from experiment import Delay, links, measure

__all__ = ["Delay", "tunnel"]


def tunnel(stack, lab, mode, probe, settings="", allowed="all"):
    target = backend(stack, lab, lab.origin)
    bases = reserve(6, 0, [lab.origin, lab.app])
    fast, slow, configs = links(
        stack, bases, lab.app, lab.origin, mode, probe, settings, allowed
    )
    lab.exit = lab.child("exit", configs["exit"])
    lab.entry = lab.child("entry", configs["entry"])
    for node in (lab.entry, lab.exit):
        for path in (1, 2):
            node.wait(f"path-up id={path} ", timeout=3)
    return target, fast, slow


def trial(stack, lab, mode, probe):
    target, fast, slow = tunnel(stack, lab, mode, probe)
    result = measure(stack, lab.protocol, lab.app, target, fast, slow, mode, probe)
    for node in (lab.entry, lab.exit):
        check("path-down id=2" not in node.log.read_text(), "backup aged out")
        for path in (1, 2):
            counters = node.traffic(path)
            for name in (
                "feedback_bytes",
                "piggybacks",
                "repair_bytes",
                "probes_saved",
            ):
                result[name] = result.get(name, 0) + counters[name]
    if os.environ.get("FLAYER_COST_DEBUG"):
        for ch in (lab.entry, lab.exit):
            for row in ch.log.read_text().splitlines():
                if row.startswith(
                    ("path-up", "path-down", "route ", "traffic ", "health ")
                ):
                    print(ch.name, row)
    stats = lab.finish()
    for m in stats:
        check(m["opened"] == 1, "session reopened")
    for name in ("retries", "early_switches"):
        result[name] = sum(m[name] for m in stats)
    print("COST " + json.dumps(result), flush=True)
    check(
        result["rtt_ms"] < 100 and result["restored_ms"] < 100,
        "slow path held up fast delivery",
    )
    check(245 < result["slow_rtt_ms"] < 450, "unexpected backup RTT")
    if lab.protocol == "tcp" or mode in ("duplicate", "economy", "auto"):
        check(
            result["up_missing"] == result["echo_missing"] == 0,
            "loss on protected stream",
        )
    if mode == "duplicate":
        check(
            result["backup_bytes"] >= result["steady_payload"] * 0.8,
            "duplicate not active",
        )
    if mode in ("economy", "auto"):
        check(
            result["backup_bytes"] < result["steady_payload"] * 0.08,
            "too much standby traffic",
        )
    if mode == "economy":
        check(result["drop_ms"] < 135, "isolated hole was not repaired on fast path")
        check(result["gap_ms"] < 460, "slow handover")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("binary")
    parser.add_argument(
        "--mode",
        choices=["auto", "best", "duplicate", "adaptive", "economy", "all"],
        default="economy",
    )
    parser.add_argument("--protocol", choices=["udp", "tcp", "both"], default="both")
    parser.add_argument("--probe", type=int, default=60)
    args = parser.parse_args()
    for protocol in ["tcp", "udp"] if args.protocol == "both" else [args.protocol]:
        for mode in (
            ["best", "duplicate", "adaptive", "economy", "auto"]
            if args.mode == "all"
            else [args.mode]
        ):
            with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as stack:
                lab = Lab(tmp, protocol, args.binary)
                try:
                    trial(stack, lab, mode, args.probe)
                finally:
                    lab.cleanup(False)
