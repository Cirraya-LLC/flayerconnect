"""Optional single-session rekey experiment, with one JSON report on stdout."""

import argparse
import json
import math
import signal
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from device_routes import endpoints, network
from integration import Child, check, paced_wait, stream

PERIOD = 5
RATE = 40
PAYLOAD = 128
WINDOW = 0.25
POLL = 0.005
clock = time.monotonic


def milliseconds(seconds):
    return round(1000 * seconds, 3)


def latency(samples):
    values = sorted(end - start for start, end in samples)
    if not values:
        return {"samples": 0, "p50": None, "p95": None, "max": None}
    return {
        "samples": len(values),
        "p50": milliseconds(values[math.ceil(len(values) * 0.50) - 1]),
        "p95": milliseconds(values[math.ceil(len(values) * 0.95) - 1]),
        "max": milliseconds(values[-1]),
    }


def wait_for(nodes, event, deadline):
    # Only complete log lines count. A snapshot and a key installation can
    # happen between writes of individual fields in another process.
    pending = set(nodes)
    while pending:
        for node in list(pending):
            check(node.process.poll() is None, "endpoint stopped unexpectedly")
            if event in node.log.read_text().rpartition("\n")[0]:
                pending.remove(node)
        if pending:
            check(clock() < deadline, f"timeout waiting for {event}")
            paced_wait(POLL)
    return clock()


def launch(lab, role, config):
    text = (
        f"protocol {lab.protocol}\nrekey-seconds {PERIOD}\n"
        "cipher xchacha20-poly1305\n" + config
    )
    started = clock()
    node = Child(lab.binary, lab.root, role, text)
    lab.children.append(node)
    return node, started, wait_for([node], "ready", started + 6)


def capture(nodes):
    # Signal both endpoints together. No signal or socket work by the traffic
    # thread is needed to observe a generation change.
    offsets = [node.log.stat().st_size for node in nodes]
    for node in nodes:
        node.process.send_signal(signal.SIGUSR1)
    deadline = clock() + 4
    result = {}
    for node, offset in zip(nodes, offsets):
        with node.log.open("rb") as logfile:
            while True:
                logfile.seek(offset)
                lines = logfile.read().split(b"\n")[:-1]
                if any(line.startswith(b"summary ") for line in lines):
                    break
                check(clock() < deadline, "incomplete endpoint snapshot")
                paced_wait(0.002)
        rows = {}
        for line in lines:
            name, _, values = line.decode().partition(" ")
            if name in {"transport", "session_keys", "health", "traffic", "summary"}:
                rows[name] = dict(word.split("=", 1) for word in values.split())
        result[node.name] = rows
    return result


def generation(nodes, expected, previous, launched):
    deadline = clock() + PERIOD + 10
    installed = wait_for(nodes, f"device-session generation={expected}", deadline)
    while True:
        status = capture(nodes)
        if all(
            rows["session_keys"]["state"] == "active"
            and rows["health"]["live"] == "1"
            and rows["transport"]["peer_transport"] == "2"
            for rows in status.values()
        ):
            break
        check(clock() < deadline, "both directions did not become usable")
        paced_wait(POLL)
    usable = clock()
    observed = {}
    for side, rows in status.items():
        keys, traffic = rows["session_keys"], rows["traffic"]
        gen = int(keys["generation"])
        rotations = int(keys["rotations"])
        check(
            gen == expected and rotations == gen - 1, "restarted or skipped generation"
        )
        check(keys["mode"] == "device" and int(keys["rekey_seconds"]) == PERIOD, "mode")
        check(int(keys["expirations"]) == 0, "device session expired")
        changes = {}
        for field in ("tx_handshake_bytes", "rx_handshake_bytes"):
            total = int(traffic[field])
            delta = total - previous.get((side, field), 0)
            check(delta > 0, "missing handshake traffic")
            previous[side, field] = total
            changes[field] = delta
        observed[side] = {"generation": gen, "rotations": rotations, **changes}
    return (
        installed,
        usable,
        {
            "both_installed_ms": milliseconds(installed - launched),
            "both_usable_ms": milliseconds(usable - launched),
            "endpoints": observed,
            "total_tx_handshake_bytes": sum(
                row["tx_handshake_bytes"] for row in observed.values()
            ),
        },
    )


def exercise(transfer, stop):
    sent = 0
    samples = []
    while not stop.is_set():
        packet = sent.to_bytes(8, "big") + bytes(PAYLOAD - 8)
        sent += 1
        start = clock()
        transfer(packet)  # Checks exact data in both directions and stable UDP mapping.
        samples.append((start, clock()))
        remaining = start + 1 / RATE - clock()
        if remaining > 0:
            paced_wait(remaining)
    return sent, samples


def run(binary, protocol, rotations):
    with network(binary, protocol, 1) as (lab, target, _):
        configs = endpoints(lab)
        lab.exit, launched, exit_ready = launch(lab, "exit", configs["exit"])
        lab.entry, started, ready = launch(lab, "entry", configs["entry"])
        nodes = (lab.entry, lab.exit)
        totals = {}
        installed, usable, first = generation(nodes, 1, totals, launched)
        startup = {
            "exit_launch_to_ready_ms": milliseconds(exit_ready - launched),
            "entry_launch_to_ready_ms": milliseconds(ready - started),
            "launch_to_both_ready_ms": milliseconds(ready - launched),
            "entry_launch_to_both_installed_ms": milliseconds(installed - started),
            "installed_to_probe_confirmation_ms": milliseconds(usable - installed),
            "entry_launch_to_both_usable_ms": milliseconds(usable - started),
            "launch_to_both_usable_ms": milliseconds(usable - launched),
        }
        events = []
        stop = threading.Event()
        with stream(lab, target) as transfer, ThreadPoolExecutor(1) as workers:
            workload = workers.submit(exercise, transfer, stop)
            try:
                for number in range(2, rotations + 2):
                    event, _, details = generation(nodes, number, totals, launched)
                    events.append((event, details))
                    if workload.done():
                        workload.result()
                paced_wait(WINDOW + 1 / RATE)
            finally:
                stop.set()
            sent, samples = workload.result()
            final = capture(nodes)
            for rows in final.values():
                summary = rows["summary"]
                check(int(summary["opened"]) == 1, "application session reopened")
                check(int(summary["invalid"]) == 0, "invalid tunnel record")
                check(
                    int(rows["session_keys"]["rotations"]) == rotations, "extra rekey"
                )
        check(sent > 0 and sent == len(samples), "incomplete application exchange")
        for event, details in events:
            near = [pair for pair in samples if abs(pair[0] - event) <= WINDOW]
            details["nearby_latency_ms"] = latency(near)
            details["nearby_requests_ms"] = [
                [milliseconds(start - event), milliseconds(end - start)]
                for start, end in near
            ]
        duration = samples[-1][1] - samples[0][0]
        return {
            "schema_version": 1,
            "experiment": "device_rekey_loopback",
            "conditions": {
                "protocol": protocol,
                "transport": protocol,
                "direct_routes": 1,
                "cipher": "xchacha20-poly1305",
                "rekey_seconds": PERIOD,
                "requested_rotations": rotations,
                "probe_ms": 75,
                "request_bytes": PAYLOAD,
                "target_requests_per_second": RATE,
                "max_in_flight": 1,
                "event_poll_ms": milliseconds(POLL),
                "rotation_window_each_side_ms": milliseconds(WINDOW),
            },
            "startup": startup,
            "initial": first,
            "rotations": [details for _, details in events],
            "application": {
                "requests_sent": sent,
                "replies_received": len(samples),
                "backend_sessions": int(final["exit"]["summary"]["opened"]),
                "elapsed_ms": milliseconds(duration),
                "requests_per_second": round(sent / duration, 2),
                "latency_ms": latency(samples),
            },
            "notes": [
                "One local host, one direct route, one TCP connection or UDP mapping. No artificial delay or loss. Other host activity is uncontrolled.",
                "Launch starts with the exit, then the entry. Setup and key generation are excluded. Usability includes process startup, handshake, probes and snapshot observation.",
                "Generation times are observed from the first launch. Handshake deltas include retries, early requests sent before the peer starts and TCP framing where applicable. Network headers are excluded.",
                "Nearby samples are [request start offset from observed installation, round-trip latency] in milliseconds. Event polling and process scheduling limit timestamp precision.",
                "Nearest-rank percentiles include local echo and scheduling. This is an integrity-checked sample, without a performance pass threshold.",
            ],
        }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("flayer")
    parser.add_argument("--rotations", type=int, default=2)
    parser.add_argument("--protocol", choices=("tcp", "udp"), default="udp")
    args = parser.parse_args()
    if args.rotations < 1:
        parser.error("--rotations must be positive")
    print(
        json.dumps(
            run(args.flayer, args.protocol, args.rotations), separators=(",", ":")
        )
    )


if __name__ == "__main__":
    main()
