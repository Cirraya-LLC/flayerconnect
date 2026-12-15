"""Exercise the installed command, synthetic frames and loopback process logs."""

import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from integration import Lab, check

HEADER = b"snapshot version=1 role=entry\n"
HEALTH = (
    b"health id=1 enabled=1 live=1 standby=0 rtt_ms=7.5 loss=1.2e-05 "
    b"available=1 jitter_ms=0.5 queue_bytes=64 uplink=private-test\n"
)
TRAFFIC = (
    b"traffic id=1 tx_bytes=18446744073709551615 rx_bytes=20 exhausted=0 "
    b"quota_blocked=0 peer_blocked=0 tx_probe_bytes=10 tx_flow_bytes=4 "
    b"tx_punch_bytes=0 rx_punch_bytes=0 tx_payload_bytes=3 feedback_bytes=0 "
    b"piggybacks=0 repair_bytes=0 repairs=0 probes_saved=0\n"
)
SUMMARY = (
    b"summary opened=0 delivered=0 duplicates=0 packets=0 duplicated=0 retries=0 "
    b"unsent=0 early_switches=0 peer_handoffs=0 cache_evictions=0 idle_probe=1 "
    b"idle_ticks=3 probe_ms=5000 rejected=0 invalid=0 ignored=private-test\n"
)
PAIR = HEALTH + TRAFFIC
FRAME = HEADER + b"session flow=89123456 carrier=private-test\n" + PAIR + SUMMARY


def run(command, *args, data=b"", code=0):
    result = subprocess.run(
        [*command, *args], input=data, capture_output=True, timeout=8, check=False
    )
    for secret in (b"private-test", b"89123456", b"127.0.0.1", b"test.key"):
        check(secret not in result.stdout + result.stderr, "sensitive value exported")
    check(result.returncode == code, f"unexpected exit {result.returncode}")
    if code:
        check(
            not result.stdout and 0 < len(result.stderr) < 128, "expected brief error"
        )
    else:
        check(not result.stderr and result.stdout.endswith(b"\n"), "bad output")
    return result.stdout.decode()


def examples(command, root):
    report = json.loads(run(command, data=FRAME))
    check(report["schema_version"] == 1 and report["role"] == "entry", "wrong schema")
    (path,) = report["paths"]
    check(path["tx_bytes"] == 2**64 - 1 and path["usable"] == 1, "lost precision")
    check(path["loss"] == 0.000012 and "uplink" not in path, "incorrect path fields")

    second = PAIR.replace(b"id=1", b"id=32").replace(
        b"peer_blocked=0", b"peer_blocked=1"
    )
    both = HEADER + second + PAIR + SUMMARY
    paths = json.loads(run(command, "--format", "json", "-", data=both))["paths"]
    check([(p["id"], p["usable"]) for p in paths] == [(1, 1), (32, 0)], "bad paths")
    output = run(command, "--format", "prometheus", data=both)
    for expected in (
        "# TYPE flayer_path_tx_bytes_total counter",
        "# TYPE flayer_path_loss_ratio gauge",
        "# TYPE flayer_path_queue_bytes gauge",
        'flayer_probe_seconds{role="entry"} 5.0',
        'flayer_path_rtt_seconds{role="entry",path_id="1"} 0.0075',
        'flayer_path_usable{role="entry",path_id="32"} 0',
    ):
        check(expected in output.splitlines(), "missing metric or incorrect units")
    declared = set()
    for row in output.splitlines():
        if row.startswith("# TYPE "):
            _, _, name, kind = row.split()
            check(name not in declared, "duplicate TYPE")
            check(
                kind == ("counter" if name.endswith("_total") else "gauge"),
                "wrong type",
            )
            declared.add(name)
        else:
            key, value = row.split()
            check(key.partition("{")[0] == name, "ungrouped metric")
            check(
                re.fullmatch(r'\w+\{role="entry"(,path_id="(1|32)")?\}', key),
                "bad labels",
            )
            check(float(value) >= 0, "negative sample")

    log = root / "private-test.log"
    # A later frame is incomplete until its last newline has been written.
    for suffix in (HEADER, HEADER + HEALTH, both[:-1]):
        log.write_bytes(FRAME + suffix)
        check(json.loads(run(command, log)) == report, "partial frame published")
    with log.open("ab") as writer:
        writer.write(b"\n")
    check(json.loads(run(command, log))["paths"] == paths, "completed frame ignored")
    log.write_bytes(both + HEADER + PAIR + HEADER + SUMMARY)
    check(json.loads(run(command, log))["paths"] == [], "stale path after empty frame")
    for role, summary in (
        ("relay", "bytes=0 active=0"),
        ("relay", "relayed=4 rejected=0 bytes=120 errors=0 batches=2 batch_peak=2"),
        ("forward", "maps=1 tcp=0 udp=0 opened=0 rejected=0 errors=0"),
        ("transit", "bytes=12"),
        (
            "rendezvous",
            "registrations=1 active=1 relayed=1 relay_bytes=80 relay_limit=500 relay_exhausted=0 answers=2 rejected=0",
        ),
    ):
        data = f"snapshot version=1 role={role}\nsummary {summary}\n".encode()
        result = json.loads(run(command, data=data))
        check(result["role"] == role and result["paths"] == [], "wrong role or paths")

    for bad in (
        b"",
        PAIR + SUMMARY,
        FRAME[:-1],
        FRAME + b"ready\n" + HEADER,
        FRAME + b"cipher=x\n",
        FRAME + HEADER + b"summary\n",
        HEADER + HEALTH + SUMMARY,
        HEADER + PAIR * 2 + SUMMARY,
        HEADER + HEALTH + TRAFFIC.replace(b"id=1", b"id=2") + SUMMARY,
        FRAME.replace(b"id=1", b"id=33"),
        FRAME.replace(b"live=1", b"live=2"),
        FRAME.replace(b"7.5", b"nan"),
        FRAME.replace(b"7.5", b"1e999"),
        FRAME.replace(b"18446744073709551615", b"18446744073709551616"),
        FRAME + FRAME.replace(b"opened=0", b"opened=0 opened=1"),
        FRAME.replace(b"version=1", b"version=2"),
        HEADER + PAIR + b"torn" + HEADER + SUMMARY,
        b"x" * 16384 + b"\n" + FRAME,
    ):
        run(command, data=bad, code=1)
    run(command, root / "private-test.missing", code=1)
    run(command, root, code=1)
    run(command, "--format", "private-test", code=2)


def native(binary, command, root):
    lab = Lab(root, "udp", binary)
    try:
        lab.start("rule 127.0.0.1/32 best 1,2")
        sample = lab.entry.traffic(1)
        periodic = json.loads(run(command, lab.entry.log))
        check(
            periodic["role"] == "entry" and len(periodic["paths"]) == 2, "wrong entry"
        )
        check(periodic["paths"][0]["tx_bytes"] == sample["tx_bytes"], "wrong traffic")
        lab.finish()
        closing = lab.entry.log.read_bytes()
        check(closing.count(HEADER) == 2, "missing signal or shutdown frame")
        check(
            json.loads(run(command, data=closing[:-1])) == periodic,
            "torn shutdown frame",
        )
        for child, role in ((lab.exit, "exit"), (lab.a, "relay")):
            final = json.loads(run(command, child.log))
            check(
                final["role"] == role and final["summary"] == child.stats(),
                "wrong final report",
            )
    finally:
        lab.cleanup(False)


if __name__ == "__main__":
    executable = Path(sys.argv[1]).resolve()
    cli = [executable, "metrics"]
    with tempfile.TemporaryDirectory() as directory:
        examples(cli, Path(directory))
        native(executable, cli, Path(directory))
