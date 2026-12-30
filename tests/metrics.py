"""Exercise the installed command, synthetic frames and loopback process logs."""

import contextlib
import json
import re
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from integration import LOCAL, Lab, check, udp_roundtrip
from metrics_network import network_paths
from reconfigure import exchange, pair
from services import backend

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
EXIT = HEADER.replace(b"entry", b"exit")
RATE = (
    b"rate service=7 send_kib_s=96 source_kib_s=0 waits=14 dropped=0 "
    b"dropped_bytes=0 source_overflow=0 client=private-test\n"
)
BACKENDS = (
    b"backend service=7 slot=1 state=cooldown cooldown_ms=750 pending=0 active=0 "
    b"connected=0 failures=1 timeouts=1 skipped=3 address=private-test\n"
    b"backend service=7 slot=2 state=ready cooldown_ms=0 pending=0 active=1 "
    b"connected=3 failures=0 timeouts=0 skipped=0\n"
)
UDP_BACKENDS = (
    b"udp-backend service=7 slot=1 eligible=0 active=0 opened=4 withdrawn=2 file=private-test\n"
    b"udp-backend service=7 slot=2 eligible=1 active=1 opened=3 withdrawn=0\n"
)


def run(command, *args, data=b"", code=0):
    result = subprocess.run(
        [*command, *args], input=data, capture_output=True, timeout=8, check=False
    )
    for secret in (
        b"private-test",
        b"89123456",
        b"127.0.0.1",
        b"::1",
        b"test.key",
    ):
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
    check(
        set(report) == {"schema_version", "role", "summary", "paths"},
        "old schema changed",
    )
    check(report["schema_version"] == 1 and report["role"] == "entry", "wrong schema")
    (path,) = report["paths"]
    check(path["tx_bytes"] == 2**64 - 1 and path["usable"] == 1, "lost precision")
    check(path["loss"] == 0.000012 and "uplink" not in path, "incorrect path fields")

    limits = (
        b"transport peer_transport=2 record_payload=408 path_mtu=576 "
        b"tcp_window_limit=64 peer=private-test\n"
    )
    modern = (
        HEADER
        + limits
        + PAIR.replace(b"tx_bytes=", b"tx_fragments=7 tx_bytes=")
        + SUMMARY
    )
    updated = json.loads(run(command, data=modern))
    check(updated["paths"][0]["tx_fragments"] == 7, "missing fragment count")
    check(
        updated["transport"]
        == {
            "peer_transport": 2,
            "record_payload": 408,
            "path_mtu": 576,
            "tcp_window_limit": 64,
        },
        "wrong transport limits",
    )
    text = run(command, "--format", "prometheus", data=modern)
    for metric in (
        "# TYPE flayer_transport_peer_version gauge",
        'flayer_transport_record_payload_bytes{role="entry"} 408',
        'flayer_transport_tcp_window_limit{role="entry"} 64',
        'flayer_transport_path_mtu_bytes{role="entry"} 576',
        'flayer_path_tx_fragments_total{role="entry",path_id="1"} 7',
    ):
        check(metric in text.splitlines(), "missing transport metric")
    for bad in (
        modern.replace(limits, limits * 2),
        modern.replace(b"path_mtu=576", b"path_mtu=575"),
        modern.replace(b"peer_transport=2", b"peer_transport=3"),
        modern.replace(b"tcp_window_limit=64", b"tcp_window_limit=4097"),
        modern.replace(b"tx_fragments=7", b"tx_fragments=-1"),
        modern.replace(SUMMARY, PAIR.replace(b"id=1", b"id=2") + SUMMARY),
    ):
        run(command, data=bad, code=1)

    keys = (
        b"session_keys mode=device state=rotating generation=4 rotations=2 expirations=1 "
        b"rekey_seconds=45 handshake_retries=3 handshake_failures=1 peer=private-test\n"
    )
    handshake = b"tx_handshake_bytes=1400 rx_handshake_bytes=1550 "
    sample = (
        HEADER + keys + PAIR.replace(b"tx_bytes=", handshake + b"tx_bytes=") + SUMMARY
    )
    session = json.loads(run(command, data=sample))["session_keys"]
    check(
        session
        == {
            "mode": "device",
            "state": "rotating",
            "generation": 4,
            "rotations": 2,
            "expirations": 1,
            "rekey_seconds": 45,
            "handshake_retries": 3,
            "handshake_failures": 1,
        },
        "wrong device session or private field exported",
    )
    text = run(command, "--format", "prometheus", data=sample)
    for metric in (
        "# TYPE flayer_session_keys_state gauge",
        'flayer_session_keys_device{role="entry"} 1',
        'flayer_session_keys_state{role="entry"} 3',
        'flayer_session_keys_rekey_seconds{role="entry"} 45',
        'flayer_session_keys_rotations_total{role="entry"} 2',
        'flayer_session_keys_expirations_total{role="entry"} 1',
        'flayer_path_tx_handshake_bytes_total{role="entry",path_id="1"} 1400',
    ):
        check(metric in text.splitlines(), "missing session key metric")
    for bad in (
        sample.replace(keys, keys * 2),
        sample.replace(b"rotating", b"other"),
        sample.replace(b"device", b"psk"),
        sample.replace(b"rotations=2", b"rotations=4"),
        sample.replace(b"generation=4", b"generation=4 generation=1"),
        sample.replace(b"rekey_seconds=45", b"rekey_seconds=4"),
        sample.replace(b"rx_handshake_bytes=1550", b""),
    ):
        run(command, data=bad, code=1)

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


def network_examples(command):
    active = (
        b"network_peer peer=private-test live=3 enabled=7 online=1 duplicates=5 rejected=0 "
        b"invalid=0 retries=1 mode=device state=active generation=4 rotations=3 "
        b"expirations=0 rekey_seconds=15 handshake_retries=2 handshake_failures=0\n"
    )
    revoked = (
        b"network_peer peer=archive live=0 enabled=0 online=0 duplicates=0 rejected=0 "
        b"invalid=1 retries=0 mode=device state=revoked generation=1 rotations=0 "
        b"expirations=0 handshake_retries=0 handshake_failures=0\n"
    )
    network = b"snapshot version=1 role=network\n"
    summary = (
        b"summary peers=2 online=1 tx_packets=6 rx_packets=2 tx_bytes=7000 "
        b"rx_bytes=1900 dropped=3 invalid_ip=1 unavailable=1 tun_errors=1\n"
    )
    frame = network + revoked + active + summary
    report = json.loads(run(command, data=frame))
    a, b = report["peers"]
    check(
        report["role"] == "network"
        and not report["paths"]
        and "network_paths" not in report
        and a["state"] == "revoked"
        and "rekey_seconds" not in a
        and b["live_mask"] == 3
        and b["enabled_mask"] == 7
        and b["rotations"] == 3
        and report["summary"]["dropped"] == 3,
        "incomplete network snapshot",
    )
    text = run(command, "--format", "prometheus", data=frame)
    for metric in (
        'flayer_network_peer_state{role="network",peer_index="1"} 4',
        'flayer_network_peer_rekey_seconds{role="network",peer_index="2"} 15',
        'flayer_network_peer_live_mask{role="network",peer_index="2"} 3',
        'flayer_online{role="network"} 1',
        'flayer_tx_packets_total{role="network"} 6',
    ):
        check(metric in text.splitlines(), "missing network metric")
    membership = (
        b"membership revision=4 seen=5 expires=1800000000 active=1 "
        b"revoked=0 restricted=1 update_error=1 owner=private-test\n"
    )
    empty = summary.replace(b"peers=2", b"peers=0").replace(b"online=1", b"online=0")
    first = network + membership + empty
    report = json.loads(run(command, data=first))
    check(report["peers"] == [] and report["membership"]["seen"] == 5, "first node")
    managed = network + membership + revoked + active + summary
    text = run(command, "--format", "prometheus", data=managed)
    for metric in (
        "# TYPE flayer_membership_revision gauge",
        'flayer_membership_expires_timestamp_seconds{role="network"} 1800000000',
        'flayer_membership_restricted{role="network"} 1',
        'flayer_membership_update_error{role="network"} 1',
    ):
        check(metric in text.splitlines(), "missing membership metric")
    for bad in (
        network + empty,
        first.replace(membership, membership * 2),
        first.replace(b"seen=5", b"seen=3"),
        first.replace(b"revoked=0", b"revoked=1"),
        first.replace(b"active=1", b"active=2"),
        first.replace(b"restricted=1", b"restricted=3"),
        first.replace(b"expires=1800000000", b"expires=0"),
        HEADER + membership + PAIR + SUMMARY,
        frame.replace(revoked, b""),
        frame.replace(b"peer=archive", b"peer=Private-Test"),
        frame.replace(b"peers=2", b"peers=32"),
        frame.replace(b"live=3", b"live=8"),
        frame.replace(b"live=3", b"live=3 live=3"),
        frame.replace(b"enabled=0", b"enabled=1"),
        frame.replace(b"enabled=7", b"enabled=4294967296"),
        frame.replace(b"dropped=3", b"dropped=2"),
        frame.replace(b"online=0", b"online=1"),
        network + active + PAIR + summary,
        HEADER + revoked + SUMMARY,
    ):
        run(command, data=bad, code=1)


def service_examples(command):
    frame = EXIT + BACKENDS + RATE + PAIR + SUMMARY
    report = json.loads(run(command, data=frame))
    first, second = report["backends"]
    check((first["service"], first["state"], second["active"]) == (7, 2, 1), "bad pool")
    check(report["rates"][0]["waits"] == 14, "missing TCP waits")
    text = run(command, "--format", "prometheus", data=frame)
    for expected in (
        "# TYPE flayer_backend_state gauge",
        "# TYPE flayer_backend_active gauge",
        "# TYPE flayer_backend_pending gauge",
        "# TYPE flayer_backend_failures_total counter",
        'flayer_backend_cooldown_seconds{role="exit",service_id="7",slot="1"} 0.75',
        'flayer_backend_connected_total{role="exit",service_id="7",slot="2"} 3',
        'flayer_rate_send_bytes_per_second{role="exit",service_id="7"} 98304',
        'flayer_rate_waits_total{role="exit",service_id="7"} 14',
    ):
        check(expected in text.splitlines(), "bad service metric")
    source = (
        b"rate service=0 send_kib_s=0 source_kib_s=1000000000 waits=0 dropped=2 "
        b"dropped_bytes=18446744073709551615 source_overflow=1\n"
    )
    entry = HEADER + source + SUMMARY
    row = json.loads(run(command, data=entry))["rates"][0]
    check(row["dropped_bytes"] == 2**64 - 1 and row["service"] == 0, "lost UDP drops")
    text = run(command, "--format", "prometheus", data=entry)
    check(
        'flayer_rate_source_bytes_per_second{role="entry",service_id="0"} 1024000000000'
        in text.splitlines(),
        "source limit not converted",
    )
    forward = b"snapshot version=1 role=forward\n"
    summary = b"summary maps=2 tcp=2 udp=0 opened=6 rejected=0 errors=0\n"
    v4 = BACKENDS.replace(b"service=7", b"listen=127.0.0.1:49307")
    v6 = BACKENDS.replace(b"service=7", b"listen=[::1]:49307")
    direct = forward + v4 + v6 + summary
    public = run(command, data=direct)
    check(
        "49307" not in public and "listen=" not in public, "private listener exported"
    )
    rows = json.loads(public)["backends"]
    check(
        [(r["listener_index"], r["slot"]) for r in rows]
        == [(1, 1), (1, 2), (2, 1), (2, 2)],
        "forward maps merged",
    )
    text = run(command, "--format", "prometheus", data=direct)
    check("49307" not in text, "private port exported")
    check(
        'flayer_backend_active{role="forward",listener_index="2",slot="2"} 1'
        in text.splitlines(),
        "wrong listener index",
    )
    torn = EXIT + BACKENDS + b"rate private-test\n"
    check(json.loads(run(command, data=frame + torn)) == report, "published torn pool")
    check("backends" not in json.loads(run(command, data=frame + FRAME)), "stale pool")
    # Exercise a full pool, all five state codes and out-of-order input.
    full = bytearray(EXIT)
    for slot in range(8, 0, -1):
        code = (slot - 1) % 5
        state = ("unknown", "ready", "cooldown", "retry", "probing")[code]
        full.extend(
            f"backend service=65535 slot={slot} state={state} "
            f"cooldown_ms={600000 if code == 2 else 0} pending={int(code == 4)} "
            f"active=0 connected={int(code == 1)} failures={int(code > 1)} "
            "timeouts=0 skipped=0\n".encode()
        )
    result = json.loads(run(command, data=bytes(full) + SUMMARY))
    check(
        [r["state"] for r in result["backends"]] == [0, 1, 2, 3, 4, 0, 1, 2],
        "state order or identities changed",
    )
    for bad in (
        HEADER + BACKENDS + SUMMARY,
        EXIT + source + SUMMARY,
        EXIT + RATE * 2 + SUMMARY,
        EXIT + BACKENDS * 2 + SUMMARY,
        EXIT + BACKENDS.splitlines(True)[0] + SUMMARY,
        frame.replace(b"slot=2", b"slot=3"),
        frame.replace(b"slot=2", b"slot=9"),
        frame.replace(b"service=7", b"service=65536"),
        frame.replace(b"service=7", b"service=0", 2),
        frame.replace(b"state=ready", b"state=private-test"),
        frame.replace(b"cooldown_ms=750", b"cooldown_ms=600001"),
        frame.replace(b"timeouts=1", b"timeouts=2"),
        frame.replace(b"active=1", b"active=4"),
        frame.replace(b"pending=0", b"pending=129"),
        frame.replace(b"send_kib_s=96", b"send_kib_s=0"),
        frame.replace(b"send_kib_s=96", b"send_kib_s=1000000001"),
        frame.replace(b"waits=14", b"waits=14 waits=0"),
        frame.replace(b"waits=14", b"waits=18446744073709551616"),
        direct.replace(b"127.0.0.1", b"private-test"),
        direct.replace(b"49307", b"65536"),
        direct.replace(b"maps=2", b"maps=1"),
        direct.replace(b"listen=", b"service=7 listen="),
        EXIT + b"backend\n" + SUMMARY,
        EXIT + b"rate\n" + SUMMARY,
        forward + RATE + summary,
        forward + v4 + v4 + summary,
    ):
        run(command, data=bad, code=1)


def udp_examples(command):
    frame = EXIT + UDP_BACKENDS + RATE + SUMMARY
    first, second = json.loads(run(command, data=frame))["udp_backends"]
    check((first["withdrawn"], second["eligible"]) == (2, 1), "wrong UDP metrics")
    text = run(command, "--format", "prometheus", data=frame)
    for expected in (
        "# TYPE flayer_udp_backend_eligible gauge",
        "# TYPE flayer_udp_backend_active gauge",
        "# TYPE flayer_udp_backend_opened_total counter",
        'flayer_udp_backend_withdrawn_total{role="exit",service_id="7",slot="1"} 2',
    ):
        check(expected in text.splitlines(), "bad UDP metric")
    gate = UDP_BACKENDS.splitlines(True)[0].replace(b"service=7", b"service=0")
    check(
        len(json.loads(run(command, data=EXIT + gate + SUMMARY))["udp_backends"]) == 1,
        "primary-only gate",
    )
    forward = b"snapshot version=1 role=forward\n"
    summary = b"summary maps=2 tcp=1 udp=1 opened=8 rejected=0 errors=0\n"
    direct = (
        forward
        + (BACKENDS + UDP_BACKENDS).replace(b"service=7", b"listen=[::1]:49307")
        + summary
    )
    public = run(command, data=direct)
    report = json.loads(public)
    check(
        "49307" not in public
        and all(
            r["listener_index"] == 1
            for r in report["backends"] + report["udp_backends"]
        ),
        "mixed listener exposure",
    )
    text = run(command, "--format", "prometheus", data=direct)
    check(
        "49307" not in text
        and 'flayer_udp_backend_active{role="forward",listener_index="1",slot="2"} 1'
        in text.splitlines(),
        "wrong UDP listener label",
    )
    for bad in (
        HEADER + UDP_BACKENDS + SUMMARY,
        EXIT + BACKENDS + UDP_BACKENDS + SUMMARY,
        EXIT + gate + RATE + SUMMARY,
        EXIT + UDP_BACKENDS * 2 + SUMMARY,
        EXIT + b"udp-backend\n" + SUMMARY,
        frame.replace(b"eligible=1", b"eligible=2"),
        frame.replace(b"eligible=1", b"eligible=private-test"),
        frame.replace(b"slot=2", b"slot=3"),
        frame.replace(b"withdrawn=2", b"withdrawn=5"),
        frame.replace(b"active=1 opened=3", b"active=513 opened=513"),
        direct.replace(b"maps=2", b"maps=1"),
        direct.replace(b"udp=1", b"udp=0"),
        direct.replace(b"udp-backend listen=", b"udp-backend service="),
    ):
        run(command, data=bad, code=1)


def native_services(binary, command):
    with tempfile.TemporaryDirectory() as root, contextlib.ExitStack() as stack:
        lab = Lab(root, "tcp", binary, extra=1)
        stack.callback(lab.cleanup, False)
        primary = stack.enter_context(socket.socket())
        primary.bind((LOCAL, lab.origin))
        backup = backend(stack, lab, lab.extra[0])
        lab.start(
            f"rule 7 {LOCAL}/32 best 1,2",
            entry_services=f"service 7 {LOCAL}:{lab.app}\nrate 7 96 64\nsource-rate 7 48",
            exit_services=f"service 7 {LOCAL}:{lab.origin}\nrate 7 96 64\n"
            f"backend 7 {LOCAL}:{lab.extra[0]}\nconnect-ms 600",
        )
        exchange(pair(stack, backup, lab.app), b"service metrics")
        for child, speed, source in ((lab.entry, 96, 48), (lab.exit, 64, 0)):
            child.traffic(1)
            report = json.loads(run(command, child.log))
            (rate,) = report["rates"]
            check(
                (rate["send_kib_s"], rate["source_kib_s"]) == (speed, source),
                "bad rates",
            )
            if child is lab.exit:
                first, second = report["backends"]
                check(first["failures"] == 1 and second["active"] == 1, "bad failover")
            else:
                check("backends" not in report, "entry owns no backends")
        lab.finish()


def native(binary, command, root):
    lab = Lab(root, "udp", binary)
    try:
        status = root / "private-test"
        status.write_text(f"primary up {int(time.time()) + 60}\n")
        status.chmod(0o600)
        lab.start(
            "rule 127.0.0.1/32 best 1,2",
            exit_services=f"service {LOCAL}:{lab.origin}\nudp-pool private-test primary",
        )
        with contextlib.ExitStack() as stack:
            target = backend(stack, lab, lab.origin)
            client = stack.enter_context(socket.socket(socket.AF_INET, lab.kind))
            client.settimeout(3)
            client.connect((LOCAL, lab.app))
            udp_roundtrip(client, target, b"UDP backend sample")
            udp_roundtrip(client, target, bytes(1500))
            lab.exit.traffic(1)
            (row,) = json.loads(run(command, lab.exit.log))["udp_backends"]
            check(
                (row["service"], row["eligible"], row["active"]) == (0, 1, 1),
                "wrong UDP gate",
            )
        sample = lab.entry.traffic(1)
        periodic = json.loads(run(command, lab.entry.log))
        check(
            periodic["role"] == "entry" and len(periodic["paths"]) == 2, "wrong entry"
        )
        check(periodic["paths"][0]["tx_bytes"] == sample["tx_bytes"], "wrong traffic")
        check(periodic["transport"]["peer_transport"] == 2, "wrong peer capability")
        check(
            periodic["session_keys"]
            == {"mode": "psk", "state": "static", "generation": 0, "rotations": 0}
            and all(not p["tx_handshake_bytes"] for p in periodic["paths"]),
            "PSK session unexpectedly used automatic exchange",
        )
        check(
            sum(p["tx_fragments"] for p in periodic["paths"]) == 2,
            "wrong fragment count",
        )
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
        network_examples(cli)
        network_paths(executable, cli, run)
        service_examples(cli)
        udp_examples(cli)
        native(executable, cli, Path(directory))
        native_services(executable, cli)
