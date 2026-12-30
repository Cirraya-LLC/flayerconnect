"""Overlay path reports through the installed metrics CLI and real local peers."""

import json
from contextlib import ExitStack

from integration import check
from overlay_tools import active, bundle, replace

from overlay import deliver, quiet, start

HEADER = b"snapshot version=1 role=network\n"
MEMBERSHIP = (
    b"membership revision=4 seen=4 expires=1800000000 active=1 "
    b"revoked=0 restricted=0 update_error=0 owner=private-test\n"
)
ACTIVE = (
    b"network_peer peer=private-test live=1 enabled=2147483649 online=1 "
    b"duplicates=5 rejected=0 invalid=0 retries=1 mode=device state=active "
    b"generation=4 rotations=3 expirations=0 rekey_seconds=15 "
    b"handshake_retries=2 handshake_failures=0\n"
)
REVOKED = (
    b"network_peer peer=private-test-old live=0 enabled=0 online=0 "
    b"duplicates=0 rejected=0 invalid=0 retries=0 mode=device state=revoked "
    b"generation=1 rotations=0 expirations=0 handshake_retries=0 handshake_failures=0\n"
)
PUNCH = (
    b"network_path peer=private-test id=1 kind=punch transport=udp "
    b"enabled=1 live=1 standby=0 paused=0 peer_paused=0 exhausted=0 "
    b"cost=5 weight=3 capacity_kbps=50000 tx_bytes=18446744073709551615 "
    b"rx_bytes=1400 tx_payload_bytes=800 tx_punch_bytes=100 rx_punch_bytes=120 "
    b"tx_handshake_bytes=15 rx_handshake_bytes=20 address=127.0.0.1 file=test.key "
    b"secret=private-test extra=89123456 queued_bytes=0\n"
)
VIA = (
    b"network_path peer=private-test id=32 kind=via transport=udp "
    b"enabled=1 live=0 standby=1 paused=1 peer_paused=0 exhausted=0 "
    b"cost=1000000 weight=1000 capacity_kbps=1000000000 tx_bytes=1000 "
    b"rx_bytes=700 tx_payload_bytes=400 tx_punch_bytes=50 rx_punch_bytes=80 "
    b"tx_handshake_bytes=180 rx_handshake_bytes=170 queued_bytes=0\n"
)
DIRECT = (
    b"network_path peer=private-test-old id=1 kind=direct transport=tcp "
    b"enabled=0 live=0 standby=0 paused=0 peer_paused=0 exhausted=1 "
    b"cost=0 weight=1 capacity_kbps=0 tx_bytes=0 rx_bytes=0 tx_payload_bytes=0 "
    b"tx_punch_bytes=0 rx_punch_bytes=0 tx_handshake_bytes=0 rx_handshake_bytes=0 "
    b"queued_bytes=42\n"
)
SUMMARY = (
    b"summary peers=2 online=1 tx_packets=6 rx_packets=2 tx_bytes=7000 "
    b"rx_bytes=1900 dropped=3 invalid_ip=1 unavailable=1 tun_errors=1\n"
)
# Deliberately out-of-order, sparse IDs. Slot 1 occurs on both peers.
FRAME = HEADER + MEMBERSHIP + ACTIVE + VIA + PUNCH + REVOKED + DIRECT + SUMMARY


def _examples(command, run):
    report = json.loads(run(command, data=FRAME))
    check(
        not report["paths"] and report["membership"]["revision"] == 4,
        "overlay paths confused with endpoint paths",
    )
    rows = report["network_paths"]
    check(
        [(r["peer_index"], r["id"], r["kind"], r["transport"]) for r in rows]
        == [(1, 1, "punch", "udp"), (1, 32, "via", "udp"), (2, 1, "direct", "tcp")],
        "path order or peer association changed",
    )
    check(
        rows[0]["tx_bytes"] == 2**64 - 1
        and rows[0]["rx_handshake_bytes"] == 20
        and rows[2]["queued_bytes"] == 42
        and rows[1]["standby"] == rows[1]["paused"] == rows[2]["exhausted"] == 1,
        "lost counter precision or path status",
    )
    check(
        json.loads(run(command, data=FRAME + HEADER + PUNCH)) == report,
        "torn path report replaced a complete snapshot",
    )
    text = run(command, "--format", "prometheus", data=FRAME)
    lines = text.splitlines()
    for expected in (
        "# TYPE flayer_network_path_tx_bytes_total counter",
        "# TYPE flayer_network_path_cost gauge",
        "# TYPE flayer_network_path_paused gauge",
        "# TYPE flayer_network_path_queued_bytes gauge",
        "# TYPE flayer_network_path_capacity_bits_per_second gauge",
        'flayer_network_path_kind{role="network",peer_index="1",path_id="32"} 2',
        'flayer_network_path_transport{role="network",peer_index="2",path_id="1"} 1',
        'flayer_network_path_queued_bytes{role="network",peer_index="2",path_id="1"} 42',
        'flayer_network_path_capacity_bits_per_second{role="network",peer_index="1",path_id="1"} 50000000',
        'flayer_network_path_tx_bytes_total{role="network",peer_index="1",path_id="1"} 18446744073709551615',
        'flayer_network_path_rx_punch_bytes_total{role="network",peer_index="1",path_id="32"} 80',
    ):
        check(lines.count(expected) == 1, "missing or duplicate overlay metric")


def _invalid(command, run):
    for bad in (
        HEADER + PUNCH + ACTIVE + VIA + REVOKED + DIRECT + SUMMARY,
        b"snapshot version=1 role=transit\n" + PUNCH + b"summary bytes=0\n",
        FRAME.replace(DIRECT, b""),
        FRAME.replace(VIA, b""),
        FRAME.replace(VIA, VIA * 2),
        FRAME.replace(DIRECT, DIRECT.replace(b"private-test-old", b"private-test")),
        FRAME.replace(
            VIA, VIA.replace(b"kind=via transport=udp", b"kind=direct transport=tcp")
        ),
    ):
        run(command, data=bad, code=1)
    for key, value in (
        (b"id=1", b"id=0"),
        (b"id=1", b"id=33"),
        (b"id=1", b"id=1 id=1"),
        (b"kind=punch", b"kind=private-test"),
        (b"kind=punch", b"kind=punch kind=punch"),
        (b"transport=udp", b"transport=tcp"),
        (b"transport=udp", b"transport=private-test"),
        (b"enabled=1", b"enabled=0"),
        (b"live=1", b"live=0"),
        (b"paused=0", b"paused=1"),
        (b"peer_paused=0", b"peer_paused=1"),
        (b"exhausted=0", b"exhausted=1"),
        (b"standby=0", b"standby=2"),
        (b"cost=5", b"cost=1000001"),
        (b"weight=3", b"weight=0"),
        (b"weight=3", b"weight=1001"),
        (b"capacity_kbps=50000", b"capacity_kbps=1000000001"),
        (b"tx_handshake_bytes=15", b""),
        (b"queued_bytes=0", b""),
        (b"queued_bytes=0", b"queued_bytes=1"),
        (b"18446744073709551615", b"18446744073709551616"),
        (b"18446744073709551615", b"914"),
        (b"rx_bytes=1400", b"rx_bytes=139"),
    ):
        run(command, data=FRAME.replace(PUNCH, PUNCH.replace(key, value, 1)), code=1)


def _native(binary, command, run, transport):
    with (
        bundle(binary, transport=transport, dual_path=True) as root,
        ExitStack() as stack,
    ):
        replace(
            root / "a" / "network.local.conf",
            "cost b 1 18\nweight b 1 2\ncapacity b 1 42000\n",
        )
        nodes, fds = start(stack, binary, root, "ab")
        active(nodes, 3)
        deliver(fds, "a", "b", 1500)
        deliver(fds, "b", "a", 1500, v6=True)
        quiet(fds)
        node = nodes["a"]
        node.snapshot()
        report = json.loads(run(command, node.log))
        first, second = report["network_paths"]
        check(
            [first["id"], second["id"]] == [1, 2]
            and (first["cost"], first["weight"], first["capacity_kbps"])
            == (18, 2, 42000),
            "wrong configured overlay paths",
        )
        for row in (first, second):
            check(
                row["kind"] == "direct"
                and row["transport"] == transport
                and row["live"]
                and row["tx_payload_bytes"] == 1500
                and row["queued_bytes"] >= 0
                and row["tx_handshake_bytes"] > 0,
                "wrong native overlay path traffic",
            )
        text = run(command, "--format", "prometheus", node.log)
        check(
            'flayer_network_path_tx_payload_bytes_total{role="network",peer_index="1",path_id="2"} 1500'
            in text.splitlines(),
            "missing native overlay payload",
        )


def network_paths(binary, command, run):
    _examples(command, run)
    _invalid(command, run)
    # All builds can export saved network snapshots. Creating live overlay
    # peers additionally requires the optional device TLS implementation.
    features = json.loads(run([binary], "version", "--json"))
    check(features["network"] == features["device_tls"], "inconsistent network support")
    if features["network"]:
        for transport in ("tcp", "udp"):
            _native(binary, command, run, transport)
