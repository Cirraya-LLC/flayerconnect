"""Validate and anonymize a single overlay snapshot before either export."""

import re

if __package__:
    from . import metrics_fields as common
else:
    import metrics_fields as common

Invalid = common.Invalid
MAX_PEERS = 31
TAGS = ("membership", "network_peer", "network_path")
SUMMARY = (
    "peers online tx_packets rx_packets tx_bytes rx_bytes dropped "
    "invalid_ip unavailable tun_errors"
)
PATH = (
    "id enabled live standby paused peer_paused exhausted cost weight capacity_kbps "
    "tx_bytes rx_bytes tx_payload_bytes tx_punch_bytes rx_punch_bytes "
    "tx_handshake_bytes rx_handshake_bytes queued_bytes"
)
KINDS = {"direct": 0, "punch": 1, "via": 2}
TRANSPORTS = {"udp": 0, "tcp": 1}
GAUGES = {
    "revision",
    "seen",
    "expires",
    "peers",
    "online",
    "live_mask",
    "enabled_mask",
    "kind",
    "transport",
    "cost",
    "weight",
    "capacity_bits_per_second",
    "queued_bytes",
}


def _membership(line):
    values = common.fields(
        line, "revision seen expires active revoked restricted update_error"
    )
    if (
        not 1 <= values["revision"] <= values["seen"]
        or not values["expires"]
        or values["active"] > 1
        or (values["revoked"] and values["active"])
    ):
        raise Invalid
    return values


def _peer(line, index):
    keys = common.key_metrics(line)
    if keys.pop("mode") != "device":
        raise Invalid
    values = common.fields(line, "online duplicates rejected invalid retries")
    identity = common.labels(line, ("peer", "live", "enabled"))
    name = identity["peer"]
    live = common.number("mask", identity["live"])
    enabled = common.number("mask", identity["enabled"])
    if (
        not re.fullmatch(r"[A-Za-z0-9_-]{1,40}", name)
        or enabled >= 2**common.MAX_PATHS
        or live & ~enabled
        or values["online"] > 1
        or (
            values["online"]
            and (not live or keys["state"] not in ("active", "rotating"))
        )
        or (keys["state"] == "revoked" and enabled)
    ):
        raise Invalid
    return name, dict(
        peer_index=index, live_mask=live, enabled_mask=enabled, **values, **keys
    )


def _path(line, name, peer):
    # Native paths immediately follow their peer. The alias is only a join
    # key and is never returned. Both exported strings have closed vocabularies.
    metadata = common.labels(line, ("peer", "kind", "transport"))
    values = common.fields(line, PATH)
    if (
        metadata.pop("peer") != name
        or metadata["kind"] not in KINDS
        or metadata["transport"] not in TRANSPORTS
        or (metadata["kind"] != "direct" and metadata["transport"] != "udp")
        or (metadata["transport"] == "udp" and values["queued_bytes"])
        or not 1 <= values["id"] <= common.MAX_PATHS
        or not 1 <= values["weight"] <= 1000
        or values["cost"] > 1_000_000
        or values["capacity_kbps"] > 1_000_000_000
    ):
        raise Invalid
    bit = 1 << (values["id"] - 1)
    tx_control = values["tx_punch_bytes"] + values["tx_handshake_bytes"]
    rx_control = values["rx_punch_bytes"] + values["rx_handshake_bytes"]
    if (
        values["enabled"] != bool(peer["enabled_mask"] & bit)
        or values["live"] != bool(peer["live_mask"] & bit)
        or (
            values["live"]
            and (values["paused"] or values["peer_paused"] or values["exhausted"])
        )
        or tx_control + values["tx_payload_bytes"] > values["tx_bytes"]
        or rx_control > values["rx_bytes"]
    ):
        raise Invalid
    return dict(peer_index=peer["peer_index"], **metadata, **values)


def network_metrics(report, details):
    summary = report["summary"]
    if summary["peers"] > MAX_PEERS or summary["dropped"] != sum(
        summary[key] for key in ("invalid_ip", "unavailable", "tun_errors")
    ):
        raise Invalid
    peers, names, paths = [], set(), []
    details.seek(0)
    for raw in details:
        line = raw.decode("ascii", errors="replace")
        if line.startswith("membership "):
            if peers or "membership" in report:
                raise Invalid
            report["membership"] = _membership(line)
        elif line.startswith("network_peer "):
            if len(peers) >= summary["peers"]:
                raise Invalid
            name, peer = _peer(line, len(peers) + 1)
            if name.lower() in names:
                raise Invalid
            names.add(name.lower())
            peers.append(peer)
            paths.append({})
        elif line.startswith("network_path ") and peers:
            path = _path(line, name, peers[-1])
            group = paths[-1]
            if path["id"] in group or (
                group and path["transport"] != next(iter(group.values()))["transport"]
            ):
                raise Invalid
            group[path["id"]] = path
        else:
            raise Invalid
    if not peers and "membership" not in report:
        raise Invalid
    if len(peers) != summary["peers"] or summary["online"] != sum(
        p["online"] for p in peers
    ):
        raise Invalid
    report["peers"] = peers
    # Older writers had no per-path records. Once any appear, all peers
    # must have records, including disabled or revoked peers with a zero mask.
    if any(paths):
        rows = []
        for peer, group in zip(peers, paths):
            mask = sum(1 << (slot - 1) for slot in group)
            if not group or peer["enabled_mask"] & ~mask:
                raise Invalid
            rows.extend(group[slot] for slot in sorted(group))
        report["network_paths"] = rows


def prometheus_rows(report):
    """Keep labels stable across kind, transport and policy changes."""
    peers = [
        {
            **peer,
            "state": common.KEY_STATES[peer["state"]],
            "rekey_seconds": peer.get("rekey_seconds", 0),
        }
        for peer in report.get("peers", ())
    ]
    yield "network_peer_", peers
    paths = []
    for path in report.get("network_paths", ()):
        row = path.copy()
        row["kind"] = KINDS[path["kind"]]
        row["transport"] = TRANSPORTS[path["transport"]]
        row["capacity_bits_per_second"] = row.pop("capacity_kbps") * 1000
        paths.append(row)
    yield "network_path_", paths
    if "membership" in report:
        yield "membership_", [report["membership"]]
