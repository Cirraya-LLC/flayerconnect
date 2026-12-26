"""Export the last complete FlayerConnect status report from a file or stdin."""

import argparse
import io
import ipaddress
import json
import math
import os
import re
import stat
import sys

WINDOW = 16 * 1024 * 1024
LINE = 16 * 1024
MAX_PATHS = 32
MAX_SERVICE = 65535
MAX_BACKENDS = 8
ENDPOINT = (
    "opened delivered duplicates packets duplicated retries unsent early_switches "
    "peer_handoffs cache_evictions idle_probe idle_ticks probe_ms rejected invalid"
)
SUMMARY = {
    "entry": ENDPOINT,
    "exit": ENDPOINT,
    "forward": "maps tcp udp opened rejected errors",
    "relay": "relayed rejected bytes errors batches batch_peak",
    "rendezvous": "registrations active relayed relay_bytes relay_limit relay_exhausted answers rejected",
    "transit": "bytes",
    "network": (
        "peers online tx_packets rx_packets tx_bytes rx_bytes dropped invalid_ip unavailable tun_errors"
    ),
}
HEALTH = "id enabled live standby rtt_ms loss available jitter_ms queue_bytes"
TRAFFIC = (
    "id tx_bytes rx_bytes exhausted quota_blocked peer_blocked tx_probe_bytes "
    "tx_flow_bytes tx_punch_bytes rx_punch_bytes tx_payload_bytes feedback_bytes "
    "piggybacks repair_bytes repairs probes_saved"
)
RATE = "service send_kib_s source_kib_s waits dropped dropped_bytes source_overflow"
BACKEND = "slot state cooldown_ms pending active connected failures timeouts skipped"
UDP_BACKEND = "slot eligible active opened withdrawn"
STATES = {"unknown": 0, "ready": 1, "cooldown": 2, "retry": 3, "probing": 4}
KEY_STATES = {"static": 0, "pending": 1, "active": 2, "rotating": 3, "revoked": 4}
FLAGS = {
    "idle_probe",
    "relay_exhausted",
    "enabled",
    "live",
    "standby",
    "available",
    "exhausted",
    "quota_blocked",
    "peer_blocked",
    "usable",
    "eligible",
    "revoked",
    "restricted",
    "update_error",
}
DECIMALS = {"rtt_ms", "jitter_ms", "loss"}
GAUGES = (
    FLAGS
    | DECIMALS
    | {
        "generation",
        "revision",
        "seen",
        "expires",
        "peers",
        "online",
        "live_mask",
        "enabled_mask",
        "rekey_seconds",
        "device",
        "maps",
        "tcp",
        "udp",
        "active",
        "relay_limit",
        "batch_peak",
        "probe_ms",
        "queue_bytes",
        "pending",
        "state",
        "cooldown_ms",
        "send_kib_s",
        "source_kib_s",
        "peer_transport",
        "record_payload",
        "path_mtu",
        "tcp_window_limit",
    }
)


class Invalid(Exception):
    pass


def number(key, text):
    if key == "state":
        if text not in STATES:
            raise Invalid
        return STATES[text]
    if key in DECIMALS:
        if len(text) > 32 or not re.fullmatch(
            r"[0-9]+(?:\.[0-9]+)?(?:e[+-]?[0-9]+)?", text
        ):
            raise Invalid
        value = float(text)
        if not math.isfinite(value) or (key == "loss" and value > 1):
            raise Invalid
        return value
    if not (0 < len(text) <= 20 and text.isdecimal()):
        raise Invalid
    value = int(text)
    if value >= 2**64 or (key in FLAGS and value > 1):
        raise Invalid
    return value


def listener_index(text, listeners):
    # Native forward maps have no service ID. Assign a local ordinal in
    # snapshot order, keeping both the address and port out of the result.
    if text not in listeners:
        host, _, port = text.rpartition(":")
        brackets = host.startswith("[") and host.endswith("]")
        if len(host) > 128 or not 1 <= number("port", port) <= 65535:
            raise Invalid
        try:
            address = ipaddress.ip_address(host[1:-1] if brackets else host)
        except ValueError:
            raise Invalid from None
        if (
            (address.version == 6) != brackets
            or address.is_unspecified
            or address.is_multicast
        ):
            raise Invalid
        listeners[text] = len(listeners) + 1
    return listeners[text]


def fields(row, schema, listeners=None, *, optional=()):
    # Only known numeric fields can leave this process. Never echo a bad row.
    names = schema.split()
    values = {}
    for token in row.split()[1:]:
        key, _, text = token.partition("=")
        if listeners is not None and key in ("listen", "service") and key not in names:
            raise Invalid
        if key in names or key in optional:
            if key in values:
                raise Invalid
            values[key] = (
                listener_index(text, listeners)
                if key == "listen"
                else number(key, text)
            )
    if not all(key in values for key in names):
        raise Invalid
    return values


def key_metrics(line):
    # Only these fixed labels and counters are public. Never export identity
    # material, paths on disk or arbitrary text from process output.
    labels = {}
    for token in line.split()[1:]:
        name, _, text = token.partition("=")
        if name in ("mode", "state"):
            if name in labels:
                raise Invalid
            labels[name] = text
    state = labels.get("state")
    if state not in KEY_STATES or labels.get("mode") != (
        "psk" if state == "static" else "device"
    ):
        raise Invalid
    required = "generation rotations"
    if state != "static":
        required += " expirations handshake_retries handshake_failures"
        if state != "revoked":
            required += " rekey_seconds"
    counters = fields(line, required)
    generation = counters["generation"]
    if (
        (state == "static" and generation)
        or (state in ("active", "rotating") and not generation)
        or counters["rotations"] > max(0, generation - 1)
        or not 5 <= counters.get("rekey_seconds", 5) <= 86400
    ):
        raise Invalid
    return {**labels, **counters}


def network_metrics(report, details):
    # Peer aliases and paths are private. Slot numbers follow the sorted
    # snapshot order and are meaningful only within the current node.
    summary = report["summary"]
    if summary["peers"] > 31 or summary["dropped"] != sum(
        summary[key] for key in ("invalid_ip", "unavailable", "tun_errors")
    ):
        raise Invalid
    peers, names = [], set()
    details.seek(0)
    for raw in details:
        if raw.startswith(b"membership "):
            if peers or "membership" in report:
                raise Invalid
            values = fields(
                raw.decode("ascii", errors="replace"),
                "revision seen expires active revoked restricted update_error",
            )
            if (
                not 1 <= values["revision"] <= values["seen"]
                or not values["expires"]
                or values["active"] > 1
                or (values["revoked"] and values["active"])
            ):
                raise Invalid
            report["membership"] = values
            continue
        if not raw.startswith(b"network_peer ") or len(peers) >= summary["peers"]:
            raise Invalid
        line = raw.decode("ascii", errors="replace")
        keys = key_metrics(line)
        if keys.pop("mode") != "device":
            raise Invalid
        values = fields(line, "online duplicates rejected invalid retries")
        labels = {}
        for token in line.split()[1:]:
            name, _, value = token.partition("=")
            if name in ("peer", "enabled", "live"):
                if name in labels:
                    raise Invalid
                labels[name] = value
        name = labels.get("peer", "")
        live = number("mask", labels.get("live", ""))
        enabled = number("mask", labels.get("enabled", ""))
        if (
            not re.fullmatch(r"[A-Za-z0-9_-]{1,40}", name)
            or name.lower() in names
            or enabled >= 2**MAX_PATHS
            or live & ~enabled
            or values["online"] > 1
            or (
                values["online"]
                and (not live or keys["state"] not in ("active", "rotating"))
            )
            or (keys["state"] == "revoked" and enabled)
        ):
            raise Invalid
        names.add(name.lower())
        peers.append(
            dict(
                peer_index=len(peers) + 1,
                live_mask=live,
                enabled_mask=enabled,
                **values,
                **keys,
            )
        )
    if not peers and "membership" not in report:
        raise Invalid
    if len(peers) != summary["peers"] or summary["online"] != sum(
        p["online"] for p in peers
    ):
        raise Invalid
    report["peers"] = peers


def service_metrics(report, details):
    role = report["role"]
    direct = role == "forward"
    selector = "listen" if direct else "service"
    pools, udp_pools, listeners, rates = {}, {}, {}, {}
    udp_active = 0
    details.seek(0)
    for raw in details:
        line = raw.decode("ascii", errors="replace")
        if line.startswith(("network_peer ", "membership ")):
            raise Invalid
        if line.startswith("session_keys "):
            if role not in ("entry", "exit") or "session_keys" in report:
                raise Invalid
            report["session_keys"] = key_metrics(line)
            continue
        if line.startswith("transport "):
            if role not in ("entry", "exit") or "transport" in report:
                raise Invalid
            limits = fields(
                line,
                "peer_transport record_payload",
                optional=("tcp_window_limit", "path_mtu"),
            )
            if (
                limits["peer_transport"] > 2
                or not 408 <= limits["record_payload"] <= 16384
                or not 16 <= limits.get("tcp_window_limit", 16) <= 4096
                or not 576 <= limits.get("path_mtu", 1280) <= 65535
            ):
                raise Invalid
            report["transport"] = limits
            continue
        if line.startswith("rate "):
            rate = fields(line, RATE)
            service = rate["service"]
            speed = max(rate["send_kib_s"], rate["source_kib_s"])
            if (
                role not in ("entry", "exit")
                or service > MAX_SERVICE
                or service in rates
                or not 1 <= speed <= 1_000_000_000
                or (role == "exit" and rate["source_kib_s"])
            ):
                raise Invalid
            rates[service] = rate
            continue

        if role not in ("forward", "exit"):
            raise Invalid
        datagram = line.startswith("udp-backend ")
        schema = UDP_BACKEND if datagram else BACKEND
        backend = fields(line, f"{selector} {schema}", listeners)
        group = backend[selector]
        if direct:
            backend["listener_index"] = backend.pop("listen")
            if group > report["summary"]["maps"]:
                raise Invalid
        elif group > MAX_SERVICE:
            raise Invalid
        targets = (udp_pools if datagram else pools).setdefault(group, {})
        slot = backend["slot"]
        if not 1 <= slot <= MAX_BACKENDS or slot in targets:
            raise Invalid
        if datagram:
            udp_active += backend["active"]
            if (
                len(udp_pools) > 256
                or udp_active > (65535 if direct else 512)
                or backend["withdrawn"] + backend["active"] > backend["opened"]
            ):
                raise Invalid
        elif (
            backend["cooldown_ms"] > 600000
            or bool(backend["cooldown_ms"]) != (backend["state"] == STATES["cooldown"])
            or backend["timeouts"] > backend["failures"]
            or backend["active"] > backend["connected"]
            or backend["pending"] + backend["active"] > (65535 if direct else 128)
        ):
            raise Invalid
        targets[slot] = backend
    if direct:
        if (
            len(pools) + len(udp_pools) > report["summary"]["maps"]
            or udp_active > report["summary"]["udp"]
        ):
            raise Invalid
    else:
        services = pools.keys() | udp_pools.keys() | rates.keys()
        if (pools and udp_pools) or (0 in services and len(services) > 1):
            raise Invalid
    for key, groups, minimum in (
        ("backends", pools, 2),
        ("udp_backends", udp_pools, 1),
    ):
        if not groups:
            continue
        report[key] = []
        for group in sorted(groups):
            slots = groups[group]
            # A UDP status file may gate the primary alone.
            if len(slots) < minimum or max(slots) != len(slots):
                raise Invalid
            report[key].extend(slots[i] for i in sorted(slots))
    if rates:
        report["rates"] = [rates[i] for i in sorted(rates)]


def decode(header, rows, summary, details):
    match = re.fullmatch(r"snapshot version=1 role=([a-z]+)", header)
    if not match or match[1] not in SUMMARY:
        raise Invalid
    role = match[1]
    schema = SUMMARY[role]
    if role == "relay" and " active=" in summary:
        if " relayed=" in summary:
            raise Invalid
        schema = "bytes active"
    stats = fields(summary, schema)
    if role == "relay" and stats.get("active", 0) > 1:
        raise Invalid
    if len(rows) % 2 or (rows and role not in ("entry", "exit")):
        raise Invalid
    paths = {}
    for health, traffic in zip(rows[::2], rows[1::2]):
        if not health.startswith("health ") or not traffic.startswith("traffic "):
            raise Invalid
        path = fields(health, HEALTH)
        extra = ("tx_fragments", "tx_handshake_bytes", "rx_handshake_bytes")
        usage = fields(traffic, TRAFFIC, optional=extra)
        if ("tx_handshake_bytes" in usage) != ("rx_handshake_bytes" in usage):
            raise Invalid
        if paths:
            first = next(iter(paths.values()))
            if any((key in usage) != (key in first) for key in extra):
                raise Invalid
        slot = path["id"]
        if slot != usage["id"] or not 1 <= slot <= MAX_PATHS or slot in paths:
            raise Invalid
        path.update(usage)
        path["usable"] = int(
            path["enabled"]
            and path["live"]
            and path["available"]
            and not (path["exhausted"] or path["quota_blocked"] or path["peer_blocked"])
        )
        paths[slot] = path
    report = {
        "schema_version": 1,
        "role": role,
        "summary": stats,
        "paths": [paths[i] for i in sorted(paths)],
    }
    if role == "network":
        network_metrics(report, details)
    else:
        service_metrics(report, details)
    return report


def read_report(stream, size=None):
    # Keep the last committed frame and one in progress, never the session rows.
    latest = header = None
    left = WINDOW if size is None else size
    while left and (raw := stream.readline(min(left, LINE + 1))):
        left -= len(raw)
        if len(raw) > LINE:
            raise Invalid("input exceeds size limit")
        if not raw.endswith(b"\n"):
            break
        # A writer interrupted before a newline can leave a torn frame boundary.
        if raw.find(b"snapshot version=", 1) >= 0:
            latest = header = None
            continue
        if not raw.startswith(
            (
                b"ready",
                b"cipher=",
                b"snapshot",
                b"health",
                b"traffic",
                b"transport ",
                b"session_keys ",
                b"network_peer ",
                b"membership ",
                b"summary",
                b"backend",
                b"udp-backend",
                b"rate",
            )
        ):
            continue
        line = raw.rstrip(b"\r\n").decode("ascii", errors="replace")
        tag = line.partition(" ")[0]
        if line == "ready" or line.startswith("cipher="):
            latest = header = None
        elif tag == "snapshot":
            header, rows, details = line, [], io.BytesIO()
        elif header is not None:
            if tag in ("health", "traffic"):
                if len(rows) >= 2 * MAX_PATHS:
                    raise Invalid
                rows.append(line)
            elif tag in (
                "rate",
                "backend",
                "udp-backend",
                "transport",
                "session_keys",
                "network_peer",
                "membership",
            ):
                # Retain at most the input window as bytes. Parse service rows
                # only for the final committed report, never for a torn tail.
                details.write(raw)
            elif tag == "summary":
                latest = header, rows, line, details
                header = None
    if size is None and not left and stream.read(1):
        raise Invalid("input exceeds size limit")
    if latest is None:
        raise Invalid("no complete snapshot")
    return decode(*latest)


def load(path):
    if path == "-":
        return read_report(sys.stdin.buffer)
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK), "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise Invalid("expected a regular file")
        if info.st_size > WINDOW:
            stream.seek(info.st_size - WINDOW - 1)
            if not stream.readline(LINE + 1).endswith(b"\n"):
                raise Invalid("input exceeds size limit")
        # Stop at the original EOF even if the producer appends another report.
        return read_report(stream, info.st_size - stream.tell())


def prometheus(report):
    label_names = {
        "id": "path_id",
        "service": "service_id",
        "listener_index": "listener_index",
        "peer_index": "peer_index",
        "slot": "slot",
    }
    keys = report.get("session_keys", {}).copy()
    if keys:
        keys["device"] = int(keys.pop("mode") == "device")
        keys["state"] = KEY_STATES[keys["state"]]
    peers = [
        {
            **peer,
            "state": KEY_STATES[peer["state"]],
            "rekey_seconds": peer.get("rekey_seconds", 0),
        }
        for peer in report.get("peers", [])
    ]
    for prefix, rows in (
        ("", [report["summary"]]),
        ("session_keys_", [keys] if keys else []),
        ("network_peer_", peers),
        ("membership_", [report["membership"]] if "membership" in report else []),
        ("transport_", [report["transport"]] if "transport" in report else []),
        ("path_", report["paths"]),
        ("backend_", report.get("backends")),
        ("udp_backend_", report.get("udp_backends")),
        ("rate_", report.get("rates")),
    ):
        if not rows:
            continue
        labels = [
            f'role="{report["role"]}"'
            + "".join(
                f',{label}="{row[key]}"'
                for key, label in label_names.items()
                if key in row
            )
            for row in rows
        ]
        for key in rows[0]:
            if key in label_names:
                continue
            kind = "gauge" if key in GAUGES else "counter"
            name = {
                "loss": "loss_ratio",
                "expires": "expires_timestamp_seconds",
                "relay_limit": "relay_limit_bytes",
                "peer_transport": "peer_version",
                "record_payload": "record_payload_bytes",
                "path_mtu": "path_mtu_bytes",
            }.get(key, key)
            if key.endswith("_ms"):
                name = key[:-3] + "_seconds"
            elif key.endswith("_kib_s"):
                name = key.removesuffix("_kib_s") + "_bytes_per_second"
            if kind == "counter":
                name += "_total"
            name = f"flayer_{prefix}{name}"
            print(f"# TYPE {name} {kind}")
            for row, label in zip(rows, labels):
                value = row[key]
                if key.endswith("_ms"):
                    value /= 1000
                elif key.endswith("_kib_s"):
                    value *= 1024
                print(f"{name}{{{label}}} {value}")


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "flayer metrics: invalid arguments (see --help)\n")


def main():
    parser = Parser(prog="flayer metrics", description=__doc__, allow_abbrev=False)
    parser.add_argument("--binary", help=argparse.SUPPRESS)
    parser.add_argument("--format", choices=("json", "prometheus"), default="json")
    parser.add_argument(
        "log",
        metavar="LOG",
        nargs="?",
        default="-",
        help="file or - for stdin (default)",
    )
    args = parser.parse_args()
    try:
        report = load(args.log)
        if args.format == "json":
            print(json.dumps(report, separators=(",", ":"), allow_nan=False))
        else:
            prometheus(report)
    except Invalid as exc:
        print("flayer metrics:", str(exc) or "invalid snapshot", file=sys.stderr)
        return 1
    except (OSError, ValueError):
        print("flayer metrics: I/O error", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
