"""Shared validators for the endpoint, service and overlay metrics parsers."""

import ipaddress
import math
import re

MAX_PATHS = 32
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
    "paused",
    "peer_paused",
    "usable",
    "eligible",
    "revoked",
    "restricted",
    "update_error",
}
DECIMALS = {"rtt_ms", "jitter_ms", "loss"}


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


def labels(line, names):
    """Read required textual values once. Callers validate before export."""
    result = {}
    for token in line.split()[1:]:
        name, _, text = token.partition("=")
        if name in names:
            if not text or name in result:
                raise Invalid
            result[name] = text
    if len(result) != len(names):
        raise Invalid
    return result


def key_metrics(line):
    # Only these fixed labels and counters are public. Never export identity
    # material, paths on disk or arbitrary text from process output.
    keys = labels(line, ("mode", "state"))
    state = keys["state"]
    if state not in KEY_STATES or keys["mode"] != (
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
    return {**keys, **counters}
