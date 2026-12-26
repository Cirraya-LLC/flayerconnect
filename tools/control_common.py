"""Shared boundaries for the private owner CLI and the device sync client."""

import ipaddress
import re
import subprocess
from pathlib import Path
from urllib.parse import urlsplit

MODES = (
    "auto",
    "game",
    "bandwidth",
    "stable",
    "cost",
    "best",
    "economy",
    "duplicate",
    "adaptive",
    "stripe",
)
MAX_RESPONSE = 256 * 1024


def check_name(name: str) -> str:
    if not isinstance(name, str) or not re.fullmatch(r"[a-zA-Z0-9_-]{1,40}", name):
        raise ValueError("use a device name with 1..40 letters, digits, '_' or '-'")
    return name


def parse_url(url: str) -> tuple[str, int]:
    """Only HTTPS origins. Never accept embedded credentials or redirects."""
    if (
        not isinstance(url, str)
        or not 1 <= len(url) <= 320
        or not url.isascii()
        or not url.isprintable()
        or not url.startswith("https://")
        or any(ch in url for ch in " #?@\\%")
    ):
        raise ValueError("expected an HTTPS origin with an explicit port")
    parsed = urlsplit(url)
    host, port = parsed.hostname, parsed.port
    if not host or len(host) > 253 or not port or parsed.path not in ("", "/"):
        raise ValueError("expected https://HOST:PORT without a path")
    if ":" in host:
        ipaddress.IPv6Address(host)
    elif any(
        not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
        for label in host.split(".")
    ):
        raise ValueError("invalid HTTPS host")
    origin = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    if parsed.netloc.lower() != origin:
        raise ValueError("ambiguous HTTPS origin")
    return host, port


def native(binary, *args, data=""):
    """Secrets travel in private files or via stdin, never in arguments."""
    result = subprocess.run(
        [binary, *args],
        input=data.encode("ascii"),
        capture_output=True,
        timeout=12,
        check=False,
    )
    if result.returncode:
        raise ValueError("native control operation rejected")
    return result.stdout.decode("ascii")


def create_tls(binary: Path, owner: Path, host: str) -> None:
    native(binary, "_control", "certificate", owner, host)


def signer(binary: Path, key: Path) -> str:
    return native(binary, "signer", key).strip()


def sign_roster(binary: Path, key: Path, body: str) -> str:
    return native(binary, "_control", "sign", key, data=body)


def valid_key(binary: Path, public: str) -> bool:
    if not isinstance(public, str) or not re.fullmatch("[0-9a-f]{64}", public):
        return False
    try:
        native(binary, "_control", "public", public)
    except ValueError:
        return False
    return True
