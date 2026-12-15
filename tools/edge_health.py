"""Publish short-lived endpoint health for flayer dns. No listener or daemon."""

import argparse
import ipaddress
import os
import re
import secrets
import socket
import stat
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

MAX_KBPS = 1_000_000_000


@dataclass(frozen=True)
class Check:
    name: str
    mode: str
    host: str
    port: int
    kbps: int
    load: int
    budget: bool
    quota: Path | None


def number(value, maximum, minimum=0):
    if (
        not value.isascii()
        or not value.isdigit()
        or not minimum <= int(value) <= maximum
    ):
        raise ValueError(f"expected an integer from {minimum} to {maximum}")
    return int(value)


def parse(line, directory):
    if not 4 <= len(line) <= 8:
        raise ValueError("expected ID tcp|tcp-echo|udp-echo IP PORT [key=value ...]")
    name, mode, host, port, *options = line
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", name) or name == "all":
        raise ValueError("invalid endpoint ID")
    if mode not in ("tcp", "tcp-echo", "udp-echo"):
        raise ValueError("unknown check type")
    address = ipaddress.ip_address(host)
    if (
        address.is_multicast
        or address.is_unspecified
        or "%" in host
        or str(address) == "255.255.255.255"
        or getattr(address, "ipv4_mapped", None)
    ):
        raise ValueError("expected a unicast IP")
    values = {}
    for option in options:
        key, _, value = option.partition("=")
        if key not in ("kbps", "load", "budget", "quota") or key in values or not value:
            raise ValueError("unknown, repeated or empty option")
        values[key] = value
    return Check(
        name,
        mode,
        str(address),
        number(port, 65535, 1),
        number(values.get("kbps", str(MAX_KBPS)), MAX_KBPS),
        number(values.get("load", "0"), 100),
        bool(number(values.get("budget", "1"), 1)),
        directory / values["quota"] if "quota" in values else None,
    )


def read_checks(path, output):
    checks = {}
    if not stat.S_ISREG(path.lstat().st_mode) or path.stat().st_size > 1024 * 1024:
        raise ValueError("expected a regular check file up to 1 MiB")
    if output.is_symlink() or (output.exists() and not output.is_file()):
        raise ValueError("expected a regular output file")
    if output.resolve() == path.resolve():
        raise ValueError("output must differ from the check file")
    for n, row in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        fields = row.partition("#")[0].split()
        if not fields:
            continue
        try:
            if len(row) > 4096 or len(checks) >= 256:
                raise ValueError("too many checks or line too long")
            item = parse(fields, path.parent)
            if item.name in checks:
                raise ValueError("duplicate ID")
            if item.quota and item.quota.resolve() == output.resolve():
                raise ValueError("output must differ from quota file")
            checks[item.name] = item
        except ValueError as error:
            raise ValueError(f"check line {n}: {error}") from error
    if not checks:
        raise ValueError("no checks configured")
    return list(checks.values())


def credit(binary, path):
    try:
        result = subprocess.run(
            [binary, "quota", "show", path],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=2,
            text=True,
        )
        first, *values = result.stdout.split()
        data = dict(pair.split("=", 1) for pair in values)
        return (
            first == "quota"
            and data.get("blocked") == "0"
            and data.get("unavailable") == "0"
            and int(data.get("remaining", "0")) > 0
        )
    except (OSError, ValueError, subprocess.SubprocessError):
        print("Quota unavailable, withdrawing affected endpoints", file=sys.stderr)
        return False


def reachable(check, timeout):
    # Explicit echo targets only. An ordinary TCP check sends no payload.
    family = socket.AF_INET6 if ":" in check.host else socket.AF_INET
    udp = check.mode == "udp-echo"
    deadline = time.monotonic() + timeout
    try:
        with socket.socket(
            family, socket.SOCK_DGRAM if udp else socket.SOCK_STREAM
        ) as sock:
            sock.settimeout(timeout)
            sock.connect((check.host, check.port))
            if check.mode == "tcp":
                return True
            challenge = secrets.token_bytes(16)
            sock.settimeout(max(0, deadline - time.monotonic()))
            sock.sendall(challenge)
            answer = bytearray()
            while len(answer) < len(challenge):
                sock.settimeout(max(0, deadline - time.monotonic()))
                chunk = sock.recv(len(challenge) + 1 - len(answer))
                if not chunk:
                    return False
                answer.extend(chunk)
                if udp:
                    break
            return answer == challenge
    except OSError:
        return False


def refresh(args):
    checks = read_checks(args.checks, args.status)
    # Each shared local quota is sampled only once per round.
    budgets = {}
    for item in checks:
        if item.budget and item.quota and item.quota not in budgets:
            budgets[item.quota] = credit(args.binary, item.quota)

    def inspect(item):
        budget = item.budget and (not item.quota or budgets[item.quota])
        active = budget and item.kbps > 0 and item.load < 100
        ready = active and reachable(item, args.timeout)
        until = int(time.time()) + args.valid_for
        status = "up" if ready else "down"
        return f"{item.name} {status} {until} {item.kbps} {item.load} {int(budget)}\n"

    with ThreadPoolExecutor(max_workers=min(8, len(checks))) as pool:
        rows = list(pool.map(inspect, checks))
    with tempfile.NamedTemporaryFile(
        mode="w", dir=args.status.parent, prefix=".edge-", delete=False
    ) as temp:
        path = Path(temp.name)
        try:
            temp.writelines(rows)
            temp.flush()
            if args.group_readable:
                os.fchmod(temp.fileno(), 0o640)
            os.replace(path, args.status)
        finally:
            path.unlink(missing_ok=True)
    print(f"checked={len(rows)} up={sum(' up ' in row for row in rows)}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checks", type=Path)
    parser.add_argument("status", type=Path)
    parser.add_argument(
        "--interval", type=int, help="refresh every N seconds in the foreground"
    )
    parser.add_argument(
        "--timeout", type=float, default=1.0, help="probe deadline in seconds"
    )
    parser.add_argument(
        "--valid-for", type=int, default=60, help="status lifetime in seconds"
    )
    parser.add_argument(
        "--binary", default="flayer", help="flayer executable for local quotas"
    )
    parser.add_argument(
        "--group-readable",
        action="store_true",
        help="publish mode 0640 instead of 0600",
    )
    args = parser.parse_args()
    if not 0.05 <= args.timeout <= 10 or not 2 <= args.valid_for <= 3600:
        parser.error("expected timeout 0.05..10 and lifetime 2..3600 seconds")
    if args.interval is not None and not 1 <= args.interval < args.valid_for:
        parser.error("interval must be positive and shorter than the status lifetime")
    while True:
        start = time.monotonic()
        try:
            refresh(args)
        except (ValueError, OSError) as error:
            print(f"Health update failed: {error}", file=sys.stderr)
            if not args.interval:
                return 1
        if not args.interval:
            return 0
        time.sleep(max(1, start + args.interval - time.monotonic()))


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
