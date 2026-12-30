"""Enroll a device, refresh its signed membership or start a managed network."""

import argparse
import contextlib
import hmac
import http.client
import json
import os
import re
import secrets
import shutil
import signal
import ssl
import subprocess
import sys
import time
from pathlib import Path

from control_common import MAX_RESPONSE, check_name, native, parse_url, valid_key
from service_files import Problem, absolute, directory, publish, read_private


class Denied(ValueError):
    pass


def unique(fields):
    result = dict(fields)
    if len(fields) != len(result):
        raise ValueError("duplicate JSON field")
    return result


def decode(raw):
    try:
        data = json.loads(raw.decode("ascii"), object_pairs_hook=unique)
        if isinstance(data, dict):
            return data
    except (ValueError, RecursionError):
        pass
    raise ValueError("invalid control JSON")


def credentials(binary, raw, field):
    data = decode(raw)
    if (
        data.keys() != {"schema", "url", "ca", "network", "owner", "name", field}
        or type(data["schema"]) is not int
        or data["schema"] != 1
        or any(
            not isinstance(value, str) for key, value in data.items() if key != "schema"
        )
        or not re.fullmatch("[0-9a-f]{32}", data["network"])
        or int(data["network"], 16) == 0
        or not re.fullmatch("[0-9a-f]{64}", data[field])
        or not re.fullmatch("[0-9a-f]{64}", data["owner"])
        or (field == "token" and not valid_key(binary, data["owner"]))
        or not 1 <= len(data["ca"]) <= 8192
    ):
        raise ValueError("invalid enrollment credentials")
    try:
        parse_url(data["url"])
    except ValueError:
        raise ValueError("invalid control origin") from None
    check_name(data["name"])
    return data


@contextlib.contextmanager
def connect(data):
    host, port = parse_url(data["url"])
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    try:
        expected = ssl.PEM_cert_to_DER_cert(data["ca"])
        context.load_verify_locations(cadata=data["ca"])
    except (ValueError, ssl.SSLError) as exc:
        raise ValueError("invalid invitation certificate") from exc

    # No proxy discovery, external roots, redirection, or retry of enrollment.
    # Complete TLS and check the exact certificate before sending a credential.
    client = http.client.HTTPSConnection(host, port, context=context, timeout=5)
    with contextlib.closing(client):
        client.connect()
        client.auto_open = False
        if not hmac.compare_digest(client.sock.getpeercert(binary_form=True), expected):
            raise ValueError("incorrect control certificate")
        yield client


def request(client, data, **fields):
    payload = {k: data[k] for k in ("network", "name", "secret")}
    payload.update(fields)
    path = "/v1/join" if "invite" in fields else "/v1/sync"
    client.request(
        "POST",
        path,
        json.dumps(payload),
        {"Content-Type": "application/json", "Connection": "close"},
    )
    with client.getresponse() as response:
        if response.status == 403:
            raise Denied("controller refused enrollment or synchronization")
        if (
            response.status != 200
            or response.getheader("Transfer-Encoding") is not None
            or response.getheader("Content-Encoding") is not None
            or response.headers.get_content_type() != "application/json"
            or not re.fullmatch(
                "[1-9][0-9]{0,5}", response.getheader("Content-Length", "")
            )
            or response.length is None
            or response.length > MAX_RESPONSE
        ):
            raise ValueError("unexpected control response")
        return decode(response.read())


def check_node(root):
    info = directory(root)
    if info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError("use a private, user-owned node directory (mode 700)")
    if read_private(root / "flayer.local.conf") != b"role managed\n":
        raise ValueError("expected a managed node directory")


def status(binary, root):
    check_node(root)
    return json.loads(native(binary, "_control", "cache", root))


def accept(binary, root, data, prior=None):
    state = data.get("status")
    if data.keys() == {"status"}:
        if state == "pending" and (prior is None or prior["status"] == "pending"):
            return prior or status(binary, root)
        if state == "unchanged" and prior and prior["status"] == "active":
            # Reuse the verified copy during the normal polling path.
            return prior if prior["expires"] > time.time() else status(binary, root)
    elif (
        data.keys() == {"status", "roster"}
        and state in ("active", "revoked")
        and isinstance(data["roster"], str)
        and data["roster"].isascii()
    ):
        # The native verifier derives the status from the signed statement.
        # An HTTP response cannot itself grant or revoke access.
        return json.loads(
            native(binary, "_control", "apply", root, data=data["roster"])
        )
    raise ValueError("controller did not return a membership")


def sync(binary, root, prior=None):
    check_node(root)
    data = credentials(binary, read_private(root / "client.json"), "secret")
    trust = read_private(root / "trust.local.conf").split()
    if len(trust) != 5 or trust[:4] != [
        b"FLAYER-TRUST-1",
        data["network"].encode("ascii"),
        data["name"].encode("ascii"),
        data["owner"].encode("ascii"),
    ]:
        raise ValueError("inconsistent local enrollment")
    if prior is None:
        try:
            prior = json.loads(native(binary, "_control", "cache", root))
        except ValueError:
            # Ask for a full snapshot after an interrupted publication. The native
            # installer still verifies the last signed revision independently.
            pass
    with connect(data) as client:
        result = request(
            client,
            data,
            revision=prior["revision"] if prior else 0,
            expires=prior["expires"] if prior else 0,
        )
    return accept(binary, root, result, prior)


def join(binary, root, invitation):
    directory(root.parent)
    raw = (
        sys.stdin.buffer.read(16385)
        if invitation == "-"
        else read_private(Path(invitation))
    )
    if len(raw) > 16384:
        raise ValueError("invalid invitation size")
    data = credentials(binary, raw, "token")
    code = data.pop("token")
    data["secret"] = secrets.token_hex(32)
    with connect(data) as client:
        root.mkdir(mode=0o700)
        try:
            publish(root / ".gitignore", b"*\n")
            public = native(binary, "device-keygen", root / "device.key").strip()
            trust = f"FLAYER-TRUST-1 {data['network']} {data['name']} {data['owner']} {public}\n"
            publish(root / "trust.local.conf", trust.encode("ascii"))
            publish(root / "flayer.local.conf", b"role managed\n")
            publish(root / "client.json", (json.dumps(data) + "\n").encode("ascii"))
            fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        except BaseException:
            shutil.rmtree(root)
            raise
        try:
            response = request(client, data, invite=code, key=public)
            return accept(binary, root, response)
        except Denied:
            shutil.rmtree(root)
            raise
        except (ValueError, OSError, http.client.HTTPException) as exc:
            # The server may have committed a single-use invitation just
            # before the connection failed. Preserve the only matching key.
            raise ValueError(
                "join not confirmed, keep this node directory and try flayer sync"
            ) from exc


def report(row, as_json):
    if as_json:
        print(json.dumps(row, sort_keys=True), flush=True)
        return
    addresses = ",".join(row["addresses"]) or "-"
    print(
        f"node={row['name']} status={row['status']} addresses={addresses} "
        f"revision={row['revision']} expires={row['expires']}",
        flush=True,
    )
    if row["status"] == "pending":
        print(
            f"public={row['public']} (verify with the owner before approval)",
            flush=True,
        )


SYNC_ERRORS = (
    OSError,
    ValueError,
    Problem,
    subprocess.SubprocessError,
    http.client.HTTPException,
)


def poll(binary, root, previous=None):
    # A hint only saves the native cache query for an unchanged heartbeat.
    # All new responses pass through native install and signature checks.
    def stamp(name):
        try:
            entry = (root / name).lstat()
        except FileNotFoundError:
            return None
        return entry.st_dev, entry.st_ino, entry.st_ctime_ns, entry.st_size

    before = tuple(
        stamp(name)
        for name in (
            "flayer.local.conf",
            "trust.local.conf",
            "client.json",
            "device.key",
            ".membership-state",
            "membership.signed",
        )
    )
    prior = None
    if previous and before == previous[0]:
        row = previous[1]
        if row["status"] == "active" and row["issued"] <= time.time() < row["expires"]:
            prior = row
    return before, sync(binary, root, prior)


def poll_interval(row):
    if row["status"] != "active":
        return 1
    return max(1, min(5, (row["expires"] - row["issued"]) // 4))


def watch(binary, root, args):
    previous = hint = None
    delay = 1
    parent = os.environ.get("FLAYER_SYNC_PARENT")
    if parent is not None:
        # An attached worker must also exit during a blocked network read.
        def check_parent(*_):
            if parent != str(os.getppid()):
                raise SystemExit(0)

        check_parent()
        signal.signal(signal.SIGALRM, check_parent)
        signal.setitimer(signal.ITIMER_REAL, 0.5, 0.5)
        # up just synchronized. Leave its native startup read uncontended.
        time.sleep(args.interval or 1)
    while True:
        try:
            hint = poll(binary, root, hint)
            row = hint[1]
            delay = poll_interval(row)
            key = (row["status"], row["revision"], row["expires"])
            if key != previous:
                report(row, args.json)
            if row["status"] == "revoked":
                return
            previous = key
        except SYNC_ERRORS:
            if previous != "unavailable":
                print(
                    "sync unavailable, the last verified expiry still applies",
                    file=sys.stderr,
                )
            previous = "unavailable"
            hint = None
            delay = min(5, delay * 2)
        time.sleep(args.interval or delay)


def up(binary, root, args):
    try:
        row = sync(binary, root)
    except SYNC_ERRORS:
        row = status(binary, root)
        print("sync unavailable, checking cached membership", file=sys.stderr)
    if row["status"] != "active":
        raise ValueError(
            "no active membership, check flayer status and sync after approval"
        )
    run = [binary, "run", root]
    if args.tun_fd is not None:
        if not 3 <= args.tun_fd <= 2**31 - 1:
            raise ValueError("expected --tun-fd N with 3 <= N <= 2147483647")
        os.set_inheritable(args.tun_fd, True)
        run.extend(["--tun-fd", str(args.tun_fd)])
    # The caller keeps the native PID and signal protocol. The helper cannot
    # inherit a packet descriptor and exits when the native process goes away.
    worker = subprocess.Popen(
        [
            binary,
            "sync",
            root,
            "--watch",
            *(["--interval", str(args.interval)] if args.interval else []),
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        close_fds=True,
        env={**os.environ, "FLAYER_SYNC_PARENT": str(os.getpid())},
    )
    try:
        # Only the execing parent can discard exit status. The sync child
        # still needs to wait for its native verification subprocesses.
        signal.signal(signal.SIGCHLD, signal.SIG_IGN)
        os.execv(binary, run)
    finally:
        worker.terminate()
        worker.wait()


def main(binary, action, argv):
    parser = argparse.ArgumentParser(prog=f"flayer {action}", allow_abbrev=False)
    if action == "join":
        parser.add_argument(
            "invitation",
            metavar="INVITATION",
            help="private invitation file or - for stdin",
        )
    parser.add_argument("node", metavar="NODE", type=Path)
    if action != "up":
        parser.add_argument("--json", action="store_true")
    if action == "sync":
        parser.add_argument(
            "--watch", action="store_true", help="keep refreshing signed membership"
        )
    if action in ("sync", "up"):
        parser.add_argument(
            "--interval",
            type=int,
            metavar="SECONDS",
            help="poll every 1..3600 seconds (default up to 5, shorter for short leases)",
        )
    if action == "up":
        parser.add_argument(
            "--tun-fd", type=int, help="inherited connected local datagram adapter"
        )
    args = parser.parse_args(argv)
    path = absolute(args.node)
    root = path.parent.resolve(strict=True) / path.name
    if getattr(args, "interval", None) is not None and args.interval not in range(
        1, 3601
    ):
        raise ValueError("expected an interval in 1..3600 seconds")
    try:
        if action == "join":
            report(join(binary, root, args.invitation), args.json)
        elif action == "status":
            report(status(binary, root), args.json)
        elif action == "sync" and args.watch:
            check_node(root)
            watch(binary, root, args)
        elif action == "sync":
            report(sync(binary, root), args.json)
        elif action == "up":
            up(binary, root, args)
        else:
            raise ValueError("expected join, sync, status or up")
    except http.client.HTTPException as exc:
        raise ValueError("invalid response from the controller") from exc
    return 0
