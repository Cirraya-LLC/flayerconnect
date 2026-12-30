"""Manage one self-hosted network locally and serve device requests over HTTPS."""

import argparse
import http.client
import ipaddress
import json
import os
import re
import secrets
import shutil
import socket
import sqlite3
import ssl
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from socketserver import TCPServer

import control_policy
import control_routes
from control_common import (
    MAX_RESPONSE,
    MODES,
    check_name,
    create_tls,
    parse_url,
    signer,
)
from control_store import DB, Denied, initialize, pools, transaction, unicast
from service_files import (
    Problem,
    absolute,
    directory,
    private_info,
    publish,
    read_private,
)


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "flayer control: invalid arguments (see --help)\n")


def arguments(argv):
    cli = Parser(prog="flayer control", description=__doc__, allow_abbrev=False)
    actions = cli.add_subparsers(dest="command", required=True)

    def command(name, help_text, device=False):
        parser = actions.add_parser(name, help=help_text, allow_abbrev=False)
        parser.add_argument("owner", metavar="OWNER", type=Path)
        if device:
            parser.add_argument("name", metavar="NAME")
        return parser

    init = command("init", "initialize a private owner directory")
    init.add_argument(
        "--organization",
        default="local",
        metavar="NAME",
        help="local organization label",
    )
    init.add_argument(
        "--access",
        choices=("deny", "allow"),
        default="deny",
        help="default communication between active devices (default deny)",
    )
    init.add_argument("--url", required=True, metavar="https://HOST:PORT")
    init.add_argument(
        "--ipv4", metavar="CIDR", help="default 100.80.0.0/24 if no pool is set"
    )
    init.add_argument("--ipv6", metavar="CIDR")
    init.add_argument(
        "--lease", type=int, default=3600, help="offline validity in seconds (5..86400)"
    )
    init.add_argument("--transport", choices=("udp", "tcp"), default="udp")
    init.add_argument("--mtu", type=int, default=1280)
    init.add_argument("--mode", choices=MODES, default="best")
    serve = command("serve", "serve only device enrollment and synchronization")
    serve.add_argument(
        "--bind", metavar="IP", help="listen on a specific IP (default loopback)"
    )
    invite = command("invite", "issue a private single-use invitation", True)
    invite.add_argument("endpoint", metavar="IP:BASE")
    invite.add_argument("output", metavar="OUTPUT", type=Path)
    invite.add_argument("--link", action="append", default=[], metavar="IP:BASE")
    invite.add_argument("--slot", type=int, help="stable address offset (1..254)")
    invite.add_argument(
        "--ttl", type=int, default=600, help="invitation lifetime in seconds (1..86400)"
    )
    invite.add_argument(
        "--auto", action="store_true", help="preapprove the holder of the invitation"
    )
    approve = command("approve", "approve a pending device", True)
    approve.add_argument(
        "--key", metavar="PUBLIC", help="require this exact device public key"
    )
    command("revoke", "cancel an invitation or revoke a device", True)
    command("mode", "set a device's outbound routing mode", True).add_argument(
        "mode", choices=MODES
    )
    command("block", "disable a pair in both directions", True).add_argument(
        "peer", metavar="PEER"
    )
    command("allow", "remove a two-way block", True).add_argument(
        "peer", metavar="PEER"
    )
    view = command("access", "explain effective access between two devices", True)
    view.add_argument("peer", metavar="PEER")
    view.add_argument("--json", action="store_true")
    policy = command("policy", "export group policy or preview a private policy file")
    policy.add_argument("file", nargs="?", type=Path, metavar="FILE")
    policy.add_argument(
        "--apply", action="store_true", help="commit the proposed policy"
    )
    policy.add_argument("--json", action="store_true")
    control_routes.arguments(command)
    for name, help_text in (
        ("list", "list reserved slots"),
        ("show", "inspect effective peers"),
        ("events", "inspect the last 256 management events"),
    ):
        command(name, help_text, name == "show").add_argument(
            "--json", action="store_true"
        )
    return cli.parse_args(argv)


def target(path):
    path = absolute(path)
    return path.parent.resolve(strict=True) / path.name


def owner_directory(root):
    info = directory(root)
    if info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError("use a private owner directory (mode 700)")


def create(binary, root, args):
    try:
        host, _ = parse_url(args.url)
    except ValueError:
        raise ValueError("expected https://HOST:PORT without a path") from None
    if not 5 <= args.lease <= 86400 or not 1280 <= args.mtu <= 1500:
        raise ValueError("use lease 5..86400 and MTU 1280..1500")
    if args.ipv4 is None and args.ipv6 is None:
        args.ipv4 = "100.80.0.0/24"
    networks = pools(args.ipv4, args.ipv6)
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
    if address is not None:
        unicast(host)
        if any(address in net for net in networks):
            raise ValueError("control address must be outside the virtual pools")
    directory(root.parent)
    root.mkdir(mode=0o700)
    # Never replace a concurrent initialization or clean up another owner's root.
    owner_directory(root)
    try:
        publish(root / ".gitignore", b"*\n")
        create_tls(binary, root, host)
        settings = {
            "network": secrets.token_hex(16),
            "organization": check_name(args.organization),
            "policy": control_policy.initial(args.access),
            "url": args.url.rstrip("/").lower(),
            "owner": signer(binary, root / "signer.key"),
            "ipv4": next((str(n) for n in networks if n.version == 4), None),
            "ipv6": next((str(n) for n in networks if n.version == 6), None),
            "mtu": args.mtu,
            "mode": args.mode,
            "transport": args.transport,
            "lease": args.lease,
        }
        initialize(root, settings)
    except BaseException:
        shutil.rmtree(root)
        raise


def invite(root, args):
    output = target(args.output)
    directory(output.parent)
    if output.parent.samefile(root) and output.name.lower().startswith(DB):
        raise ValueError("keep invitation files separate from the registry")
    # Publish with no replacement *before* committing the new reservation.
    # A failed commit leaves the token unusable even after a crash.
    published = False
    try:
        with transaction(root) as registry:
            invitation = registry.invite(args)
            data = (json.dumps(invitation) + "\n").encode("ascii")
            publish(output, data)
            published = True
    except BaseException:
        if published and read_private(output) == data:
            output.unlink()
        raise


def report(result, as_json):
    if as_json:
        print(json.dumps(result, sort_keys=True))
        return
    if "network" in result:
        print(json.dumps(result, indent=2, sort_keys=True))
        return
    print(f"revision={result['revision']} organization={result['organization']}")
    if "routes" in result or "gateway" in result:
        control_routes.report(result)
        return
    if "allowed" in result:
        verdict = "allow" if result["allowed"] else "deny"
        print(
            result["name"], result["peer"], verdict, result["reason"], *result["groups"]
        )
        return
    if "added" in result:
        print(
            "applied" if result["applied"] else "preview",
            "default=" + result["default"],
        )
        for field in ("added", "removed"):
            print(f"{field}={len(result[field])}")
            for pair in result[field]:
                print(" ", *pair)
        return
    if "events" in result:
        for event in result["events"]:
            print(
                event["at"],
                event["revision"],
                event["action"],
                event["name"],
                event["detail"],
            )
        return
    for device in result.get("devices", [result]):
        print(
            device["name"],
            device["status"],
            f"slot={device['slot']}",
            f"addresses={','.join(device['addresses'])}",
            f"mode={device['mode']}",
        )
    if "peers" in result:
        print("key=" + (result["key"] or "-"))
        for field in ("links", "groups", "peers", "blocked"):
            print(field + "=" + (",".join(result[field]) or "-"))


def unique_fields(items):
    data = dict(items)
    if len(data) != len(items):
        raise ValueError("duplicate field")
    return data


class Request(BaseHTTPRequestHandler):
    server_version = "FlayerConnect"
    sys_version = ""
    wbufsize = 8192

    def parse_request(self):
        # http.client's individual header limits still allow a multi-megabyte
        # request. Bound the whole header block before parsing it.
        stream = self.rfile

        class Headers:
            remaining = 8192

            def readline(self, limit=8193):
                data = stream.readline(min(limit, self.remaining + 1))
                self.remaining -= len(data)
                if (
                    self.remaining < 0
                    or data.startswith((b" ", b"\t"))
                    or not data.endswith(b"\r\n")
                    or not data.isascii()
                ):
                    raise http.client.HTTPException("invalid headers")
                return data

        self.rfile = Headers()
        try:
            return super().parse_request()
        finally:
            self.rfile = stream

    def log_message(self, *args):
        # A request line, header, parser error or body may contain secrets.
        pass

    def reply(self, code, body):
        self.close_connection = True
        content = json.dumps(body, separators=(",", ":")).encode("ascii")
        if len(content) > MAX_RESPONSE:
            code, content = 500, b'{"error":"unavailable"}'
        self.send_response(code)
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(content)

    def send_error(self, code, message=None, explain=None):
        self.reply(code, {"error": "invalid request"})

    def do_POST(self):
        if (
            self.path not in ("/v1/join", "/v1/sync")
            or self.requestline.split()[1] != self.path
        ):
            return self.send_error(404)
        hosts = self.headers.get_all("Host", [])
        lengths = self.headers.get_all("Content-Length", [])
        if (
            self.headers.defects
            or self.request_version not in ("HTTP/1.0", "HTTP/1.1")
            or len(self.requestline) > 128
            or not self.requestline.isascii()
            or len(hosts) != 1
            or hosts[0].lower() not in self.server.origins
            or "Origin" in self.headers
            or "Expect" in self.headers
            or "Transfer-Encoding" in self.headers
            or "Content-Encoding" in self.headers
            or len(self.headers.get_all("Content-Type", [])) != 1
            or self.headers.get_content_type() != "application/json"
            or len(lengths) != 1
            or not re.fullmatch("[1-9][0-9]{0,3}", lengths[0])
            or int(lengths[0]) > 4096
        ):
            return self.send_error(400)
        try:
            body = self.rfile.read(int(lengths[0]))
            if len(body) != int(lengths[0]):
                return self.send_error(400)
            data = json.loads(body.decode("utf-8"), object_pairs_hook=unique_fields)
        except (ValueError, RecursionError):
            return self.send_error(400)
        try:
            with transaction(self.server.root) as registry:
                response = registry.request(
                    self.server.binary, self.path == "/v1/join", data
                )
        except Denied:
            return self.reply(403, {"error": "denied"})
        except (
            OSError,
            ValueError,
            Problem,
            sqlite3.Error,
            subprocess.SubprocessError,
        ):
            return self.reply(503, {"error": "unavailable"})
        self.reply(200, response)


def interrupt(sock):
    try:
        socket.socket.shutdown(sock, socket.SHUT_RDWR)
    except OSError:
        pass


class Server(ThreadingHTTPServer):
    # TLS handshake is part of a bounded worker, never the accept loop. Limit
    # both inactivity and total wall time (including slow, fragmented headers).
    request_queue_size = 32

    def __init__(self, root, binary, host, port, bind):
        self.root = root
        self.binary = binary
        self.workers = threading.BoundedSemaphore(16)
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.minimum_version = ssl.TLSVersion.TLSv1_3
        self.context.load_cert_chain(root / "server.pem", root / "server.key")
        authority = f"[{host}]" if ":" in host else host
        self.origins = {f"{authority}:{port}"}
        if port == 443:
            self.origins.add(authority)
        self.address_family = socket.AF_INET6 if bind.version == 6 else socket.AF_INET
        super().__init__((str(bind), port), Request)

    def server_bind(self):
        # HTTPServer normally performs a reverse DNS lookup for the local name.
        TCPServer.server_bind(self)

    def process_request(self, request, client_address):
        if not self.workers.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.workers.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            request.settimeout(5)
            with self.context.wrap_socket(
                request, server_side=True, do_handshake_on_connect=False
            ) as sock:
                deadline = threading.Timer(15, interrupt, (sock,))
                deadline.start()
                try:
                    sock.do_handshake()
                    self.finish_request(sock, client_address)
                    # Finish the response before closing a request whose body
                    # was intentionally not read (e.g. an invalid Host header).
                    sock.shutdown(socket.SHUT_WR)
                    sock.settimeout(0.1)
                    sock.recv(16384)
                finally:
                    deadline.cancel()
        except OSError:
            pass
        finally:
            request.close()
            self.workers.release()


def serve(binary, root, args):
    for name in ("server.pem", "server.key", "signer.key"):
        private_info((root / name).lstat())
    with transaction(root, write=False) as registry:
        host, port = parse_url(registry.settings["url"])
    bind = unicast(
        args.bind if args.bind is not None else ("::1" if ":" in host else "127.0.0.1")
    )
    with Server(root, binary, host, port, bind) as server:
        print("ready", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


def main(binary, argv):
    args = arguments(argv)
    os.umask(0o077)
    try:
        root = target(args.owner)
        if args.command == "init":
            create(binary, root, args)
        else:
            owner_directory(root)
            if args.command == "serve":
                serve(binary, root, args)
                return 0
            if args.command == "policy":
                draft = (
                    control_policy.parse(read_private(target(args.file)))
                    if args.file
                    else None
                )
                with transaction(root, write=args.apply) as registry:
                    result = registry.policy(draft, args.apply)
                report(result, args.json)
                return 0
            if args.command in ("route", "routes"):
                with transaction(root, write=args.command == "route") as registry:
                    result = control_routes.manage(registry, args)
                report(result, args.json)
                return 0
            if args.command in ("list", "show", "events", "access"):
                with transaction(root, write=False) as registry:
                    result = registry.report(args)
                report(result, args.json)
                return 0
            if args.command == "invite":
                invite(root, args)
            else:
                with transaction(root) as registry:
                    registry.change(args)
        print(f"control {args.command} OK")
        return 0
    except Problem as exc:
        raise ValueError(str(exc)) from None
    except FileExistsError:
        raise ValueError("destination already exists") from None
    except (OSError, sqlite3.Error, subprocess.SubprocessError):
        raise ValueError(
            "check owner files, permissions, address and database availability"
        ) from None
