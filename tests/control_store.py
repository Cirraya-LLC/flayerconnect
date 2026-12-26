"""Owner transactions and the two bounded HTTPS operations, on loopback only."""

import argparse
import http.client
import json
import secrets
import socket
import ssl
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlsplit

from control_helpers import control
from integration import check

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from control_store import DB, Denied, check_topology, endpoint, transaction


def reservations(binary):
    for host, ip in (("localhost", "127.0.0.1"), ("[0:0:0:0:0:0:0:1]", "[::1]")):
        nodes = {
            "a": (1, [endpoint(f"{ip}:31000")]),
            "b": (2, [endpoint(f"{ip}:32000")]),
        }
        url = f"https://{host}:32000"
        check_topology(nodes, [], "udp", url)
        try:
            check_topology(nodes, [], "tcp", url)
        except ValueError:
            pass
        else:
            raise AssertionError("TCP listener overlapped the controller")
    with control(binary) as lab:
        owner = lab.store
        check(owner.stat().st_mode & 0o077 == 0, "owner directory not private")
        for item in (DB, "server.pem", "server.key", "signer.key"):
            check((owner / item).stat().st_mode & 0o077 == 0, "owner file not private")
        lab.owner("init", "--url", lab.url, success=False)
        other = lab.directory / "invalid"
        for option in (
            ("--ipv4", "100.80.0.0/9"),
            ("--ipv4", "10.0.0.1/24"),
            ("--ipv6", "2001:db8::/64"),
            ("--lease", "4"),
            ("--mtu", "1501"),
        ):
            lab.run("control", "init", other, "--url", lab.url, *option, success=False)
            check(not other.exists(), "invalid initialization left state")

        # A private invitation must never replace a file, not even a symlink,
        # and failure must roll back both the slot reservation and its event.
        path = lab.directory / "occupied"
        path.write_text("unrelated")
        alias = lab.directory / "alias"
        alias.symlink_to(path)
        before = lab.owner("list", "--json")
        for output in (path, alias):
            lab.owner("invite", "a", "127.0.0.1:32000", output, success=False)
        check(
            path.read_text() == "unrelated" and alias.is_symlink(),
            "overwrote existing file",
        )
        check(lab.owner("list", "--json") == before, "failed issue changed registry")
        lab.owner(
            "invite", "a", "127.0.0.1:32000", lab.directory / "a.invite", "--slot", "1"
        )
        output = lab.directory / "b.invite"
        for name, host, options in [
            ("A", "127.0.0.1:33000", ()),
            ("b", "100.80.0.250:33000", ()),
            ("b", "[fd42:1234::2]:33000", ()),
            ("b", "127.0.0.1:32000", ()),
            ("b", "127.0.0.1:32001", ()),  # actual listener collision
            ("b", "[::1]:33000", ()),
            ("b", "127.0.0.1:33000", ("--slot", "1")),
            ("b", "127.0.0.1:33000", ("--ttl", "0")),
            ("b", "127.0.0.1:33000", ("--link", "[::1]:34000")),
        ]:
            lab.owner("invite", name, host, output, *options, success=False)
            check(not output.exists(), "reservation validation left a credential")
        # Move the transaction clock to the ticket boundary without sleeping.
        token = json.loads((lab.directory / "a.invite").read_text())
        public = lab.run("device-keygen", lab.directory / "expired.key").strip()
        with transaction(owner) as store:
            store.now = store.require("a")["until_time"]
            try:
                store.request(
                    binary,
                    True,
                    {
                        "network": token["network"],
                        "name": "a",
                        "invite": token["token"],
                        "key": public,
                        "secret": "b" * 64,
                    },
                )
            except Denied:
                pass
            else:
                raise AssertionError("expired invitation accepted")
            for i in range(32):
                store.invite(
                    SimpleNamespace(
                        name=f"n{i}",
                        endpoint=f"127.0.0.1:{20000 + i * 50}",
                        link=[],
                        ttl=600,
                        auto=False,
                        slot=None,
                    )
                )
            check(store.lookup("a") is None, "expired slot was not reclaimed")
            check(store.require("n31")["slot"] == 32, "unexpected last slot")
        lab.owner("invite", "extra", "127.0.0.1:33000", output, success=False)
        check(not output.exists(), "33rd reservation published")


class Client:
    def __init__(self, lab, invite):
        self.lab = lab
        url = urlsplit(lab.url)
        self.address = (url.hostname, url.port)
        self.context = ssl.create_default_context(cadata=invite["ca"])

    def call(self, data, path="/v1/join", **headers):
        connection = http.client.HTTPSConnection(
            *self.address, timeout=6, context=self.context
        )
        try:
            body = data if isinstance(data, bytes) else json.dumps(data).encode()
            connection.request(
                "POST", path, body, {"Content-Type": "application/json", **headers}
            )
            response = connection.getresponse()
            check(
                response.getheader("Cache-Control") == "no-store", "response cacheable"
            )
            result = response.read().decode()
            self.lab.public(result)
            return response.status, json.loads(result)
        finally:
            connection.close()


def enrollment(binary):
    with control(binary) as lab:
        a = json.loads(lab.invite("a", auto=False).read_text())
        client = Client(lab, a)

        def ticket(invitation, key_name):
            secret = secrets.token_hex(32)
            lab.secrets.append(secret)
            key = lab.run("device-keygen", lab.directory / key_name).strip()
            return {
                "network": a["network"],
                "name": invitation["name"],
                "key": key,
                "invite": invitation["token"],
                "secret": secret,
            }

        def sync(ticket, **fields):
            data = {k: ticket[k] for k in ("network", "name", "secret")}
            return client.call(
                {**data, "revision": 0, "expires": 0, **fields}, "/v1/sync"
            )

        req = ticket(a, "a.key")
        for body, path, headers in [
            (req, "/v1/approve", {}),
            (req, "/v1/join?bad", {}),
            (req, "/v1/join", {"Host": "other"}),
            (req, "/v1/join", {"Content-Type": "text/plain"}),
            (req, "/v1/join", {"Origin": "https://other"}),
            (req, "/v1/join", {"X-Extra": "a" * 8192}),
            (req, "/v1/join", {"Transfer-Encoding": "chunked"}),
            (b'{"a":1,"a":2}', "/v1/join", {}),
            (b"x" * 4097, "/v1/sync", {}),
        ]:
            check(
                client.call(body, path, **headers)[0] in (400, 404, 431),
                "unsupported request accepted",
            )
        for invalid in (
            {"key": "0" * 64},
            {"key": a["owner"]},
            {"name": "other"},
            {"mode": "best"},
            {"network": "0" * 32},
            {"secret": req["invite"]},
        ):
            check(
                client.call({**req, **invalid})[0] == 403,
                "unexpected enrollment shape accepted",
            )

        # A client that has not sent a TLS handshake must not block the next
        # request. Only one competing redemption may consume the invitation.
        with (
            socket.create_connection(client.address, timeout=3),
            ThreadPoolExecutor(4) as pool,
        ):
            codes = list(pool.map(lambda _: client.call(req)[0], range(4)))
            check(sorted(codes) == [200, 403, 403, 403], "redemption was not exclusive")
        check(sync(req) == (200, {"status": "pending"}), "pending approval bypassed")
        check(lab.record("a")["revision"] == 1, "pending enrollment changed policy")
        lab.owner("approve", "a", "--key", "0" * 64, success=False)
        lab.owner("approve", "a", "--key", req["key"])
        code, response = sync(req)
        check(code == 200 and response["status"] == "active", "approval unavailable")
        header = response["roster"].splitlines()[0].split()
        revision, expires = int(header[2]), int(header[4])
        check(
            sync(req, revision=revision, expires=expires)
            == (200, {"status": "unchanged"}),
            "unnecessary full refresh",
        )
        check(lab.record("a")["reported_revision"] == revision, "missed sync report")
        with transaction(lab.store) as store:
            store.now = int(header[3]) - 1
            fields = {k: req[k] for k in ("network", "name", "secret")}
            retry = store.request(
                binary, False, {**fields, "revision": 0, "expires": 0}
            )
            check(retry == response, "clock rollback shortened a signed lease")
            check(store.require("a")["last_expiry"] == expires, "lease regressed")
        for bad in (
            {"revision": True},
            {"expires": -1},
            {"field": 0},
            {"secret": req["invite"]},
        ):
            check(sync(req, **bad)[0] == 403, "invalid sync accepted")

        b = json.loads(lab.invite("b").read_text())
        other = ticket(b, "b.key")
        check(
            client.call({**other, "key": req["key"]})[0] == 403,
            "shared device key accepted",
        )
        check(client.call(other)[1]["status"] == "active", "automatic admission failed")
        check(lab.record("a")["peers"] == ["b"], "new peer not listed")
        lab.owner("block", "a", "b")
        lab.owner("revoke", "b")
        denied = sync(other)[1]
        check(
            denied["status"] == "revoked" and "node " not in denied["roster"],
            "revocation disclosed peers",
        )
        lab.owner("mode", "a", "game")
        check(sync(other)[1] == denied, "revoked client sees later policy changes")

        path = lab.directory / "second.invite"
        lab.owner("invite", "b", f"127.0.0.1:{lab.bases['b'] + 1}", path, success=False)
        lab.owner("invite", "b", f"127.0.0.1:{lab.bases['b']}", path)
        reinvite = ticket(json.loads(path.read_text()), "replacement.key")
        lab.secrets.append(reinvite["invite"])
        check(sync(other)[0] == 403, "old sync secret reused")
        check(
            client.call({**reinvite, "key": other["key"]})[0] == 403,
            "retired public key reused",
        )
        check(
            client.call(reinvite)[1]["status"] == "pending", "replacement not pending"
        )
        check(
            "node b 2 revoked " in sync(req)[1]["roster"],
            "tombstone lost before approval",
        )
        lab.owner("approve", "b")
        check(
            "node b 2 revoked " in sync(req)[1]["roster"], "replacement bypassed block"
        )
        lab.owner("allow", "b", "a")
        check(
            f"node b 2 {reinvite['key']} " in sync(req)[1]["roster"], "new key missing"
        )
        check(lab.record("b")["slot"] == 2, "replacement changed slot")
        revision = lab.record("a")["revision"]
        lab.enroll("c", auto=False)
        lab.owner("revoke", "c")
        lab.sync("c")
        check(lab.status("c")["status"] == "revoked", "no signed pending denial")
        check(
            lab.record("a")["revision"] == revision,
            "pending denial changed active policy",
        )

        # Check management events and credential handling independently of TLS.
        with transaction(lab.store) as store:
            for i in range(260):
                store.change(
                    SimpleNamespace(
                        command="mode", name="a", mode=("auto", "best")[i % 2]
                    )
                )
        events = json.loads(lab.owner("events", "--json"))["events"]
        check(
            len(events) == 256 and events[-1]["id"] - events[0]["id"] == 255,
            "unbounded history",
        )
        raw = (lab.store / DB).read_bytes()
        check(
            not any(token.encode() in raw for token in lab.secrets),
            "plaintext credential in database",
        )


def scale(binary, transport):
    """Exercise maximum configuration size. No native packet sockets are opened."""
    with control(binary, transport=transport, lease=600) as lab:
        names = [f"n{i:02}" for i in range(32)]

        def invite(name):
            address = f"192.0.2.{int(name[1:]) + 1}"
            links = [
                item
                for i in range(1, 32)
                for item in ("--link", f"{address}:{15000 + 100 * i}")
            ]
            lab.owner(
                "invite",
                name,
                f"{address}:15000",
                lab.directory / f"{name}.invite",
                "--auto",
                *links,
            )

        def enroll(name):
            row = json.loads(
                lab.run(
                    "join", lab.directory / f"{name}.invite", lab.root / name, "--json"
                )
            )
            check(row["status"] == "active", "admission failed")

        def sync(name):
            node = lab.root / name
            row = json.loads(lab.run("sync", node, "--json"))
            check(row["status"] == "active" and row["revision"] == 33, "missing update")
            lab.run("check", node)
            peers = lab.show(name)["peers"]
            check(
                {p["name"] for p in peers} == set(names) - {name}
                and all(
                    p["allowed"] == 2**32 - 1 and p["transport"] == transport
                    for p in peers
                ),
                "signed set of peers or links incomplete",
            )
            return (node / "membership.signed").stat().st_size

        with ThreadPoolExecutor(6) as workers:
            list(workers.map(invite, names))
            reserved = json.loads(lab.owner("list", "--json"))
            check(len({d["slot"] for d in reserved["devices"]}) == 32, "duplicate slot")
            list(workers.map(enroll, names))
            sizes = list(workers.map(sync, names))
        print(
            json.dumps(
                {
                    "transport": transport,
                    "enrolled": len(sizes),
                    "signed_directed_paths": 32 * 31 * 32,
                    "max_roster_bytes": max(sizes),
                }
            ),
            flush=True,
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument(
        "--scale", action="store_true", help="run the optional 32-device test instead"
    )
    args = parser.parse_args()
    binary = args.binary.resolve(strict=True)
    if args.scale:
        for transport in ("udp", "tcp"):
            scale(binary, transport)
    else:
        reservations(binary)
        enrollment(binary)
        print(
            "control owner reservations, HTTPS, revocation, replacement and audit passed"
        )
