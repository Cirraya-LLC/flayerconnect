"""Owner-only membership store. Every mutation and its audit row commit together."""

import hashlib
import hmac
import ipaddress
import json
import re
import secrets
import sqlite3
import time
from contextlib import closing, contextmanager

import control_policy
import control_routes
from control_common import check_name, parse_url, sign_roster, valid_key
from service_files import private_info, publish, read_private

DB = "control.sqlite3"
SCHEMA = """
CREATE TABLE controller (settings TEXT NOT NULL, revision INTEGER NOT NULL);
CREATE TABLE devices (
  name TEXT PRIMARY KEY, slot INTEGER UNIQUE NOT NULL,
  links TEXT NOT NULL, mode TEXT NOT NULL, status TEXT NOT NULL,
  published INTEGER NOT NULL, automatic INTEGER NOT NULL, updated INTEGER NOT NULL,
  invite_hash BLOB, until_time INTEGER, public TEXT, secret_hash BLOB,
  revoked_at INTEGER, last_seen INTEGER, last_revision INTEGER, last_expiry INTEGER,
  reported_revision INTEGER
);
CREATE TABLE identities (public TEXT PRIMARY KEY);
CREATE TABLE blocked (a TEXT, b TEXT, PRIMARY KEY(a, b));
CREATE TABLE events (
  id INTEGER PRIMARY KEY, at INTEGER NOT NULL, action TEXT NOT NULL,
  name TEXT NOT NULL, detail TEXT NOT NULL, revision INTEGER NOT NULL
);
"""


class Denied(Exception):
    """Identical network response for bad, stale and unknown credentials."""


def pools(v4, v6):
    addresses = []
    for family, cidr in ((4, v4), (6, v6)):
        if cidr is None:
            continue
        try:
            subnet = ipaddress.ip_network(cidr)
        except ValueError:
            raise ValueError(
                "expected an aligned private network in CIDR form"
            ) from None
        if (
            subnet.version != family
            or subnet.num_addresses < 4
            or "%" in cidr
            or not re.fullmatch(r"[^/]+/[0-9]+", cidr)
            or not control_routes.private_network(subnet)
        ):
            raise ValueError(
                "expected an IPv4 private or shared pool, or IPv6 ULA pool"
            )
        addresses.append(subnet)
    return addresses


def unicast(host):
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        raise ValueError("expected an IP address") from None
    if (
        "%" in host
        or ip.is_unspecified
        or ip.is_multicast
        or getattr(ip, "ipv4_mapped", None)
        or str(ip) == "255.255.255.255"
    ):
        raise ValueError("expected a specific unicast IP")
    return ip


def endpoint(value):
    host, sep, port = value.rpartition(":")
    brackets = host.startswith("[") and host.endswith("]")
    ip = unicast(host[1:-1] if brackets else host)
    if (
        not sep
        or (ip.version == 6) != brackets
        or not re.fullmatch(r"[0-9]{1,5}", port)
        or not 1 <= int(port) <= 65535
    ):
        raise ValueError("expected IP:BASE or [IPv6]:BASE with a nonzero port")
    return ip, int(port)


def links_text(links):
    return " ".join(
        f"{ip}:{base}" if ip.version == 4 else f"[{ip}]:{base}" for ip, base in links
    )


def check_topology(nodes, networks, transport, url):
    # Invitations reserve prospective bindings too. Never approve one party
    # whose addition would make another node's current listeners impossible.
    host, control_port = parse_url(url)
    if ":" in host:
        host = str(ipaddress.IPv6Address(host))
    control_hosts = {"127.0.0.1", "::1"} if host == "localhost" else {host}
    seen = set()
    listeners = set()
    families = None
    for name, (_, links) in nodes.items():
        kinds = [ip.version for ip, _ in links]
        if not 1 <= len(links) <= 32 or (families is not None and kinds != families):
            raise ValueError("all devices need 1..32 links with matching IP families")
        families = kinds
        for ip, base in links:
            if any(ip in net for net in networks):
                raise ValueError("underlay must be outside the virtual pools")
            if (ip, base) in seen:
                raise ValueError("duplicate underlay endpoint")
            seen.add((ip, base))
            for peer, (slot, _) in nodes.items():
                if name == peer or (transport == "tcp" and name < peer):
                    continue
                port = base + slot - 1
                if port > 65535 or (ip, port) in listeners:
                    raise ValueError("derived listener port collision or overflow")
                if (
                    transport == "tcp"
                    and str(ip) in control_hosts
                    and port == control_port
                ):
                    raise ValueError("derived listener overlaps the control endpoint")
                listeners.add((ip, port))


def initialize(root, settings):
    publish(root / DB, b"")
    with closing(sqlite3.connect(root / DB)) as db, db:
        db.executescript(SCHEMA)
        db.execute("INSERT INTO controller VALUES (?, 1)", (json.dumps(settings),))
        control_routes.migrate(db, write=True)


@contextmanager
def transaction(root, *, write=True):
    path = root / DB
    private_info(path.lstat())
    for suffix in ("-journal", "-wal", "-shm"):
        try:
            private_info(path.with_name(DB + suffix).lstat())
        except FileNotFoundError:
            pass
    # mode=rw never silently creates a new, empty controller on a bad path.
    with closing(sqlite3.connect(path.as_uri() + "?mode=rw", uri=True)) as db, db:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA trusted_schema = OFF")
        db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
        yield Registry(root, db, write)


def digest(token):
    return hashlib.sha256(token.encode("ascii")).digest()


def authenticate(value, expected):
    if (
        not isinstance(value, str)
        or not re.fullmatch("[0-9a-f]{64}", value)
        or not expected
        or not hmac.compare_digest(digest(value), expected)
    ):
        raise Denied


class Registry:
    def __init__(self, root, db, write):
        self.root = root
        self.db = db
        settings, self.revision = db.execute("SELECT * FROM controller").fetchone()
        self.settings = json.loads(settings)
        self.networks = pools(self.settings["ipv4"], self.settings["ipv6"])
        self.route_schema = control_routes.migrate(db, write)
        self.now = int(time.time())

    def log(self, action, name, detail="", *, changed=True):
        # An invitation, pending request or heartbeat never causes all active
        # devices to fetch a new policy. Audit IDs are independent of revisions.
        if changed:
            self.revision += 1
            self.db.execute("UPDATE controller SET revision=?", (self.revision,))
        self.db.execute(
            "INSERT INTO events(at,action,name,detail,revision) VALUES (?,?,?,?,?)",
            (self.now, action, name, detail, self.revision),
        )
        self.db.execute("DELETE FROM events WHERE id <= last_insert_rowid() - 256")

    def lookup(self, name):
        return self.db.execute("SELECT * FROM devices WHERE name=?", (name,)).fetchone()

    def require(self, name, *states):
        row = self.lookup(name)
        if row is None or (states and row["status"] not in states):
            raise ValueError("unknown device or wrong state for this operation")
        return row

    def underlay(self):
        rows = self.db.execute(
            """SELECT links FROM devices WHERE published=1 OR status='pending'
               OR (status='invited' AND until_time>?)""",
            (self.now,),
        )
        for (links,) in rows:
            for address in links.split():
                yield endpoint(address)[0]

    def invite(self, args):
        name = check_name(args.name)
        if not 1 <= args.ttl <= 86400:
            raise ValueError("invitation lifetime must be 1..86400 seconds")
        links = [endpoint(v) for v in (args.endpoint, *args.link)]
        # Only reclaim names which never appeared in a signed peer set.
        self.db.execute(
            """DELETE FROM devices WHERE published=0
               AND (status='revoked' OR (status='invited' AND until_time<=?))""",
            (self.now,),
        )
        old = self.lookup(name)
        if (
            old
            and old["status"] != "revoked"
            and not (old["status"] == "invited" and old["until_time"] <= self.now)
        ):
            raise ValueError("name already reserved, revoke it before re-inviting")
        nodes = {
            row["name"]: (row["slot"], [endpoint(v) for v in row["links"].split()])
            for row in self.db.execute("SELECT * FROM devices WHERE name<>?", (name,))
        }
        if len(nodes) >= 32 or any(n.lower() == name.lower() for n in nodes):
            raise ValueError("32-device capacity or duplicate name ignoring case")
        slot = args.slot
        mode = self.settings["mode"]
        if old:
            if (slot is not None and slot != old["slot"]) or links_text(links) != old[
                "links"
            ]:
                raise ValueError("keep the original slot and links of a published name")
            slot, mode = old["slot"], old["mode"]
        capacity = min(
            254,
            *(
                net.num_addresses - (2 if net.version == 4 else 1)
                for net in self.networks
            ),
        )
        slots = {v[0] for v in nodes.values()}
        if slot is None:
            slot = next((i for i in range(1, capacity + 1) if i not in slots), None)
        if slot is None or not 1 <= slot <= capacity or slot in slots:
            raise ValueError("slot unavailable or virtual pool exhausted")
        nodes[name] = (slot, links)
        check_topology(
            nodes, self.networks, self.settings["transport"], self.settings["url"]
        )
        control_routes.check_links(self.db, links)
        token = secrets.token_hex(32)
        self.db.execute(
            """INSERT OR REPLACE INTO devices
               (name,slot,links,mode,status,published,automatic,updated,invite_hash,until_time)
               VALUES (?,?,?,?,'invited',?,?,?,?,?)""",
            (
                name,
                slot,
                links_text(links),
                mode,
                int(bool(old)),
                args.auto,
                self.now,
                digest(token),
                self.now + args.ttl,
            ),
        )
        self.log("invite", name, "automatic" if args.auto else "manual", changed=False)
        return {
            "schema": 1,
            "url": self.settings["url"],
            "ca": read_private(self.root / "server.pem").decode("ascii"),
            "network": self.settings["network"],
            "owner": self.settings["owner"],
            "name": name,
            "token": token,
        }

    def change(self, args):
        name = check_name(args.name)
        action = args.command
        detail = ""
        changed = True
        if action == "approve":
            row = self.require(name, "pending")
            if args.key is not None and row["public"] != args.key:
                raise ValueError("pending public key does not match")
            self.db.execute(
                "UPDATE devices SET status='active',published=1,updated=? WHERE name=?",
                (self.now, name),
            )
        elif action == "revoke":
            changed = (
                self.require(name, "invited", "pending", "active")["status"] == "active"
            )
            self.db.execute(
                """UPDATE devices SET status='revoked',updated=?,invite_hash=NULL,
                   until_time=NULL,revoked_at=? WHERE name=?""",
                (self.now, self.revision + int(changed), name),
            )
        elif action == "mode":
            changed = self.require(name, "active")["mode"] != args.mode
            detail = args.mode
            self.db.execute(
                "UPDATE devices SET mode=?,updated=? WHERE name=?",
                (detail, self.now, name),
            )
        elif action in ("block", "allow"):
            self.require(name, "active")
            detail = check_name(args.peer)
            self.require(detail, "active")
            if name == detail:
                raise ValueError("choose two different devices")
            pair = sorted((name, detail))
            query = (
                "INSERT OR IGNORE INTO blocked VALUES (?,?)"
                if action == "block"
                else "DELETE FROM blocked WHERE a=? AND b=?"
            )
            if not self.db.execute(query, pair).rowcount:
                raise ValueError("pair already has this policy")
        else:
            raise ValueError("unknown control operation")
        self.log(action, name, detail, changed=changed)

    def access(self, policy=None):
        if policy is None:
            policy = self.settings["policy"]
        names = (
            row[0]
            for row in self.db.execute("SELECT name FROM devices WHERE status='active'")
        )
        blocks = (tuple(row) for row in self.db.execute("SELECT a,b FROM blocked"))
        return control_policy.Access(policy, names, blocks)

    def policy(self, draft, apply):
        document = {
            "schema": 1,
            "revision": self.revision,
            "organization": self.settings["organization"],
            "network": self.settings["network"],
            **self.settings["policy"],
        }
        if draft is None:
            if apply:
                raise ValueError("provide a policy file to apply")
            return document
        published = {
            r[0] for r in self.db.execute("SELECT name FROM devices WHERE published=1")
        }
        candidate = control_policy.validate(draft, document, published)
        before = self.access().effective()
        after = self.access(candidate).effective()
        added, removed = sorted(after - before), sorted(before - after)
        if apply and candidate != self.settings["policy"]:
            self.settings["policy"] = candidate
            self.db.execute(
                "UPDATE controller SET settings=?", (json.dumps(self.settings),)
            )
            self.log(
                "policy",
                self.settings["organization"],
                f"default={candidate['default']} added={len(added)} removed={len(removed)}",
            )
        return {
            "schema": 1,
            "revision": self.revision,
            "organization": self.settings["organization"],
            "default": candidate["default"],
            "applied": apply,
            "added": added,
            "removed": removed,
        }

    def blocked(self, name):
        return {
            b if name == a else a
            for a, b in self.db.execute(
                "SELECT a,b FROM blocked WHERE a=? OR b=?", (name, name)
            )
        }

    def describe(self, d):
        return {
            "name": d["name"],
            "slot": d["slot"],
            "mode": d["mode"],
            "status": d["status"],
            "addresses": [str(net[d["slot"]]) for net in self.networks],
            "links": d["links"].split(),
            "key": d["public"],
            "updated": d["updated"],
            "last_seen": d["last_seen"],
            "last_revision": d["last_revision"],
            "last_expiry": d["last_expiry"],
            "reported_revision": d["reported_revision"],
            "invite_expires": d["until_time"],
            "auto": bool(d["automatic"]),
        }

    def report(self, args):
        base = {
            "schema": 1,
            "revision": self.revision,
            "organization": self.settings["organization"],
        }
        if args.command == "events":
            events = [
                dict(r) for r in self.db.execute("SELECT * FROM events ORDER BY id")
            ]
            return {**base, "events": events}
        records = list(self.db.execute("SELECT * FROM devices ORDER BY slot"))
        if args.command == "list":
            return {**base, "devices": [self.describe(r) for r in records]}
        member = self.require(check_name(args.name))
        name = member["name"]
        access = self.access()
        if args.command == "access":
            peer = self.require(check_name(args.peer))["name"]
            allowed, reason, groups = access.decision(name, peer)
            return {
                **base,
                "name": name,
                "peer": peer,
                "allowed": allowed,
                "reason": reason,
                "groups": groups,
            }
        blocked = self.blocked(name)
        peers = [
            r["name"]
            for r in records
            if r["name"] != name and access.allowed(name, r["name"])
        ]
        return {
            **base,
            **self.describe(member),
            "peers": peers,
            "blocked": sorted(blocked),
            "groups": sorted(
                g
                for g, members in self.settings["policy"]["groups"].items()
                if name in members
            ),
        }

    def enroll(self, binary, d, data):
        if d["status"] != "invited" or d["until_time"] <= self.now:
            raise Denied
        authenticate(data["invite"], d["invite_hash"])
        public, secret = data["key"], data["secret"]
        if (
            any(
                not isinstance(v, str) or not re.fullmatch("[0-9a-f]{64}", v)
                for v in (secret, public)
            )
            or secret in (public, data["invite"])
            or public == self.settings["owner"]
            or not valid_key(binary, public)
            or not self.db.execute(
                "INSERT OR IGNORE INTO identities VALUES (?)", (public,)
            ).rowcount
        ):
            raise Denied
        status = "active" if d["automatic"] else "pending"
        self.db.execute(
            """UPDATE devices SET status=?,updated=?,invite_hash=NULL,until_time=NULL,
               public=?,secret_hash=?,published=? WHERE name=?""",
            (
                status,
                self.now,
                public,
                digest(secret),
                d["published"] or d["automatic"],
                d["name"],
            ),
        )
        self.log("join", d["name"], status, changed=status == "active")
        return self.lookup(d["name"])

    def heartbeat(self, d, reported):
        # Caller-supplied revision is only an observation. Avoid rewriting
        # SQLite on every poll, but do record the first echo of a new revision.
        if (
            d["last_seen"] is None
            or self.now - d["last_seen"] >= min(30, self.settings["lease"] // 3)
            or (reported == d["last_revision"] and reported != d["reported_revision"])
        ):
            self.db.execute(
                "UPDATE devices SET last_seen=?,reported_revision=? WHERE name=?",
                (self.now, reported, d["name"]),
            )

    def request(self, binary, join, data):
        fields = {"network", "name", "secret"} | (
            {"invite", "key"} if join else {"revision", "expires"}
        )
        if (
            not isinstance(data, dict)
            or data.keys() != fields
            or data["network"] != self.settings["network"]
            or not isinstance(data["name"], str)
        ):
            raise Denied
        try:
            name = check_name(data["name"])
        except ValueError:
            raise Denied from None
        d = self.lookup(name)
        if d is None:
            raise Denied
        if join:
            d = self.enroll(binary, d, data)
        else:
            authenticate(data["secret"], d["secret_hash"])
            if any(
                type(n) is not int or n < 0 or n > 2**63 - 1
                for n in (data["revision"], data["expires"])
            ):
                raise Denied
        status = d["status"]
        if status == "pending":
            self.heartbeat(d, data.get("revision"))
            return {"status": "pending"}
        if status not in ("active", "revoked"):
            raise Denied
        lease = self.settings["lease"]
        if (
            not join
            and status == "active"
            and data["revision"] == self.revision == d["last_revision"]
            and data["expires"] == d["last_expiry"]
            and self.now + 2 * lease // 3 < data["expires"] <= self.now + lease
        ):
            self.heartbeat(d, data["revision"])
            return {"status": "unchanged"}
        issued = d["updated"] if status == "revoked" else self.now
        # A clock correction must not issue a shorter lease for an unchanged
        # revision. Clients reject such a renewal as a rollback.
        if status == "active" and d["last_revision"] == self.revision:
            issued = max(issued, d["last_expiry"] - lease)
        text = self.roster(d, issued)
        signed = sign_roster(binary, self.root / "signer.key", text)
        if status == "active":
            self.db.execute(
                """UPDATE devices SET last_seen=?,last_revision=?,last_expiry=?,
                   reported_revision=? WHERE name=?""",
                (self.now, self.revision, issued + lease, data.get("revision"), name),
            )
        return {"status": status, "roster": signed}

    def roster(self, d, issued):
        s = self.settings
        revoked = d["status"] == "revoked"
        revision = d["revoked_at"] if revoked else self.revision
        expiry = issued + s["lease"]
        lines = [
            f"FLAYER-MEMBERS-1 {s['network']} {revision} {issued} {expiry} {d['name']} {d['public']}"
        ]
        if revoked:
            lines.append("revoked")
        else:
            lines.append(
                f"settings {s['ipv4'] or '-'} {s['ipv6'] or '-'} {s['mtu']} {s['transport']} {d['mode']}"
            )
            access = self.access()
            allowed_peers = set()
            rows = self.db.execute(
                "SELECT * FROM devices WHERE published=1 ORDER BY name"
            )
            for peer in rows:
                if peer["name"] == d["name"]:
                    pin = peer["public"]
                elif access.allowed(d["name"], peer["name"]):
                    pin = peer["public"]
                    allowed_peers.add(peer["name"])
                else:
                    pin = "revoked"
                lines.append(
                    f"node {peer['name']} {peer['slot']} {pin} {peer['links']}"
                )
            if allowed_peers and self.route_schema:
                lines.extend(
                    control_routes.assignments(self.db, d["name"], allowed_peers)
                )
        return "\n".join(lines) + "\n"
