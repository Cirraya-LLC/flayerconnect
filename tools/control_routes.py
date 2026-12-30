"""Owner grants for routed networks. A grant never overrides device policy."""

import ipaddress
import re

from control_common import check_name, parse_url

MAX_GRANTS = 128
PRIVATE_NETWORKS = tuple(
    map(
        ipaddress.ip_network,
        ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7"),
    )
)


def arguments(command):
    route = command("route", "approve or remove one subnet or exit grant")
    route.add_argument("gateway", metavar="GATEWAY")
    route.add_argument("client", metavar="CLIENT")
    route.add_argument(
        "cidr", metavar="CIDR", help="private subnet, or 0.0.0.0/0 or ::/0 for an exit"
    )
    route.add_argument("--remove", action="store_true", help="withdraw this grant")
    route.add_argument("--json", action="store_true")
    command("routes", "list grants and effective device policy").add_argument(
        "--json", action="store_true"
    )


def migrate(db, write):
    """Run inside the caller's transaction, never commit an unsuccessful edit."""
    version = db.execute("PRAGMA user_version").fetchone()[0]
    if version == 1:
        return True
    if version != 0:
        raise ValueError("unsupported registry version")
    if not write:
        return False
    # The 0.5 schema is unversioned. Only add tables, keeping every device,
    # reservation, signing revision and existing audit row unchanged.
    db.execute(
        """CREATE TABLE route_grants (
           gateway TEXT NOT NULL, client TEXT NOT NULL, cidr TEXT NOT NULL,
           CHECK (client <> gateway), PRIMARY KEY (client, cidr)
        ) WITHOUT ROWID"""
    )
    # Reuse of a published name must never reassign this capability. Enforce
    # the same withdrawal if a previous owner binary revokes the device.
    db.execute(
        """CREATE TRIGGER withdraw_routes AFTER UPDATE OF status ON devices
           WHEN NEW.status='revoked' BEGIN
             DELETE FROM route_grants WHERE gateway=NEW.name OR client=NEW.name;
           END"""
    )
    db.execute("PRAGMA user_version=1")
    return True


def private_network(subnet):
    return any(
        subnet.subnet_of(p) for p in PRIVATE_NETWORKS if p.version == subnet.version
    )


def prefix(text, pools):
    if not isinstance(text, str) or not re.fullmatch(
        r"[0-9a-fA-F:.]+/(?:0|[1-9][0-9]{0,2})", text
    ):
        raise ValueError("expected an aligned network in CIDR notation")
    try:
        subnet = ipaddress.ip_network(text)
    except ValueError:
        raise ValueError("expected an aligned network in CIDR notation") from None
    pool = next((p for p in pools if p.version == subnet.version), None)
    if pool is None:
        raise ValueError("route requires a virtual pool of the same address family")
    if subnet.prefixlen:
        if not private_network(subnet):
            raise ValueError("expected a private subnet, 0.0.0.0/0 or ::/0")
        if subnet.overlaps(pool):
            raise ValueError("route overlaps a virtual pool")
    return subnet


def check_underlay(subnet, addresses):
    if subnet.prefixlen and any(ip in subnet for ip in addresses):
        raise ValueError("route overlaps an underlay or control address")


def check_links(db, links):
    # A later invitation cannot make an existing grant unsafe to install.
    for (cidr,) in db.execute("SELECT DISTINCT cidr FROM route_grants"):
        check_underlay(ipaddress.ip_network(cidr), (ip for ip, _ in links))


def grants(db):
    return db.execute(
        "SELECT gateway,client,cidr FROM route_grants ORDER BY gateway,client,cidr"
    )


def add(registry, gateway, client, subnet):
    if subnet.prefixlen:
        check_underlay(subnet, registry.underlay())
        host, _ = parse_url(registry.settings["url"])
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            pass  # Domain names are not resolved by the owner CLI.
        else:
            check_underlay(subnet, [ip])
    existing = list(grants(registry.db))
    if len(existing) >= MAX_GRANTS:
        raise ValueError(f"at most {MAX_GRANTS} route grants per network")
    for other_gateway, other_client, cidr in existing:
        # Clients must not import the same destination twice or act as both
        # exporter and importer. A gateway may export one LAN to many clients.
        same_client = client == other_client
        both_roles = gateway == other_client or client == other_gateway
        if not (same_client or both_roles):
            continue
        other = ipaddress.ip_network(cidr)
        # Exit grants cover public destinations only. They can coexist with
        # private subnet routes, but not another exit for the same family.
        if bool(subnet.prefixlen) == bool(other.prefixlen) and subnet.overlaps(other):
            raise ValueError("overlapping route grants")
    registry.db.execute(
        "INSERT INTO route_grants VALUES (?,?,?)", (gateway, client, str(subnet))
    )


def decision(access, gateway, client, cidr):
    allowed, reason, _ = access.decision(gateway, client)
    return {
        "gateway": gateway,
        "client": client,
        "cidr": cidr,
        "allowed": allowed,
        "reason": reason,
    }


def manage(registry, args):
    base = {
        "schema": 1,
        "organization": registry.settings["organization"],
        "revision": registry.revision,
    }
    access = registry.access()
    if args.command == "routes":
        rows = grants(registry.db) if registry.route_schema else ()
        return {**base, "routes": [decision(access, *row) for row in rows]}
    gateway, client = check_name(args.gateway), check_name(args.client)
    registry.require(gateway, "active")
    registry.require(client, "active")
    subnet = prefix(args.cidr, registry.networks)
    cidr = str(subnet)
    route = decision(access, gateway, client, cidr)
    if args.remove:
        removed = registry.db.execute(
            "DELETE FROM route_grants WHERE gateway=? AND client=? AND cidr=?",
            (gateway, client, cidr),
        )
        if not removed.rowcount:
            raise ValueError("no such route grant")
        route.update(allowed=False, reason="removed")
    else:
        add(registry, gateway, client, subnet)
    registry.log("unroute" if args.remove else "route", gateway, f"{client} {cidr}")
    return {**base, **route, "revision": registry.revision, "removed": args.remove}


def report(result):
    for row in result.get("routes", [result]):
        state = "allow" if row["allowed"] else "deny"
        print(row["gateway"], row["client"], row["cidr"], state, row["reason"])


def assignments(db, name, allowed_peers):
    """Project grants using the exact peer set pinned in this signed roster."""
    destinations = db.execute(
        """SELECT gateway,client,cidr FROM route_grants
           WHERE client=? OR gateway=? ORDER BY client<>?,gateway,client,cidr""",
        (name, name, name),
    )
    for gateway, client, cidr in destinations:
        if name == client and gateway in allowed_peers:
            yield f"route {gateway} {cidr}"
        elif name == gateway and client in allowed_peers:
            yield f"export {client} {cidr}"
