"""Owner route grants, registry upgrades and signed device projections on loopback."""

import argparse
import json
import sqlite3
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace

from control_helpers import control
from integration import check
from overlay_tools import replace

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import control_routes
from control_store import DB, transaction


def routes(lab):
    return json.loads(lab.owner("routes", "--json"))


def grant(lab, gateway, client, cidr, *, remove=False):
    options = ["--remove"] if remove else []
    result = json.loads(lab.owner("route", gateway, client, cidr, *options, "--json"))
    check(
        result["gateway"] == gateway
        and result["client"] == client
        and result["removed"] is remove,
        "unexpected route edit",
    )
    return result


def assignments(lab, name, *expected):
    lab.sync(name)
    signed = (lab.root / name / "membership.signed").read_text()
    lines = signed.splitlines()
    rows = [line for line in lines if line.startswith(("route ", "export "))]
    check(rows == list(expected), f"unexpected routes for {name}")
    if rows:
        check(lines[-1 - len(rows) : -1] == rows, "grants must follow all node records")
    return signed


def subnet_status(lab, *, requested, granted):
    """Check both local views of the subnet approved during migration."""
    for name, peer in (("a", "b"), ("b", "a")):
        rows = [r for r in lab.show(name)["routes"] if r["cidr"] == "10.12.0.0/16"]
        check(
            len(rows) == 1
            and rows[0]["peer"] == peer
            and rows[0]["export"] == (name == "b")
            and rows[0]["requested"] == requested
            and rows[0]["granted"] == granted
            and rows[0]["effective"] == (requested and granted),
            f"unexpected subnet status for {name}",
        )
    lab.run(
        "network", "route", lab.root / "a", "10.12.1.2", success=requested and granted
    )


def edit_policy(lab, policy, success=True):
    path = lab.directory / "policy.json"
    replace(path, json.dumps(policy))
    lab.owner("policy", path, "--apply", success=success)


def migration(lab):
    # Remove only the route additions to reproduce a populated 0.5 registry.
    lab.stop()
    with closing(sqlite3.connect(lab.store / DB)) as db, db:
        db.execute("DROP TRIGGER withdraw_routes")
        db.execute("DROP TABLE route_grants")
        db.execute("PRAGMA user_version=0")
    original = json.loads(lab.owner("policy", "--json"))
    devices = json.loads(lab.owner("list", "--json"))["devices"]
    history = json.loads(lab.owner("events", "--json"))["events"]
    check(routes(lab)["routes"] == [], "legacy database was not readable")
    lab.owner("route", "a", "a", "10.12.0.0/16", success=False)
    with closing(sqlite3.connect(lab.store / DB)) as db:
        check(
            db.execute("PRAGMA user_version").fetchone()[0] == 0,
            "read or failed mutation migrated the database",
        )
    row = grant(lab, "b", "a", "10.12.0.0/16")
    check(
        row["revision"] == original["revision"] + 1
        and not row["allowed"]
        and row["reason"] == "default-deny",
        "grant bypassed device policy or changed more than one revision",
    )
    check(
        json.loads(lab.owner("list", "--json"))["devices"] == devices,
        "migration changed devices or observations",
    )
    audit = json.loads(lab.owner("events", "--json"))["events"]
    check(
        audit[:-1] == history
        and audit[-1]["action"] == "route"
        and audit[-1]["name"] == "b"
        and audit[-1]["detail"] == "a 10.12.0.0/16"
        and audit[-1]["revision"] == row["revision"],
        "migration lost history or the route audit record",
    )
    # Route publication must invalidate any concurrently prepared group draft.
    edit_policy(lab, {**original, "default": "allow"}, success=False)
    lab.start()


def invalid(lab):
    lab.enroll("d", auto=False)
    lab.owner("invite", "f", "172.23.7.9:31900", lab.directory / "f.invite")
    before = routes(lab)
    events = lab.owner("events", "--json")
    for gateway, client, cidr in [
        ("a", "a", "10.61.0.0/16"),
        ("unknown", "a", "10.61.0.0/16"),
        ("b", "d", "10.61.0.0/16"),
        ("b", "a", "10.12.0.0/16"),
        ("c", "a", "10.12.1.0/24"),
        ("c", "a", "10.0.0.0/8"),
        ("a", "c", "10.12.1.0/24"),
        ("c", "b", "10.12.1.0/24"),
    ]:
        lab.owner("route", gateway, client, cidr, success=False)
    for cidr in (
        "10.61.0.1/16",
        "10.61.0.0/255.255.0.0",
        "10.61.0.0",
        "100.80.0.4/32",
        "100.64.0.0/10",
        "172.23.0.0/16",
        "fd42:1234::/48",
        "fd44::1/64",
        "fd44::%7/64",
        "127.0.0.1/32",
        "0.0.0.0/1",
        "0.0.0.0/00",
        "::/1",
        "2001:db8::/64",
    ):
        lab.owner("route", "b", "a", cidr, success=False)
    lab.owner("route", "c", "a", "10.12.0.0/16", "--remove", success=False)
    lab.owner(
        "invite", "e", "10.12.3.4:31000", lab.directory / "e.invite", success=False
    )
    # Simulate a single-stack owner with a private HTTPS address without
    # binding to that address or changing the running server's settings.
    with transaction(lab.store) as registry:
        registry.settings["url"] = "https://10.55.0.1:31000"
        registry.networks = [net for net in registry.networks if net.version == 4]
        for cidr in ("10.55.0.0/16", "fd53::/64", "::/0"):
            try:
                subnet = control_routes.prefix(cidr, registry.networks)
                control_routes.add(registry, "b", "a", subnet)
            except ValueError:
                continue
            raise AssertionError("unavailable family or control address accepted")
    check(
        routes(lab) == before and lab.owner("events", "--json") == events,
        "rejected route edit changed registry",
    )


def projection(binary):
    with control(binary, access=None) as lab:
        for name in "abc":
            lab.enroll(name)
        migration(lab)
        invalid(lab)
        for name in "abc":
            assignments(lab, name)
        grant(lab, "b", "a", "0.0.0.0/0")
        grant(lab, "b", "a", "::/0")
        lab.owner("route", "c", "a", "0.0.0.0/0", success=False)
        lab.owner("route", "a", "c", "::/0", success=False)
        row = grant(lab, "b", "a", "FD43:0:0:0::/64")
        check(row["cidr"] == "fd43::/64", "noncanonical prefix stored")
        policy = json.loads(lab.owner("policy", "--json"))
        policy.update(groups={"ops": ["a"], "gw": ["b"]}, allow=[["ops", "gw"]])
        edit_policy(lab, policy)
        listing = routes(lab)["routes"]
        check(
            len(listing) == 4
            and all(r["allowed"] and r["reason"] == "group-allow" for r in listing),
            "group change lost, duplicated or ignored a grant",
        )
        check(
            "b a 10.12.0.0/16 allow group-allow" in lab.owner("routes"),
            "operator summary disagrees with JSON",
        )
        imports = [f"route b {r['cidr']}" for r in listing]
        exports = [f"export a {r['cidr']}" for r in listing]
        assignments(lab, "a", *imports)
        assignments(lab, "b", *exports)
        assignments(lab, "c")
        subnet_status(lab, requested=False, granted=True)
        replace(lab.root / "a/network.local.conf", "route b 10.12.0.0/16\n")
        replace(lab.root / "b/network.local.conf", "export a 10.12.0.0/16\n")
        subnet_status(lab, requested=True, granted=True)
        lab.owner("block", "a", "b")
        assignments(lab, "a")
        assignments(lab, "b")
        check(
            all(r["reason"] == "blocked" for r in routes(lab)["routes"]),
            "manual block ignored",
        )
        lab.owner("allow", "a", "b")
        policy = json.loads(lab.owner("policy", "--json"))
        policy["groups"]["restricted"] = ["a"]
        policy["deny"] = [["restricted", "gw"]]
        edit_policy(lab, policy)
        check(
            all(r["reason"] == "group-deny" for r in routes(lab)["routes"]),
            "a matching deny group must override a matching allow group",
        )
        assignments(lab, "a")
        assignments(lab, "b")
        policy = json.loads(lab.owner("policy", "--json"))
        edit_policy(lab, {**policy, "deny": []})
        old = assignments(lab, "a", *imports)
        row = grant(lab, "b", "a", "10.12.0.0/16", remove=True)
        check(not row["allowed"] and row["reason"] == "removed", "grant retained")
        check(
            json.loads(lab.owner("events", "--json"))["events"][-1]["action"]
            == "unroute",
            "missing removal audit event",
        )
        current = assignments(lab, "a", *(s for s in imports if "10.12." not in s))
        assignments(lab, "b", *(s for s in exports if "10.12." not in s))
        subnet_status(lab, requested=True, granted=False)
        node = lab.root / "a"
        lab.run("_control", "apply", node, data=old, success=False)
        check(
            (node / "membership.signed").read_text() == current,
            "stale grant replaced a signed withdrawal",
        )
        grant(lab, "b", "c", "fd43::/64")
        grant(lab, "c", "b", "100.112.33.44/32")
        assignments(lab, "c")
        policy = json.loads(lab.owner("policy", "--json"))
        policy["groups"]["ops"].append("c")
        edit_policy(lab, policy)
        assignments(
            lab,
            "b",
            "route c 100.112.33.44/32",
            *(s for s in exports if "10.12." not in s),
            "export c fd43::/64",
        )
        assignments(lab, "c", "route b fd43::/64", "export b 100.112.33.44/32")
        lab.owner("revoke", "a")
        check(len(routes(lab)["routes"]) == 2, "wrong grants removed with client")
        assignments(lab, "a")
        assignments(lab, "b", "route c 100.112.33.44/32", "export c fd43::/64")
        lab.owner("revoke", "b")
        check(not routes(lab)["routes"], "gateway grants survived revocation")
        assignments(lab, "c")
        (lab.root / "b").rename(lab.root / "old-b")
        lab.enroll("b")
        check(not routes(lab)["routes"], "new gateway inherited old grants")


def competing_grants(binary):
    with control(binary) as lab:
        for name in "abc":
            lab.enroll(name)
        revision = routes(lab)["revision"]

        def try_add(gateway):
            return subprocess.run(
                [binary, "control", "route", lab.store, gateway, "a", "192.168.1.0/24"],
                capture_output=True,
                timeout=12,
                check=False,
            ).returncode

        with ThreadPoolExecutor(2) as pool:
            codes = sorted(pool.map(try_add, "bc"))
        accepted = routes(lab)
        check(
            codes == [0, 1]
            and len(accepted["routes"]) == 1
            and accepted["revision"] == revision + 1,
            "conflicting route publications were not serialized",
        )
        with transaction(lab.store) as registry:
            for i in range(127):
                control_routes.manage(
                    registry,
                    SimpleNamespace(
                        command="route",
                        gateway="b",
                        client="a",
                        cidr=f"10.3.4.{i}/32",
                        remove=False,
                    ),
                )
        lab.owner("route", "c", "a", "fd43::5/128", success=False)
        check(len(routes(lab)["routes"]) == 128, "incorrect grant limit")
        lab.sync("a")
        lab.run("check", lab.root / "a")


def upgrade(previous, candidate):
    """Use a real 0.5 registry and mix old and current sync clients on loopback."""

    def reservations(lab):
        fields = ("name", "status", "slot", "addresses", "links", "mode", "key")
        devices = json.loads(lab.owner("list", "--json"))["devices"]
        return [{key: device[key] for key in fields} for device in devices]

    with control(previous) as lab:
        for name in "abc":
            lab.enroll(name)
        lab.owner("block", "a", "c")
        for name in "abc":
            lab.sync(name)
        lab.stop()
        policy = json.loads(lab.owner("policy", "--json"))
        history = json.loads(lab.owner("events", "--json"))
        devices = reservations(lab)
        with closing(sqlite3.connect(lab.store / DB)) as db:
            check(
                db.execute("PRAGMA user_version").fetchone()[0] == 0,
                "use an installed 0.5 binary and its matching resources as baseline",
            )

        lab.binary = candidate
        check(not routes(lab)["routes"], "legacy owner acquired unintended grants")
        lab.start()
        # The first successful heartbeat upgrades the schema without publishing
        # a new policy revision. A later ordinary edit forces a fresh signature.
        lab.sync("a")
        with closing(sqlite3.connect(lab.store / DB)) as db:
            check(db.execute("PRAGMA user_version").fetchone()[0] == 1, "no upgrade")
        check(
            json.loads(lab.owner("policy", "--json")) == policy
            and json.loads(lab.owner("events", "--json")) == history
            and reservations(lab) == devices,
            "upgrade changed policy, audit history or reservations",
        )
        check(
            json.loads(lab.owner("access", "a", "c", "--json"))["reason"] == "blocked",
            "legacy manual block lost",
        )
        lab.owner("mode", "b", "adaptive")
        lab.binary = previous
        assignments(lab, "a")
        before = (lab.root / "a/membership.signed").read_bytes()
        lab.binary = candidate
        grant(lab, "b", "a", "10.7.0.0/16")
        lab.binary = previous
        lab.sync("a", success=False)
        check(
            (lab.root / "a/membership.signed").read_bytes() == before,
            "old client replaced its cache with unsupported route entries",
        )
        assignments(lab, "c")
        lab.binary = candidate
        assignments(lab, "a", "route b 10.7.0.0/16")
        assignments(lab, "b", "export a 10.7.0.0/16")

        # Even an older CLI revoking a device must withdraw its grants before
        # that name can identify a newly enrolled device.
        lab.binary = previous
        lab.owner("revoke", "b")
        lab.binary = candidate
        (lab.root / "b").rename(lab.root / "retired")
        lab.enroll("b")
        check(not routes(lab)["routes"], "old CLI left grants behind on revoke")
        assignments(lab, "a")
        assignments(lab, "b")
        print("0.5 owner migration and mixed sync clients passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("candidate", type=Path)
    parser.add_argument(
        "--baseline", type=Path, help="also exercise an installed 0.5 build"
    )
    args = parser.parse_args()
    binary = args.candidate.resolve(strict=True)
    if args.baseline:
        upgrade(args.baseline.resolve(strict=True), binary)
    projection(binary)
    competing_grants(binary)
    print("managed subnet and exit permissions passed")
