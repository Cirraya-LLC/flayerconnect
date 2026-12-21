"""Paired sessions over the authenticated API, with real traffic and shared edits."""

import contextlib
import socket
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import quote

from integration import LOCAL, check, ports, udp_roundtrip
from reconfigure import exchange, pair

from panel import Session


def verify(binary, root, protocol):
    kind = socket.SOCK_STREAM if protocol == "tcp" else socket.SOCK_DGRAM
    front, service, peer, second, third, first, unused = map(str, ports(kind, 7))
    name = protocol + "-隧道"
    params = {
        "protocol": protocol,
        "listen": LOCAL,
        "port": front,
        "target": LOCAL,
        "destination": service,
        "sources": "",
        "paths": [
            {
                "entry": LOCAL,
                "exit": LOCAL,
                "port": peer,
                "entry_port": first,
                "weight": "4",
            },
            {
                "entry": LOCAL,
                "exit": LOCAL,
                "port": second,
                "entry_port": third,
                "weight": "1",
                "capacity": "90000",
                "cost": "3",
            },
        ],
        "probe": "75",
    }
    with contextlib.ExitStack() as stack:
        ui = Session(stack, binary, "--sessions", root)
        check(not ui.request()["nodes"], "auto-started a stored tunnel")
        ui.request("/api/action", 401, {"action": "ips"}, Authorization="wrong")
        listed = ui.command("ips")["addresses"]
        check(
            any(item["ip"] == LOCAL and item["loopback"] for item in listed),
            "missing loopback",
        )

        def expand(expected=200, **change):
            return ui.command(
                "ip-pairs",
                expected=expected,
                protocol=protocol,
                row={
                    "entry": "192.0.2.1,192.0.2.2",
                    "exit": "198.51.100.1",
                    "entry_port": "24002",
                    "port": "24001",
                    **change,
                },
            )

        rows = expand()["paths"]
        check(
            len(rows) == 2
            and rows[1]
            == {
                "entry": "192.0.2.2",
                "exit": "198.51.100.1",
                "port": "24003",
                "entry_port": "24004" if protocol == "udp" else "",
            },
            "batch port assignment",
        )
        expand(409, port="65534")
        expand(409, entry="::1")
        expand(409, exit="192.0.2.4,192.0.2.5,192.0.2.6")
        expand(409, entry="127.0.0.1，127.0.0.1")
        expand(409, entry=",".join(f"192.0.2.{i}" for i in range(1, 34)))
        expand(409, entry=None)
        if protocol == "udp":
            expand(409, entry_port="")

        def create(expected=409, label=name, **replacements):
            return ui.command(
                "tunnel-create",
                expected=expected,
                name=label,
                values={**params, **replacements},
            )

        create(label="../escape")
        create(paths=[])
        create(paths=[{**params["paths"][0], "use": "off"}])
        create(paths=[{**params["paths"][0], "weight": "0"}])
        for key, invalid in (
            ("capacity", "0"),
            ("capacity", "1000000001"),
            ("cost", "-1"),
            ("cost", "1000001"),
            ("cost", "1\npin 1"),
        ):
            create(paths=[{**params["paths"][0], key: invalid}])
        create(policy="unknown")
        create(policy=[])
        create(paths=[{**params["paths"][0], "domain": "a\ncipher none"}])
        create(paths=[{**params["paths"][0], "exit": "::1"}])
        create(cipher="none")
        create(cipher="unknown")
        create(pin="3")
        create(listen="192.0.2.1")
        create(target=LOCAL, destination=front)
        check(name not in ui.request()["tunnels"], "bad config published")
        info = create(200)
        bundle = root / "tunnels" / name
        check(
            Path(info["directory"]) == bundle
            and info["cipher"] == "xchacha20-poly1305"
            and info["policy"] == "auto",
            "default cipher, policy or location",
        )
        if protocol == "tcp":
            for policy in (
                "game",
                "stable",
                "bandwidth",
                "cost",
                "best",
                "adaptive",
                "stripe",
                "duplicate",
                "economy",
            ):
                label = name + "-" + policy
                create(200, label, policy=policy)
                saved = ui.command("tunnel-info", name=label)
                check(saved["policy"] == policy, f"saved policy changed for {policy}")
        tuning = "tcp-window 64" if protocol == "tcp" else "path-mtu 920"
        for role in ("entry", "exit"):
            config = bundle / role / "flayer.local.conf"
            text = config.read_text()
            config.write_text(text + tuning + "\n")
            check(
                "capacity 2 90000\n" in text and "cost 2 3\n" in text,
                "pair omitted hints",
            )
        # A manually tuned return direction must survive synchronized weight edits.
        peer_config = bundle / "exit" / "flayer.local.conf"
        peer_config.write_text(
            peer_config.read_text().replace("capacity 2 90000", "capacity 2 40000")
        )
        key = (bundle / "entry" / "tunnel.key").read_bytes()
        create()
        check(key == (bundle / "entry" / "tunnel.key").read_bytes(), "overwrote pair")
        ui.command("tunnel-open", expected=409, side="unknown", name=name)
        server = stack.enter_context(socket.socket(type=kind))
        server.bind((LOCAL, int(service)))
        server.settimeout(4)
        if protocol == "tcp":
            server.listen()
        with socket.socket(type=kind) as occupied:
            occupied.bind((LOCAL, int(front)))
            if protocol == "tcp":
                occupied.listen()
            ui.command("tunnel-open", expected=409, side="both", name=name)
        check(not ui.request()["nodes"], "partial tunnel left running")
        chosen = ui.command("tunnel-open", side="both", name=name)["name"]
        ui.command("tunnel-open", expected=409, side="entry", name=name)

        def state(node=chosen):
            ui.command("refresh", node)
            return ui.request("/api/state?node=" + quote(node))["current"]

        def ready(count, node=chosen):
            end = time.monotonic() + 5
            while time.monotonic() < end:
                result = state(node)
                if result["live"] == count:
                    return result
                time.sleep(0.04)
            raise RuntimeError("tunnel did not converge")

        current = ready(2)
        check(
            current["edit"]
            and current["ip_pool"]
            and current["cipher"] == info["cipher"],
            "missing tunnel metadata",
        )
        ips = ui.command("path-addresses", chosen)["addresses"]
        check(ips["1"]["peer"] == f"{LOCAL}:{peer}", "wrong IP information")
        if protocol == "tcp":
            stream = pair(stack, server, int(front))

            def send():
                exchange(stream, b"test tunnel" * 1200)
        else:
            client = stack.enter_context(socket.socket(type=kind))
            client.settimeout(4)
            client.connect((LOCAL, int(front)))
            mapped = udp_roundtrip(client, server, b"start")

            def send():
                check(
                    udp_roundtrip(client, server, b"ping") == mapped, "mapping replaced"
                )

        send()
        current = state()
        limits = current["transport_limits"]
        check(
            current["transport"] == protocol and limits["peer_transport"] == 2,
            "carrier or peer capability lost",
        )
        if protocol == "tcp":
            check(limits["tcp_window_limit"] == 64, "window override lost")
        else:
            check(limits["path_mtu"] == 920, "MTU override lost")
        session = current["session"][0]
        check(
            session["mode"] == "auto"
            and session["class"] in {"interactive", "balanced", "bulk"}
            and session["class_reason"]
            in {"startup", "idle", "small", "mixed", "sustained"}
            and session["class_changes"] >= 0
            and session["selected_mask"],
            "missing demand or routing data",
        )
        check(
            all(
                (session["class"] in p["classes"])
                == bool(session["selected_mask"] & (1 << (p["id"] - 1)))
                for p in current["paths"]
            ),
            "topology does not reflect the selected demand paths",
        )
        english = ui.request(
            "/api/state?node=" + quote(chosen), **{"Accept-Language": "en"}
        )["current"]
        check(
            any(row["item"] == "Smart routing" for row in english["diagnostics"]),
            "untranslated demand diagnostics",
        )
        check(
            all(
                {"jitter_ms", "capacity_kbps", "goodput_kbps", "cost", "queue_bytes"}
                <= p.keys()
                for p in current["paths"]
            ),
            "missing path metrics",
        )

        def adjust(current, expected=200, **extra):
            settings = {
                "id": 2,
                "penalty": "1",
                "weight": "5",
                "standby": False,
                "limit": None,
                "in_pool": True,
                "pinned": True,
            }
            ui.command(
                "path",
                chosen,
                expected,
                settings={**settings, **extra},
                revision=current["revision"],
                partner=current["partner"]["revision"],
            )

        other = current["partner"]["name"]
        # The second revision can be stale even when the first is up to date.
        entry = bundle / "entry" / "flayer.local.conf"
        exit_file = bundle / "exit" / "flayer.local.conf"
        original, other_original = entry.read_bytes(), exit_file.read_bytes()
        exit_file.write_bytes(other_original + b"# outside edit\n")
        adjust(current, 409)
        check(entry.read_bytes() == original, "partial edit after stale partner")
        check(exit_file.read_bytes() != other_original, "overwrote newer partner")
        exit_file.write_bytes(other_original)
        send()
        adjust(current, 409, in_pool=False)
        adjust(current)
        adjust(current, 409)
        changed = ready(1)
        for n, capacity in ((changed, 90000), (state(other), 40000)):
            check(
                n["paths"][1]["pinned"] and not n["paths"][0]["enabled"],
                "unsynchronized pin",
            )
            check(
                n["paths"][1]["capacity_kbps"] == capacity
                and n["paths"][1]["cost"] == 3,
                "pin edit replaced directional hints",
            )
        send()
        adjust(changed, pinned=False, in_pool=False, capacity="120000", cost="1")
        single = ready(1)
        check(
            single["paths"][0]["enabled"] and not single["paths"][1]["in_pool"],
            "wrong pool",
        )
        send()
        adjust(single, 409, id=1, pinned=False, in_pool=False)
        adjust(single, pinned=False, standby=True)
        current = ready(2)
        send()
        check(current["active"] == 1 and state(other)["active"] == 1, "lost stream")

        def replace(node, address, expected):
            ui.command(
                "replace-ip",
                chosen,
                expected,
                revision=node["revision"],
                partner=node["partner"]["revision"],
                settings={"id": 2},
                addresses=address,
            )

        addr = ips["2"]
        start_config = (entry.read_bytes(), exit_file.read_bytes())
        for invalid in (
            "bad",
            "0.0.0.0:2",
            f"{LOCAL}:0",
            f"{LOCAL}:9\ncipher none",
            "[::1]:101",
        ):
            replace(current, {**addr, "peer": invalid}, 409)
        replacement = {**addr, "peer": f"{LOCAL}:{unused}"}
        with socket.socket(type=kind) as occupied:
            occupied.bind((LOCAL, int(unused)))
            if protocol == "tcp":
                occupied.listen()
            replace(current, replacement, 409)
            check(
                (entry.read_bytes(), exit_file.read_bytes()) == start_config,
                "partial IP rollback",
            )
        current = ready(2)
        send()
        replace(current, replacement, 200)
        current = ready(2)
        check(
            ui.command("path-addresses", other)["addresses"]["2"]["local"]
            == replacement["peer"],
            "wrong partner IP",
        )
        send()
        replace(current, addr, 200)
        current = ready(2)
        check(
            current["paths"][1]["weight"] == 5
            and current["paths"][1]["standby"]
            and current["paths"][1]["capacity_kbps"] == 120000
            and state(other)["paths"][1]["cost"] == 1,
            "address change overwrote path settings",
        )
        send()

        # Bind only the selected endpoint. No re-pairing or fresh application
        # socket is allowed, including when the entry withdraws a path.
        def meter(action, expected=200, **values):
            return ui.command(
                "quota-" + action,
                chosen,
                expected,
                id=1,
                revision=state()["revision"],
                **values,
            )

        check(not meter("info")["profile"], "unexpected initial allowance")
        setting = {
            "limit": "1MB",
            "reserve": "100KB",
            "used": "900KB",
            "day": "15",
            "offset": "-03:30",
            "interface": "",
            "direction": "tx",
        }
        for label, paths in (
            ("../key", "1"),
            ("new", "3"),
            ("new", "2"),
            ("new", "1,1"),
        ):
            meter("save", 409, name=label, paths=paths, settings=setting)
        meter(
            "save",
            409,
            name="monthly",
            paths="1",
            settings={**setting, "reserve": "2MB"},
        )
        meter("save", name="monthly", paths="1", settings=setting)
        current = ready(1)
        check(
            current["quota"][0]["blocked"] == 1
            and current["quota"][0]["offset"] == -210,
            "missing pause state",
        )
        check(not state(other).get("quota"), "partner counted the same allowance twice")
        check(meter("info")["name"] == "monthly", "missing quota label")
        end = time.monotonic() + 4
        while not state(other)["paths"][0]["peer_blocked"]:
            check(time.monotonic() < end, "missing peer withdrawal")
        send()
        before = meter("info")["profile"]
        changed = {**setting, "limit": "1GB", "used": ""}
        meter("save", settings=changed, paths="1", profile_revision=before["revision"])
        current = ready(2)
        send()
        check(current["quota"][0]["used"] >= 900000, "top up lost used amount")
        meter(
            "save",
            409,
            settings=setting,
            paths="1",
            profile_revision=before["revision"],
        )
        check(
            meter("info")["profile"]["limit"] == "1000000000",
            "stale policy overwrote quota",
        )
        meter("remove", 409, confirm=False)
        meter("remove", confirm=True)
        check(not state().get("quota"), "quota still linked")
        meter("attach", name="monthly", paths="1,2")
        check(meter("info")["paths"] == "1,2", "could not reuse allowance across IPs")
        send()
        # Detect a cycle made from a plain mapping plus a local pair.
        ui.command(
            "open",
            expected=409,
            name="loop",
            values={
                "listen": LOCAL,
                "target": LOCAL,
                "port": service,
                "destination": front,
                "sources": "",
                "protocol": protocol,
            },
        )
        ui.command("stop", chosen)
        ui.command("stop", other)
        check(not ui.request()["nodes"], "node not stopped")
        check(
            (bundle / "entry" / "tunnel.key").read_bytes() == key,
            "closing deleted credentials",
        )
        # A pre-auto tunnel with no capacity or cost directives keeps its policy.
        duplicate = {
            **params,
            "port": unused,
            "cipher": "none",
            "policy": "economy",
            "paths": params["paths"][:1],
        }
        ui.command(
            "tunnel-create", values=duplicate, name=name + "明文", plaintext=True
        )
        ui.command("tunnel-open", expected=409, side="both", name=name + "明文")
        legacy = ui.command(
            "tunnel-open", side="both", name=name + "明文", plaintext=True
        )["name"]
        check(ready(1, legacy)["cipher"] == "none", "missing plaintext warning")
        if protocol == "tcp":
            exchange(pair(stack, server, int(unused)), b"legacy")
        else:
            with socket.socket(type=kind) as client:
                client.settimeout(4)
                client.connect((LOCAL, int(unused)))
                udp_roundtrip(client, server, b"legacy")
        old = state(legacy)
        session = old["session"][0]
        check(
            session["mode"] == "economy"
            and "recovery_ms" in session
            and "class" not in session
            and not old["paths"][0]["cost"]
            and not old["paths"][0]["capacity_kbps"],
            "opening a legacy tunnel changed the policy or supplied new hints",
        )
    with contextlib.ExitStack() as stack:
        ui = Session(stack, binary, "--sessions", root)
        check(
            name in ui.request()["tunnels"] and not ui.request()["nodes"],
            "missing persistent tunnel",
        )
        ui.command("tunnel-open", side="exit", name=name)
        check(
            ui.request()["current"]["role"] == "exit"
            and len(ui.request()["nodes"]) == 1,
            "started wrong side",
        )
        ui.command("stop", other)
        ui.command("tunnel-open", side="entry", name=name)
        check(state()["quota"][0]["used"] >= 900000, "reopen lost shared meter")
        ui.command("stop", chosen)
        meter_file = bundle / "entry" / "monthly.quota"
        backup = meter_file.with_suffix(".backup")
        meter_file.rename(backup)
        meter_file.symlink_to(backup)
        ui.command("tunnel-open", expected=409, side="entry", name=name)
        meter_file.unlink()
        backup.rename(meter_file)
        other_key = bundle / "exit" / "tunnel.key"
        second_key = (
            bundle.with_name(name + "明文") / "exit" / "tunnel.key"
        ).read_bytes()
        check(key != second_key, "different tunnels share a key")
        other_key.write_bytes(second_key)
        ui.command("tunnel-open", expected=409, side="both", name=name)
        check(not ui.request()["nodes"], "accepted mismatched keys")
        other_key.write_bytes(key)
        with contextlib.ExitStack() as one:
            separate = Session(one, binary, "--bundle", bundle / "exit")
            current = separate.request()["current"]
            check(
                current["role"] == "exit" and current["status"] == "running",
                "could not run one copied deployment folder",
            )
        file = bundle / "exit" / "flayer.local.conf"
        spare = file.with_suffix(".bak")
        file.rename(spare)
        file.symlink_to(spare)
        ui.command("tunnel-open", expected=409, side="exit", name=name)
        file.unlink()
        spare.rename(file)
        file.write_text(file.read_text() + "carrier-file arbitrary\n")
        ui.command("tunnel-info", expected=409, name=name)
    print(protocol, "console, secret handling, dual edit and association checks passed")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="flayer-ui-tunnel-") as d:
        for proto in ("tcp", "udp"):
            verify(sys.argv[1], Path(d), proto)
