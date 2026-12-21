"""Numbered service creation, ownership, live rollback and cross-console reuse."""

import contextlib
import socket
import sys
import tempfile
import time
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import quote

from direct import free_range
from integration import LOCAL, check, expect_quiet, udp_roundtrip
from menu import Menu
from reconfigure import exchange, pair

from panel import PANEL, Session

QUOTA = {
    "limit": "1GB",
    "reserve": "0",
    "used": "1MB",
    "day": "0",
    "offset": "+00:00",
    "interface": "",
    "direction": "tx",
}


def row(port, destination, **extra):
    return {
        "listen": LOCAL,
        "port": str(port),
        "target": LOCAL,
        "destination": str(destination),
        "sources": "",
        **extra,
    }


def span(first, length=2):
    return f"{first}-{first + length - 1}"


def fixture(stack, kind, port):
    sock = stack.enter_context(socket.socket(type=kind))
    sock.settimeout(4)
    sock.bind((LOCAL, port))
    if kind == socket.SOCK_STREAM:
        sock.listen()
    return sock


def connect(stack, server, port):
    if server.type == socket.SOCK_STREAM:
        stream = pair(stack, server, port)
        return lambda data: exchange(stream, data)
    client = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
    client.connect((LOCAL, port))
    client.settimeout(4)
    address = udp_roundtrip(client, server, b"start")

    def send(data):
        check(udp_roundtrip(client, server, data) == address, "UDP association changed")

    return send


def ready(ui, node, count=2):
    end = time.monotonic() + 6
    while time.monotonic() < end:
        ui.command("refresh", node)
        result = ui.request()["current"]
        if result["live"] == count:
            return result
        time.sleep(0.05)
    raise AssertionError("paths did not become ready")


def verify(binary, root, protocol):
    kind = socket.SOCK_STREAM if protocol == "tcp" else socket.SOCK_DGRAM
    with contextlib.ExitStack() as stack:
        ui = Session(stack, binary, "--sessions", root)
        base = free_range(20)
        target = base + 8
        servers = [fixture(stack, kind, target + i) for i in range(6)]
        standbys = (
            [fixture(stack, kind, target + i) for i in (6, 7)]
            if protocol == "tcp"
            else []
        )
        new_port = fixture(stack, kind, base + 4)
        occupied = fixture(stack, kind, base + 5)
        replacement = fixture(stack, kind, base + 6)
        paths = [
            {
                "entry": LOCAL,
                "exit": LOCAL,
                "port": str(base + j),
                "entry_port": str(base + j + 1),
            }
            for j in (16, 18)
        ]
        services = [
            row(
                base,
                target,
                policy="best",
                allowed="1",
                sources=f"{LOCAL}/32,127.0.0.2/32",
                upload="512",
                download="1024",
                source_rate="256",
            ),
            row(
                span(base + 1),
                span(target + 1),
                policy="game",
                allowed="2",
                upload="0",
                download="1024",
                source_rate="128",
            ),
            row(base + 3, target + 3, sources="127.0.0.2/32"),
        ]
        values = {
            "protocol": protocol,
            "paths": paths,
            "services": services,
            "probe": "75",
        }
        name = "services-" + protocol

        def create(expected=409, **fields):
            return ui.command(
                "tunnel-create",
                expected=expected,
                name=name,
                values={**values, **fields},
            )

        for bad in (
            [],
            [None],
            [row(0, target)],
            [row("2-1", "3-4")],
            [row("1-2", "2")],
            [row("1-257", "300-556")],
            [row("1-256", "500-755"), services[0]],
            [row(1, "65535-65536")],
            [row(1, 2, policy="bad")],
            [row(1, 2, policy=[])],
            [row(1, 2, allowed="2,2")],
            [row(1, 2, allowed="3")],
            [row(1, 2, allowed=None)],
            [row(1, 2, sources="::1/128")],
            [row(1, 2, listen="192.0.2.1")],
            [row(1, 2, protocol="udp")],
            [row(1, 2, id="2")],
            [row(1, 2, upload="1000000001")],
            [row(1, 2, source_rate="-1")],
            [row(1, 2, download="1.0")],
            [row(1, 2, upload=0)],
            [row(1, 2, backups=f"{LOCAL}:2")],
            [row(1, 2, backups=f"{LOCAL}:3,{LOCAL}:3")],
            [row(1, 2, backups=f"{LOCAL}:3-4")],
            [row(1, 2, backups="::1:3")],
            [row(1, 2, backups=",".join(f"{LOCAL}:{i}" for i in range(3, 11)))],
            [row(1, 2, backups=f"{LOCAL}:3"), row(3, 4)],
            [row(1, 2), row(2, 1)],
            [row("1-2", "3-4"), row(2, 5)],
            [
                row(
                    "1-256",
                    "501-756",
                    sources=",".join(f"127.0.0.{i}/32" for i in range(1, 33)),
                )
            ],
        ):
            create(services=bad)
        create(protocol="both")
        create(protocol="udp", services=[row(1, 2, backups=f"{LOCAL}:3")])
        create(**row(1, 2))
        check(name not in ui.request()["tunnels"], "invalid tunnel published")
        info = create(200)
        check(
            info["service_count"] == 4 and info["numbered"] and info["policy"] is None,
            "missing service summary",
        )

        def catalog():
            return ui.command("tunnel-services", name=name)

        def add(service, expected=409, revisions=None):
            return ui.command(
                "tunnel-add",
                expected=expected,
                name=name,
                service=service,
                revisions=revisions or catalog()["revisions"],
            )

        def remove(identifier, expected=409, confirm=True):
            return ui.command(
                "tunnel-remove",
                expected=expected,
                name=name,
                id=identifier,
                confirm=confirm,
                revisions=catalog()["revisions"],
            )

        stored = catalog()
        check(not stored["revisions"], "editable when closed")
        check(
            stored["services"][0]["sources"] == services[0]["sources"],
            "lost source networks",
        )
        check(
            stored["services"][2]
            == {
                **row(
                    base + 2,
                    target + 2,
                    policy="game",
                    allowed="2",
                    sources="127.0.0.0/8",
                    download="1024",
                    source_rate="128",
                ),
                "id": 3,
            },
            "expanded row policy",
        )
        configs = [
            Path(info["directory"]) / side / "flayer.local.conf"
            for side in ("entry", "exit")
        ]
        entry, peer = configs
        # Physical order on disk must not affect the ID-to-target association.
        lines = peer.read_text().splitlines(keepends=True)
        positions = [i for i, line in enumerate(lines) if line.startswith("service ")]
        i, j = positions[0], positions[-1]
        lines[i], lines[j] = lines[j], lines[i]
        peer.write_text("".join(lines) + "# preserve directional edits\ncost 1 3\n")
        node = ui.command("tunnel-open", name=name, side="entry")["name"]
        check(not catalog()["revisions"], "allowed unilateral change")
        add(row(base + 4, target + 4))
        ui.command("tunnel-open", name=name, side="exit")
        current = ready(ui, node)
        check(current["tunnel"] == name and len(current["ports"]) == 4, "running ports")
        rates = {r["service"]: r for r in current["rate"]}
        check(
            rates[1]["send_kib_s"] == 512
            and rates[2]["send_kib_s"] == 0
            and rates[3]["source_kib_s"] == 128,
            "missing entry rate limits",
        )
        other = current["partner"]["name"]
        ui.command("refresh", other)
        report = ui.request("/api/state?node=" + quote(other))["current"]
        check(
            len(report["rate"]) == 3
            and all(r["send_kib_s"] == 1024 for r in report["rate"]),
            "wrong exit rates",
        )
        ui.command(
            "quota-save",
            node,
            revision=current["revision"],
            id=1,
            name="shared",
            paths="1,2",
            settings=QUOTA,
        )
        flows = [connect(stack, servers[i], base + i) for i in range(3)]
        for i, send in enumerate(flows):
            send(bytes((i,)) * 96)
        with socket.socket(type=kind) as rejected:
            rejected.settimeout(3)
            rejected.connect((LOCAL, base + 3))
            if protocol == "udp":
                rejected.send(b"denied")
            expect_quiet(servers[3])
        current = ready(ui, node)
        sessions = {
            s["service"]: (s["mode"], s["selected_mask"]) for s in current["session"]
        }
        check(
            sessions == {1: ("best", 1), 2: ("game", 2), 3: ("game", 2)},
            "service path restrictions",
        )
        revision = catalog()["revisions"]
        old = tuple(p.read_bytes() for p in configs)
        peer.write_bytes(old[1] + b"# external change\n")
        extra = row(
            span(base + 4),
            span(target + 4),
            policy="cost",
            allowed="1,2",
            upload="1024",
            source_rate="256",
            backups=f"{LOCAL}:{span(target + 6)}" if standbys else "",
        )
        add(extra, revisions=revision)
        check(
            entry.read_bytes() == old[0] and peer.read_bytes() != old[1],
            "overwrote external change",
        )
        peer.write_bytes(old[1])
        add(row(base + 4, base))
        if protocol == "udp":
            add(
                row(base + 4, base + 17)
            )  # Target points at the entry's transport port.
            # The same conflict can arise in reverse when a backend is down.
            servers[3].close()
            conflict = f"{LOCAL}:{target + 3}"
            transport = f"{LOCAL}:{base + 18}"
            for endpoint, local, peer_address, versions in (
                (node, conflict, transport, {"revision": revision["entry"]}),
                (
                    other,
                    transport,
                    conflict,
                    {"revision": revision["exit"], "partner": revision["entry"]},
                ),
            ):
                rejected = ui.command(
                    "replace-ip",
                    endpoint,
                    409,
                    settings={"id": 2},
                    addresses={"local": local, "peer": peer_address},
                    **versions,
                )
                check("回路" in rejected["error"], "missed transport/target conflict")
            check(catalog()["revisions"] == revision, "reloaded a conflicting path")
        add(row(base + 4, target + 4, allowed="9"))
        new_port.close()
        add(extra)  # The last port is occupied. Roll back both files and listeners.
        check(tuple(p.read_bytes() for p in configs) == old, "partial add left on disk")
        check(len(ready(ui, node)["ports"]) == 4, "partially added listener")
        for send in flows:
            send(b"after rollback")
        occupied.close()
        add(extra, revisions=revision)  # rollback also invalidates stale edits
        add(extra, 200)
        catalog_rows = catalog()["services"]
        check(
            len(catalog_rows) == 6
            and catalog_rows[-1]["source_rate"] == "256"
            and catalog_rows[-2]["upload"] == "1024"
            and "cost 1 3" in peer.read_text(),
            "new IDs or hints missing",
        )
        connect(stack, servers[4], base + 4)(b"added")
        if standbys:
            check(
                catalog_rows[-1]["backups"] == f"{LOCAL}:{target + 7}",
                "wrong backup port offset",
            )
            servers[5].close()
            connect(stack, standbys[1], base + 5)(b"fallback")
            ui.command("refresh", other)
            report = ui.request("/api/state?node=" + quote(other))["current"]
            slots = {
                r["slot"]: r
                for r in report["backend"]
                if r["service"] == catalog_rows[-1]["id"]
            }
            check(
                slots[1]["failures"] == 1
                and slots[2]["active"] == 1
                and slots[2]["state"] == "ready",
                "missing TCP target status after fallback",
            )
            expect_quiet(standbys[0])
            standbys[0].close()  # Only the local mapping check can reject this loop.
            ui.command(
                "open",
                expected=409,
                name="loop-backup",
                values={**row(target + 6, base + 4), "protocol": protocol},
            )
        else:
            connect(stack, servers[5], base + 5)(b"added")
        ui.command(
            "open",
            expected=409,
            name="loop",
            values={**row(target + 4, base + 4), "protocol": protocol},
        )
        removed = catalog_rows[-1]["id"]
        remove(removed, confirm=False)
        remove(65535)
        remove(removed, 200)
        for config in configs:
            check(
                all(
                    line.split()[1] != str(removed)
                    for line in config.read_text().splitlines()
                    if line.startswith(
                        ("rate ", "source-rate ", "backend ", "service ", "rule ")
                    )
                ),
                "stale service directives",
            )
        check(
            [r["id"] for r in catalog()["services"]]
            == [r["id"] for r in catalog_rows[:-1]],
            "renumbered unrelated services",
        )
        for send in flows:
            send(b"after removal")
        check(len(ready(ui, node)["ports"]) == 5, "stale listener")
        replacement.close()
        add(row(base + 6, target + 5), 200)
        check(catalog()["services"][-1]["id"] > removed, "recycled live service ID")
        for send in flows:
            send(b"after new ID")
        current = ready(ui, node)
        check(
            len(current["quota"]) == 1
            and current["quota"][0]["used"] > 1000000
            and "quota 1,2 shared.quota" in entry.read_text(),
            "service changes reset the shared meter",
        )
        ui.command("stop", node)
        ui.command("stop", current["partner"]["name"])
        check(not catalog()["revisions"], "editor remained active after stop")
        saved = peer.read_text()
        peer.write_text(saved.replace("rate 1 512 1024", "rate 1 999 1024"))
        ui.command("tunnel-info", name=name, expected=409)
        peer.write_text(saved.replace("service 1 ", "service 101 "))
        ui.command("tunnel-info", name=name, expected=409)
        peer.write_text(saved + f"backend 1 {LOCAL}:{target}\n")
        ui.command("tunnel-info", name=name, expected=409)
        for manual in (
            "connect-ms 5000",
            "backend-cooldown-ms 1000",
            "reverse-path 1",
            "udp-pool 1",
        ):
            custom = saved + manual + "\n"
            peer.write_text(custom)
            ui.command("tunnel-services", name=name, expected=409)
            check(peer.read_text() == custom, "overwrote unsupported directives")
        peer.write_text(saved)
        check(len(catalog()["services"]) == 6, "lost saved additions")
    print(
        protocol, "per-service routing, denial, live range rollback and reload passed"
    )


def edits(binary, root, protocol):
    """Patch a numbered service while its own and unrelated connections are live."""
    kind = socket.SOCK_STREAM if protocol == "tcp" else socket.SOCK_DGRAM
    with contextlib.ExitStack() as stack:
        ui = Session(stack, binary, "--sessions", root)
        name = "edit-" + protocol
        base = free_range(12)
        target = base + 4
        servers = [fixture(stack, kind, target + i) for i in range(4)]
        fixture(stack, kind, base + 2)  # Occupied port for failed listener edits.
        moved = fixture(stack, kind, base + 3)
        paths = [
            {
                "entry": LOCAL,
                "exit": LOCAL,
                "port": str(base + i),
                "entry_port": str(base + i + 1),
            }
            for i in (8, 10)
        ]
        rows = [
            row(base, target, policy="best", allowed="1"),
            row(base + 1, target + 1, policy="game", allowed="2"),
        ]
        info = ui.command(
            "tunnel-create",
            name=name,
            values={
                "protocol": protocol,
                "paths": paths,
                "services": rows,
                "probe": "75",
            },
        )
        files = [
            Path(info["directory"]) / side / "flayer.local.conf"
            for side in ("entry", "exit")
        ]
        node = ui.command("tunnel-open", name=name, side="both")["name"]
        ready(ui, node)
        survivor = connect(stack, servers[1], base + 1)
        if kind == socket.SOCK_STREAM:
            original = pair(stack, servers[0], base)

            def transfer(data):
                exchange(original, data)
        else:
            client = stack.enter_context(socket.socket(type=kind))
            client.connect((LOCAL, base))
            client.settimeout(3)
            original_address = udp_roundtrip(client, servers[0], b"before")

            def transfer(data):
                same = udp_roundtrip(client, servers[0], data) == original_address
                check(same, "rate-only edit changed the UDP association")

        def catalog():
            return ui.command("tunnel-services", name=name)

        def edit(patch, expected=200, identifier=1, revisions=None, confirm=True):
            return ui.command(
                "tunnel-edit",
                name=name,
                id=identifier,
                confirm=confirm,
                revisions=revisions or catalog()["revisions"],
                service=patch,
                expected=expected,
            )

        transfer(b"before")
        before = catalog()
        baseline = tuple(path.read_bytes() for path in files)
        edit({}, 409, confirm=False)
        edit({}, 409, identifier=9)
        for invalid in (
            {"id": 2},
            {"allowed": "3"},
            {"allowed": "2,2"},
            {"sources": "::1/128"},
            {"destination": str(base + 1)},
            {"port": str(base + 1)},
            {"port": span(base), "destination": span(target)},
            {"port": span(base, 1)},
            {"port": str(base + 2), "destination": str(target + 2), "upload": "512"},
        ):
            edit(invalid, 409)
        check(
            tuple(path.read_bytes() for path in files) == baseline,
            "partial service edit",
        )
        transfer(b"after rejected edits")
        survivor(b"after rejected edits")
        edit({"source_rate": "128"})
        revised = catalog()
        check(
            revised["revisions"]["exit"] == before["revisions"]["exit"]
            and revised["services"][0]["source_rate"] == "128",
            "entry-only change rewrote exit",
        )
        edit({"source_rate": "128"})
        check(
            catalog()["revisions"] == revised["revisions"],
            "no-op edit reloaded endpoints",
        )
        edit({"upload": "512", "download": "1024"})
        edit({"upload": "1"}, 409, revisions=revised["revisions"])
        transfer(b"rate-only edit")
        survivor(b"rate-only edit")
        latest = catalog()["services"]
        check(
            latest
            == [
                {
                    **before["services"][0],
                    "upload": "512",
                    "download": "1024",
                    "source_rate": "128",
                },
                before["services"][1],
            ],
            "rate-only edit lost other fields",
        )
        edit({"upload": "", "download": "0", "source_rate": ""})
        transfer(b"cleared limits")
        check(
            catalog()["services"] == before["services"],
            "clearing rates lost original settings",
        )
        edit({"destination": str(target + 2)})
        if kind == socket.SOCK_STREAM:
            transfer(b"established TCP stays at original backend")
            edit({"backups": f"{LOCAL}:{target + 3}"})
            check(
                catalog()["services"][0]["backups"] == f"{LOCAL}:{target + 3}",
                "edited backup missing",
            )
        connect(stack, servers[2], base)(b"new target")
        survivor(b"new target")
        edit({"sources": "127.0.0.2/32", "allowed": "2", "policy": "cost"})
        if kind == socket.SOCK_STREAM:
            with contextlib.suppress(ConnectionResetError):
                check(not original[0].recv(1), "TCP ACL revocation kept old connection")
        else:
            client.send(b"revoked UDP client")
        with socket.socket(type=kind) as denied:
            denied.settimeout(3)
            denied.connect((LOCAL, base))
            if kind == socket.SOCK_DGRAM:
                denied.send(b"new denied client")
            expect_quiet(servers[2])
        survivor(b"ACL revocation")
        moved.close()
        edit(
            {
                "port": str(base + 3),
                "destination": str(target + 3),
                "sources": f"{LOCAL}/32",
                "backups": "",
            }
        )
        connect(stack, servers[3], base + 3)(b"moved")
        survivor(b"other service moved")
        state = ready(ui, node)
        check(
            {s["service"]: (s["mode"], s["selected_mask"]) for s in state["session"]}
            == {1: ("cost", 2), 2: ("game", 2)},
            "changed service policy or path was lost",
        )
        check(
            "backend " not in files[1].read_text()
            and catalog()["services"][1] == before["services"][1],
            "edit changed another row or left a stale backup",
        )
        ui.command("stop", node)
        ui.command("stop", state["partner"]["name"])
        manual = files[0].read_text() + "rule 1 127.0.0.3/32 game 1\n"
        files[0].write_text(manual)
        ui.command("tunnel-open", name=name, side="both")
        check("rules" in catalog()["services"][0], "flattened manual rules")
        edit({"upload": "100"}, 409)
        check(files[0].read_text() == manual, "lost manual source rules")
    print(protocol, "stable IDs, live rates, rollback, target and ACL edits passed")


def rollback(binary, root):
    """Inject failures after real intermediate reloads, without changing the daemon."""
    sys.path.insert(0, str(PANEL.parent))
    try:
        from control import workspace
        from monitor import Problem
    finally:
        sys.path.pop(0)
    args = SimpleNamespace(
        binary=binary, demo=False, edit=False, configs=[], bundle=None, sessions=root
    )
    with contextlib.ExitStack() as stack:
        console = stack.enter_context(workspace(args))
        base = free_range(6)
        servers = [fixture(stack, socket.SOCK_STREAM, base + i) for i in (2, 3, 4)]

        def action(name, **inputs):
            return console.action({"action": name, "name": "rollback", **inputs})

        action(
            "tunnel-create",
            values={
                "protocol": "tcp",
                "services": [row(base, base + 2), row(base + 1, base + 3)],
                "paths": [{"entry": LOCAL, "exit": LOCAL, "port": str(base + 5)}],
                "probe": "75",
            },
        )
        action("tunnel-open", side="both")
        entry, peer = console.nodes.values()
        deadline = time.monotonic() + 5
        while not entry.describe()["live"]:
            check(time.monotonic() < deadline, "rollback test path did not come up")
            entry.refresh()
            time.sleep(0.05)
        first = connect(stack, servers[0], base)
        second = connect(stack, servers[1], base + 1)
        original = (entry.path.read_bytes(), peer.path.read_bytes())
        entry_commit, peer_commit = entry.commit_change, peer.commit_change

        def failed_edit(**patch):
            revisions = action("tunnel-services")["revisions"]
            try:
                action(
                    "tunnel-edit",
                    id=1,
                    revisions=revisions,
                    service=patch,
                    confirm=True,
                )
            except Problem as error:
                check(str(error) == "injected failure", "unexpected edit rejection")
            else:
                raise AssertionError("expected edit to fail")
            check(
                (entry.path.read_bytes(), peer.path.read_bytes()) == original,
                "incomplete edit rollback",
            )
            second(b"still running")

        def fail_rate(*args):
            check(
                "rate 1 128 256" in entry.path.read_text(),
                "entry not committed before exit",
            )
            raise Problem("injected failure")

        peer.commit_change = fail_rate
        failed_edit(upload="128", download="256")
        peer.commit_change = peer_commit
        first(b"same connection after rollback")
        check(not entry.describe(True).get("rate"), "rollback left rate applied")

        def fail_resume(old, updated, path):
            if b"rule 1 127.0.0.2/32" in updated:
                check(
                    "rule 1 " not in entry.path.read_text(), "entry accepts old sources"
                )
                check(
                    f"service 1 {LOCAL}:{base + 4}" in peer.path.read_text(),
                    "target not changed",
                )
                with socket.create_connection((LOCAL, base), timeout=3):
                    expect_quiet(servers[2])
                raise Problem("injected failure")
            entry_commit(old, updated, path)

        entry.commit_change = fail_resume
        failed_edit(sources="127.0.0.2/32", destination=str(base + 4))
        connect(stack, servers[0], base)(b"original target restored")
    print(
        "rollback after rate commit and staged ACL/target change kept unrelated TCP alive"
    )


def shared(binary, root):
    with contextlib.ExitStack() as stack:
        shell = Menu(stack, binary, "--sessions", root)
        ui = Session(stack, binary, "--sessions", root)
        base = free_range(12)
        target = base + 5
        first = fixture(stack, socket.SOCK_STREAM, target)
        second = fixture(stack, socket.SOCK_STREAM, target + 2)
        # A dynamically assigned path port can otherwise consume the next
        # service port before it is added to the tunnel.
        later = [fixture(stack, socket.SOCK_STREAM, base + i) for i in (3, 4)]
        for i in (3, 4):
            fixture(stack, socket.SOCK_STREAM, target + i)
        name = "shared"
        shell.send(
            8,
            "m",
            1,
            1,
            "n",
            "n",
            span(base),
            span(target),
            "",
            "",
            "+",
            "",
            384,
            512,
            192,
            f"{LOCAL}:{span(target + 5)}",
            "g",
            1,
            "y",
            base + 2,
            target + 2,
            "",
            "",
            f"{LOCAL}/32",
            "c",
            "",
            "n",
            name,
            1,
        )
        shell.wait("已填写 3 个服务端口")
        shell.wait("KiB/s  上传 384")
        shell.wait("TCP 备用目标")
        shell.wait("已通过探测")
        send = connect(stack, first, base)
        send(b"before")
        later[0].close()
        shell.send(
            3,
            2,
            "s",
            1,
            base + 3,
            target + 3,
            "",
            "",
            "+",
            "",
            128,
            0,
            0,
            f"{LOCAL}:{target + 6}",
            "a",
            "",
            "y",
        )
        shell.wait("上传限速 384 KiB/s")
        shell.wait("每个来源 IP 上传 192 KiB/s")
        shell.wait("TCP 等待")
        shell.wait("服务端口已更新")
        shell.wait("4 个服务端口")
        send(b"after add")
        shell.send(2, 2, "y")
        shell.wait("服务端口已更新")
        shell.wait("3 个服务端口")
        send(b"after remove")
        shell.send(3, 1, "", "", "", "", "+", "", 768, "", "", "", "", "", "y")
        shell.wait("修改服务 1")
        shell.wait("服务端口已更新")
        send(b"after terminal rate edit")
        saved = ui.command("tunnel-services", name=name)
        check(not saved["revisions"], "other console claimed running processes")
        service = saved["services"][0]
        added = saved["services"][-1]
        check(
            service["upload"] == "768"
            and service["download"] == "512"
            and service["source_rate"] == "192"
            and service["backups"] == f"{LOCAL}:{target + 5}"
            and added["upload"] == "128"
            and added["backups"] == f"{LOCAL}:{target + 6}"
            and "source_rate" not in added
            and "download" not in added,
            "terminal limits or backups lost",
        )
        check(
            [(s["id"], s["policy"]) for s in saved["services"]]
            == [(1, "game"), (3, "cost"), (4, "auto")],
            "wrong persisted policy",
        )
        shell.send(0, 1, 2, 2, 0, 0, "y")
        shell.wait("下载限速 512 KiB/s")
        shell.wait("TCP 目标（1 为主目标）")
        shell.wait("服务 1  目标 1  最近成功")
        shell.wait("服务 1  目标 2  尚未尝试")
        shell.finish()
        node = ui.command("tunnel-open", name=name, side="both")["name"]
        ready(ui, node, 1)
        connect(stack, second, base + 2)(b"same service")
        ui.command("refresh", node)
        current = ui.request()["current"]
        check(current["session"][0]["service"] == 3, "saved service not routed")
        revisions = ui.command("tunnel-services", name=name)["revisions"]
        later[1].close()
        ui.command(
            "tunnel-add",
            name=name,
            revisions=revisions,
            service=row(base + 4, target + 4),
        )
        reader = Menu(stack, binary, "--sessions", root)
        reader.send(9, 1, "s", 0)
        reader.wait("4 个服务端口")
        reader.wait("KiB/s  上传 768")
        reader.wait("TCP 备用目标")
        reader.wait(f"{LOCAL}:{base + 4}")
        reader.finish()
    print("terminal and HTTP sessions retained IDs, per-row modes and live connections")


def terminal_udp(binary, root):
    with contextlib.ExitStack() as stack:
        shell = Menu(stack, binary, "--sessions", root)
        ui = Session(stack, binary, "--sessions", root)
        base = free_range(2)
        server = fixture(stack, socket.SOCK_DGRAM, base + 1)
        shell.send(
            8,
            base,
            base + 1,
            "",
            2,
            1,
            "y",
            1,
            "g",
            "",
            "+",
            "",
            "1000000001",
            0,
            128,
            87,
            "",
            "",
            "n",
            "udp",
            1,
        )
        shell.wait("请输入 0 到 1000000000 之间的整数")
        preview = shell.wait("已通过探测")
        check(
            "上传 不限" in preview
            and "每个来源 IP 上传 87" in preview
            and "备用目标" not in preview,
            "UDP rate settings or TCP-only prompt",
        )
        connect(stack, server, base)(b"udp-only")
        shell.send(3, 2, "s", 0, 0, "y")
        shell.wait("每个来源 IP 上传 87 KiB/s")
        shell.wait("未编号的单服务隧道不能在线增删")
        shell.finish()
        service = ui.command("tunnel-services", name="udp")["services"][0]
        check(
            service["id"] == 0
            and service["download"] == "128"
            and service["source_rate"] == "87"
            and "upload" not in service,
            "legacy UDP terminal rate readback",
        )
    print("terminal legacy UDP limits and readback passed")


def full_config(ui, name, peer):
    # A live edit must leave both private files readable after shutdown.
    # Leave room on the first endpoint but none on the second.
    saved = peer.read_bytes()
    full = (saved + b"#").ljust(64 * 1024 - 1, b"x") + b"\n"
    peer.write_bytes(full)
    node = ui.command("tunnel-open", name=name, side="both")["name"]
    current = ready(ui, node, 1)
    partner = current["partner"]
    weight = ui.command(
        "path",
        node,
        409,
        revision=current["revision"],
        partner=partner["revision"],
        settings={
            "id": 1,
            "penalty": "0",
            "weight": "4",
            "standby": False,
            "limit": None,
        },
    )
    quota = ui.command(
        "quota-save",
        partner["name"],
        409,
        revision=partner["revision"],
        id=1,
        paths="1",
        name="monthly",
        settings=QUOTA,
    )
    check(
        all("64 KiB" in result["error"] for result in (weight, quota)),
        "missed oversize configuration",
    )
    check(
        peer.read_bytes() == full
        and not peer.with_name("monthly.quota").exists()
        and ui.command("tunnel-services", name=name)["revisions"]
        == {"entry": current["revision"], "exit": partner["revision"]},
        "oversize edit changed the tunnel or left an orphaned quota",
    )
    ui.command("stop", node)
    ui.command("stop", partner["name"])
    ui.command("tunnel-open", name=name, side="both")
    ui.command("stop", node)
    ui.command("stop", partner["name"])
    peer.write_bytes(saved)


def boundaries(binary, root):
    with contextlib.ExitStack() as stack:
        ui = Session(stack, binary, "--sessions", root)
        common = {
            "protocol": "tcp",
            "paths": [{"entry": LOCAL, "exit": LOCAL, "port": ""}],
        }
        backups = ",".join(f"[::1]:{i}" for i in range(3001, 3008))
        legacy = row(
            1001,
            2001,
            upload="0",
            download="1000000000",
            source_rate="1",
            backups=backups,
        )
        info = ui.command("tunnel-create", name="legacy", values={**common, **legacy})
        saved = ui.command("tunnel-services", name="legacy")
        service = saved["services"][0]
        check(
            not saved["numbered"]
            and service["id"] == 0
            and "upload" not in service
            and service["backups"] == backups,
            "legacy settings not preserved",
        )
        folder = Path(info["directory"])
        entry = (folder / "entry" / "flayer.local.conf").read_text()
        peer = (folder / "exit" / "flayer.local.conf").read_text()
        check(
            "rate 0 1000000000\n" in entry
            and "rate 0 1000000000\n" in peer
            and "source-rate 1\n" in entry
            and "source-rate" not in peer
            and "backend" not in entry
            and peer.count("backend ") == 7,
            "legacy rate and backup syntax",
        )
        large = [row(10000 + i, 20000 + i) for i in range(256)]
        ui.command("tunnel-create", name="many", values={**common, "services": large})
        saved = ui.command("tunnel-services", name="many")
        check(saved["services"][-1]["id"] == 256, "256 service rows did not round trip")
        reader = Menu(stack, binary, "--sessions", root)
        reader.send(
            9, ui.request()["tunnels"].index("many") + 1, "s", "n", "j", 256, "p", 0, 0
        )
        reader.wait("第 1/32 页")
        reader.wait("第 2/32 页")
        reader.wait("第 32/32 页")
        reader.wait(f"256  {LOCAL}:10255")
        reader.wait("第 31/32 页")
        reader.finish()
        request = {"action": "tunnel-check-row", "paths": 1, "protocol": "udp"}
        result = ui.request(
            "/api/action", body={**request, "service": row("65280-65535", "1-256")}
        )
        check(result["service_count"] == 256, "last valid port rejected")
        error = ui.request(
            "/api/action",
            409,
            {**request, "service": row("1-3", "4-5")},
            **{"Accept-Language": "en"},
        )
        check(
            error["error"].startswith("Use the same number"),
            "range error was not localized",
        )
        base = free_range(4)
        first = row(base, base + 1)
        values = {**common, "services": [first]}
        info = ui.command("tunnel-create", name="one", values=values)
        folder = Path(info["directory"])
        entry = folder / "entry" / "flayer.local.conf"
        peer = folder / "exit" / "flayer.local.conf"
        full_config(ui, "one", peer)
        original = entry.read_text()
        reverse = "".join(
            f"reverse-path 1 ip-1 {LOCAL}:{base + 2} {LOCAL}:0\n"
            if line.startswith("path 1 ")
            else line
            for line in original.splitlines(keepends=True)
        )
        entry.write_text(reverse)
        ui.command("tunnel-services", name="one", expected=409)
        with contextlib.ExitStack() as temporary:
            named = Session(temporary, binary, "--edit", f"reverse={entry}")
            current = named.request()["current"]
            check(
                not current["edit"] and not current["replace_ip"],
                "reverse path editable",
            )
            named.command(
                "path",
                "reverse",
                409,
                revision=current["revision"],
                settings={
                    "id": 1,
                    "penalty": "0",
                    "weight": "5",
                    "limit": None,
                    "standby": False,
                },
            )
            check(entry.read_text() == reverse, "reverse path overwritten")
        entry.write_text(original)
        for file in (entry, peer):
            file.write_text(
                file.read_text()
                .replace("service 1 ", "service 65535 ")
                .replace("rule 1 ", "rule 65535 ")
            )
        node = ui.command("tunnel-open", name="one", side="both")["name"]
        after = ui.command("tunnel-services", name="one")
        params = {"name": "one", "revisions": after["revisions"]}
        check(
            after["numbered"] and after["revisions"],
            "single numbered service not editable",
        )
        ui.command(
            "tunnel-add", expected=409, service=row(base + 2, base + 3), **params
        )
        ui.command("tunnel-remove", expected=409, id=65535, confirm=True, **params)
        ui.command(
            "tunnel-edit",
            expected=409,
            id=65535,
            confirm=True,
            service={"sources": f"{LOCAL}/32", "destination": str(base + 3)},
            **params,
        )
        ui.command(
            "tunnel-edit", id=65535, confirm=True, service={"upload": "48"}, **params
        )
        current = ui.request()["current"]
        ui.command("stop", node)
        ui.command("stop", current["partner"]["name"])
        entry.write_text(entry.read_text().replace("rule 65535 ", "rule "))
        ui.command("tunnel-open", name="one", side="both")
        check(
            not ui.command("tunnel-services", name="one")["revisions"],
            "global rules editable",
        )
    print("service count, range bounds, ID exhaustion and unscoped rules passed")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="flayer-service-ui-") as temp:
        binary = Path(sys.argv[1]).resolve()
        for scenario in sys.argv[2:] or ("tcp", "udp", "shared"):
            if scenario in ("tcp", "udp"):
                verify(binary, Path(temp), scenario)
                edits(binary, Path(temp), scenario)
            elif scenario == "shared":
                shared(binary, Path(temp) / "shared")
                rollback(binary, Path(temp) / "rollback")
                terminal_udp(binary, Path(temp) / "udp")
                boundaries(binary, Path(temp) / "bounds")
            else:
                raise ValueError("unknown tunnel fixture")
