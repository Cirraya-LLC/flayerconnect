"""Provision and inspect device bundles through the loopback console API."""

import contextlib
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import quote

from integration import LOCAL, check, paced_wait, ports, udp_roundtrip
from reconfigure import exchange, pair

from panel import Session


def verify(binary, root, protocol, enabled):
    name = f"devices-{protocol}"
    folder = root / "tunnels" / name
    kind = socket.SOCK_STREAM if protocol == "tcp" else socket.SOCK_DGRAM
    with contextlib.ExitStack() as stack:
        server = stack.enter_context(socket.socket(type=kind))
        server.bind((LOCAL, 0))
        server.settimeout(5)
        if protocol == "tcp":
            server.listen()
        front = ports(kind, 1)[0]
        values = {
            "protocol": protocol,
            "listen": LOCAL,
            "port": str(front),
            "target": LOCAL,
            "destination": str(server.getsockname()[1]),
            "sources": "",
            "paths": [{"entry": LOCAL, "exit": LOCAL, "port": ""}],
            "probe": "75",
        }
        ui = Session(stack, binary, "--sessions", root)

        def create(label, status=200, **settings):
            return ui.command(
                "tunnel-create",
                name=label,
                expected=status,
                plaintext=True,
                values={**values, **settings},
            )

        legacy = create(f"legacy-{protocol}", auth="psk")
        check(legacy["auth"] == "psk" and legacy["rekey"] == 0, "PSK metadata")
        for auth in (None, [], "invalid", "device\ncipher none"):
            create(name, 409, auth=auth)
        create(name, 409, rekey="5")
        create(name, 409, auth="psk", rekey="5")
        create(name, 409, auth="device", cipher="none")
        for period in ("", "4", "86401", "5\npin 1", 10, None):
            create(name, 409, auth="device", rekey=period)
        check(not folder.exists(), "invalid tunnel published")
        if not enabled:
            create(name, 409, auth="device")
            check(not folder.exists(), "device pairing without TLS")
            return

        info = create(name, auth="device", rekey="5")
        check(info["auth"] == "device" and info["rekey"] == 5, "device metadata")
        check(info == ui.command("tunnel-info", name=name), "saved metadata changed")
        other = create(f"second-{protocol}", auth="device")
        check(other["rekey"] == 3600, "default device rotation")
        entry = folder / "entry"
        exit_dir = folder / "exit"
        key = entry / "device.key"
        config = entry / "flayer.local.conf"
        original = config.read_text()

        def native(*args):
            return subprocess.check_output([binary, *args], text=True).strip()

        local = native("device-public", key)
        peer = native("device-public", exit_dir / "device.key")
        pair_id = native("device-id", entry)

        def private(data):
            encoded = json.dumps(data)
            for value in (local, peer, pair_id, "device.key", "peer-key", "device-key"):
                check(value not in encoded, "device data in console response")

        private(info)
        config.write_text(original.replace("rekey-seconds 5", "rekey-seconds 86400"))
        check(
            ui.command("tunnel-info", name=name)["rekey"] == 5,
            "ignored shorter peer interval",
        )
        config.write_text(original)

        def reject():
            private(ui.command("tunnel-info", name=name, expected=409))
            private(ui.command("tunnel-open", name=name, side="entry", expected=409))
            check(not ui.request()["nodes"], "invalid bundle opened")

        for change in (
            original.replace(peer, "revoked"),
            original.replace(peer, local),
            original.replace(peer, "0" * 64),
            original.replace(f"peer-key {peer}", ""),
            original.replace("device.key", "../exit/device.key"),
            original + "key-file tunnel.key\n",
        ):
            config.write_text(change)
            reject()
        config.write_text(original)
        stale = entry / "tunnel.key"
        stale.symlink_to("missing")
        reject()
        stale.unlink()
        for alternate in (legacy, other):
            # Valid endpoints from different pairs must never be joined.
            spare = Path(alternate["directory"]) / "exit"
            saved = root / "saved"
            exit_dir.rename(saved)
            spare.rename(exit_dir)
            reject()
            exit_dir.rename(spare)
            saved.rename(exit_dir)

        for side in ("entry", "exit"):
            remaining = "exit" if side == "entry" else "entry"
            saved = root / "saved"
            (folder / side).rename(saved)
            single = ui.command("tunnel-info", name=name)
            private(single)
            check(
                single["sides"] == [remaining]
                and single["auth"] == "device"
                and single["rekey"] == 5,
                "single endpoint not recognized",
            )
            ui.command("tunnel-open", side="both", name=name, expected=409)
            if remaining == "entry":
                key.chmod(0o644)
                reject()
                key.chmod(0o600)
                backup = entry / "backup"
                os.link(key, backup)
                reject()
                key.unlink()
                key.symlink_to(backup.name)
                reject()
                key.unlink()
                reject()
                backup.rename(key)
            saved.rename(folder / side)

        opened = ui.command("tunnel-open", side="both", name=name)
        private(opened)
        node = opened["name"]
        deadline = time.monotonic() + 8
        while True:
            ui.command("refresh", node)
            state = ui.request("/api/state?node=" + quote(node))
            private(state)
            if state["current"]["live"] == 1:
                break
            check(time.monotonic() < deadline, "paired path did not become live")
            paced_wait(0.05)
        status = state["current"]["session_keys"]
        check(status["mode"] == "device" and status["state"] == "active", "pair status")
        check(
            status["generation"] == 1
            and status["rekey_seconds"] == 5
            and state["current"]["paths"][0]["tx_handshake_bytes"] > 0,
            "missing key or handshake counters",
        )
        packet = b"paired device traffic" * 32
        if protocol == "tcp":
            exchange(pair(stack, server, front), packet)
        else:
            client = stack.enter_context(socket.socket(type=kind))
            client.connect((LOCAL, front))
            client.settimeout(5)
            udp_roundtrip(client, server, packet)
        private(ui.request())
        check(native("device-id", entry) == pair_id, "device identity changed")


if __name__ == "__main__":
    executable = Path(sys.argv[1]).resolve()
    build = json.loads(subprocess.check_output([executable, "version", "--json"]))
    with tempfile.TemporaryDirectory() as directory:
        for proto in ("tcp", "udp"):
            verify(executable, Path(directory), proto, build["device_tls"])
