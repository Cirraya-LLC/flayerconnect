"""Signed permits, routed handshakes and accounting on real loopback endpoints."""

import contextlib
import select
import socket
import subprocess
import sys
import tempfile
import time

from device_sessions import Application, active, device, snapshot
from direct import ep
from integration import LOCAL, Lab, Permits, check, expect_quiet, stream, udp_roundtrip
from services import backend


@contextlib.contextmanager
def network(binary, protocol, count):
    with tempfile.TemporaryDirectory() as root, contextlib.ExitStack() as stack:
        lab = Lab(root, protocol, binary, path_count=count)
        target = backend(stack, lab, lab.origin)
        failed = True
        try:
            yield lab, target, stack
            for child in reversed(lab.children):
                if child.process.poll() is None:
                    child.stop()
            failed = False
        finally:
            lab.cleanup(failed)


def endpoints(lab, route="direct"):
    public = {role: device(lab, role) for role in ("entry", "exit")}
    configs = {}
    for role, peer in (("entry", "exit"), ("exit", "entry")):
        entry = role == "entry"
        text = (
            f"role {role}\nservice {ep(lab.app if entry else lab.origin)}\n"
            f"device-key {role}.key\npeer-key {public[peer]}\nprobe-ms 75\n"
        )
        if entry:
            text += f"rule {LOCAL}/32 duplicate all\n"
        for i in range(lab.path_count):
            left, middle, right = lab.links[3 * i : 3 * i + 3]
            if route == "reverse":
                local, remote = (left, 0) if entry else (0, middle)
                text += f"reverse-path 1 inward {ep(local)} {ep(remote)}\n"
                continue
            if lab.protocol == "tcp":
                left = 0
            local, remote = (left, right) if entry else (right, left)
            if route == "via":
                remote = middle
                text += "via 1 test.key 250\n"
            text += f"path {i + 1} leg-{i} {ep(local)} {ep(remote)}\n"
        configs[role] = text
    return configs


def start(lab, configs):
    lab.exit = lab.child("exit", configs["exit"])
    lab.entry = lab.child("entry", configs["entry"])


class DevicePermits(Permits):
    def __init__(self, lab, configs):
        self.lab = lab
        self.signer = lab.root / "issuer.key"
        self.pub = self.command("signer", self.signer)
        self.file = lab.root / "test.permit"
        ids = set()
        for role, text in configs.items():
            path = lab.root / f"{role}.draft"
            path.write_text(f"protocol {lab.protocol}\n" + text)
            ids.add(self.command("device-id", path))
            configs[role] += f"permit {self.pub} {self.file.name}\n"
        check(len(ids) == 1, "device permit IDs differ")
        self.service = ids.pop()
        self.initial = self.sign(1, "1,2")
        self.file.write_text(self.initial)


def permit(binary):
    with network(binary, "tcp", 2) as (lab, target, stack):
        configs = endpoints(lab)
        grants = DevicePermits(lab, configs)
        start(lab, configs)
        nodes = (lab.entry, lab.exit)
        lab.wait_paths()
        active(lab)
        app = Application(stack, lab, target)
        for node in nodes:
            for path in (1, 2):
                check(node.traffic(path)["tx_flow_bytes"] > 0, "unused permitted path")

        grants.publish(grants.sign(2, "2"), "permit revision=2 mask=2")
        grants.publish(grants.initial, "reload-rejected stale permit revision")
        before = {node: node.traffic(1)["tx_bytes"] for node in nodes}
        second = {node: node.traffic(2)["tx_payload_bytes"] for node in nodes}
        app.transfer(b"only second path" * 128)
        for node in nodes:
            check(node.traffic(1)["tx_bytes"] == before[node], "used withdrawn path")
            check(
                node.traffic(2)["tx_payload_bytes"] > second[node],
                "remaining path did not take over",
            )
        grants.publish(grants.sign(3, "none"), "permit revision=3 mask=0")
        app.blocked()
        current = grants.sign(4, "1,2")
        grants.publish(current, "permit revision=4 mask=3")
        for node in nodes:
            for path in (1, 2):
                node.wait(f"path-up id={path} ", 2)
        generation = active(lab)
        restored = Application(stack, lab, target)

        # A valid, previously installed permit must not undo peer revocation.
        originals = {node: node.path.read_text() for node in nodes}
        for node, original in originals.items():
            pin = next(s for s in original.splitlines() if s.startswith("peer-key "))
            node.replace_config(original.replace(pin, "peer-key revoked"))
        grants.publish(current, "reload-rejected device peer revoked")
        for node in nodes:
            check(snapshot(node).state == "revoked", "permit restored a revoked pin")
        restored.blocked()
        for node in nodes:
            node.replace_config(originals[node])
        active(lab, [n + 1 for n in generation])
        restored.restored()


def change_pair(binary):
    """Each device pair keeps its own signed permit history at the same site."""
    with network(binary, "udp", 2) as (lab, target, stack):
        configs = endpoints(lab)
        grants = DevicePermits(lab, configs)
        busy_config = lab.root / "busy.conf"
        busy_config.write_text(
            "protocol udp\n" + configs["entry"].replace(ep(lab.app), ep(lab.origin))
        )
        startup = subprocess.run(
            [lab.binary, "run", busy_config],
            capture_output=True,
            timeout=4,
            check=False,
        )
        check(
            startup.returncode == 1 and b"cannot bind service" in startup.stderr,
            "busy port",
        )
        check(
            not list(lab.root.glob("busy.conf.permit-state*")),
            "failed startup saved permit",
        )
        start(lab, configs)
        active(lab)
        prior_id = grants.service
        latest = grants.sign(9, "1,2")
        grants.publish(latest, "permit revision=9 mask=3")
        old = lab.entry.path.read_text()
        pin = next(line for line in old.splitlines() if line.startswith("peer-key "))
        new = old.replace(pin, "peer-key " + device(lab, "other"))
        app = Application(stack, lab, target)
        lab.entry.replace_config(new, "reload-rejected permit for another service")
        app.transfer(b"wrong grant left the stream intact")
        grants.service = grants.command("device-id", lab.entry.path)
        check(grants.service != prior_id, "pair id did not change")
        first = grants.sign(1, "1,2")
        grants.file.write_text(first)
        # A failed service bind must not advance an uninstalled pair's
        # durable revision. The original application socket stays live.
        busy = new.replace(ep(lab.app), ep(lab.origin))
        lab.entry.replace_config(busy, "reload-rejected cannot bind service")
        app.transfer(b"no change after failed bind")
        pending = lab.root / f"entry.conf.permit-state.{grants.service}"
        check(not pending.exists(), "uninstalled grant advanced the revision")
        lab.entry.replace_config(new)
        app.blocked(lab.entry)
        lab.exit.stop()
        modified = configs["exit"].replace(
            "device-key exit.key", "device-key other.key"
        )
        lab.exit = lab.child("next-exit", modified)
        active(lab, (2, 1))
        app.restored(lab.entry)
        current = Application(stack, lab, target)
        for pair_id, statement in ((prior_id, latest), (grants.service, first)):
            saved = lab.root / f"entry.conf.permit-state.{pair_id}"
            check(saved.read_text() == statement, "pair revision not retained")
        grants.file.write_text(grants.initial)
        lab.entry.replace_config(old, "reload-rejected stale permit revision on disk")
        current.transfer(b"pair rollback refused")
        grants.file.write_text(latest)
        lab.entry.replace_config(old)
        current.blocked(lab.entry)
        lab.exit.stop()
        lab.exit = lab.child("original-exit", configs["exit"])
        active(lab, (3, 1))
        current.restored(lab.entry)

        # The exit stages the health-pool changes before accepting the new
        # device grant too. Reusing a name for another backend must fail.
        old_exit = lab.exit.path.read_text() + "udp-pool check.status primary\n"
        lab.exit.replace_config(old_exit)
        old_pin = next(
            line for line in old_exit.splitlines() if line.startswith("peer-key ")
        )
        candidate = old_exit.replace(old_pin, "peer-key " + device(lab, "fresh"))
        candidate = candidate.replace(ep(lab.origin), ep(lab.links[1]))
        draft = lab.root / "new-exit.draft"
        draft.write_text(candidate)
        grants.service = grants.command("device-id", draft)
        grants.file.write_text(grants.sign(1, "1,2"))
        lab.exit.replace_config(candidate, "reload-rejected use a new udp-pool name")
        state = lab.root / f"{lab.exit.path.name}.permit-state.{grants.service}"
        check(not state.exists(), "rejected backend advanced the revision")
        check(
            snapshot(lab.exit).state == "active",
            "rejected backend replaced the session",
        )


def stale(binary):
    """Old encrypted records arriving before a handshake cannot renew a TCP link."""
    with network(binary, "tcp", 1) as (lab, target, _):
        configs = endpoints(lab)
        lab.exit = lab.child("exit", configs["exit"])
        with socket.create_connection((LOCAL, lab.links[2]), timeout=2) as sock:
            start_time = time.monotonic()
            # Simulate a still-running peer's probes under a previous key.
            record = (94).to_bytes(2, "big") + bytes(94)
            while True:
                try:
                    sock.sendall(record)
                    if select.select([sock], [], [], 0.1)[0] and not sock.recv(4096):
                        break
                except (ConnectionResetError, BrokenPipeError):
                    break
                check(time.monotonic() - start_time < 6, "unpaired link never aged out")
            check(time.monotonic() - start_time >= 2, "no grace for an earlier probe")
        check(
            snapshot(lab.exit).generation == 0, "invalid records established a session"
        )
        lab.entry = lab.child("entry", configs["entry"])
        active(lab)
        with stream(lab, target) as transfer:
            transfer(b"ready for the real peer")


def accounted(node, path):
    row = node.traffic(path)
    total = sum(
        row[f"tx_{kind}_bytes"] for kind in ("handshake", "probe", "punch", "flow")
    )
    check(total == row["tx_bytes"], "missing or double-counted handshake traffic")
    return row


def paths(binary):
    for protocol, route in (("tcp", "reverse"), ("udp", "via")):
        with network(binary, protocol, 1) as (lab, target, _):
            left, middle, _ = lab.links
            if protocol == "tcp":
                # Only the exit can dial this relay. The entry must accept it.
                relay = lab.child(
                    "relay",
                    f"role relay\nlisten {ep(middle)}\nleft {ep(0)}\nright {ep(left)}",
                )
            else:
                relay = lab.child(
                    "registration",
                    f"role rendezvous\nlisten {ep(middle)}\nkey-file test.key\n"
                    "relay-paths 1\nrelay-limit 1000000",
                )
            start(lab, endpoints(lab, route))
            lab.wait_paths()
            active(lab)
            with stream(lab, target) as transfer:
                transfer(b"routed handshake")
                transfer(b"verified" * 128)
            sent = 0
            for node in (lab.entry, lab.exit):
                row = accounted(node, 1)
                check(
                    row["tx_handshake_bytes"] > 0 and row["rx_handshake_bytes"] > 0,
                    "missing routed handshake",
                )
                check(row["tx_payload_bytes"] > 0, "missing routed application data")
                check(bool(row["tx_punch_bytes"]) == (route == "via"), "registration")
                sent += row["tx_handshake_bytes"]
            relay.stop()
            summary = relay.stats()
            if route == "via":
                check(summary["registrations"] >= 2, "both endpoints must register")
                check(summary["relayed"] > 0, "missing wrapped datagrams")
            check(
                summary["relay_bytes" if route == "via" else "bytes"] >= sent,
                "handshake bypassed relay",
            )


def budget(binary):
    with network(binary, "udp", 2) as (lab, target, stack):

        def quota(action, *args):
            text = subprocess.check_output(
                [lab.binary, "quota", action, lab.root / "cap", *args], text=True
            )
            return dict(item.split("=", 1) for item in text.split()[1:])

        quota("create", "1B", "--direction", "tx", "--day", "0")
        configs = endpoints(lab)
        configs["entry"] += "limit 1 1\nquota 2 cap\n"
        start(lab, configs)
        entry = lab.entry
        entry.wait("budget-exhausted id=1 tx_bytes=0 limit=1")
        entry.wait("quota-paused id=2")
        check(accounted(entry, 1)["exhausted"] == 1, "missed path limit")
        check(accounted(entry, 2)["quota_blocked"] == 1, "missed persistent quota")
        for path in (1, 2):
            check(accounted(entry, path)["tx_bytes"] == 0, "over-budget handshake")
        check(quota("show")["used"] == "0", "charged a rejected handshake")
        check(snapshot(lab.exit).generation == 0, "unfunded session became active")

        quota("update", "--limit", "16KiB")
        entry.wait("quota-restored id=2")
        for node in (entry, lab.exit):
            node.wait("path-up id=2 ")
        active(lab)
        client = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
        client.settimeout(4)
        client.connect((LOCAL, lab.app))
        udp_roundtrip(client, target, b"after top-up")
        row = accounted(entry, 2)
        check(row["tx_handshake_bytes"] > 0, "no authorized handshake on path 2")
        check(not row["tx_punch_bytes"], "charged a direct handshake as registration")

        # Exhaust the topped-up meter with real datagrams. Once paused, the
        # persisted counter and all wire bytes must agree exactly.
        payload = b"charge" * 160
        for _ in range(40):
            client.send(payload)
        entry.wait("quota-paused id=2", 2)
        paused = accounted(entry, 2)
        meter = quota("show")
        check(
            meter["blocked"] == "1"
            and 0 < int(meter["used"]) == paused["tx_bytes"] <= 16384,
            "handshake or payload bypassed the persistent quota",
        )
        while select.select([target], [], [], 0.1)[0]:
            check(target.recv(2048) == payload, "unexpected metered payload")
        client.send(b"cannot fall back to path 1")
        expect_quiet(target)
        check(accounted(entry, 1)["tx_bytes"] == 0, "path limit bypassed by fallback")
        check(
            accounted(entry, 2)["tx_bytes"] == paused["tx_bytes"], "sent while paused"
        )
        # The other path cannot carry a pause notice. Wait until the exit
        # has detected failure, then confirm both directions independently.
        lab.exit.wait("path-down id=2")
        quota("update", "--limit", "64KiB")
        entry.wait("quota-restored id=2", 2)
        for node in (entry, lab.exit):
            node.wait("path-up id=2 ", 2)
        udp_roundtrip(client, target, b"restored again")
        check(int(quota("show")["used"]) > int(meter["used"]), "top-up reset usage")


if __name__ == "__main__":
    {
        "permit": permit,
        "change_pair": change_pair,
        "stale": stale,
        "paths": paths,
        "budget": budget,
    }[sys.argv[2]](sys.argv[1])
