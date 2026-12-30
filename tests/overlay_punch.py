"""IP overlays on loopback UDP registration, simulated NAT and a bounded relay."""

import contextlib
import shutil
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

from integration import LOCAL, Child, check, ports
from overlay_tools import active, bundle, path_snapshot, replace, setting
from punch import NatPair

from overlay import deliver, packet, quiet, start


def paths(node):
    rows = path_snapshot(node)
    check(set(rows) == {1, 2}, "missing per-path metrics")
    return rows


def traffic(nodes, path, metric="tx_bytes"):
    return [int(paths(n)[path][metric]) for n in nodes.values()]


def exchange(fds):
    deliver(fds, "a", "b", 1500)
    deliver(fds, "b", "a", 1500, True)
    quiet(fds)


def blocked(fds):
    fds["a"].send(packet("a", "b"))
    fds["b"].send(packet("b", "a", v6=True))
    quiet(fds, 0.65)


def quota(binary, action, file, *args):
    subprocess.run(
        [binary, "quota", action, file, *args], stdout=subprocess.DEVNULL, check=True
    )


def setup(stack, binary, root):
    nat = NatPair(stack)
    port, a, b, c, d = ports(socket.SOCK_DGRAM, 5)
    private = [(LOCAL, a), (LOCAL, b)]
    key = root.parent / "registry.key"
    subprocess.run([binary, "keygen", key], check=True)
    registry = Child(
        binary,
        root.parent,
        "registry",
        f"""role rendezvous
protocol udp
listen {LOCAL}:{port}
key-file registry.key
relay-paths 2
relay-limit 8000000
""",
    )
    stack.callback(registry.stop)
    registry.wait("ready")
    nat.start(stack, (LOCAL, port), private)
    configs = {}
    for i, (name, peer) in enumerate(("ab", "ba")):
        directory = root / name
        shutil.copy(key, directory / key.name)
        path = directory / f"{peer}.conf"
        base = "\n".join(
            line
            for line in path.read_text().splitlines()
            if not line.startswith("path ")
        )
        config = f"""{base}
path 1 direct {LOCAL}:{private[i][1]} {LOCAL}:{nat.front[i].getsockname()[1]}
punch 1 registry.key {LOCAL}/32 300
path 2 backup {LOCAL}:{(c, d)[i]} {LOCAL}:{port}
via 2 registry.key 300
standby 2
cost 1 5
weight 1 3
capacity 1 50000
limit 1 8000000
"""
        if name == "a":
            quota(binary, "create", directory / "direct.quota", "1MB", "--day", "0")
            config += "quota 1 direct.quota\n"
        replace(path, config)
        subprocess.run([binary, "check", directory], check=True)
        configs[name] = (path, config)
    return nat, configs


def reload_both(nodes, configs, change):
    for name, (path, config) in configs.items():
        replace(path, change(config))
        nodes[name].reload()


def failover(binary):
    with bundle(binary, dual_path=True) as root, contextlib.ExitStack() as stack:
        nat, configs = setup(stack, binary, root)
        nat.disabled.set()
        nodes, fds = start(stack, binary, root, "ab")
        active(nodes, 2)
        exchange(fds)
        for node in nodes.values():
            node.wait("punch-peer id=1")
            rows = paths(node)
            direct, via = rows[1], rows[2]
            check(
                direct["kind"] == "punch"
                and direct["transport"] == "udp"
                and direct["cost"] == "5"
                and direct["weight"] == "3"
                and direct["capacity_kbps"] == "50000"
                and int(direct["tx_punch_bytes"]) > 0,
                "wrong direct path metadata",
            )
            check(
                via["kind"] == "via"
                and via["standby"] == "1"
                and int(via["tx_handshake_bytes"]) > 0
                and int(via["tx_payload_bytes"]) >= 1500,
                "no TLS session and payload on fallback",
            )
        check(nat.dropped > 0, "did not attempt direct registration")
        nat.disabled.clear()
        active(nodes, 3)
        standby = traffic(nodes, 2, "tx_payload_bytes")
        exchange(fds)
        check(all(nat.direct), "no direct traffic after recovery")
        check(standby == traffic(nodes, 2, "tx_payload_bytes"), "standby carried data")
        check(all(traffic(nodes, 1, "tx_payload_bytes")), "missing direct payload")

        nat.disabled.set()
        active(nodes, 2)
        exchange(fds)
        check(
            all(x > y for x, y in zip(traffic(nodes, 2, "tx_payload_bytes"), standby)),
            "the relay did not take over",
        )
        for node in nodes.values():
            node.wait("device-session generation=2", timeout=12)
        nat.rebind.set()
        nodes["b"].wait("punch-peer id=1", 2)
        nat.disabled.clear()
        active(nodes, 3)
        exchange(fds)

        # A failed attempt to change the registration scope preserves the old tunnel.
        path, config = configs["a"]
        replace(path, config.replace(f"{LOCAL}/32", "127.0.0.0/8"))
        nodes["a"].reload("reload-rejected")
        replace(path, config)
        exchange(fds)

        meter = root / "a" / "direct.quota"
        quota(binary, "update", meter, "--used", "1MB")
        active(nodes, 2)
        check(paths(nodes["a"])[1]["paused"] == "1", "quota did not pause path")
        exchange(fds)
        quota(binary, "update", meter, "--used", "0")
        active(nodes, 3)
        exchange(fds)

        reload_both(nodes, configs, lambda s: setting(s, "ip-policy", "best 2"))
        active(nodes, 2)
        direct_bytes = traffic(nodes, 1)
        exchange(fds)
        reload_both(nodes, configs, lambda s: setting(s, "peer-key", "revoked"))
        for node in nodes.values():
            stats, peers = node.snapshot()
            check(stats["online"] == 0, "revoked peer still online")
            check(next(iter(peers.values()))["enabled"] == "0", "paths still enabled")
        relay_bytes = traffic(nodes, 2)
        blocked(fds)
        check(traffic(nodes, 1) == direct_bytes, "registration on a disabled path")
        check(traffic(nodes, 2) == relay_bytes, "traffic after device revocation")
        reload_both(nodes, configs, lambda s: s)
        active(nodes, 3)
        quiet(fds)
        exchange(fds)


def refusals(binary):
    with bundle(binary, dual_path=True) as root, contextlib.ExitStack() as stack:
        nat, configs = setup(stack, binary, root)
        path, config = configs["a"]
        signer = subprocess.check_output(
            [binary, "signer", root.parent / "issuer.key"], text=True
        ).strip()
        replace(path, config + f"permit {signer} network.permit\n")
        invalid_grant = subprocess.run(
            [binary, "check", path.parent], capture_output=True, check=False
        )
        check(
            invalid_grant.returncode == 1
            and b"fixed path permit" in invalid_grant.stderr,
            "dynamic registration accepted a fixed-address permit",
        )
        for invalid in (
            config.replace("transport udp", "transport tcp").replace(
                "path-mtu 576\n", ""
            ),
            config.replace(f"{LOCAL}/32", "::1/128"),
            config + "via 1 registry.key 300\n",
            config.replace("registry.key", "missing.key"),
        ):
            replace(path, invalid)
            result = subprocess.run(
                [binary, "check", path.parent], capture_output=True, check=False
            )
            check(result.returncode == 1, "invalid registration accepted")
        for path, config in configs.values():
            replace(path, setting(config, "peer-key", "revoked"))
        nodes, fds = start(stack, binary, root, "ab")
        blocked(fds)
        check(not nat.control, "revoked peer attempted discovery")
        for node in nodes.values():
            for row in paths(node).values():
                check(row["tx_bytes"] == "0", "revoked startup sent traffic")

    with bundle(binary, dual_path=True) as root, contextlib.ExitStack() as stack:
        nat, configs = setup(stack, binary, root)
        # The direct candidate is outside the allowed range. The relay has
        # the wrong registration key. Neither may carry the device handshake.
        for path, config in configs.values():
            subprocess.run([binary, "keygen", path.parent / "other.key"], check=True)
            replace(
                path,
                config.replace(f"{LOCAL}/32", "192.0.2.0/24").replace(
                    "via 2 registry.key", "via 2 other.key"
                ),
            )
        nodes, fds = start(stack, binary, root, "ab")
        blocked(fds)
        check(nat.control and not any(nat.direct), "scope guard did not reject peer")
        for node in nodes.values():
            for row in paths(node).values():
                check(int(row["tx_punch_bytes"]) > 0, "registration never attempted")
                check(row["tx_handshake_bytes"] == "0", "unauthorized handshake")
                check(row["live"] == "0", "unauthorized path active")


def zero_permit(binary, transport):
    # Fixed paths allow signed grants. With every path withdrawn, even the
    # local TLS retry timer must stay dormant until a valid grant arrives.
    with (
        bundle(binary, dual_path=True, transport=transport) as root,
        contextlib.ExitStack() as stack,
    ):

        def run(*args):
            return subprocess.check_output(
                [binary, *args], text=True, timeout=5
            ).strip()

        key = root.parent / "issuer.key"
        signer = run("signer", key)
        pair = run("device-id", root / "a" / "b.conf")

        def publish(revision, allowed):
            grant = run(
                "grant", key, pair, str(revision), str(int(time.time()) + 120), allowed
            )
            for name in "ab":
                replace(root / name / "network.permit", grant + "\n")

        publish(1, "none")
        for name, peer in ("ab", "ba"):
            path = root / name / f"{peer}.conf"
            replace(path, path.read_text() + f"permit {signer} network.permit\n")
        nodes, fds = start(stack, binary, root, "ab")
        blocked(fds)
        for node in nodes.values():
            _, peers = node.snapshot()
            peer = next(iter(peers.values()))
            check(peer["handshake_retries"] == "0", "TLS ran without a grant")
            for row in paths(node).values():
                check(
                    row["kind"] == "direct" and row["transport"] == transport,
                    "wrong transport",
                )
                check(
                    row["enabled"] == row["tx_bytes"] == "0",
                    "ungranted path transmitted",
                )
        publish(2, "1")
        for node in nodes.values():
            node.request(signal.SIGHUP, "status=applied")
        active(nodes)
        quiet(fds)
        exchange(fds)


if __name__ == "__main__":
    binary = Path(sys.argv[1]).resolve()
    failover(binary)
    refusals(binary)
    for protocol in ("udp", "tcp"):
        zero_permit(binary, protocol)
