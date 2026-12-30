"""Subnet and exit authorization over real tunnels without system route changes."""

import contextlib
import json
import os
import subprocess
import sys
from pathlib import Path

from integration import check
from overlay_tools import path_snapshot

from overlay import active, bundle, deliver, packet, quiet, replace, start

BINARY = Path(sys.argv[1]).resolve()
LOCAL_PLAN = "network.local.conf"


def run(*args, ok=True):
    result = subprocess.run(
        [BINARY, *args], capture_output=True, text=True, timeout=5, check=False
    )
    check(
        result.returncode == 0 if ok else result.returncode > 0,
        f"{args[0]} returned {result.returncode}: {result.stderr}",
    )
    return result.stdout


def configure(root, name, text):
    replace(root / name / LOCAL_PLAN, text)


def invalid_inputs():
    with bundle(BINARY, "abc") as root:
        node = root / "a"
        path = node / LOCAL_PLAN
        bad = (
            "route a 10.1.0.0/16",
            "export missing 10.1.0.0/16",
            "route b 192.168.1.23",
            "route b 10.1.0.2/24",
            "route b 10.0.0.0/7",
            "route b 0.0.0.0/0",
            "export b ::/0",
            "route b 100.80.0.2/32",
            "export b fd42:1234::3/128",
            "route b 10.0.0.0/24\nroute c 10.0.0.0/25",
            "route b 10.0.0.0/24\nexport c 10.0.0.0/25",
            "export b fc00::/7\nexport b fd99::/32",
            "route b fe80::/64",
            "route b 2001:db8::/64",
            "route b 127.0.0.0/8",
            "route b 224.0.0.0/8",
            "exit b any",
            "exit b ipv4\nexit c both",
            "exit b ipv6\nserve-exit c both",
            "external-routes extra",
            "external-routes\nexternal-routes",
            "idle-probe-ms 74",
            "idle-probe-ms 60001",
            "idle-probe-ms 1000\nidle-probe-ms 2000",
            "idle-probe-ms 500 extra",
            "weight b 0 5",
            "cost c 1 1000001",
            "capacity b 2 4096",
            "weight b 1 1\nweight b 1 2",
            "quota b all ../file",
            "quota c 1 no-file",
            "relay b 1 100.80.0.3:2000",
            "relay b 1 10.23.0.1:2000\nroute c 10.23.0.0/24",
            "relay b 1 127.0.0.1:0",
            "relay c 1 127.0.0.1:5000 extra",
            "via b 1 127.0.0.1:2000 ../key",
            "cost b 1 25\0",
            "#" * 4097,
            "#\n" * 131073,
        )
        for line in bad:
            replace(path, line)
            run("check", node, ok=False)
        ranges = "".join(f"route b 10.2.0.{i}/32\n" for i in range(128))
        replace(path, ranges)
        run("check", node)
        replace(path, ranges + "route b 10.2.0.128/32\n")
        run("check", node, ok=False)
        replace(path, "# private node settings\n")
        path.chmod(0o644)
        run("check", node, ok=False)
        path.chmod(0o600)
        other = node / "other"
        os.link(path, other)
        run("check", node, ok=False)
        path.unlink()
        path.symlink_to(other)
        run("check", node, ok=False)
    with bundle(BINARY, v6=False) as root:
        for line in ("exit b both", "export b fd12::/64"):
            configure(root, "a", line)
            run("check", root / "a", ok=False)


def link_policy(binary):
    """Exercise the local plan end to end without editing generated peer files."""
    with bundle(binary, dual_path=True) as root, contextlib.ExitStack() as stack:
        meter = root / "a" / "main.quota"
        run("quota", "create", meter, "1MB", "--day", "0")
        configure(
            root,
            "a",
            """cost b 1 7
weight b 1 3
capacity b 1 8000
limit b 1 5000000
quota b 1 main.quota
domain b 1 wired
standby b 2
""",
        )
        configure(root, "b", "standby a 2\n")
        nodes, fds = start(stack, binary, root, "ab")
        active(nodes, 3)

        def verify(selected):
            before = path_snapshot(nodes["a"])
            check(
                before[1]["cost"] == "7"
                and before[1]["weight"] == "3"
                and before[1]["capacity_kbps"] == "8000"
                and before[2]["standby"] == "1",
                "local path settings not applied",
            )
            check(int(before[1]["paused"]) == int(selected == 2), "wrong quota state")
            deliver(fds, "a", "b", 1500, v6=True)
            deliver(fds, "b", "a", 1500)
            quiet(fds)
            after = path_snapshot(nodes["a"])
            used = {
                i
                for i, row in after.items()
                if int(row["tx_payload_bytes"]) > int(before[i]["tx_payload_bytes"])
            }
            check(used == {selected}, f"expected path {selected}, got {used}")

        verify(1)
        run("quota", "update", meter, "--used", "1MB")
        active(nodes, 2)
        verify(2)
        run("quota", "update", meter, "--used", "0")
        active(nodes, 3)
        verify(1)


def routing(binary, transport):
    with (
        bundle(binary, "abc", transport=transport) as root,
        contextlib.ExitStack() as stack,
    ):
        # C asks for B's resources but B only trusts A. This has to be
        # rejected on ingress even if C supplies a correct source address.
        client = """route b 10.2.0.0/24
route b fd02:8000::/49
route b 192.168.9.2/31
route b 100.100.20.6/32
route b fd03::7/128
exit b both
external-routes
"""
        site = "export b 10.1.0.0/24\nexport b fd01::/64\n"
        gateway = client.replace("route b ", "export a ").replace(
            "exit b ", "serve-exit a "
        )
        gateway += "route a 10.1.0.0/24\nroute a fd01::/64\n"
        configure(root, "a", client + site)
        configure(root, "b", gateway)
        configure(root, "c", client + site)
        node = root / "a"
        show = json.loads(run("network", "show", node, "--json"))
        check(show["external_routes"] and not show["dns_zone"], "local options")
        check(len(show["routes"]) == 9, "both families and directions")
        check(all(row["effective"] for row in show["routes"]), "offline route")
        check("127.0.0." not in str(show), "exposed underlay")
        for target in ("10.2.0.12", "fd02:8000::1", "192.0.2.1", "2001:db8::1"):
            check(
                "peer=b " in run("network", "route", node, target), "gateway selection"
            )
        for target in ("10.2.0.0", "10.2.0.255", "10.1.0.1", "fd03::6", "fe80::1"):
            run("network", "route", node, target, ok=False)

        nodes, fds = start(stack, binary, root, "abc")
        active(nodes)

        def exchange(src, dst):
            v6 = ":" in dst
            for left, right, a, b in (("a", "b", src, dst), ("b", "a", dst, src)):
                raw = packet(a, b, size=1300, v6=v6)
                fds[left].send(raw)
                check(fds[right].recv(1501) == raw, "gateway packet mismatch")

        for dst in (
            "10.2.0.1",
            "10.2.0.254",
            "192.168.9.2",
            "192.168.9.3",
            "100.100.20.6",
            "fd02:8000::a",
            "fd02:8000:0:7fff::1",
            "fd03::7",
            "192.0.2.1",
            "2001:db8::1",
        ):
            exchange("a", dst)
        exchange("10.1.0.1", "10.2.0.19")
        exchange("fd01::1", "fd02:8000::17")

        for v6, lan, public in (
            (False, "10.2.0.9", "192.0.2.2"),
            (True, "fd02:8000::1", "2001:db8::2"),
        ):
            for target in (lan, public):
                fds["c"].send(packet("c", target, v6=v6))
                fds["a"].send(packet("c", target, v6=v6))
            # An exit is limited to the virtual host, not the whole LAN.
            fds["a"].send(packet("fd01::5" if v6 else "10.1.0.5", public, v6=v6))
            fds["a"].send(packet("fd01::5" if v6 else "10.1.0.5", "c", v6=v6))
        for target in (
            "0.0.0.0",
            "169.254.1.1",
            "127.0.0.1",
            "255.255.255.255",
            "224.1.2.3",
            "10.2.0.0",
            "10.2.0.255",
            "10.3.0.1",
            "100.90.0.1",
            "::1",
            "::",
            "ff02::1",
            "fd02:8000:0:8000::1",
            "fc00::1",
            "fe80::1",
            "::ffff:192.0.2.1",
        ):
            fds["a"].send(packet("a", target, v6=":" in target))
        quiet(fds, 0.35)
        check(nodes["b"].snapshot()[0]["invalid_ip"] == 4, "untrusted client")
        check(nodes["c"].snapshot()[0]["tx_packets"] == 4, "client did not reach peer")
        deliver(fds, "a", "c")
        deliver(fds, "c", "b", v6=True)
        configure(root, "a", client)
        nodes["a"].reload("reload-rejected")
        exchange("10.1.0.1", "10.2.0.19")
        quiet(fds)


if __name__ == "__main__":
    invalid_inputs()
    link_policy(BINARY)
    for kind in ("tcp", "udp"):
        routing(BINARY, kind)
    print("IPv4/IPv6 overlay route selection and gateway authorization passed")
