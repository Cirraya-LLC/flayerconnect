"""Real UDP hole punching between two isolated Linux masquerade gateways.

    TUN a -- NAT a -- rendezvous + router -- NAT b -- TUN b

Only the two original, port-preserving WAN tuples may cross the middle router.
Registration and standby traffic terminate on that router. No namespace has a
default route or a link to the host. Closing the processes and namespace file
descriptors releases the interfaces, sysctls, conntrack state and nft rules.
"""

import errno
import os
import shutil
import subprocess
import sys
import time
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path

from integration import check, paced_wait
from ip_events import ip
from ip_network import enter, new_network
from overlay_linux import clean, open_ports, traffic, unreachable
from overlay_relays import generate, install, launch
from overlay_tools import Node, active, bundle, path_snapshot

SERVER = "203.0.113.10"
REGISTER = f"{SERVER}:25000"


@dataclass(frozen=True)
class Site:
    name: str
    host: str
    gateway: str
    wan: str
    router: str
    base: int
    slot: int

    def bind(self, peer):
        return self.base + peer.slot - 1


A = Site("a", "10.81.0.2", "10.81.0.1", "192.0.2.1", "192.0.2.2", 21000, 1)
B = Site("b", "10.82.0.2", "10.82.0.1", "198.51.100.1", "198.51.100.2", 22000, 2)
PAIRS = ((A, B), (B, A))


def setup_command(*args, rules=None):
    """Distinguish missing kernel features from mistakes in our topology."""
    result = subprocess.run(
        args,
        env={**os.environ, "LC_ALL": "C"},
        capture_output=True,
        input=rules,
        text=True,
        timeout=10,
        check=False,
    )
    if result.returncode:
        missing = (
            "Operation not permitted",
            "Permission denied",
            "Operation not supported",
            "Protocol not supported",
            "Unknown device type",
            "Could not process rule: No such file or directory",
        )
        if any(reason in result.stderr for reason in missing):
            print(f"isolated namespace lacks {args[0]} support or permission")
            sys.exit(77)
        raise RuntimeError(f"{args[0]} setup failed: {result.stderr}")


def link(left, name, local, right, other, remote):
    enter(left)
    setup_command("ip", "link", "add", name, "type", "veth", "peer", "name", other)
    ip("link", "set", other, "netns", f"/proc/{os.getpid()}/fd/{right}")
    for ns, device, addr in ((left, name, local), (right, other, remote)):
        enter(ns)
        ip("addr", "add", f"{addr}/30", "dev", device)
        ip("link", "set", device, "up")


def enable_forwarding(namespace):
    enter(namespace)
    try:
        Path("/proc/sys/net/ipv4/ip_forward").write_text("1\n")
    except OSError as exc:
        if exc.errno not in (errno.EACCES, errno.EPERM, errno.EROFS):
            raise
        print("cannot enable IPv4 forwarding in the isolated namespace")
        sys.exit(77)


def masquerade(gateway, site):
    enter(gateway)
    # A probe can arrive before this side sends its first one. Drop unmatched
    # inbound packets before INPUT confirms a competing conntrack tuple.
    setup_command(
        "nft",
        "-f",
        "-",
        rules=f"""
table ip flayer_nat {{
    chain post {{
        type nat hook postrouting priority srcnat; policy accept;
        oifname "wan" ip saddr {site.host} ip protocol udp masquerade
    }}
    chain input {{
        type filter hook input priority filter; policy accept;
        iifname "wan" ip protocol udp drop
    }}
    chain forward {{
        type filter hook forward priority filter; policy drop;
        iifname "lan" oifname "wan" ip protocol udp accept
        iifname "wan" oifname "lan" ct state established,related accept
    }}
}}
""",
    )


def direct(router, enabled):
    enter(router)
    rules = ["flush chain ip flayer_lab transit"]
    if enabled:
        for src, dst in PAIRS:
            rules.append(
                "add rule ip flayer_lab transit "
                f'iifname "leg_{src.name}" oifname "leg_{dst.name}" '
                f"ip saddr {src.wan} ip daddr {dst.wan} "
                f"udp sport {src.bind(dst)} udp dport {dst.bind(src)} accept"
            )
    # One atomic update. Both UDP registration paths remain reachable.
    subprocess.run(
        ["nft", "-f", "-"],
        input="\n".join(rules) + "\n",
        text=True,
        timeout=10,
        check=True,
    )


def topology(stack):
    router = new_network(stack)
    enable_forwarding(router)
    ip("addr", "add", f"{SERVER}/32", "dev", "lo")
    setup_command(
        "nft",
        "-f",
        "-",
        rules="""table ip flayer_lab {
            chain transit { type filter hook forward priority filter; policy drop; }
        }
""",
    )
    hosts = {}
    for site, peer in PAIRS:
        host = hosts[site.name] = new_network(stack)
        gateway = new_network(stack)
        enable_forwarding(gateway)
        link(gateway, "lan", site.gateway, host, "eth0", site.host)
        link(gateway, "wan", site.wan, router, f"leg_{site.name}", site.router)
        for dest in (peer.wan, SERVER):
            enter(host)
            ip("route", "add", dest + "/32", "via", site.gateway, "dev", "eth0")
            enter(gateway)
            ip("route", "add", dest + "/32", "via", site.router, "dev", "wan")
        enter(host)
        unreachable(peer.host)
        masquerade(gateway, site)
    direct(router, True)
    return router, hosts


def provision(binary, root):
    plan = (
        f"transport udp\npair a {A.host}:{A.bind(B)} b {B.host}:{B.bind(A)}\n"
        f"path 1\nrendezvous {REGISTER}\nfallback 2 16777216\n"
        f"scope a {B.wan}/32\nscope b {A.wan}/32\n"
    )
    output = generate(binary, root.parent, plan, "nat")
    install(binary, root, output)
    return output / "server" / "register.conf"


def counters(nodes):
    result = {}
    for name, node in nodes.items():
        rows = path_snapshot(node)
        check(
            set(rows) == {1, 2}
            and rows[1]["kind"] == "punch"
            and rows[2]["kind"] == "via"
            and rows[2]["standby"] == "1",
            "wrong UDP path roles",
        )
        for path, fields in rows.items():
            check(int(fields["rx_punch_bytes"]) > 0, "missing registration replies")
            result[name, path] = fields
    return result


def settled(nodes, expected):
    # Both peers must receive fresh frames after the requested state first
    # appears. Registration replies alone do not prove the data path works.
    def received(fields):
        return int(fields["rx_bytes"]) - int(fields["rx_punch_bytes"])

    first = counters(nodes)
    wanted = {key for key in first if expected == 1 or key[1] == 2}
    deadline = time.monotonic() + 6
    while True:
        now = counters(nodes)
        live = {key for key, row in now.items() if row["live"] == "1"}
        if live == wanted and all(received(now[k]) > received(first[k]) for k in live):
            return now
        check(time.monotonic() < deadline, f"no fresh traffic on {wanted}, live {live}")
        paced_wait(0.025)


def exercise(binary, root, router, hosts):
    enter(router)
    config = provision(binary, root)
    with ExitStack() as live:
        launch(live, binary, config)
        nodes = {}
        for name, namespace in hosts.items():
            enter(namespace)
            nodes[name] = live.enter_context(Node(binary, root / name, tun_fd=None))
        for node in nodes.values():
            node.wait("ready")
        active(nodes, 3, timeout=15)
        # Reuse every real IPv4/IPv6 TCP stream and UDP socket across both changes.
        pairs = open_ports(live, hosts)
        for stage, expected in enumerate((1, 2, 1), 1):
            if stage > 1:
                direct(router, expected == 1)
                active(nodes, 3 if expected == 1 else 2, timeout=15)
            before = settled(nodes, expected)
            traffic(pairs, stage)
            after = counters(nodes)
            used = {
                key
                for key in before
                if int(after[key]["tx_payload_bytes"])
                > int(before[key]["tx_payload_bytes"])
            }
            check(used == {("a", expected), ("b", expected)}, f"stage {stage}: {used}")
    for namespace in hosts.values():
        enter(namespace)
        clean()


def run(binary):
    if (
        sys.platform != "linux"
        or os.geteuid() != 0
        or not hasattr(os, "setns")
        or not Path("/dev/net/tun").is_char_device()
        or not shutil.which("ip")
        or not shutil.which("nft")
    ):
        print("need Linux, root, Python setns, /dev/net/tun, ip and nft")
        sys.exit(77)
    links = []
    for site, _ in PAIRS:
        links.append(f"node {site.name} {site.host}:{site.base} {site.slot}")
        links.append(f"link {site.name} 2 {site.host}:{site.base + 2000}")
    with ExitStack() as namespaces:
        router, hosts = topology(namespaces)
        with bundle(binary, transport="udp", links=links) as root:
            exercise(binary, root, router, hosts)


if __name__ == "__main__":
    try:
        run(Path(sys.argv[1]).resolve(strict=True))
    except SystemExit as exc:
        if exc.code == 77 and any(
            os.getenv(flag) == "1"
            for flag in ("FLAYER_TEST_REQUIRE_TUN", "FLAYER_TEST_REQUIRE_VETH")
        ):
            raise RuntimeError("required isolated Linux NAT lab unavailable") from exc
        raise
    print("overlay Linux double NAT: direct, standby relay and direct recovery passed")
