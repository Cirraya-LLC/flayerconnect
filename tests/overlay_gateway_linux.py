"""Real TUN, LAN routing and exit selection inside disposable Linux namespaces."""

import os
import select
import socket
import sys
import time
from contextlib import ExitStack, contextmanager
from ipaddress import ip_network
from pathlib import Path

from control_helpers import control
from gateway_linux_lab import (
    FAMILIES,
    SITES,
    UNDERLAY,
    V4,
    Datagram,
    Lab,
    Stream,
    expect_device,
)
from integration import check, read_exact
from ip_events import ip
from ip_network import enter
from overlay_linux import LINKS, denied_run, query
from overlay_tools import Node, active, bundle, replace


def configure(root):
    """Both sites share their LAN. Only a opts into using b as its exit."""
    for site, other in SITES:
        settings = []
        for family in FAMILIES:
            settings.extend(
                (
                    f"route {other} {family.lans[other]}",
                    f"export {other} {family.lans[site]}",
                )
            )
        settings.append("exit b both" if site == "a" else "serve-exit a both")
        replace(root / site / "network.local.conf", "\n".join(settings) + "\n")


@contextmanager
def running(lab, binary, root, *, live=1):
    with ExitStack() as stack:
        nodes = {}
        for site, namespace in lab.routers.items():
            enter(namespace)
            node = stack.enter_context(Node(binary, root / site, tun_fd=None))
            node.wait("ready")
            nodes[site] = node
        active(nodes, live)
        yield stack, nodes
    lab.clean()


@contextmanager
def administrator_rule(family, *selector, table="41100"):
    rule = ("pref", "1200", *selector, "lookup", table)
    ip(family.flag, "rule", "add", *rule)
    try:
        before = query(family.flag, "rule", "show")
        yield before
        check(
            query(family.flag, "rule", "show") == before, "administrator rule changed"
        )
    finally:
        ip(family.flag, "rule", "del", *rule)


def conflicts(lab, binary, directory):
    enter(lab.routers["a"])
    for family in FAMILIES:
        # Exclusivity must include different metrics. In the IPv6 conflict
        # case the first family may already be installed when startup fails.
        dst = family.lans["b"]
        route = (dst, "dev", "lo", "metric", "123")
        ip(family.flag, "route", "add", *route)
        before = query(family.flag, "route", "show", dst)
        denied_run(binary, directory, "TUN subnet route conflicts")
        check(
            before and query(family.flag, "route", "show", dst) == before,
            "competing LAN route changed",
        )
        ip(family.flag, "route", "del", *route)

        source = family.virtual("a")
        prefix = ip_network(f"{source}/{64 if family.v6 else 24}", strict=False)
        failure = "TUN exit policy conflicts with rule priority 1200"
        for selector in (source, str(prefix)):
            with administrator_rule(family, "from", selector):
                denied_run(binary, directory, failure)
        # A catch-all lookup before the exit would also route a bound
        # application's packets over the ordinary LAN.
        with administrator_rule(family, table="main"):
            denied_run(binary, directory, failure)

        # An unrelated source can keep using main at that same priority.
        other = family.gateway("a")
        with (
            administrator_rule(family, "from", other, table="main") as before,
            Node(binary, directory, tun_fd=None) as node,
        ):
            node.wait("ready")
            current = query(family.flag, "rule", "show")
            check(
                all(r in current for r in before), "unrelated rule removed at startup"
            )
            expect_device(family, family.public, "lan", source=other)
            expect_device(family, family.public, "flayer0", source=source)
    lab.clean()


def crash(lab, binary, directory):
    # A SIGKILL can leave an empty source rule. The next start must reclaim
    # only its own orphan, then remove it at ordinary shutdown.
    enter(lab.routers["a"])
    node = Node(binary, directory, tun_fd=None)
    try:
        node.wait("ready")
        for family in FAMILIES:
            expect_device(family, family.public, "flayer0", source=family.virtual("a"))
        original = lab.original_rules["a", V4.flag]
        (extra,) = [r for r in query(V4.flag, "rule", "show") if r not in original]
        table = str(extra["table"])
    finally:
        node.stop(crash=True)
    lab.clean(crashed=True)

    # Someone else may have put a route in that table during downtime.
    # Preserve their route and the rule until the table is empty again.
    enter(lab.routers["a"])
    route = ("table", table, "default", "dev", "lo", "metric", "123")
    ip(V4.flag, "route", "add", *route)
    before = query(V4.flag, "route", "show", "table", table)
    rules = query(V4.flag, "rule", "show")
    denied_run(binary, directory, "TUN exit policy conflicts")
    check(
        before and query(V4.flag, "route", "show", "table", table) == before,
        "occupied exit table changed",
    )
    check(query(V4.flag, "rule", "show") == rules, "occupied exit rule changed")
    ip(V4.flag, "route", "del", *route)


def wait_for_retransmission(pending):
    # The third byte of Linux TCP_INFO is tcpi_retransmits, the number of
    # active RTO retries. Observe a retry on both connections before restart.
    def retries(stream):
        return stream.client.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 3)[2]

    for stream, payload in pending:
        check(not retries(stream), "unexpected TCP timeout before gateway loss")
        stream.client.sendall(payload)
    receivers = [stream.channel for stream, _ in pending]
    deadline = time.monotonic() + 5
    while not all(retries(stream) for stream, _ in pending):
        check(time.monotonic() < deadline, "no TCP retransmission during gateway loss")
        check(
            not select.select(receivers, [], [], 0.05)[0], "TCP delivered during outage"
        )


def restart_gateway(lab, binary, root):
    # Only the receiving gateway dies. Both endpoint kernels, applications
    # and the sending gateway stay up. No application reconnect or re-send.
    with ExitStack() as stack:
        enter(lab.routers["b"])
        b = stack.enter_context(Node(binary, root / "b", tun_fd=None))
        b.wait("ready")
        enter(lab.routers["a"])
        a = Node(binary, root / "a", tun_fd=None)
        pending = []
        try:
            a.wait("ready")
            active({"a": a, "b": b}, 3)
            rules = lab.rules()
            for family in FAMILIES:
                stream = Stream(
                    stack,
                    (lab.hosts["b"], family.host("b")),
                    (lab.hosts["a"], family.host("a")),
                )
                stream.exchange(b"before gateway loss")
                pending.append(
                    (stream, f"sent once during outage {family.flag}".encode())
                )
        finally:
            a.stop(crash=True)

        enter(lab.routers["a"])
        check(
            not any(dev.startswith("flayer") for _, dev in socket.if_nameindex()),
            "TUN survived kill",
        )
        for family in FAMILIES:
            expect_device(family, family.host("b"), "lan")
            expect_device(family, family.public, "lan")
            key = ("a", family.flag)
            (extra,) = [r for r in rules[key] if r not in lab.original_rules[key]]
            routes = query(family.flag, "route", "show", "table", "all")
            check(
                not any(str(r.get("table")) == str(extra["table"]) for r in routes),
                "exit table retained a route after SIGKILL",
            )
        wait_for_retransmission(pending)
        a = stack.enter_context(Node(binary, root / "a", tun_fd=None))
        a.wait("ready")
        active({"a": a, "b": b}, 3, timeout=12)
        check_routes(lab)
        check(lab.rules() == rules, "duplicate or missing exit rule after restart")
        for stream, payload in pending:
            stream.channel.settimeout(12)
            check(
                read_exact(stream.channel, len(payload)) == payload,
                "lost pending TCP bytes",
            )
            stream.exchange(b"same connection after restart")
    lab.clean()


def check_routes(lab):
    for site, other in SITES:
        enter(lab.routers[site])
        for family in FAMILIES:
            expect_device(family, family.host(other), "flayer0")
            expect_device(family, family.public, "lan")
            expect_device(
                family,
                family.public,
                "flayer0" if site == "a" else "lan",
                source=family.virtual(site),
            )


def exit_path(stack, lab, family):
    # Same public address and port on both hosts. Catch fallback traffic
    # on a's ordinary path as well as unexpected packets on the remote LAN.
    return Datagram(
        stack,
        (lab.routers["a"], family.virtual("a")),
        (lab.hosts["b"], family.public),
        alternate=lab.hosts["a"],
    )


def private_exit_denied(stack, lab, family):
    # A reachable private address on b is outside the exported subnet.
    # The default exit grant must not extend the LAN grant in either direction.
    target = (lab.hosts["b"], family.unshared)
    local = (lab.routers["b"], family.gateway("b"))
    Datagram(stack, local, target).exchange(b"reachable from gateway")
    source = family.virtual("a")
    enter(lab.routers["a"])
    expect_device(family, family.unshared, "flayer0", source=source)
    Datagram(stack, (lab.routers["a"], source), target).denied()


def applications(stack, lab, family):
    for site, other in SITES:
        remote = (lab.hosts[other], family.host(other))
        local = (lab.hosts[site], family.host(site))
        yield Stream(stack, local, remote)
        yield Datagram(stack, local, remote)
        yield Datagram(
            stack,
            (lab.routers[site], family.virtual(site)),
            remote,
            unbound=True,
        )

    # Reserve the shared observer port before individual listeners.
    yield exit_path(stack, lab, family)
    yield Datagram(
        stack,
        (lab.routers["a"], family.gateway("a")),
        (lab.hosts["a"], family.public),
        unbound=True,
    )
    yield Stream(
        stack,
        (lab.routers["a"], family.virtual("a")),
        (lab.hosts["b"], family.public),
    )


def offline(lab, binary, root):
    configure(root)
    conflicts(lab, binary, root / "a")
    crash(lab, binary, root / "a")
    with running(lab, binary, root, live=3) as (stack, nodes):
        check_routes(lab)
        for family in FAMILIES:
            private_exit_denied(stack, lab, family)
        flows = [flow for f in FAMILIES for flow in applications(stack, lab, f)]

        def verify(stage):
            for index, flow in enumerate(flows):
                flow.exchange(f"{stage}-{index}".encode())

        verify("both links")
        enter(lab.routers["a"])
        ip("link", "set", "client1", "down")
        try:
            active(nodes, 2)
            verify("second link only")
        finally:
            ip("link", "set", "client1", "up")
        active(nodes, 3)
        verify("recovered")


def managed(lab, binary, owner):
    for name in UNDERLAY:
        owner.enroll(name)
    owner.sync("a")
    configure(owner.root)
    with running(lab, binary, owner.root) as (stack, nodes):

        def publish(site):
            enter(lab.control)
            owner.sync(site)
            revision = owner.status(site)["revision"]
            nodes[site].wait(f"membership-applied revision={revision} ")

        def grant_routes():
            enter(lab.control)
            for family in FAMILIES:
                owner.owner("route", "b", "a", family.lans["b"])
                owner.owner("route", "b", "a", family.default)

        exits, lans, direct = [], [], []
        for family in FAMILIES:
            src = (lab.routers["a"], family.virtual("a"))
            exits.append(exit_path(stack, lab, family))
            lans.append(Datagram(stack, src, (lab.hosts["b"], family.host("b"))))
            direct.append(Datagram(stack, src, (lab.routers["b"], family.virtual("b"))))

        # Local opt-in reserves the routes. It cannot grant itself access.
        check_routes(lab)
        for path in direct:
            path.exchange(b"host pair authorized")
        for path in exits + lans:
            path.denied()
        grant_routes()
        publish("a")
        for path in exits + lans:
            path.denied()
        publish("b")
        for path in exits + lans:
            path.exchange(b"both sides authorized")

        # Only the exporting gateway gets this revision. An old but valid
        # client lease must not keep either direction of LAN traffic alive.
        for family in FAMILIES:
            owner.owner("route", "b", "a", family.lans["b"], "--remove")
        publish("b")
        for path in lans:
            path.denied()
        for path in exits + direct:
            path.exchange(b"unrelated path preserved")

        # Reverse the roles. The gateway still permits the exit, but the
        # client has accepted the withdrawal. No fallback to the real LAN.
        for family in FAMILIES:
            owner.owner("route", "b", "a", family.default, "--remove")
        publish("a")
        check_routes(lab)
        for path in exits:
            path.denied()
        for path in direct:
            path.exchange(b"host access preserved")

        grant_routes()
        publish("a")
        publish("b")
        for path in exits + lans + direct:
            path.exchange(b"grant restored")


def run(binary):
    if (
        sys.platform != "linux"
        or os.geteuid() != 0
        or not hasattr(os, "setns")
        or not Path("/dev/net/tun").is_char_device()
    ):
        print("need Linux, root, Python setns and /dev/net/tun")
        sys.exit(77)
    with ExitStack() as namespaces:
        lab = Lab(namespaces)
        with bundle(binary, links=LINKS, dual_path=True) as root:
            offline(lab, binary, root)
            restart_gateway(lab, binary, root)
        print("offline IPv4/IPv6 site-to-site, exit, conflicts and restart passed")
        print(
            "IPv4/IPv6 LAN TCP retransmission across receiving gateway SIGKILL passed"
        )
        enter(lab.control)
        with control(binary, hosts=UNDERLAY) as owner:
            managed(lab, binary, owner)
        print("managed IPv4/IPv6 LAN and exit grants and withdrawals passed")


if __name__ == "__main__":
    try:
        run(Path(sys.argv[1]).resolve(strict=True))
    except SystemExit as exc:
        if exc.code == 77 and os.getenv("FLAYER_TEST_REQUIRE_TUN") == "1":
            raise RuntimeError("required gateway TUN test unavailable") from exc
        raise
