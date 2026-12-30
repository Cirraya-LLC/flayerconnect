"""Dual-stack gateway fixtures. All devices are in fresh network namespaces.

    LAN host A ---- gateway a == overlay over veth == gateway b ---- LAN host B

Each LAN host also owns the same documentation-only public address on loopback.
An unbound application on a reaches host A by default. When bound to a's virtual
address, it should instead reach host B through the exit on b. No interface is
attached to a real external network.
"""

import os
import select
import socket
from dataclasses import dataclass
from ipaddress import ip_network
from pathlib import Path

from integration import check, udp_roundtrip
from ip_events import ip
from ip_network import connect, enter, new_network
from overlay_linux import query
from overlay_tools import address
from reconfigure import exchange


@dataclass(frozen=True)
class Family:
    flag: str
    public: str
    default: str
    lans: dict[str, str]
    unshared: str

    @property
    def v6(self):
        return self.flag == "-6"

    def gateway(self, site):
        return str(ip_network(self.lans[site])[1])

    def host(self, site):
        return str(ip_network(self.lans[site])[2])

    def virtual(self, site):
        return address(site, self.v6)


V4 = Family(
    "-4",
    "203.0.113.2",
    "0.0.0.0/0",
    {"a": "10.81.0.0/24", "b": "10.82.0.0/24"},
    "172.31.83.2",
)
V6 = Family(
    "-6",
    "2001:db8:3::2",
    "::/0",
    {"a": "fd42:81::/64", "b": "fd42:82::/64"},
    "fd42:83::2",
)
FAMILIES = (V4, V6)
SITES = (("a", "b"), ("b", "a"))
UNDERLAY = {"a": "192.0.2.1", "b": "192.0.2.2"}


def _enable_routing(namespace):
    enter(namespace)
    # These sysctls belong to this newly unshared namespace only. Source-based
    # exit selection is asymmetric with the private LAN's default route.
    for name, value in (
        ("ipv4/ip_forward", 1),
        ("ipv6/conf/all/forwarding", 1),
        ("ipv4/conf/all/rp_filter", 0),
        ("ipv4/conf/default/rp_filter", 0),
    ):
        (Path("/proc/sys/net") / name).write_text(f"{value}\n")


def _assign(family, device, ip_addr, prefix):
    flags = ["nodad"] if family.v6 else []
    ip(family.flag, "addr", "add", f"{ip_addr}/{prefix}", "dev", device, *flags)


def _lan(router, host, site, other):
    enter(router)
    ip("link", "add", "lan", "type", "veth", "peer", "name", "eth0")
    ip("link", "set", "eth0", "netns", f"/proc/{os.getpid()}/fd/{host}")
    for ns, device in ((router, "lan"), (host, "eth0")):
        enter(ns)
        ip("link", "set", device, "up")
    for family in FAMILIES:
        prefix = ip_network(family.lans[site]).prefixlen
        gateway, client = family.gateway(site), family.host(site)
        enter(router)
        _assign(family, "lan", gateway, prefix)
        ip(family.flag, "route", "add", "default", "via", client, "dev", "lan")
        enter(host)
        _assign(family, "eth0", client, prefix)
        _assign(family, "lo", family.public, 128 if family.v6 else 32)
        if site == "b":
            _assign(family, "lo", family.unshared, 128 if family.v6 else 32)
        # No NAT is needed. LAN applications have explicit return routes,
        # so we can also assert the original source on the receiving host.
        for target in (family.lans[other], family.virtual(other)):
            ip(family.flag, "route", "add", target, "via", gateway, "dev", "eth0")


class Lab:
    def __init__(self, stack):
        self.control = new_network(stack)
        self.routers = {site: new_network(stack) for site in UNDERLAY}
        self.hosts = {site: new_network(stack) for site in UNDERLAY}
        for ns in self.routers.values():
            _enable_routing(ns)
        connect(self.routers["a"], self.routers["b"])
        for site, other in SITES:
            _lan(self.routers[site], self.hosts[site], site, other)
        self.original_rules = self.rules()

    def rules(self):
        rules = {}
        for site, ns in self.routers.items():
            enter(ns)
            for family in FAMILIES:
                rules[site, family.flag] = query(family.flag, "rule", "show")
        return rules

    def clean(self, *, crashed=False):
        for ns in self.routers.values():
            enter(ns)
            check(
                not any(name.startswith("flayer") for _, name in socket.if_nameindex()),
                "TUN left behind",
            )
            for family in FAMILIES:
                expect_device(family, family.public, "lan")
        if not crashed:
            check(
                self.rules() == self.original_rules, "policy rules changed after exit"
            )


def expect_device(family, target, device, *, source=None):
    args = ["from", source] if source else []
    (route,) = query(family.flag, "route", "get", target, *args)
    check(route["dev"] == device, f"unexpected route for {target} via {route['dev']}")


def _socket(stack, namespace, addr, kind, *, port=0, bind=True):
    enter(namespace)
    family = socket.AF_INET6 if ":" in addr else socket.AF_INET
    sock = stack.enter_context(socket.socket(family, kind))
    sock.settimeout(4)
    if bind:
        sock.bind((addr, port))
    return sock


class Stream:
    """Use the original TCP endpoints before, during and after path changes."""

    def __init__(self, stack, source, target):
        server = _socket(stack, *target, socket.SOCK_STREAM)
        server.listen(1)
        self.client = _socket(stack, *source, socket.SOCK_STREAM)
        self.client.connect(server.getsockname())
        channel, peer = server.accept()
        self.channel = stack.enter_context(channel)
        self.channel.settimeout(4)
        check(peer[0] == source[1], "routed TCP source changed")

    def exchange(self, payload):
        exchange((self.client, self.channel), payload * 256)


class Datagram:
    """One application socket pair kept open across control-plane changes."""

    def __init__(self, stack, source, target, *, unbound=False, alternate=None):
        self.source = source[1]
        self.server = _socket(stack, *target, socket.SOCK_DGRAM)
        self.client = _socket(stack, *source, socket.SOCK_DGRAM, bind=not unbound)
        self.watch = [self.client, self.server]
        if alternate is not None:
            self.watch.append(
                _socket(
                    stack,
                    alternate,
                    target[1],
                    socket.SOCK_DGRAM,
                    port=self.server.getsockname()[1],
                )
            )
        self.client.connect(self.server.getsockname())

    def exchange(self, payload):
        peer = udp_roundtrip(self.client, self.server, payload)
        check(peer[0] == self.source, "routed UDP source changed")
        check(not select.select(self.watch, [], [], 0.02)[0], "extra UDP delivery")

    def denied(self):
        self.client.send(b"not authorized forward")
        self.server.sendto(b"not authorized reverse", self.client.getsockname())
        check(not select.select(self.watch, [], [], 0.2)[0], "revoked UDP delivery")
