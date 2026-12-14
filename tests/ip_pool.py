"""Two IP families, a prohibited path and an unassigned address, all loopback."""

import contextlib
import socket
import stat
import subprocess
import sys
import tempfile

from integration import LOCAL, Child, Lab, check, udp_roundtrip
from reconfigure import exchange, pair
from services import backend


def catalog(binary):
    result = subprocess.check_output([binary, "ips"], text=True)
    rows = [dict(w.split("=", 1) for w in line.split()) for line in result.splitlines()]
    ips = {r["address"] for r in rows if r["loopback"] == "1"}
    check({LOCAL, "::1"} <= ips, "loopback addresses not found")
    check(
        all(item["interface"] and item["family"] in ("4", "6") for item in rows),
        "bad interface output",
    )
    return {r["address"] for r in rows}


def start(lab, root, both=True):
    created = []
    for name in ("exit", "entry"):
        directory = root / name
        path = directory / "flayer.local.conf"
        for item in (directory, path, directory / "tunnel.key"):
            check(stat.S_IMODE(item.stat().st_mode) & 0o077 == 0, "insecure pair files")
        config = path.read_text()
        child = Child(lab.binary, directory, "flayer.local", config)
        lab.children.append(child)
        child.wait("ready")
        child.wait("cipher=xchacha20-poly1305")
        created.append(child)
    lab.exit, lab.entry = created
    if both:
        lab.wait_paths()
    else:
        for node in created:
            node.wait("path-up id=1 ")


def snapshot(child):
    child.traffic(1)
    rows = {}
    for line in child.log.read_text().splitlines():
        if line.startswith("health "):
            item = dict(w.split("=") for w in line.split()[1:])
            rows[int(item["id"])] = item
    return rows


def run(lab, stack):
    # The documentation prefix is used only as an absent *local* address.
    assigned = catalog(lab.binary)
    missing = next(
        f"192.0.2.{i}" for i in range(251, 255) if f"192.0.2.{i}" not in assigned
    )
    target = backend(stack, lab, lab.origin)
    tcp = lab.protocol == "tcp"
    left, right, forbidden, absent = lab.links[:4]
    unused = backend(stack, lab, forbidden)
    unused.settimeout(0.05)

    def local(port):
        return 0 if tcp else port

    # Obtain concrete, free loopback IPv6 ports.
    with (
        socket.socket(socket.AF_INET6, lab.kind) as a,
        socket.socket(socket.AF_INET6, lab.kind) as b,
    ):
        a.bind(("::1", 0))
        b.bind(("::1", 0))
        v6a = local(a.getsockname()[1])
        v6b = b.getsockname()[1]
    plan = f"""protocol {lab.protocol}
service 7 {LOCAL}:{lab.app} {LOCAL}:{lab.origin}
rule 7 {LOCAL}/32 best all
path 1 v4 {LOCAL}:{local(left)} {LOCAL}:{right}
path 2 v6 [::1]:{v6a} [::1]:{v6b}
path 3 never {LOCAL}:{local(lab.links[4])} {LOCAL}:{forbidden}
path 4 dormant {missing}:{local(lab.links[5])} {missing}:{absent}
ip-pool 1,2,4
weight 2 4
probe-ms 75
"""
    root = lab.root / "bundle"
    manifest = lab.root / "new.conf"

    def generate(text, success):
        manifest.write_text(text)
        r = subprocess.run(
            [lab.binary, "pair", manifest, root],
            capture_output=True,
            text=True,
            check=False,
        )
        check((r.returncode == 0) == success, f"pair result unexpected: {r.stderr}")

    for bad in (
        plan.replace("ip-pool 1,2,4", "ip-pool 1,1"),
        plan + "pin 3\n",
        plan + "ip-pool all\n",
        plan + "weight 3 0\n",
        plan.replace("ip-pool 1,2,4", "ip-pool 1,32"),
        plan.replace("v4 127.0.0.1:", "v4 0.0.0.0:"),
        plan.replace("path 3 never", "path 2 never"),
        plan + "cipher auto\n",
        plan.replace("best all", "best 5"),
        plan.replace(f"{LOCAL}:{lab.origin}", f"{LOCAL}:{lab.app}"),
        plan.replace("[::1]:", "[fe80::1]:"),
    ):
        generate(bad, False)
        check(not root.exists(), "invalid plan left private files")
    generate(plan, True)
    key = (root / "entry" / "tunnel.key").read_bytes()
    generate(plan, False)
    check(key == (root / "exit" / "tunnel.key").read_bytes(), "pair key overwritten")
    start(lab, root)
    nodes = (lab.entry, lab.exit)
    orig = [n.path.read_text() for n in nodes]
    for n in nodes:
        metrics = snapshot(n)
        check(
            metrics[3]["enabled"] == "0" and metrics[4]["available"] == "0",
            "disallowed IP or dormant IP active",
        )
        check(
            metrics[1]["preference_ms"] == "20" and metrics[2]["preference_ms"] == "0",
            "wrong preference",
        )
    explain = subprocess.check_output(
        [lab.binary, "explain", lab.entry.path, LOCAL, "7"], text=True
    )
    check("paths=1,2,4\n" in explain, "explain included prohibited address")
    if tcp:
        stream = pair(stack, target, lab.app)

        def send():
            exchange(stream, b"ip pool" * 3100)
    else:
        s = stack.enter_context(socket.socket(type=lab.kind))
        s.settimeout(3)
        s.connect((LOCAL, lab.app))
        old = udp_roundtrip(s, target, b"begin")

        def send():
            check(
                udp_roundtrip(s, target, b"ip pool" * 150) == old,
                "UDP target socket changed",
            )

    def verify(path, count):
        for n in nodes:
            n.wait(f"primary={path} secondary=0", count)
        before = [n.traffic(path)["tx_payload_bytes"] for n in nodes]
        send()
        for n, previous in zip(nodes, before):
            check(n.traffic(path)["tx_payload_bytes"] > previous, "wrong data IP")

    verify(2, 1)
    # Only the remote end loses v6. Local decisions must follow probe health.
    lab.exit.replace_config(orig[1].replace("1,2,4", "1,4"))
    verify(1, 1)
    for n in nodes:
        n.wait("path-down id=2")
    lab.exit.replace_config(orig[1])
    verify(2, 2)
    for n, text in zip(nodes, orig):
        n.replace_config(text + "pin 1\n")
    verify(1, 2)
    before = [n.traffic(2)["tx_bytes"] for n in nodes]
    for n, text in zip(nodes, orig):
        n.replace_config(text + "pin 3\n", "reload-rejected")
        m = snapshot(n)
        check(
            m[1]["pinned"] == "1" and m[2]["enabled"] == "0",
            "invalid pin changed live selection",
        )
    for _ in range(5):
        send()
    for n, prev in zip(nodes, before):
        check(
            n.traffic(2)["tx_bytes"] == prev,
            "pinned peer sent traffic on an excluded path",
        )
    for n, text in zip(nodes, orig):
        n.replace_config(text.replace("weight 2 4", "weight 1 8"))
    for n in nodes:
        n.wait("path-up id=2 ", 3)
    for n, text in zip(nodes, orig):
        n.replace_config(text)
    verify(2, 3)
    # Reserve a fresh local tuple and replace a v6 path with v4, keeping the
    # logical ID and budget. A busy new local port must preserve the old link.
    new_entry, new_exit = lab.extra

    def rebound(text):
        return text.replace(f"[::1]:{v6a}", f"{LOCAL}:{local(new_entry)}").replace(
            f"[::1]:{v6b}", f"{LOCAL}:{new_exit}"
        )

    occupied = socket.socket(type=lab.kind)
    with occupied:
        occupied.bind((LOCAL, new_exit))
        if tcp:
            occupied.listen()
        lab.exit.replace_config(rebound(orig[1]), "reload-rejected")
        verify(2, 3)
        check("path-replaced id=2" not in lab.exit.log.read_text(), "partial rebind")
    before = [n.traffic(2)["tx_bytes"] for n in nodes]
    for index, desired in enumerate((list(map(rebound, orig)), orig), 4):
        for n, text in zip(nodes[::-1], desired[::-1]):
            n.replace_config(text)
        for n in nodes:
            n.wait("path-up id=2 ", index)
        verify(2, index)
        for n, previous in zip(nodes, before):
            check(n.traffic(2)["tx_bytes"] > previous, "IP replacement zeroed budget")
    for n in nodes:
        for path in (3, 4):
            check(
                n.traffic(path)["tx_bytes"] == 0,
                "probe or traffic outside eligible IP pool",
            )
    for stats in lab.finish():
        check(stats["opened"] == 1, "IP changes reset target flow")


def main(binary, protocol):
    with (
        tempfile.TemporaryDirectory(prefix="flayer-pool-") as root,
        contextlib.ExitStack() as stack,
    ):
        lab = Lab(root, protocol, binary, extra=2)
        failed = True
        try:
            run(lab, stack)
            failed = False
        finally:
            lab.cleanup(failed)


if __name__ == "__main__":
    main(*sys.argv[1:])
