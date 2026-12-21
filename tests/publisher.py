"""Exercise init, offline staging, the stable feed and already-installed clients."""

import subprocess
import time

from integration import LOCAL, Child, check
from mesh import reserve
from quotas import environment, stream


def scenario(protocol):
    with environment(protocol) as (lab, target):
        folder = lab.root
        owner = folder / "owner"
        profile = folder / "profile.conf"
        graph = folder / "graph.mesh"
        feed = owner / "public" / "latest.pool"

        def cli(*args, ok=True):
            proc = subprocess.run(
                [lab.binary, *args],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            check((proc.returncode == 0) == ok, proc.stderr or "unexpected success")
            return proc.stdout

        other = lab.links[0]
        base, origin, gate, backup, replacement = reserve(
            5, 2, [lab.app, lab.origin, other]
        )
        initial = f"""client 0.0.0.0:{base}
exit {LOCAL}:{origin}
layers 2
member 1 1 gate {LOCAL}:{gate} alpha
member 1 2 spare {LOCAL}:{backup} beta 40
# private operator notes
"""
        graph.write_text(initial)
        profile.write_text(f"""protocol {protocol}
group lab
service {LOCAL}:{lab.app} {LOCAL}:{lab.origin}
rule {LOCAL}/32 duplicate all
pool-source local
pool-interval 1
probe-ms 60
measure-ms 250
lifetime-days 2
""")
        original = profile.read_text()
        for invalid in (
            "service 65535 127.0.0.1:80-81 127.0.0.1:180-181\n",
            "rule 1-256 127.0.0.1/32 auto all\n" * 48,
            "target-source 127.0.0.1\ntarget-source 127.0.0.1\n",
        ):
            profile.write_text(original + invalid)
            cli("pool", "init", profile, graph, owner, ok=False)
            check(not owner.exists(), "invalid profile left a partial owner directory")
        # On one fixed host no target may point back at another service.
        # Two services may, however, share the same application backend.
        fixed = initial.replace("client 0.0.0.0", f"entry {LOCAL}")
        graph.write_text(fixed)
        shared = original.replace(
            "service ", f"service 7 {LOCAL}:{other} {LOCAL}:{lab.origin}\nservice 8 "
        ).replace("rule ", "rule 7-8 ")
        profile.write_text(shared)
        cli("pool", "init", profile, graph, folder / "shared")
        backup_line = (
            f"backend 7 {LOCAL}:{lab.app}"
            if protocol == "tcp"
            else f"udp-pool 7 status primary spare={LOCAL}:{lab.app}"
        )
        for conflict in (
            shared.replace(f":{lab.origin}\n", f":{lab.app}\n", 1),
            shared + backup_line + "\n",
        ):
            profile.write_text(conflict)
            cli("pool", "init", profile, graph, owner, ok=False)
            check(not owner.exists(), "local loop left a partial pool")
        # Different hosts may reuse the same loopback address and port.
        # Only generate their files. No connections are made.
        graph.write_text(fixed.replace(f"entry {LOCAL}", "entry 192.0.2.1"))
        cli("pool", "init", profile, graph, folder / "separate")
        graph.write_text(initial)
        # A roaming pool selects UDP as its carrier even for TCP services.
        limits = ["path-mtu 960"]
        if protocol == "tcp":
            limits.append("tcp-window 128")
        original += "\n".join(limits) + "\n"
        if protocol == "udp":
            # The health publisher belongs beside the exit. Keep it out of
            # the feed and prove its file survives a topology renewal.
            original += "udp-pool live.health main\n"
        profile.write_text(original)
        cli("pool", "init", profile, graph, owner)
        v1 = owner / "v1"
        for dest in v1.glob("*/flayer.local.conf"):
            endpoint = dest.parent.name in ("entry", "exit")
            lines = dest.read_text().splitlines()
            for setting in limits:
                check((setting in lines) == endpoint, "wrong transport setting scope")
        check("revision=1" in cli("pool", "status", v1 / "entry"), "initial metadata")
        cli("pool", "init", profile, graph, owner, ok=False)
        check((owner.stat().st_mode & 0o777) == 0o700, "owner permissions")
        for item in owner.rglob("*"):
            check(not (item.stat().st_mode & 0o077), "publicly readable deployment")
        if protocol == "udp":
            for dest in v1.glob("*/flayer.local.conf"):
                check(
                    ("live.health" in dest.read_text()) == (dest.parent.name == "exit"),
                    "health path distribution",
                )
            health = v1 / "exit" / "live.health"
            health.write_text(f"main up {int(time.time()) + 180}\n")
            health.chmod(0o600)
        previous = feed.read_bytes()
        check(
            not any(
                x in previous
                for x in [
                    b"operator notes",
                    b"service ",
                    b"key-file",
                    b"pool-source",
                    b"live.health",
                ]
            ),
            "leaked profile",
        )
        check(not list(v1.rglob("owner.key")), "owner key distributed")
        check(not list(v1.glob("node-*/tunnel.key")), "ingress obtained service key")
        check(
            not (v1 / "exit" / "access.key").exists(),
            "origin received client access key",
        )
        for dest in v1.iterdir():
            if dest.is_dir():
                cli("check", dest)

        def launch(name, package):
            child = Child(lab.binary, folder, name, "", command=["run", str(package)])
            lab.children.append(child)
            child.wait("ready")
            return child

        old = launch("old", v1 / "node-gate")
        spare = launch("spare", v1 / "node-spare")
        lab.exit = launch("backend", v1 / "exit")
        lab.entry = launch("client", v1 / "entry")
        lab.wait_paths()
        with stream(lab, target) as transfer:
            transfer(b"first request")
            if protocol == "udp":
                transfer(bytes(1500))
            graph.write_text(initial.replace("layers 2", "layers 3"))
            cli("pool", "stage", owner, graph, ok=False)
            check(not (owner / "v2").exists(), "published incompatible layout")
            graph.write_text(initial.replace(f":{gate} ", f":{replacement} "))
            check(
                "unchanged_routes=1" in cli("pool", "stage", owner, graph),
                "wrong change count",
            )
            cli("pool", "stage", owner, graph, ok=False)
            check(feed.read_bytes() == previous, "staging changed feed")
            v2 = owner / "v2"
            for name in ["tunnel.key", "access.key", "flayer.local.conf"]:
                check(
                    (v1 / "entry" / name).read_bytes()
                    == (v2 / "entry" / name).read_bytes(),
                    "client changed",
                )
            check(
                (v1 / "node-gate" / "access.key").read_bytes()
                != (v2 / "node-gate" / "access.key").read_bytes(),
                "reused ingress key",
            )
            new = launch("new", v2 / "node-gate")
            staged = v2 / "latest.pool"
            good = staged.read_bytes()
            staged.write_bytes(good[:-2] + b"x\n")
            cli("pool", "publish", owner, "2", ok=False)
            check(feed.read_bytes() == previous, "tampered publication")
            staged.write_bytes(good)
            transfer(b"while staged")
            cli("pool", "publish", owner, "2")
            for i in range(70):
                transfer(bytes([i]) * 620)
                time.sleep(0.02)
            for n in [lab.entry, lab.exit, spare]:
                n.wait("pool-updated revision=2")
            old.wait("pool-retired revision=2")
            new.wait("access-ready id=1")
            for n in [lab.entry, lab.exit]:
                n.wait("path-up id=1 ", 2)
                check(
                    "path-down id=2" not in n.log.read_text(), "changed the spare path"
                )
            cli("check", v1 / "node-gate", ok=False)
            cli("pool", "publish", owner, "1", ok=False)
            cli("pool", "publish", owner, "2", ok=False)
            spare.stop(crash=True)
            lab.entry.wait("path-down id=2")
            transfer(b"replacement only")
            cli("pool", "renew", owner)
            for n in [lab.entry, lab.exit, new]:
                n.wait("pool-updated revision=3")
            check(
                "revision=3" in cli("pool", "status", v1 / "entry"),
                "installed client not updated",
            )
            transfer(b"same endpoint, renewed lease")
            frozen = owner / "profile.local.conf"
            frozen.write_bytes(frozen.read_bytes() + b"# changed\n")
            cli("pool", "stage", owner, graph, ok=False)
        check(lab.entry.traffic(1)["tx_payload_bytes"] > 0, "replacement path idle")
        print(
            protocol,
            "staged, moved ingress, retired old, renewed without changing client",
        )


if __name__ == "__main__":
    for protocol in ("tcp", "udp"):
        scenario(protocol)
