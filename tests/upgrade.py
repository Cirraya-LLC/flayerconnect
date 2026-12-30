"""Exercise two trusted FlayerConnect executables on an isolated loopback topology."""

import argparse
import contextlib
import hashlib
import itertools
import subprocess
import tempfile
from pathlib import Path

from control_helpers import control
from device_sessions import mismatch, network, rotate
from integration import LOCAL, Lab, check, stream
from overlay_tools import active, bundle
from pool import scenario as exercise_pool
from services import backend

from overlay import deliver, quiet, start_node


def quota(binary, path, action, *options):
    output = subprocess.check_output(
        [binary, "quota", action, path, *options], text=True, timeout=5
    )
    fields = dict(token.split("=", 1) for token in output.split()[1:])
    return int(fields["used"]), int(fields["limit"])


def scenario(previous, candidate, protocol, previous_side):
    with tempfile.TemporaryDirectory() as root, contextlib.ExitStack() as stack:
        lab = Lab(root, protocol, candidate, extra=1)
        lab.programs = {previous_side: previous, "a": previous, "b": previous}
        state = lab.root / "local.quota"
        quota(previous, state, "create", "2MB", "--used", "17", "--direction", "tx")
        failed = True
        try:
            target = backend(stack, lab, lab.origin)
            lab.start(f"rule {LOCAL}/32 duplicate 1,2")
            endpoints = lab.entry, lab.exit
            original = lab.entry.path.read_text()
            lab.entry.replace_config(original + "quota 1 local.quota\n")
            with stream(lab, target) as transfer:
                transfer(b"before")
                for endpoint in endpoints:
                    config = endpoint.path.read_text()
                    for changed in (
                        config + "cipher none\n",
                        config.replace("service ", "service 1 ", 1),
                    ):
                        endpoint.replace_config(changed, "reload-rejected")
                        transfer(b"unchanged")
                        endpoint.replace_config(config)
                # The candidate replaces the first relay. Stop the other old
                # relay and prove this same application session still works.
                lab.replace_relay(0, lab.a, lab.extra[0])
                transfer(b"mixed relays")
                lab.b.stop(crash=True)
                for endpoint in endpoints:
                    endpoint.wait("path-down id=2")
                transfer(b"candidate relay")
                live = lab.entry.path.read_text()
                lab.entry.replace_config(live.replace("quota 1 local.quota\n", ""))
                transfer(b"after detaching quota")
            lab.finish()
            failed = False
        finally:
            lab.cleanup(failed)

        used, limit = quota(candidate, state, "show")
        check(used > 17 and limit == 2_000_000, "traffic usage missing after reload")
        check(quota(previous, state, "show") == (used, limit), "incompatible usage")
        quota(candidate, state, "update", "--limit", "3MB")
        check(
            quota(previous, state, "show") == (used, 3_000_000),
            "rollback would lose the new limit or reset usage",
        )
        print(protocol, "baseline", previous_side, "passed")


def signed_pool(previous, candidate, protocol, previous_side):
    """Use the real signed publisher and read the stopped peer's cache both ways."""
    with tempfile.TemporaryDirectory() as root, contextlib.ExitStack() as stack:
        lab = Lab(root, protocol, candidate)
        lab.programs = {previous_side: previous, "a": previous, "b": previous}
        failed = True
        try:
            exercise_pool(lab, stack)
            for node in (lab.entry, lab.exit):
                cache = lab.root / f"{node.name}.pool.pool-state"
                signed = cache.read_bytes()
                check(
                    signed == (lab.root / "source.pool").read_bytes(),
                    "stale signed state",
                )
                for binary in (previous, candidate):
                    command = [binary, "pool", "status", node.path]
                    info = subprocess.check_output(command, text=True, timeout=5)
                    check("revision=3 " in info, "lost accepted revision on rollback")
                    cache.write_bytes(signed.replace(b"group-c", b"group-z"))
                    bad = subprocess.run(
                        command, capture_output=True, timeout=5, check=False
                    )
                    check(
                        bad.returncode > 0, "tampered cache accepted or reader crashed"
                    )
                    cache.write_bytes(signed)
            print(protocol, "signed pool baseline", previous_side, "passed")
            failed = False
        finally:
            lab.cleanup(failed)


def device_upgrade(previous, candidate):
    """Verify the boundary between a PSK-only release and device-mode peers."""
    for role in ("entry", "exit"):
        mismatch(candidate, role, "psk", previous=previous)
        print("udp device rejected PSK baseline", role, "passed")
    # Earlier fixed relays handle opaque records. Keep the same application
    # session through a rekey on a single surviving old relay, then replace it.
    for protocol in ("tcp", "udp"):
        with network(
            candidate,
            protocol,
            protocol,
            via="relays",
            short="entry",
            programs={"a": previous, "b": previous},
        ) as (lab, target):
            for node in (lab.entry, lab.exit):
                result = subprocess.run(
                    [previous, "check", node.path],
                    capture_output=True,
                    timeout=5,
                    check=False,
                )
                check(
                    result.returncode == 1, "PSK-only baseline accepted device config"
                )
            rotate(lab, target)
        print(protocol, "device rekey and relay upgrade passed")


def network_upgrade(previous, candidate):
    """Keep 0.3 device services working during a staggered 0.4 upgrade."""
    for protocol in ("tcp", "udp"):
        for side in ("entry", "exit"):
            with network(
                candidate,
                protocol,
                protocol,
                via="relays",
                short=side,
                programs={side: previous, "a": previous, "b": previous},
            ) as (lab, target):
                rotate(lab, target)
            print(protocol, "device baseline", side, "rekey passed")
    with bundle(candidate) as root:
        for config in (root / "a", root / "a/b.conf"):
            result = subprocess.run(
                [previous, "check", config], capture_output=True, timeout=5, check=False
            )
            check(result.returncode == 1, "pre-network baseline accepted IP role")
    print("older build rejected both network and peer configuration")


def mixed_overlay(previous, candidate):
    """Keep the original pinned host format working during staged upgrades."""
    for transport in ("tcp", "udp"):
        versions = (previous, candidate)
        for generator, order in itertools.product(versions, (versions, versions[::-1])):
            with (
                bundle(generator, transport=transport, dual_path=True) as root,
                contextlib.ExitStack() as stack,
            ):
                nodes, fds = {}, {}
                for name, binary in zip("ab", order):
                    nodes[name], fds[name] = start_node(stack, binary, root / name)
                for node in nodes.values():
                    node.wait("ready")
                active(nodes, 3)
                for v6 in (False, True):
                    for src, dst in ("ab", "ba"):
                        for size in (96, 1280, 1500):
                            deliver(fds, src, dst, size, v6)
                quiet(fds)
            print(
                transport,
                "mixed overlay passed, plan from",
                "baseline" if generator == previous else "candidate",
                "with baseline on",
                "ab"[order.index(previous)],
            )


def control_upgrade(previous, candidate):
    mixed_overlay(previous, candidate)
    with control(candidate) as lab:
        lab.enroll("a")
        lab.run("check", lab.root / "a")
        result = subprocess.run(
            [previous, "check", lab.root / "a"],
            capture_output=True,
            timeout=5,
            check=False,
        )
        check(result.returncode == 1, "pre-control baseline accepted managed role")
    print("older build rejected managed node")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument(
        "--signed-pool",
        action="store_true",
        help="also exercise signed subscriptions, mixed relays and stored state",
    )
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument(
        "--mixed-overlay",
        action="store_true",
        help="exercise dual-stack host compatibility with a device-enabled 0.5 baseline",
    )
    modes.add_argument(
        "--control-upgrade",
        action="store_true",
        help="check mixed offline networks and managed-role rejection with a 0.4 baseline",
    )
    modes.add_argument(
        "--network-upgrade",
        action="store_true",
        help="check device-mode continuity and host-network rejection with a 0.3 baseline",
    )
    modes.add_argument(
        "--device",
        action="store_true",
        help="check a PSK-only baseline against device endpoints and through older relays",
    )
    args = parser.parse_args()
    previous = args.baseline.resolve(strict=True)
    candidate = args.candidate.resolve(strict=True)
    hashes = [
        hashlib.sha256(program.read_bytes()).hexdigest()
        for program in (previous, candidate)
    ]
    if hashes[0] == hashes[1]:
        parser.error("use two different builds")
    print(f"baseline SHA-256 {hashes[0]}\ncandidate SHA-256 {hashes[1]}", flush=True)
    for protocol in ("tcp", "udp"):
        for side in ("entry", "exit"):
            scenario(previous, candidate, protocol, side)
            if args.signed_pool:
                signed_pool(previous, candidate, protocol, side)
    if args.device:
        device_upgrade(previous, candidate)
    if args.network_upgrade:
        network_upgrade(previous, candidate)
    if args.mixed_overlay:
        mixed_overlay(previous, candidate)
    if args.control_upgrade:
        control_upgrade(previous, candidate)


if __name__ == "__main__":
    main()
