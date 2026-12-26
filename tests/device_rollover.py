"""Replace a pinned peer in one SIGUSR2 while the old device is still online."""

import contextlib
import sys
import time

from device_sessions import Application, active, device, network, snapshot
from direct import ep
from integration import check, expect_quiet, paced_wait


def pin(config):
    return next(s for s in config.splitlines() if s.startswith("peer-key "))


def rollover(binary, protocol, fixed):
    with (
        network(binary, protocol, protocol) as (lab, target),
        contextlib.ExitStack() as stack,
    ):
        local = getattr(lab, fixed)
        old = lab.exit if local is lab.entry else lab.entry
        original, remote = local.path.read_text(), old.path.read_text()
        replacement = original.replace(pin(original), f"peer-key {device(lab, 'b')}")
        app = Application(stack, lab, target)

        # Exercise a failed update after preparing a valid new identity. The
        # entry cannot bind the busy backend, and the exit cannot change its
        # local path bind without restarting.
        if local is lab.entry:
            invalid = replacement.replace(
                f"service {ep(lab.app)}", f"service {ep(lab.origin)}"
            )
        else:
            invalid = replacement.replace(ep(lab.links[2]), ep(lab.links[1]))
        local.replace_config(invalid, "reload-rejected")
        app.transfer(b"still paired with A")
        check(snapshot(local).generation == 1, "failed reload replaced the session")

        local.replace_config(replacement)
        app.blocked(local)
        state = snapshot(local)
        check(state.state == "pending" and not state.ready, "old peer still authorized")
        check(state.generation == 1 and not state.rotations, "installed a key before B")
        check(local.stats()["opened"] == 1, "accepted a flow before B authenticated")
        report = local.log.read_text().rsplit("snapshot version=", 1)[-1]
        check("service id=0 active=0 " in report, "old mapping was retained")

        # Even a fresh handshake with A's original key and address must fail.
        old.stop()
        remote = remote.removeprefix(f"protocol {protocol}\n")
        prior = local.traffic(1)["rx_handshake_bytes"]
        retired = lab.child("retired-a", remote)
        deadline = time.monotonic() + 5
        while (
            local.traffic(1)["rx_handshake_bytes"] == prior
            and not retired.traffic(1)["rx_handshake_bytes"]
        ):
            check(time.monotonic() < deadline, "A never retried pairing")
            paced_wait(0.05)
        expect_quiet(target)
        check(snapshot(retired).generation == 0, "A installed a new session")
        check(snapshot(local).state == "pending", "old credentials paired again")
        retired.stop()

        # B reuses A's network address and pins the same long-lived endpoint.
        config = remote.replace(f"device-key {old.name}.key", "device-key b.key")
        setattr(lab, old.name, lab.child("device-b", config))
        expected = [2, 1] if local is lab.entry else [1, 2]
        check(active(lab, expected) == expected, "unexpected pair generation")
        check(not snapshot(local).rotations, "peer replacement counted as rotation")
        app.restored(local)

        # A malformed pin and a valid but self-referential pin must both
        # leave B's current application sockets and identity in place.
        current = Application(stack, lab, target)
        for bad in ("peer-key invalid", pin(remote)):
            local.replace_config(
                replacement.replace(pin(replacement), bad), "reload-rejected"
            )
            current.transfer(b"still paired with B")
            check(
                snapshot(local).generation == 2, "bad pin changed the current session"
            )
        local.replace_config(replacement)
        current.transfer(b"same pin reloaded")
        check(active(lab, expected) == expected, "unchanged pin started a new session")
        print(f"{protocol} {fixed} retained, peer A replaced by B")


if __name__ == "__main__":
    for protocol in ("tcp", "udp"):
        for fixed in ("entry", "exit"):
            rollover(sys.argv[1], protocol, fixed)
