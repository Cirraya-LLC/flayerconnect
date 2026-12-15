"""Exercise two trusted FlayerConnect executables on an isolated loopback topology."""

import argparse
import contextlib
import hashlib
import subprocess
import tempfile
from pathlib import Path

from integration import LOCAL, Lab, check, stream
from services import backend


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
                    endpoint.replace_config(config + "cipher none\n", "reload-rejected")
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)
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


if __name__ == "__main__":
    main()
