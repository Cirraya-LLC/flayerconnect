"""Verify the native membership cache independently of the HTTPS client."""

import contextlib
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from unittest.mock import patch

from control_helpers import control, until
from integration import check
from overlay import start
from overlay_tools import replace

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import control_client


def records(lab):
    for name in "ab":
        lab.enroll(name)
    lab.sync("a")
    node = lab.root / "a"
    cache, state = node / "membership.signed", node / ".membership-state"
    original = cache.read_text()
    header, settings, first, second, signature = original.splitlines()
    prefix = header.split()
    revision = int(prefix[2])
    current = int(time.time())

    def sign(*, delta=1, issued=current, ttl=120, payload=None, network=None):
        fields = prefix.copy()
        if network:
            fields[1] = network
        fields[2:5] = map(str, (revision + delta, issued, issued + ttl))
        body = payload if payload is not None else [settings, first, second]
        text = "\n".join([" ".join(fields), *body, ""])
        return lab.run("_control", "sign", lab.store / "signer.key", data=text)

    def reject(data):
        lab.run("_control", "apply", node, data=data, success=False)
        check(
            cache.read_text() == state.read_text() == original, "changed on rejection"
        )

    reject(original.replace("best", "stable"))
    reject(original.replace(signature, ""))
    reject(original + "\n")
    reject("x" * (128 * 1024 + 1))
    reject((lab.root / "b" / cache.name).read_text())
    reject(sign(delta=0, payload=[settings.replace("best", "game"), first, second]))
    reject(sign(network="0" * 32))
    reject(sign(issued=current + 300))
    reject(sign(issued=current - 300))
    reject(sign(ttl=4))
    reject(sign(ttl=86401))
    for payload in (
        [settings, first, first],
        [settings, second],
        [settings, first, second, "role forward"],
        [settings.replace("best", "unknown"), first, second],
        [settings, first, second.replace(second.split()[3], first.split()[3])],
        [settings, first, second.replace(second.split()[-1], first.split()[-1])],
        [settings, first.replace(first.split()[3], "revoked"), second],
        ["revoked", first],
    ):
        reject(sign(payload=payload))

    # Invalid signatures cannot pass even when both saved copies are identical.
    for path in (cache, state):
        replace(path, original.replace("best", "stable"))
    lab.run("check", node, success=False)
    for path in (cache, state):
        replace(path, original)
    state.chmod(0o644)
    lab.run("check", node, success=False)
    state.chmod(0o600)
    state.unlink()
    reject_without_state = sign()
    lab.run("_control", "apply", node, data=reject_without_state, success=False)
    state.symlink_to(cache.name)
    lab.run("status", node, success=False)
    state.unlink()
    replace(state, original)

    # Simulate an interrupted commit, with only the high-water rename complete.
    lab.owner("mode", "a", "stable")
    lab.sync("a")
    saved = state.read_text()
    replace(cache, original)
    lab.run("check", node, success=False)
    lab.run("_control", "apply", node, data=original, success=False)
    lab.sync("a")
    check(cache.read_text() == state.read_text(), "failed to repair interrupted commit")
    check(lab.status("a")["revision"] == revision + 1, "wrong recovered revision")
    check("stable" in saved and "stable" in cache.read_text(), "lost new policy")

    # Changing only a local credential cannot change the pinned enrollment.
    client = node / "client.json"
    content = client.read_text()
    altered = json.loads(content)
    altered["name"] = "b"
    replace(client, json.dumps(altered))
    lab.sync("a", success=False)
    replace(client, content)
    refused = subprocess.run(
        [lab.binary, "up", node, "--tun-fd", str(2**80)],
        check=False,
        capture_output=True,
        timeout=10,
    )
    check(
        refused.returncode == 1
        and b"Traceback" not in refused.stderr
        and b"--tun-fd" in refused.stderr,
        "invalid descriptor was not handled",
    )


def polling(lab):
    lab.enroll("a")
    node = lab.root / "a"
    first = control_client.poll(lab.binary, node)
    check(
        control_client.poll_interval(first[1]) == 5, "unexpected default poll interval"
    )
    short = {**first[1], "expires": first[1]["issued"] + 5}
    check(control_client.poll_interval(short) == 1, "short lease retry too slow")
    with patch.object(control_client, "native", wraps=control_client.native) as native:
        second = control_client.poll(lab.binary, node, first)
        check(
            second == first and native.call_count == 0, "revalidated unchanged roster"
        )
        lab.owner("mode", "a", "game")
        changed = control_client.poll(lab.binary, node, second)
        check(
            native.call_count == 1
            and native.call_args.args[2] == "apply"
            and changed[1]["revision"] > first[1]["revision"],
            "missed new signed data",
        )
        hint = control_client.poll(lab.binary, node, changed)
        native.reset_mock()
        cache = node / "membership.signed"
        replace(cache, cache.read_text().replace("game", "best"))
        control_client.poll(lab.binary, node, hint)
        check(
            native.call_count == 2
            and cache.read_bytes() == (node / ".membership-state").read_bytes(),
            "unchanged hint masked local corruption",
        )


def same_timestamp(lab):
    lab.enroll("a")
    node = lab.root / "a"
    cache, state = node / "membership.signed", node / ".membership-state"
    with contextlib.ExitStack() as stack:
        nodes, _ = start(stack, lab.binary, lab.root, "a")
        process = nodes["a"]

        def snapshot():
            process.snapshot()
            return json.loads(lab.run("metrics", process.log))["membership"]

        check(snapshot()["active"] == 1, "first device inactive")
        old = cache.read_text()
        stamp = cache.stat().st_mtime_ns
        process.reload()
        lab.owner("revoke", "a")
        lab.sync("a")
        for path in (state, cache):
            os.utime(path, ns=(stamp, stamp))
        until(lambda: snapshot()["revoked"] == 1, "missed equal-time cache replacement")
        check(snapshot()["active"] == 0, "revoked device active")
        lab.run("_control", "apply", node, data=old, success=False)
        # A running node must also resist a complete rollback of local files.
        for path in (state, cache):
            replace(path, old)
        until(lambda: snapshot()["update_error"] == 1, "ignored rollback")
        check(snapshot()["active"] == 0, "rollback activated device")


if __name__ == "__main__":
    for scenario in (records, polling, same_timestamp):
        with control(sys.argv[1]) as laboratory:
            scenario(laboratory)
