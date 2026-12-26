"""Check owner policy decisions against packets through three running nodes."""

import contextlib
import itertools
import json
import sys

from control_e2e import blocked
from control_helpers import control, revoked, until
from integration import check
from overlay import deliver, start
from overlay_tools import replace


def export(lab):
    return json.loads(lab.owner("policy", "--json"))


def access(lab, pair, reason):
    decision = json.loads(lab.owner("access", *pair, "--json"))
    check(
        decision["reason"] == reason
        and decision["allowed"] is reason.endswith("-allow"),
        f"expected {reason} for {pair}",
    )


def submit(lab, policy, *, added=(), removed=(), apply=True):
    path = lab.directory / "policy.json"
    replace(path, json.dumps(policy))
    flags = ["--apply"] if apply else []
    result = json.loads(lab.owner("policy", path, "--json", *flags))
    check(
        result["applied"] is apply
        and result["revision"] == policy["revision"] + int(apply)
        and result["organization"] == policy["organization"]
        and result["default"] == policy["default"]
        and result["added"] == [list(pair) for pair in added]
        and result["removed"] == [list(pair) for pair in removed],
        "unexpected effective policy change",
    )


def invalid(lab, stale):
    current = export(lab)
    path = lab.directory / "policy.json"
    groups = current["groups"]
    foreign = f"{int(current['network'], 16) ^ 1:032x}"
    for draft in (
        stale,
        {**current, "network": foreign},
        {**current, "organization": "other"},
        {**current, "default": "unknown"},
        {**current, "groups": {**groups, "office": ["a", "a"]}},
        {**current, "groups": {**groups, "office": ["unknown"]}},
        {**current, "groups": {**groups, "office": ["d"]}},  # Only invited.
        {**current, "allow": [["office", "unknown"]]},
        {**current, "allow": [["office", "apps"], ["apps", "office"]]},
        {**current, "deny": [["office", "apps"]]},
    ):
        replace(path, json.dumps(draft))
        lab.owner("policy", path, "--apply", success=False)
    replace(path, '{"default":"allow",' + json.dumps(current)[1:])
    lab.owner("policy", path, "--apply", success=False)
    replace(path, json.dumps({**current, "default": "allow"}))
    path.chmod(0o644)
    lab.owner("policy", path, "--apply", success=False)
    check(export(lab) == current, "invalid policy changed the stored rules or revision")


def ready(node, allowed):
    _, peers = node.snapshot()
    if set(peers) != set("abc") - {node.name}:
        return False
    for name, row in peers.items():
        if name in allowed:
            if row["state"] != "active" or row["online"] != "1":
                return False
        elif row["state"] != "revoked" or row["online"] != "0" or row["enabled"] != "0":
            return False
    return True


def verify(lab, nodes, fds, *allowed):
    expected = {name: set() for name in nodes}
    for left, right in allowed:
        expected[left].add(right)
        expected[right].add(left)
    for name in nodes:
        lab.sync(name)
    for name, node in nodes.items():
        peers = expected[name]
        check(set(lab.record(name)["peers"]) == peers, f"incorrect peers for {name}")
        until(
            lambda node=node, peers=peers: ready(node, peers),
            f"{name} did not adopt the signed permissions",
        )
    denied = []
    for src, dst in itertools.permutations(nodes, 2):
        if dst in expected[src]:
            for v6 in (False, True):
                deliver(fds, src, dst, 1280, v6)
        else:
            denied.append((src, dst))
    blocked(fds, denied)


def run(binary):
    with control(binary, access=None) as lab, contextlib.ExitStack() as stack:
        for name in "abc":
            lab.enroll(name)
        lab.invite("d")
        original = export(lab)
        check(
            original["schema"] == 1
            and original["organization"] == "local"
            and original["default"] == "deny"
            and not any(original[key] for key in ("groups", "allow", "deny")),
            "fresh networks must isolate all devices",
        )
        nodes, fds = start(stack, binary, lab.root, "abc")
        verify(lab, nodes, fds)
        access(lab, "ca", "default-deny")
        draft = {
            **original,
            "groups": {"office": ["a", "b"], "apps": ["c"], "guests": ["b"]},
            "allow": [["office", "apps"]],
        }
        submit(
            lab, {**draft, "allow": [["office", "office"]]}, added=("ab",), apply=False
        )
        submit(lab, draft, added=("ac", "bc"), apply=False)
        check(export(lab) == original, "preview published a policy")
        verify(lab, nodes, fds)
        submit(lab, draft, added=("ac", "bc"))
        invalid(lab, original)
        access(lab, "ca", "group-allow")
        access(lab, "ab", "default-deny")
        verify(lab, nodes, fds, "ac", "bc")

        # B belongs to two groups. An overlapping deny must override its
        # grant even while C is running on the old signed permission.
        submit(lab, {**export(lab), "deny": [["apps", "guests"]]}, removed=("bc",))
        lab.sync("b")
        revoked(nodes["b"], "c")
        blocked(fds, ("cb", "bc"))
        access(lab, "bc", "group-deny")
        member = lab.record("b")
        check(member["groups"] == ["guests", "office"], "missing group memberships")
        check(not member["blocked"], "group deny marked as a manual block")
        verify(lab, nodes, fds, "ac")
        lab.owner("block", "c", "b")
        access(lab, "bc", "blocked")
        lab.owner("allow", "b", "c")
        access(lab, "cb", "group-deny")

        # A manual block survives a later default-allow publication. Only
        # A-B may be added: A-C stays blocked and B-C is denied by group.
        lab.owner("block", "a", "c")
        check(lab.record("c")["blocked"] == ["a"], "missing manual block")
        submit(lab, {**export(lab), "default": "allow"}, added=("ab",))
        access(lab, "ba", "default-allow")
        access(lab, "ac", "blocked")
        verify(lab, nodes, fds, "ab")
        lab.owner("allow", "c", "a")
        access(lab, "ac", "group-allow")
        verify(lab, nodes, fds, "ab", "ac")
        lab.owner("revoke", "c")
        access(lab, "ca", "inactive")
        verify(lab, nodes, fds, "ab")
        nodes["c"].wait("membership-revoked")


if __name__ == "__main__":
    run(sys.argv[1])
    print("managed group policy passed")
