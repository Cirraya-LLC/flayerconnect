"""Symmetric device-group rules for one owner-controlled network."""

import itertools
import json

from control_common import check_name


def initial(default):
    return {"default": default, "groups": {}, "allow": [], "deny": []}


def unique(items):
    fields = dict(items)
    if len(fields) != len(items):
        raise ValueError("duplicate policy field")
    return fields


def parse(raw):
    if len(raw) > 256 * 1024:
        raise ValueError("policy exceeds 256 KiB")
    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    except (ValueError, RecursionError):
        raise ValueError("expected a UTF-8 policy without duplicate fields") from None
    if isinstance(data, dict):
        return data
    raise ValueError("expected a policy object")


def rules(rows, groups):
    if not isinstance(rows, list) or len(rows) > 528:
        raise ValueError("expected pairs of group names")
    pairs = set()
    for row in rows:
        if not isinstance(row, list) or len(row) != 2:
            raise ValueError("expected a group pair")
        pair = tuple(sorted(map(check_name, row)))
        if pair in pairs or any(name not in groups for name in pair):
            raise ValueError("unknown group or duplicate group pair")
        pairs.add(pair)
    return pairs


def validate(doc, current, published):
    # Check the exact owner namespace and observed revision inside the same
    # transaction that publishes the policy. No cross-network imports.
    if (
        doc.keys() != current.keys()
        or type(doc["schema"]) is not int
        or type(doc["revision"]) is not int
        or any(doc[k] != current[k] for k in ("schema", "network", "organization"))
    ):
        raise ValueError(
            "expected an exported policy for this organization and network"
        )
    if doc["revision"] != current["revision"]:
        raise ValueError("policy revision changed, export it again")
    groups = doc["groups"]
    if (
        doc["default"] not in ("deny", "allow")
        or not isinstance(groups, dict)
        or len(groups) > 32
        or len({check_name(g).lower() for g in groups}) != len(groups)
    ):
        raise ValueError("use default deny or allow and up to 32 distinct groups")
    policy = initial(doc["default"])
    for group, members in sorted(groups.items()):
        if (
            not isinstance(members, list)
            or len(members) > 32
            or any(check_name(m) not in published for m in members)
            or len(set(members)) != len(members)
        ):
            raise ValueError("groups require unique, previously approved devices")
        policy["groups"][group] = sorted(members)
    allow, deny = (rules(doc[k], groups) for k in ("allow", "deny"))
    if allow & deny:
        raise ValueError("the same group pair cannot be both allowed and denied")
    policy["allow"] = sorted(map(list, allow))
    policy["deny"] = sorted(map(list, deny))
    return policy


class Access:
    """Use one decision procedure for previews, CLI answers and signed pins."""

    def __init__(self, policy, enabled, blocks):
        self.policy = policy
        self.active = set(enabled)
        self.blocks = set(blocks)
        # Check denials first even for overlapping groups. A normal renewal
        # only evaluates pairs involving the requesting device.
        groups = {key: set(names) for key, names in policy["groups"].items()}
        self.rules = [
            (action, pair, groups[pair[0]], groups[pair[1]])
            for action in ("deny", "allow")
            for pair in policy[action]
        ]

    def decision(self, a, b):
        if a == b:
            raise ValueError("choose two different devices")
        if a not in self.active or b not in self.active:
            return False, "inactive", []
        pair = tuple(sorted((a, b)))
        if pair in self.blocks:
            return False, "blocked", []
        for action, names, left, right in self.rules:
            if (a in left and b in right) or (b in left and a in right):
                return action == "allow", "group-" + action, names
        action = self.policy["default"]
        return action == "allow", "default-" + action, []

    def allowed(self, a, b):
        return self.decision(a, b)[0]

    def effective(self):
        return {
            pair
            for pair in itertools.combinations(sorted(self.active), 2)
            if self.allowed(*pair)
        }
