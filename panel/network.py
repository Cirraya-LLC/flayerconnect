"""Read only local interface counters while a user is looking at them."""

import re
import subprocess
import time

from validation import Problem

FIELDS = (
    "index",
    "up",
    "running",
    "loopback",
    "mtu",
    "ipv4",
    "ipv6",
    "tx_bytes",
    "rx_bytes",
    "tx_errors",
    "rx_errors",
    "rx_drops",
)
COUNTERS = FIELDS[7:]


def interfaces(text):
    for line in text.splitlines():
        fields = dict(item.split("=", 1) for item in line.split() if "=" in item)
        name = fields.get("interface", "")
        if not re.fullmatch(r"[-a-zA-Z0-9_.:]{1,63}", name):
            continue
        if all(fields.get(k, "").isdecimal() for k in FIELDS[:7]):
            yield {
                "name": name,
                **{k: int(fields[k]) for k in FIELDS if fields.get(k, "").isdecimal()},
            }


class Network:
    def __init__(self, binary):
        self.binary = binary
        self.snapshot = []
        self.last = None

    def read(self):
        if self.last is not None and time.monotonic() - self.last < 1:
            return self.snapshot
        try:
            result = subprocess.run(
                [self.binary, "net"],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                check=True,
                timeout=3,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise Problem("无法读取本机网卡计数，请检查系统权限。") from exc
        return self.record(
            interfaces(result.stdout), time.monotonic(), int(time.time() * 1000)
        )

    def record(self, rows, now, timestamp):
        previous = {(r["name"], r["index"]): r for r in self.snapshot}
        elapsed = now - self.last if self.last is not None else 0
        fresh = []
        for data in rows:
            row = dict(data, history=[])
            old = previous.get((data["name"], data["index"]))
            if (
                old
                and 0 < elapsed <= 10
                and data["up"] == old["up"]
                and data["running"] == old["running"]
                and all(k in data and k in old and data[k] >= old[k] for k in COUNTERS)
            ):
                delta = {k: data[k] - old[k] for k in COUNTERS}
                row["history"] = old["history"][-29:] + [
                    {
                        "time": timestamp,
                        "tx": round(delta["tx_bytes"] / elapsed),
                        "rx": round(delta["rx_bytes"] / elapsed),
                    }
                ]
                row["errors"] = delta["tx_errors"] + delta["rx_errors"]
                row["drops"] = delta["rx_drops"]
                row["sample_ms"] = round(elapsed * 1000)
            fresh.append(row)
        self.last = now
        fresh.sort(
            key=lambda r: (
                not r["up"],
                not r["running"],
                not (r["ipv4"] or r["ipv6"]),
                r["loopback"],
                not r["ipv4"],
                r["name"],
            )
        )
        self.snapshot = fresh
        return fresh
