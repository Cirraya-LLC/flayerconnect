"""Exercise optional Linux pinning under an already constrained CPU set."""

import os
import subprocess
import sys

available = sorted(cpu for cpu in os.sched_getaffinity(0) if cpu < 1024)
if not available:
    sys.exit(77)
first = available[0]
os.sched_setaffinity(0, {first})
for cpu, success in [(first, True), ((first + 1) % 1024, False), (1024, False)]:
    result = subprocess.run(
        [sys.argv[1], "--cpu", str(cpu), "hardware"],
        capture_output=True,
        text=True,
        check=False,
    )
    if (result.returncode == 0) != success or ("rank=" in result.stdout) != success:
        raise RuntimeError(f"CPU affinity check failed for {cpu}: {result.stderr}")
