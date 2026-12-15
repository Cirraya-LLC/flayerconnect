"""Run the shipped native launcher and echo one line entirely on loopback."""

import os
import re
import signal
import socket
import sys
import tempfile
from pathlib import Path

from integration import LOCAL, Child, check, ports

EXAMPLE = Path(__file__).resolve().parents[1] / "examples/quickstart"


def exercise(root, binary, target, abort_side=None):
    entry, path = ports(socket.SOCK_STREAM, 2)
    plan = (EXAMPLE / "pair.conf").read_text()
    replacements = {"18080": entry, "8080": target.getsockname()[1], "24001": path}
    plan, count = re.subn(
        r"127\.0\.0\.1:(18080|8080|24001)\b",
        lambda match: f"{LOCAL}:{replacements[match[1]]}",
        plan,
    )
    check(count == 3, "unexpected quickstart manifest")

    temp = root / "private output"
    temp.mkdir()
    # Observe only this fixture's children, without a platform-specific ps.
    runner = root / "run flayer"
    runner.write_text(
        "#!/bin/sh\n"
        'if [ "$1" = run ]; then\n'
        '    side=$(basename "$(dirname "$2")")\n'
        '    echo "$$" > "$TMPDIR/../$side.pid"\n'
        "fi\n"
        'exec "$BINARY" "$@"\n'
    )
    runner.chmod(0o700)
    demo = Child(
        "env",
        root,
        "pair",
        plan,
        [
            f"FLAYER={runner}",
            f"BINARY={binary}",
            f"TMPDIR={temp}",
            "sh",
            EXAMPLE / "run.sh",
            root / "pair.conf",
        ],
    )
    try:
        demo.wait("Tunnel ready.", timeout=10)
        demo.wait("Configuration OK", count=2)
        demo.wait("cipher=xchacha20-poly1305", count=2)
        (work,) = temp.iterdir()
        for side in ("entry", "exit"):
            key = work / "tunnel" / side / "tunnel.key"
            check(key.is_file() and not key.stat().st_mode & 0o077, "unsafe key")

        message = b"FlayerConnect quickstart\n"
        with socket.create_connection((LOCAL, entry), timeout=3) as client:
            client.sendall(message)
            with target.accept()[0] as server:
                server.settimeout(3)
                with server.makefile("rb") as incoming, client.makefile("rb") as reply:
                    data = incoming.readline(128)
                    check(data == message, "target received different bytes")
                    server.sendall(data)
                    check(reply.readline(128) == message, "incorrect reply")
        if abort_side:
            pid = int((root / f"{abort_side}.pid").read_text())
            os.kill(pid, signal.SIGTERM)
            check(
                demo.process.wait(timeout=5) == 1,
                "unexpected child exit went unnoticed",
            )
            check(
                "stopped unexpectedly" in demo.log.read_text(), "missing failure notice"
            )
    finally:
        if demo.process.poll() is None:
            demo.stop()

    check(not list(temp.iterdir()), "launcher left private files behind")
    for port in (entry, path):
        with socket.socket() as probe:
            probe.settimeout(2)
            check(probe.connect_ex((LOCAL, port)) != 0, "listener still active")


if __name__ == "__main__":
    for side in (None, "entry", "exit"):
        with tempfile.TemporaryDirectory() as tmp, socket.socket() as target:
            target.bind((LOCAL, 0))
            target.listen()
            target.settimeout(3)
            exercise(Path(tmp), Path(sys.argv[1]).resolve(), target, side)
    print("Native quickstart passed the encrypted TCP echo and cleanup checks.")
