"""Signal the registered process and read bounded, fresh acknowledgements."""

import json
import os
import subprocess
import sys
import time

if __package__:
    from . import service_files as files
else:
    import service_files as files

WAIT = 5


class Rejected(files.Problem):
    """The native node reported a failed start or an unsupported reload."""


def stop(manager, status):
    if status.loaded and (manager.manager == "launchd" or status.state != "stopped"):
        manager.stop()
        deadline = time.monotonic() + WAIT
        while time.monotonic() < deadline:
            current = manager.status()
            if current.state == "stopped" and not current.pid:
                return
            time.sleep(0.1)
        raise files.Problem("stop not confirmed, check service status")


def acknowledgement(log, action) -> bytes | None:
    """Read only new, complete native acknowledgement lines, within a fixed budget."""
    deadline = time.monotonic() + WAIT
    left = files.LIMIT
    pending = b""
    sample = bytearray()
    while time.monotonic() < deadline and left:
        block = log.read(min(left, 65536))
        if not block:
            time.sleep(0.04)
            continue
        left -= len(block)
        *rows, pending = (pending + block).split(b"\n")
        for row in rows:
            if row.startswith(b"flayer: "):
                if action == "start":
                    raise Rejected(
                        "startup failed, inspect the private log and port bindings"
                    )
                raise files.Problem(
                    "node failed, check service status and the private log"
                )
            if action in ("reload", "reload-permit") and row.startswith(
                b"reload-rejected "
            ):
                return None  # Verify the rejecting process before rolling back.
            if action == "reload-permit":
                if row.startswith(b"permit revision="):
                    return row
                continue
            if action == "metrics":
                sample.extend(row + b"\n")
                if not row.startswith(b"summary "):
                    continue
            elif row != (b"reloaded" if action == "reload" else b"ready"):
                continue
            return bytes(sample)
    raise files.Problem("no acknowledgement, check service status and the private log")


def request(manager, status, action="start"):
    with files.open_private(manager.log) as log:
        log.seek(0, os.SEEK_END)
        if action == "start":
            manager.start(status)
        else:
            if (
                status.state != "running"
                or not status.pid
                or manager.status() != status
            ):
                raise files.Problem("expected the same running service, check status")
            signals = {
                "reload": "SIGUSR2",
                "reload-permit": "SIGHUP",
                "metrics": "SIGUSR1",
            }
            manager.signal(signals[action])
        reply = acknowledgement(log, action)
        now = manager.status()
        if (
            now.state != "running"
            or not now.pid
            or (action != "start" and now.pid != status.pid)
        ):
            raise files.Problem("process changed, check service status")
        if reply is None:
            if action == "reload-permit":
                raise Rejected(
                    "running node rejected permit, check revision and expiry"
                )
            raise Rejected("running node rejected reload")
        return reply


def show_logs(path, lines):
    # Owner-only diagnostics may include addresses. Escape every control byte
    # and drop torn lines at both edges of the bounded read.
    with files.open_private(path) as log:
        size = log.seek(0, os.SEEK_END)
        offset = max(0, size - 65536)
        log.seek(offset)
        rows = log.read(size - offset).split(b"\n")[:-1]
    if offset and rows:
        rows.pop(0)
    for row in rows[-lines:]:
        text = row[:1024].decode("utf-8", errors="replace")
        print(json.dumps(text + ("..." if len(row) > 1024 else "")))


def export_metrics(binary, snapshot, fmt):
    # Pass only newly acknowledged bytes through the normal metrics parser.
    result = subprocess.run(
        [binary, "metrics", "--format", fmt, "-"],
        input=snapshot,
        capture_output=True,
        check=False,
        timeout=12,
    )
    if result.returncode:
        raise files.Problem("invalid snapshot or metrics exporter unavailable")
    sys.stdout.buffer.write(result.stdout)
