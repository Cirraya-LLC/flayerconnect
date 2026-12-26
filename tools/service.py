"""Manage a single FlayerConnect node with the current user's service manager."""

import argparse
import fcntl
import json
import os
import plistlib
import re
import stat
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from pathlib import Path
from xml.parsers.expat import ExpatError

LIMIT = 1024 * 1024
WAIT = 5
NAME = r"[a-z0-9][a-z0-9_-]{0,47}"


class Problem(Exception):
    """Only these fixed diagnostics are safe to display."""


class ManagerRefused(Problem):
    """The manager explicitly declined the operation."""


class Rejected(Problem):
    """The native node reported a failed start or an unsupported reload."""


def absolute(path):
    path = Path(path).absolute()
    if not str(path).isprintable() or ".." in path.parts:
        raise Problem("use a printable path without '..'")
    return path


def directory(path, *, create=False):
    # Walk components before creating anything. Only root-owned sticky scratch
    # directories may be writable by other users, never the final directory.
    for parent in (*reversed(path.parents), path):
        if create:
            parent.mkdir(mode=0o700, exist_ok=True)
        info = parent.lstat()
        sticky = parent != path and info.st_uid == 0 and info.st_mode & stat.S_ISVTX
        if (
            not stat.S_ISDIR(info.st_mode)
            or info.st_uid not in (0, os.getuid())
            or (info.st_mode & 0o022 and not sticky)
        ):
            raise Problem(
                "unsafe directory, check ownership, symlinks and write access"
            )
    return info


def private_info(info):
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.getuid()
        or info.st_mode & 0o077
        or info.st_nlink != 1
    ):
        raise Problem(
            "expected a private, user-owned regular file (mode 600, no links)"
        )


@contextmanager
def open_private(path):
    private_info(path.lstat())
    with os.fdopen(
        os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb"
    ) as f:
        private_info(os.fstat(f.fileno()))
        yield f


def read_private(path):
    with open_private(path) as f:
        data = f.read(LIMIT + 1)
    if len(data) > LIMIT:
        raise Problem("file exceeds 1 MiB")
    return data


def exists(path):
    try:
        path.lstat()
    except FileNotFoundError:
        return False
    return True


def publish(path, data, *, replacing=None):
    """Publish exclusively, or check for a newer edit before replacing a file."""
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as temp:
        try:
            temp.write(data)
            temp.flush()
            os.fsync(temp.fileno())
            if replacing is None:
                os.link(temp.name, path)
            else:
                if read_private(path) != replacing:
                    raise Problem(
                        "file changed concurrently, review it before continuing"
                    )
                os.replace(temp.name, path)
        finally:
            Path(temp.name).unlink(missing_ok=True)


def ensure_log(path):
    if exists(path):
        private_info(path.lstat())
    else:
        publish(path, b"")


def config_path(path):
    path = absolute(path)
    if path.is_symlink():
        raise Problem("configuration and bundle symlinks are not supported")
    if path.is_dir():
        path /= "flayer.local.conf"
    parent = path.parent.resolve(strict=True)
    directory(parent)
    return parent / path.name


def node_config(manager, path):
    config = config_path(path)
    # Reserve every registration's logs and saved files. Compare directory
    # identities because the filesystem may accept several spellings of a path.
    records = manager.root.stat()
    if any(os.path.samestat(parent.stat(), records) for parent in config.parents):
        raise Problem("keep node configurations outside the service records directory")
    return config


def call(*args, inspect=False):
    try:
        result = subprocess.run(
            args,
            check=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE if inspect else subprocess.DEVNULL,
            stderr=subprocess.PIPE if inspect else subprocess.DEVNULL,
            env={**os.environ, "LC_ALL": "C", "SYSTEMD_COLORS": "0"},
            encoding="utf-8",
            errors="replace",
            timeout=12,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise Problem(
            "cannot run command or timed out, check the user session and PATH"
        ) from exc
    if result.returncode and not inspect:
        if args[1] == "check":
            raise Problem("configuration rejected, run flayer doctor CONFIG privately")
        if result.returncode < 0:
            raise Problem("manager command interrupted, check service status")
        raise ManagerRefused(
            "user manager refused the operation, check permissions and status"
        )
    return result


def validate(binary, config):
    executable = absolute(binary)
    directory(executable.parent)
    info = executable.lstat()
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid not in (os.getuid(), 0)
        or info.st_mode & 0o022
        or not os.access(executable, os.X_OK)
    ):
        raise Problem("unsafe flayer executable")
    if config_path(config) != config:
        raise Problem("configuration path changed")
    data = read_private(config)
    call(binary, "check", config)
    if read_private(config) != data:
        raise Problem("configuration changed during validation")
    return data


@dataclass(frozen=True)
class Job:
    binary: Path
    config: Path
    restart: bool


@dataclass(frozen=True)
class Status:
    state: str = "stopped"
    pid: int | None = None
    autostart: bool = False
    loaded: bool = False


def systemd_argument(path):
    # ExecStart's ':' prefix disables environment expansion. '%' specifiers
    # and systemd's backslash/quote escaping are still active.
    return (
        '"'
        + str(path).replace("%", "%%").replace("\\", "\\\\").replace('"', '\\"')
        + '"'
    )


class Systemd:
    manager = "systemd"

    def __init__(self, home, name):
        base = Path(os.environ.get("XDG_CONFIG_HOME") or home / ".config")
        if not base.is_absolute():
            raise Problem("XDG_CONFIG_HOME must be absolute")
        base = absolute(base)
        self.root = base / "flayer/services"
        self.unit = base / "systemd/user" / f"flayer-{name}.service"
        self.log = self.root / f"{name}.log"

    def render(self, job):
        # systemd 252 validates argv[0] after unquoting. The remaining
        # arguments, including the configuration path, allow these characters.
        if any(c in str(job.binary) for c in "'\"\\"):
            raise Problem("use a systemd executable path without quotes or backslashes")
        record = json.dumps([str(job.binary), str(job.config), job.restart])
        return f"""# FlayerConnect v1 {record}
[Unit]
Description=FlayerConnect node
StartLimitIntervalSec=120
StartLimitBurst=4

[Service]
Type=exec
ExecStart=:{systemd_argument(job.binary)} run {systemd_argument(job.config)}
UMask=0077
Restart={"on-failure" if job.restart else "no"}
RestartSec=15
TimeoutStopSec=10
StandardOutput=append:{str(self.log).replace("%", "%%")}
StandardError=inherit

[Install]
WantedBy=default.target
""".encode()

    def parse(self, data):
        binary, config, restart = json.loads(
            data.splitlines()[0].removeprefix(b"# FlayerConnect v1 ")
        )
        return Job(Path(binary), Path(config), restart)

    def command(self, *args, inspect=False):
        return call("systemctl", "--user", "--no-pager", *args, inspect=inspect)

    def status(self):
        props = "LoadState,FragmentPath,DropInPaths,NeedDaemonReload,ActiveState,MainPID,UnitFileState"
        result = self.command(
            "show", "--property=" + props, self.unit.name, inspect=True
        )
        fields = dict(
            line.split("=", 1) for line in result.stdout.splitlines() if "=" in line
        )
        if (
            result.returncode in (0, 4)
            and fields.get("LoadState") == "not-found"
            and fields.get("ActiveState") == "inactive"
            and fields.get("MainPID", "0") == "0"
        ):
            return Status()
        if result.returncode:
            raise Problem("cannot query systemd, check the user session")
        if (
            fields.get("FragmentPath") != str(self.unit)
            or fields.get("LoadState") != "loaded"
            or fields.get("DropInPaths")
            or fields.get("NeedDaemonReload") != "no"
            or fields.get("UnitFileState") not in {"enabled", "disabled"}
        ):
            raise Problem("unexpected systemd unit, overrides or pending changes")
        state = {
            "active": "running",
            "inactive": "stopped",
            "activating": "starting",
            "deactivating": "stopping",
            "failed": "failed",
        }.get(fields.get("ActiveState"), "unknown")
        pid = int(fields["MainPID"]) or None
        return Status(state, pid, fields["UnitFileState"] == "enabled", True)

    def sync(self):
        self.command("daemon-reload")

    def enable(self, enabled):
        # systemctl may update user symlinks before its implicit reload fails.
        try:
            self.command("enable" if enabled else "disable", self.unit.name)
        except Problem:
            if self.status().autostart == enabled:
                self.command("disable" if enabled else "enable", self.unit.name)
            raise

    def start(self, status):
        self.command("start", self.unit.name)

    def stop(self):
        self.command("stop", self.unit.name)

    def signal(self, name):
        self.command("kill", "--kill-whom=main", "--signal=" + name, self.unit.name)


class Launchd:
    manager = "launchd"

    def __init__(self, home, name):
        self.root = home / "Library/Application Support/FlayerConnect/services"
        self.log = self.root / f"{name}.log"
        self.label = f"org.flayerconnect.{name}"
        self.domain = f"gui/{os.getuid()}"
        self.target = f"{self.domain}/{self.label}"
        self.unit = self.root / (self.label + ".plist")
        self.login = home / "Library/LaunchAgents" / self.unit.name

    def render(self, job):
        plist = {
            "Label": self.label,
            "ProgramArguments": [str(job.binary), "run", str(job.config)],
            "RunAtLoad": True,
            "ThrottleInterval": 30,
            "ExitTimeOut": 10,
            "Umask": 0o077,
            "StandardOutPath": str(self.log),
            "StandardErrorPath": str(self.log),
        }
        if job.restart:
            plist["KeepAlive"] = {"SuccessfulExit": False}
        return plistlib.dumps(plist)

    def parse(self, data):
        plist = plistlib.loads(data)
        binary, _, config = plist["ProgramArguments"]
        return Job(Path(binary), Path(config), "KeepAlive" in plist)

    def status(self):
        enabled = exists(self.login)
        if enabled:
            directory(self.login.parent)
            if not exists(self.unit) or read_private(self.login) != read_private(
                self.unit
            ):
                raise Problem("login item conflicts with this registration")
        result = call("launchctl", "print", self.target, inspect=True)
        if result.returncode == 113 and "Could not find service" in result.stderr:
            return Status(autostart=enabled)
        if result.returncode:
            raise Problem("cannot query launchd, check the graphical login session")
        # launchctl print is diagnostic text. Reject an unfamiliar origin or
        # layout rather than sending a signal to a job we cannot identify.
        fields = dict(
            re.findall(
                r"^\t(path|state|pid|last exit code) = (.+)$",
                result.stdout,
                re.MULTILINE,
            )
        )
        if (
            fields.get("path") not in (str(self.unit), str(self.login))
            or "state" not in fields
        ):
            raise Problem("unknown launchd job or unrecognized launchctl output")
        pid = int(fields["pid"]) if "pid" in fields else None
        state = fields["state"]
        if state in ("not running", "exited"):
            state = "failed" if fields.get("last exit code", "0") != "0" else "stopped"
        elif state != "running":
            state = "starting"
        return Status(state, pid, enabled, True)

    def sync(self):
        # RunAtLoad and KeepAlive must only take effect on start or login.
        pass

    def enable(self, enabled):
        directory(self.login.parent, create=enabled)
        if enabled:
            publish(self.login, read_private(self.unit))
        else:
            if read_private(self.login) != read_private(self.unit):
                raise Problem("refusing to remove a modified login item")
            self.login.unlink()

    def start(self, status):
        if status.loaded:
            call("launchctl", "kickstart", self.target)
        else:
            call("launchctl", "bootstrap", self.domain, self.unit)

    def stop(self):
        call("launchctl", "bootout", self.target)

    def signal(self, name):
        call("launchctl", "kill", name, self.target)


@contextmanager
def locked(root):
    info = directory(root, create=True)
    if info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise Problem("service directory must be private (mode 700)")
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise Problem("another service operation is in progress") from exc
        yield
    finally:
        os.close(fd)


def registered(manager):
    directory(manager.unit.parent)
    data = read_private(manager.unit)
    try:
        job = manager.parse(data)
        if (
            not isinstance(job.restart, bool)
            or not job.binary.is_absolute()
            or not job.config.is_absolute()
            or manager.render(job) != data
        ):
            raise ValueError
        return job
    except (
        TypeError,
        KeyError,
        IndexError,
        ValueError,
        ExpatError,
        plistlib.InvalidFileException,
    ) as exc:
        raise Problem("refusing a foreign or modified registration") from exc


def installed_status(manager):
    status = manager.status()
    if manager.manager == "systemd" and not status.loaded:
        raise Problem("systemd has not loaded this registration, check XDG_CONFIG_HOME")
    return status


def install(manager, job, accepted, data, enabled):
    unit = manager.render(job)
    directory(manager.unit.parent, create=True)
    if manager.status().loaded or exists(accepted):
        raise Problem("another registration exists under this name")
    with ExitStack() as rollback:
        if not exists(manager.log):
            publish(manager.log, b"")
            rollback.callback(manager.log.unlink)
        else:
            private_info(manager.log.lstat())
        publish(accepted, data)
        rollback.callback(accepted.unlink)
        publish(manager.unit, unit)
        rollback.callback(manager.sync)
        rollback.callback(manager.unit.unlink)
        manager.sync()
        state = installed_status(manager)
        if state.autostart or state.state != "stopped":
            raise Problem("unexpected existing job or startup policy")
        if enabled:
            manager.enable(True)
        rollback.pop_all()


def stop(manager, status):
    if status.loaded and (manager.manager == "launchd" or status.state != "stopped"):
        manager.stop()
        deadline = time.monotonic() + WAIT
        while time.monotonic() < deadline:
            current = manager.status()
            if current.state == "stopped" and not current.pid:
                return
            time.sleep(0.1)
        raise Problem("stop not confirmed, check service status")


def uninstall(manager, status, accepted):
    data = read_private(manager.unit)
    if exists(accepted):
        private_info(accepted.lstat())
    stop(manager, status)
    if status.autostart:
        manager.enable(False)
    manager.unit.unlink()
    try:
        manager.sync()
    except Problem:
        publish(manager.unit, data)
        manager.sync()
        if status.autostart:
            manager.enable(True)
        raise
    accepted.unlink(missing_ok=True)


def acknowledgement(log, action) -> bytes | None:
    """Read only new, complete native acknowledgement lines, within a fixed budget."""
    deadline = time.monotonic() + WAIT
    left = LIMIT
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
                raise Problem("node failed, check service status and the private log")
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
    raise Problem("no acknowledgement, check service status and the private log")


def request(manager, status, action="start"):
    with open_private(manager.log) as log:
        log.seek(0, os.SEEK_END)
        if action == "start":
            manager.start(status)
        else:
            if (
                status.state != "running"
                or not status.pid
                or manager.status() != status
            ):
                raise Problem("expected the same running service, check status")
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
            raise Problem("process changed, check service status")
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
    with open_private(path) as log:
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
        raise Problem("invalid snapshot or metrics exporter unavailable")
    sys.stdout.buffer.write(result.stdout)


def save_rejected(accepted, data):
    with tempfile.NamedTemporaryFile(
        dir=accepted.parent, prefix=accepted.stem + ".rejected-", delete=False
    ) as copy:
        copy.write(data)
        copy.flush()
        os.fsync(copy.fileno())


def restore_job(manager, job, status, accepted):
    """Restore the last accepted file without starting the registered job."""
    if status.pid or status.state not in ("stopped", "failed"):
        raise Problem("stop the service before restoring its configuration")
    if config_path(job.config) != job.config:
        raise Problem("configuration path changed")
    data = read_private(accepted)
    original = read_private(job.config) if exists(job.config) else None
    if data == original:
        validate(job.binary, job.config)
        return
    # Check beside the real file so relative references resolve as usual.
    with tempfile.NamedTemporaryFile(dir=job.config.parent, suffix=".conf") as draft:
        draft.write(data)
        draft.flush()
        if validate(job.binary, Path(draft.name)) != data:
            raise Problem("restore candidate changed during validation")
    if manager.status() != status or read_private(accepted) != data:
        raise Problem("service or accepted configuration changed during restore")
    if original is not None:
        save_rejected(accepted, original)
    publish(job.config, data, replacing=original)
    try:
        if validate(job.binary, job.config) != data:
            raise Problem("configuration changed during restore")
    except (OSError, Problem):
        # Path-specific permit and pool state can still reject the live file.
        if original is not None:
            publish(job.config, original, replacing=data)
        elif read_private(job.config) == data:
            job.config.unlink()
        raise


def record_accepted(job, accepted, previous, data):
    # Acknowledgements confirm only that the process finished its operation.
    # On a conflicting edit keep both the new live file and the old backup.
    if config_path(job.config) != job.config or read_private(job.config) != data:
        raise Problem(
            "live configuration changed, saved copy unchanged, review the running node"
        )
    if previous != data:
        publish(accepted, data, replacing=previous)
    elif read_private(accepted) != previous:
        raise Problem("saved configuration changed, review before continuing")


def reload_job(manager, job, status, accepted, source):
    if status.state != "running" or not status.pid:
        raise Problem("start the service before reloading it")
    directory(job.config.parent)
    private_info(manager.log.lstat())
    previous = read_private(accepted)
    original = read_private(job.config)
    if source:
        candidate = config_path(source)
        if candidate.parent != job.config.parent or candidate.samefile(job.config):
            raise Problem("use a separate candidate beside the installed configuration")
        if original != previous:
            raise Problem(
                "live file differs from the last accepted version, review it first"
            )
        data = validate(job.binary, candidate)
        publish(job.config, data, replacing=previous)
    else:
        data = original
    validated = False
    try:
        # Check the live path as well. Its permit-state file is path-specific.
        validated = validate(job.binary, job.config) == data
        if not validated:
            raise Problem("configuration changed during reload")
        request(manager, status, "reload")
    except (Problem, OSError) as exc:
        # A replacement process may have read the file even before the
        # signal. After validation only undo a definite refusal.
        if validated and not (
            isinstance(exc, Rejected)
            or (isinstance(exc, ManagerRefused) and manager.status() == status)
        ):
            raise Problem(
                "reload unconfirmed, live file left in place, "
                "check status and the private log before retrying"
            ) from exc
        if data != previous:
            if not source:
                save_rejected(accepted, data)
            publish(job.config, previous, replacing=data)
            reason = str(exc) if isinstance(exc, Problem) else "reload I/O failure"
            raise Problem(
                f"{reason}. Restored last accepted file, review the candidate"
            ) from exc
        raise
    record_accepted(job, accepted, previous, data)


def permit_line(path):
    # Signed public statements may be readable by others. Match the native
    # reader's bounds and never block on or follow a substituted file.
    with os.fdopen(
        os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), "rb"
    ) as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            raise Problem("expected a regular permit file")
        line = f.read(320)
    if not 0 < len(line) < 320:
        raise Problem("invalid permit file size")
    return line.removesuffix(b"\n")


def reload_permit(manager, job, status, accepted):
    if status.state != "running" or not status.pid:
        raise Problem("start the service before reloading a permit")
    data = validate(job.binary, job.config)
    if read_private(accepted) != data:
        raise Problem("apply or restore pending configuration changes first")
    # The native check handles syntax, signatures and revision floors. Only
    # inspect the directives needed to route and confirm this operation.
    fields = {}
    for line in data.split(b"\n"):
        parts = line.partition(b"#")[0].split()
        if parts and parts[0] in (b"role", b"permit", b"peer-key"):
            fields[parts[0]] = parts[1:]
    if fields.get(b"role") not in ([b"entry"], [b"exit"]) or b"permit" not in fields:
        raise Problem("expected an entry or exit with a signed path permit")
    if fields.get(b"peer-key") == [b"revoked"]:
        raise Problem("device peer revoked, review the node configuration")

    # SIGHUP has a different meaning for a direct forwarder. Confirm the
    # live role even if a manager restarted it after an out-of-band edit.
    sample = request(manager, status, "metrics")
    roles = [row for row in sample.split(b"\n") if row.startswith(b"snapshot ")]
    if roles != [b"snapshot version=1 role=" + fields[b"role"][0]]:
        raise Problem("running role differs from configuration, check service status")
    source = job.config.parent / os.fsdecode(fields[b"permit"][1])
    statement = permit_line(source)
    parts = statement.split(b" ")
    if (
        len(parts) != 6
        or not re.fullmatch(rb"[0-9a-f]{32}", parts[1])
        or not parts[2].isdigit()
        or not parts[4].isdigit()
    ):
        raise Problem("unexpected permit statement, check the signed file")
    state = str(job.config) + ".permit-state"
    if b"peer-key" in fields:
        state += "." + parts[1].decode("ascii")
    reply = request(manager, status, "reload-permit")
    # Match the exact signed statement installed by the node. Do not
    # overwrite the permit, its revision floor or either configuration.
    if (
        reply != b"permit revision=" + parts[2] + b" mask=" + parts[4]
        or read_private(Path(state)) != statement
        or permit_line(source) != statement
        or read_private(job.config) != data
        or read_private(accepted) != data
    ):
        raise Problem("permit reload unconfirmed, check status and the private log")
    print(reply.decode("ascii"))


def report(manager, job, status, as_json):
    fields = {
        "schema_version": 1,
        "manager": manager.manager,
        "installed": job is not None,
        "state": status.state,
        "pid": status.pid,
        "autostart": status.autostart,
        "restart_on_failure": bool(job and job.restart),
    }
    if as_json:
        print(json.dumps(fields, separators=(",", ":")))
    else:
        print(" ".join(f"{k}={v}" for k, v in fields.items() if k != "schema_version"))


def operate(manager, args):
    cmd = args.command
    accepted = manager.root / (args.name + ".accepted")
    if not exists(manager.unit):
        if cmd == "status":
            return report(manager, None, Status("unregistered"), args.json)
        if cmd == "uninstall":
            return
        if cmd != "install":
            raise Problem("service is not registered")
        job = Job(args.binary, node_config(manager, args.config), not args.no_restart)
        data = validate(job.binary, job.config)
        install(manager, job, accepted, data, args.autostart)
        return

    job = registered(manager)
    if cmd == "logs":
        return show_logs(manager.log, args.lines)
    status = installed_status(manager)
    if cmd == "status":
        return report(manager, job, status, args.json)
    if cmd == "stop":
        return stop(manager, status)
    if cmd == "uninstall":
        return uninstall(manager, status, accepted)
    if cmd == "disable":
        if status.autostart:
            manager.enable(False)
        return
    if job.binary != args.binary:
        raise Problem("use the installed executable or uninstall before moving it")
    if cmd != "metrics" and node_config(manager, job.config) != job.config:
        raise Problem("configuration path changed")
    if cmd == "install":
        if (
            job.config != config_path(args.config)
            or job.restart == args.no_restart
            or status.autostart != args.autostart
        ):
            raise Problem("name already registered with different settings")
        validate(job.binary, job.config)
    elif cmd == "reload":
        reload_job(manager, job, status, accepted, args.source)
    elif cmd == "reload-permit":
        reload_permit(manager, job, status, accepted)
    elif cmd == "restore":
        restore_job(manager, job, status, accepted)
    elif cmd == "metrics":
        export_metrics(args.binary, request(manager, status, "metrics"), args.format)
    elif cmd == "enable":
        validate(job.binary, job.config)
        ensure_log(manager.log)
        if not status.autostart:
            manager.enable(True)
    elif cmd == "restart" or status.state != "running":
        data = validate(job.binary, job.config)
        previous = read_private(accepted)
        ensure_log(manager.log)
        if cmd == "restart":
            stop(manager, status)
            status = manager.status()
        if status.state not in ("stopped", "failed"):
            raise Problem("service is changing state, retry after checking status")
        try:
            request(manager, status)
        except Rejected:
            stop(manager, manager.status())
            raise
        record_accepted(job, accepted, previous, data)


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "flayer service: invalid arguments (see --help)\n")


def arguments():
    parser = Parser(prog="flayer service", description=__doc__, allow_abbrev=False)
    parser.add_argument(
        "--binary", type=Path, action="append", required=True, help=argparse.SUPPRESS
    )
    commands = parser.add_subparsers(dest="command", required=True)
    check = commands.add_parser(
        "check", help="validate one private config or node directory offline"
    )
    check.add_argument("config", metavar="CONFIG")
    for name, help_text in {
        "install": "register, leaving the node stopped",
        "status": "show registration and runtime state",
        "logs": "show recent private lines for the service owner",
        "metrics": "request and export a fresh process snapshot",
        "start": "start the registered node",
        "stop": "stop now and retain the login setting",
        "restart": "validate then stop and start, closing current connections",
        "reload": "validate and apply supported changes to the running node",
        "reload-permit": "apply a newer signed path permit to a running entry or exit",
        "restore": "recover a stopped node's last accepted configuration",
        "enable": "request startup at user login",
        "disable": "remove login startup without stopping the node",
        "uninstall": "stop and unregister, preserving the source configuration",
    }.items():
        sub = commands.add_parser(name, help=help_text, allow_abbrev=False)
        sub.add_argument(
            "name",
            metavar="NAME",
            help="1-48 lowercase letters, digits, _ or -, start with a letter or digit",
        )
        if name == "install":
            sub.add_argument(
                "config",
                metavar="CONFIG",
                help="private config file or single node directory",
            )
            sub.add_argument(
                "--autostart", action="store_true", help="also enable login startup"
            )
            sub.add_argument(
                "--no-restart", action="store_true", help="do not retry on failure"
            )
        elif name == "status":
            sub.add_argument(
                "--json", action="store_true", help="machine-readable report"
            )
        elif name == "logs":
            sub.add_argument(
                "--lines", type=int, default=30, help="1–200 lines (default 30)"
            )
        elif name == "metrics":
            sub.add_argument("--format", choices=("json", "prometheus"), default="json")
        elif name == "reload":
            sub.add_argument(
                "--from",
                dest="source",
                metavar="FILE",
                help="stage a candidate beside the live file",
            )
    args = parser.parse_args()
    if (
        len(args.binary) != 1
        or (args.command in {"check", "install"} and not args.config)
        or (args.command == "reload" and args.source == "")
        or (args.command != "check" and not re.fullmatch(NAME, args.name))
        or (args.command == "logs" and not 1 <= args.lines <= 200)
    ):
        parser.error("")
    args.binary = args.binary[0]
    return args


def main():
    args = arguments()
    try:
        os.umask(0o077)
        if os.getuid() != os.geteuid():
            raise Problem("use your own unprivileged account")
        if args.command == "check":
            validate(args.binary, config_path(args.config))
            print("Configuration OK")
            return 0
        home = absolute(Path.home().resolve(strict=True))
        if sys.platform == "linux":
            manager = Systemd(home, args.name)
        elif sys.platform == "darwin":
            manager = Launchd(home, args.name)
        else:
            raise Problem("requires Linux systemd --user or a macOS graphical login")
        with locked(manager.root):
            operate(manager, args)
        if args.command not in {"status", "logs", "metrics"}:
            print(f"service {args.command} OK")
        return 0
    except Problem as exc:
        print("flayer service:", exc, file=sys.stderr)
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.TimeoutExpired):
        print(
            "flayer service: check files, permissions and manager state",
            file=sys.stderr,
        )
    return 1


if __name__ == "__main__":
    sys.exit(main())
