"""Render, validate and control systemd user units and launchd login agents."""

import json
import os
import plistlib
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from xml.parsers.expat import ExpatError

if __package__:
    from . import service_files as files
else:
    import service_files as files


class ManagerRefused(files.Problem):
    """The manager explicitly declined the operation."""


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
        raise files.Problem(
            "cannot run command or timed out, check the user session and PATH"
        ) from exc
    if result.returncode and not inspect:
        if args[1] == "check":
            raise files.Problem(
                "configuration rejected, run flayer doctor CONFIG privately"
            )
        if result.returncode < 0:
            raise files.Problem("manager command interrupted, check service status")
        raise ManagerRefused(
            "user manager refused the operation, check permissions and status"
        )
    return result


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
            raise files.Problem("XDG_CONFIG_HOME must be absolute")
        base = files.absolute(base)
        self.root = base / "flayer/services"
        self.unit = base / "systemd/user" / f"flayer-{name}.service"
        self.log = self.root / f"{name}.log"

    def render(self, job):
        # systemd 252 validates argv[0] after unquoting. The remaining
        # arguments, including the configuration path, allow these characters.
        if any(c in str(job.binary) for c in "'\"\\"):
            raise files.Problem(
                "use a systemd executable path without quotes or backslashes"
            )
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
            raise files.Problem("cannot query systemd, check the user session")
        if (
            fields.get("FragmentPath") != str(self.unit)
            or fields.get("LoadState") != "loaded"
            or fields.get("DropInPaths")
            or fields.get("NeedDaemonReload") != "no"
            or fields.get("UnitFileState") not in {"enabled", "disabled"}
        ):
            raise files.Problem("unexpected systemd unit, overrides or pending changes")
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
        except files.Problem:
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
        enabled = files.exists(self.login)
        if enabled:
            files.directory(self.login.parent)
            if not files.exists(self.unit) or files.read_private(
                self.login
            ) != files.read_private(self.unit):
                raise files.Problem("login item conflicts with this registration")
        result = call("launchctl", "print", self.target, inspect=True)
        if result.returncode == 113 and "Could not find service" in result.stderr:
            return Status(autostart=enabled)
        if result.returncode:
            raise files.Problem(
                "cannot query launchd, check the graphical login session"
            )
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
            raise files.Problem("unknown launchd job or unrecognized launchctl output")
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
        files.directory(self.login.parent, create=enabled)
        if enabled:
            files.publish(self.login, files.read_private(self.unit))
        else:
            if files.read_private(self.login) != files.read_private(self.unit):
                raise files.Problem("refusing to remove a modified login item")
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


def registered(manager):
    files.directory(manager.unit.parent)
    data = files.read_private(manager.unit)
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
        raise files.Problem("refusing a foreign or modified registration") from exc


def installed_status(manager):
    status = manager.status()
    if manager.manager == "systemd" and not status.loaded:
        raise files.Problem(
            "systemd has not loaded this registration, check XDG_CONFIG_HOME"
        )
    return status
