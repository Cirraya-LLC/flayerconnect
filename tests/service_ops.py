"""Exercise both user managers in a private HOME, with real loopback forwarding."""

import json
import os
import plistlib
import shlex
import shutil
import signal
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

from integration import LOCAL, check, expect_quiet, ports, udp_roundtrip

TOOLS = Path(__file__).resolve().parents[1] / "tools"
NAME = "test-1"
# PATH contains only these two clients and python3. They ask the test process
# to run a job so that all children are reaped even after a failed assertion.
CLIENT = """#!/usr/bin/env python3
import json, os, socket, sys
os.chdir(os.environ["HOME"])
with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
    sock.connect("manager")
    sock.sendall(json.dumps(sys.argv[1:]).encode() + b"\\n")
    code, out = json.loads(sock.makefile("rb").readline())
    print(out)
    if code == 113:
        print("Could not find service", file=sys.stderr)
    print("private-test", file=sys.stderr)
    sys.exit(code)
"""
# Match the installed script's import path before overriding sys.platform.
SIMULATE = """import os, runpy, sys
_, platform, script, *args = sys.argv
sys.path[0] = os.path.dirname(script)
main = runpy.run_path(script)['main']
sys.argv = [script, *args]
sys.platform = platform
sys.exit(main())
"""


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        try:
            result = self.server.fixture.command(json.loads(self.rfile.readline()))
        except (AssertionError, OSError, KeyError, ValueError) as exc:
            self.server.fixture.error = exc
            result = (1, "")
        self.wfile.write(json.dumps(result).encode() + b"\n")


class Manager:
    def __init__(self, home, platform, binary):
        self.platform = platform
        self.linux = platform == "linux"
        self.home = home
        self.path = home / "fake"
        self.path.mkdir()
        for manager in ("launchctl", "systemctl"):
            client = self.path / manager
            client.write_text(CLIENT)
            client.chmod(0o700)
        (self.path / "python3").symlink_to(sys.executable)
        self.binary = home / ("bin $%n" if self.linux else 'bin $"%n') / "flayer"
        self.binary.parent.mkdir()
        shutil.copyfile(binary, self.binary)
        self.binary.chmod(0o700)
        tools = self.binary.parent / "share/flayer/tools"
        tools.mkdir(parents=True)
        self.script = tools / "service.py"
        for name in (
            "service.py",
            "service_files.py",
            "service_managers.py",
            "service_reload.py",
            "service_runtime.py",
            "metrics.py",
            "metrics_fields.py",
            "metrics_network.py",
        ):
            shutil.copyfile(TOOLS / name, tools / name)
        self.cfg = home / 'private-test "$USER" %n & \\ cfg/flayer.local.conf'
        self.cfg.parent.mkdir()
        self.xdg = home / ".config"
        if self.linux:
            self.label = f"flayer-{NAME}.service"
            self.unit = self.xdg / "systemd/user" / self.label
            self.root = self.xdg / "flayer/services"
        else:
            self.label = f"org.flayerconnect.{NAME}"
            self.target = f"gui/{os.getuid()}/{self.label}"
            self.root = home / "Library/Application Support/FlayerConnect/services"
            self.unit = self.root / (self.label + ".plist")
            self.login = home / "Library/LaunchAgents" / self.unit.name
        self.log = self.root / (NAME + ".log")
        self.foreign = self.enabled = self.loaded = False
        self.child = self.error = self.fail = self.concurrent = None
        self.edit_on_start = self.edit_on_reload = None
        self.fail_reload_status = False
        self.restart_on_file = None
        self.signals = 0
        self.hangups = 0
        self.hangup_reply = None
        self.restart_on_hangup = False

    def __enter__(self):
        # A relative Unix socket name also works with very long macOS temp paths.
        cwd = Path.cwd()
        try:
            os.chdir(self.home)
            self.server = socketserver.UnixStreamServer("manager", Handler)
        finally:
            os.chdir(cwd)
        self.server.fixture = self
        self.thread = threading.Thread(target=self.server.serve_forever, args=(0.02,))
        self.thread.start()
        return self

    def __exit__(self, *_):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()
        self.stop()

    def stop(self):
        if self.child:
            self.child.terminate()
            try:
                self.child.wait(timeout=3)
            finally:
                if self.child.poll() is None:
                    self.child.kill()
                    self.child.wait()
            self.child = None

    def start(self):
        check(self.child is None, "duplicate start")
        if self.linux:
            fields = dict(
                row.split("=", 1)
                for row in self.unit.read_text().splitlines()
                if "=" in row
            )
            cmd = fields["ExecStart"]
            check(cmd.startswith(":"), "environment expansion")
            argv = shlex.split(cmd[1:].replace("%%", "%"))
            log = Path(
                fields["StandardOutput"].removeprefix("append:").replace("%%", "%")
            )
            check(
                fields["StandardError"] == "inherit" and fields["UMask"] == "0077",
                "unsafe logging",
            )
        else:
            plist = plistlib.loads(self.unit.read_bytes())
            check(
                plist["Label"] == self.label and plist["Umask"] == 0o077,
                "incorrect job",
            )
            argv = plist["ProgramArguments"]
            log = Path(plist["StandardOutPath"])
            check(plist["StandardErrorPath"] == str(log), "missing error log")
        check(
            argv == [str(self.binary), "run", str(self.cfg)] and log == self.log,
            "bad quoting",
        )
        if self.edit_on_start:
            self.cfg.write_text(self.edit_on_start)
            self.edit_on_start = None
        with log.open("ab") as output:
            self.child = subprocess.Popen(
                argv, stdout=output, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL
            )
        self.loaded = True

    def status(self):
        if self.restart_on_file and self.cfg.read_text() == self.restart_on_file:
            self.restart_on_file = None
            self.child.kill()
            self.stop()
            self.start()
        if self.child and self.child.poll() is not None:
            self.child = None
        pid = self.child.pid if self.child else 0
        unit = "private-test" if self.foreign else str(self.unit)
        if self.linux:
            if not self.unit.exists():
                return 4, "LoadState=not-found\nActiveState=inactive\nMainPID=0"
            return 0, (
                f"LoadState=loaded\nFragmentPath={unit}\nDropInPaths=\nNeedDaemonReload=no\n"
                f"ActiveState={'active' if pid else 'inactive'}\nMainPID={pid}\n"
                f"UnitFileState={'enabled' if self.enabled else 'disabled'}"
            )
        if not self.loaded:
            return 113, ""
        info = f"\tpid = {pid}\n\tstate = running" if pid else "\tstate = not running"
        return 0, f"{self.target} = {{\n\tpath = {unit}\n{info}\n}}"

    def command(self, args):
        if self.linux:
            check(args[:2] == ["--user", "--no-pager"], "not user-scoped")
            args = args[2:]
            if args[0] != "daemon-reload":
                check(args[-1] == self.label, "unexpected unit")
        elif args[0] == "bootstrap":
            check(args[1:] == [f"gui/{os.getuid()}", str(self.unit)], "bad bootstrap")
        else:
            check(args[-1] == self.target, "wrong login domain")
        cmd = args[0]
        if self.fail == cmd:
            self.fail = None
            if cmd == "enable":
                self.enabled = True  # simulate a partial systemctl enable
            return 1, "private-test"
        if cmd in ("show", "print"):
            return self.status()
        if cmd in ("bootstrap", "kickstart", "start"):
            self.start()
        elif cmd in ("bootout", "stop"):
            self.stop()
            self.loaded = False
        elif cmd in ("enable", "disable"):
            self.enabled = cmd == "enable"
        elif cmd == "kill":
            name = args[-2].removeprefix("--signal=")
            check(name in ("SIGUSR1", "SIGUSR2", "SIGHUP"), "unknown signal")
            opts = ["--kill-whom=main", "--signal=" + name] if self.linux else [name]
            check(args[1:-1] == opts, "signal target")
            self.signals += int(name == "SIGUSR2")
            if name == "SIGHUP":
                self.hangups += 1
                if self.fail == name:
                    self.fail = None
                    return 1, "private-test"
                if self.restart_on_hangup:
                    self.restart_on_hangup = False
                    self.stop()
                    self.start()
                    return 0, ""
                if self.hangup_reply is not None:
                    with self.log.open("ab") as log:
                        log.write(self.hangup_reply)
                    self.hangup_reply = None
                    return 0, ""
            if self.concurrent:
                self.cfg.write_text(self.concurrent)
                self.concurrent = None
                return 1, "private-test"
            if self.edit_on_reload and name == "SIGUSR2":
                content, mode = self.edit_on_reload
                self.cfg.write_text(content)
                self.cfg.chmod(mode)
                self.edit_on_reload = None
            self.child.send_signal(getattr(signal, name))
            if name == "SIGUSR2" and self.fail_reload_status:
                self.fail_reload_status = False
                self.fail = "show" if self.linux else "print"
        else:
            check(cmd == "daemon-reload", "unexpected manager action")
        return 0, ""

    def cli(self, *args, code=0):
        if self.platform == sys.platform:
            command = [self.binary, "service"]
        else:
            command = [
                sys.executable,
                "-BEs",
                "-X",
                "utf8",
                "-c",
                SIMULATE,
                self.platform,
                self.script,
                "--binary",
                self.binary,
            ]
        result = subprocess.run(
            [*command, *args],
            cwd=self.home,
            env=dict(
                os.environ,
                HOME=str(self.home),
                PATH=str(self.path),
                XDG_CONFIG_HOME=str(self.xdg),
            ),
            capture_output=True,
            text=True,
            check=False,
            timeout=16,
        )
        if self.error:
            raise self.error
        for token in ("private-test", str(self.home), LOCAL, "$USER"):
            check(token not in result.stdout + result.stderr, "private output")
        check(
            result.returncode == code,
            f"{args[0]}: {result.returncode}, {result.stdout}, {result.stderr}",
        )
        return result.stdout

    def inspect(self, state, auto=False, restart=True):
        status = json.loads(self.cli("status", NAME, "--json"))
        check(
            status["schema_version"] == 1 and status["state"] == state, "wrong status"
        )
        check(status["installed"] == (state != "unregistered"), "registration")
        check(
            status["autostart"] == auto and status["restart_on_failure"] == restart,
            "wrong policy",
        )
        check(status["pid"] == (self.child.pid if self.child else None), "wrong PID")


def restore(f, initial):
    accepted = f.root / (NAME + ".accepted")
    check(accepted.read_text() == initial, "wrong last accepted settings")
    damaged = "role private-test\n"
    f.cfg.write_text(damaged)
    accepted.write_text("invalid\n")
    f.cli("restore", NAME, code=1)
    check(f.cfg.read_text() == damaged, "overwrote config with broken backup")
    accepted.write_text(initial)
    before = set(f.root.glob(NAME + ".rejected-*"))
    f.cli("restore", NAME)
    f.cli("restore", NAME)
    (saved,) = set(f.root.glob(NAME + ".rejected-*")) - before
    check(
        saved.read_text() == damaged and not saved.stat().st_mode & 0o077,
        "lost broken file",
    )
    check(f.cfg.read_text() == initial, "failed to restore last accepted settings")
    f.cfg.unlink()
    f.cfg.symlink_to(accepted)
    f.cli("restore", NAME, code=1)
    check(f.cfg.is_symlink(), "followed a symlink while recovering")
    f.cfg.unlink()
    f.cli("restore", NAME)
    check(
        f.cfg.read_text() == initial and not f.cfg.stat().st_mode & 0o077,
        "missing config recovery",
    )
    f.inspect("stopped", auto=True)


def exchange(client, backend):
    client.sendall(b"A")
    check(backend.recv(1) == b"A", "forward failed")
    backend.sendall(b"B")
    check(client.recv(1) == b"B", "return failed")


def check_logs(f):
    f.cli("logs", NAME, "--lines", "0", code=2)
    f.cli("logs", NAME, "--lines", "201", code=2)
    f.cli("metrics", NAME, code=1)
    f.cli("metrics", NAME, "--format", "private-test", code=2)
    f.log.unlink()
    f.log.symlink_to(f.cfg)
    f.cli("logs", NAME, code=1)
    f.log.unlink()
    with f.log.open("wb") as output:
        output.write(b"old private-test\n")
        output.seek(32 * 1024 * 1024)
        output.write(b"\nexcluded\n" + b"x" * 4096 + b"\n\x1b[31mred\x07\r\npartial")
    f.log.chmod(0o644)
    f.cli("logs", NAME, code=1)
    f.log.chmod(0o600)
    output = f.cli("logs", NAME, "--lines", "2")
    check(
        output.isascii() and not any(ord(c) < 32 and c != "\n" for c in output),
        "unsafe terminal output",
    )
    check(
        [json.loads(s) for s in output.splitlines()]
        == ["x" * 1024 + "...", "\x1b[31mred\x07\r"],
        "tail bounds",
    )
    with f.log.open("ab") as log:
        log.write(b"\nsnapshot version=1 role=relay\nsummary bytes=1 active=0\n")


def check_reserved_paths(f, initial):
    # Even a valid private config can collide with the service log or another
    # registration's accepted copy. Include a directory alias and a hard link.
    alias = f.home / "record-alias"
    alias.symlink_to(f.root, target_is_directory=True)
    other = f.root / "other.accepted"
    for path in (f.log, other):
        path.write_text(initial)
        path.chmod(0o600)
    hardlink = f.cfg.with_name("hardlink")
    hardlink.hardlink_to(other)
    f.cli("install", NAME, hardlink, code=1)
    hardlink.unlink()
    for path in (f.log, other, alias / other.name):
        f.cli("install", NAME, path, code=1)
        check(not f.unit.exists() and not f.child, "registered an internal file")
        check(path.read_text() == initial, "overwrote a service file")
    other.unlink()
    f.log.unlink()


def check_acknowledged_edit(f, initial, changed):
    # The manager actually starts/reloads a valid third version. Neither the
    # unconfirmed candidate nor the unrelated edit may replace the saved copy.
    accepted = f.root / (NAME + ".accepted")
    current = initial + "# replaced before the process read it\n"
    candidate = f.cfg.with_name("proposed")
    candidate.write_text(changed)
    candidate.chmod(0o600)
    pid = f.child.pid
    alias = f.cfg.with_name(f.cfg.name.upper())
    if alias.exists() and alias.samefile(f.cfg):
        count = f.signals
        f.cli("reload", NAME, "--from", alias, code=1)
        check(f.signals == count, "accepted a case alias for the live file")
    for edit in ((current, 0o600), (changed, 0o644)):
        before = f.log.stat().st_size
        f.edit_on_reload = edit
        f.cli("reload", NAME, "--from", candidate, code=1)
        check(f.child.pid == pid and f.edit_on_reload is None, "reload did not run")
        with f.log.open("rb") as log:
            log.seek(before)
            check(
                b"reloaded\n" in log.read(65536).splitlines(keepends=True),
                "missing acknowledgement",
            )
        check(f.cfg.read_text() == edit[0], "overwrote the later edit")
        check(accepted.read_text() == initial, "saved the wrong reload candidate")
        f.cfg.chmod(0o600)
        f.cfg.write_text(initial)
    f.cfg.write_text(changed)
    f.edit_on_start = current
    f.cli("restart", NAME, code=1)
    check(f.child.pid != pid and f.edit_on_start is None, "restart did not run")
    check(f.cfg.read_text() == current, "overwrote the later startup edit")
    check(accepted.read_text() == initial, "saved the wrong startup candidate")
    f.inspect("running")
    f.cfg.write_text(initial)


def test(f):
    with (
        socket.create_server((LOCAL, 0)) as first,
        socket.create_server((LOCAL, 0)) as second,
    ):
        first.settimeout(3)
        second.settimeout(3)
        (port,) = ports(socket.SOCK_STREAM, 1)

        def mapping(target, listen=port):
            return f"map tcp {LOCAL}:{listen} {LOCAL}:{target.getsockname()[1]}\n"

        initial = "role forward\n" + mapping(first)
        changed = "role forward\n" + mapping(second)
        collision = changed + mapping(first, second.getsockname()[1])
        f.cfg.write_text(initial)
        f.cfg.chmod(0o644)
        invoke = f.cli
        invoke("check", f.cfg, code=1)
        f.cfg.chmod(0o600)
        invoke("check", f.cfg.parent)
        invoke("check", f.cfg)
        check(not f.root.exists(), "check wrote state")
        if f.linux:
            saved = f.binary
            f.binary = saved.with_name("can't-exec")
            shutil.copy2(saved, f.binary)
            invoke("install", NAME, f.cfg, code=1)
            check(not f.unit.exists(), "systemd-incompatible executable")
            f.binary = saved
        link = f.cfg.with_name("link")
        link.symlink_to(f.cfg)
        invoke("install", NAME, link, code=1)
        pipe = f.cfg.with_name("pipe")
        os.mkfifo(pipe, 0o600)
        invoke("check", pipe, code=1)
        invoke("check", "", code=2)
        invoke("install", NAME, "", code=2)
        invoke("reload", NAME, "--from", "", code=2)
        invoke("reload-permit", NAME, "--from", f.cfg, code=2)
        invoke("install", "../private-test", f.cfg, code=2)
        invoke("--binary", f.binary, "check", f.cfg, code=2)
        invoke("status", "x\nprivate-test", code=2)
        f.inspect("unregistered", restart=False)
        check_reserved_paths(f, initial)
        f.unit.parent.mkdir(parents=True, exist_ok=True)
        f.unit.symlink_to(f.cfg)
        invoke("install", NAME, f.cfg, code=1)
        invoke("uninstall", NAME, code=1)
        check(f.unit.is_symlink() and f.cfg.read_text() == initial, "followed symlink")
        f.unit.unlink()

        f.fail = "enable" if f.linux else "print"
        invoke("install", NAME, f.cfg, "--autostart", code=1)
        check(
            not f.unit.exists() and not f.enabled and not f.child,
            "failed install survived",
        )
        invoke("install", NAME, f.cfg.parent, "--autostart")
        f.inspect("stopped", auto=True)
        check_logs(f)
        for path in (f.log, f.unit, f.root, f.root / (NAME + ".accepted")):
            check(not path.stat().st_mode & 0o077, "insecure file")
        original = f.unit.read_bytes()
        if f.linux:
            for text in (b"Restart=on-failure", b"StartLimitBurst=4", b"RestartSec=15"):
                check(text in original, "restart limits")
        else:
            plist = plistlib.loads(original)
            check(
                plist["KeepAlive"] == {"SuccessfulExit": False}
                and plist["ThrottleInterval"] >= 10,
                "restart throttle",
            )
            check(f.login.read_bytes() == original, "login item")
        invoke("install", NAME, f.cfg, "--autostart")
        invoke("install", NAME, f.cfg, "--no-restart", code=1)
        invoke("reload", NAME, code=1)
        f.fail = "start" if f.linux else "bootstrap"
        invoke("start", NAME, code=1)
        f.inspect("stopped", auto=True)
        with socket.create_server((LOCAL, port)):
            invoke("start", NAME, code=1)
        f.inspect("stopped", auto=True)
        invoke("start", NAME)
        pid = f.child.pid
        invoke("reload-permit", NAME, code=1)
        check(not f.hangups, "sent SIGHUP to a direct forwarder")
        invoke("start", NAME)
        f.inspect("running", auto=True)
        invoke("disable", NAME)
        invoke("disable", NAME)
        f.inspect("running")
        f.foreign = True
        invoke("uninstall", NAME, code=1)
        f.foreign = False
        f.unit.write_bytes(original + b"\n")
        invoke("stop", NAME, code=1)
        f.unit.write_bytes(original)
        check(f.child.pid == pid, "operation restarted active node")

        candidate = f.cfg.with_name("next conf")
        candidate.write_text(changed)
        candidate.chmod(0o600)
        with (
            socket.create_connection((LOCAL, port), timeout=3) as client,
            first.accept()[0] as backend,
        ):
            backend.settimeout(3)
            exchange(client, backend)
            sample = json.loads(invoke("metrics", NAME))
            check(
                sample["role"] == "forward" and sample["summary"]["opened"] == 1,
                "stale metrics",
            )
            prom = invoke("metrics", NAME, "--format", "prometheus")
            check(
                'flayer_opened_total{role="forward"} 1' in prom.splitlines(),
                "wrong Prometheus sample",
            )
            f.fail = "kill"
            check(not invoke("metrics", NAME, code=1), "served stale metrics on denial")
            f.cfg.write_text("role private-test\n")
            invoke("reload", NAME, code=1)
            check(f.cfg.read_text() == initial and f.signals == 0, "invalid reload")
            rejected = list(f.root.glob(NAME + ".rejected-*"))
            check(
                len(rejected) == 1 and rejected[0].read_text() == "role private-test\n",
                "lost edit",
            )
            f.fail = "kill"
            invoke("reload", NAME, "--from", candidate, code=1)
            check(f.cfg.read_text() == initial, "permission failure did not roll back")
            invoke("reload", NAME, "--from", candidate)
            check(
                f.cfg.read_text() == changed and f.child.pid == pid, "reload restarted"
            )
            exchange(client, backend)
            with (
                socket.create_connection((LOCAL, port), timeout=3) as new_client,
                second.accept()[0] as new_backend,
            ):
                new_backend.settimeout(3)
                exchange(new_client, new_backend)
                candidate.write_text(collision)
                invoke("reload", NAME, "--from", candidate, code=1)
                check(
                    f.cfg.read_text() == changed and candidate.read_text() == collision,
                    "rejection rollback",
                )
                exchange(new_client, new_backend)
                exchange(client, backend)
                f.concurrent = changed + "# concurrent edit\n"
                invoke("reload", NAME, "--from", candidate, code=1)
                check(
                    f.cfg.read_text().endswith("# concurrent edit\n"),
                    "concurrent edit lost",
                )
                f.cfg.write_text(changed)

                # The child applies the change, but the final PID check fails.
                # Do not turn a transient manager outage into an implicit
                # backend switch on the next restart.
                accepted = f.root / (NAME + ".accepted")
                candidate.write_text(initial)
                f.fail_reload_status = True
                invoke("reload", NAME, "--from", candidate, code=1)
                check(
                    f.cfg.read_text() == initial and accepted.read_text() == changed,
                    "unconfirmed reload replaced the live or saved file",
                )
                with (
                    socket.create_connection((LOCAL, port), timeout=3) as probe,
                    first.accept()[0] as active,
                ):
                    active.settimeout(3)
                    exchange(probe, active)
                exchange(new_client, new_backend)
                count = f.signals
                invoke("reload", NAME, "--from", candidate, code=1)
                check(f.signals == count, "overwrote an unconfirmed change")
                invoke("reload", NAME)
                check(accepted.read_text() == initial, "retry did not save the change")
                check(f.child.pid == pid, "replaced process")
        invoke("restart", NAME)
        check(f.child.pid != pid, "restart did not replace process")
        with (
            socket.create_connection((LOCAL, port), timeout=3) as client,
            first.accept()[0] as backend,
        ):
            exchange(client, backend)
        check_acknowledged_edit(f, initial, changed)
        # A manager can restart the node once the candidate is visible,
        # before the controller has even sent a signal to the old PID.
        candidate.write_text(changed)
        pid, count = f.child.pid, f.signals
        f.restart_on_file = changed
        invoke("reload", NAME, "--from", candidate, code=1)
        check(f.child.pid != pid and f.signals == count, "signalled replacement node")
        check(f.cfg.read_text() == changed, "reverted a new node's live settings")
        f.inspect("running")
        with (
            socket.create_connection((LOCAL, port), timeout=3) as client,
            second.accept()[0] as backend,
        ):
            backend.settimeout(3)
            exchange(client, backend)
        invoke("enable", NAME)
        invoke("stop", NAME)
        invoke("stop", NAME)
        f.inspect("stopped", auto=True)
        restore(f, initial)
        f.log.unlink()
        invoke("start", NAME)
        f.cfg.unlink()
        invoke("restore", NAME, code=1)
        check(not f.cfg.exists(), "restored a file while running")
        invoke("restart", NAME, code=1)
        f.inspect("running", auto=True)
        if f.linux:
            f.fail = "daemon-reload"
            invoke("uninstall", NAME, code=1)
            f.inspect("stopped", auto=True)
        else:
            f.login.write_bytes(b"private-test")
            invoke("uninstall", NAME, code=1)
            check(f.child is not None and f.login.exists(), "removed wrong login item")
            f.login.write_bytes(original)
        invoke("uninstall", NAME)
        check(not f.unit.exists() and not f.child and not f.enabled, "residual job")
        check(f.linux or not f.login.exists(), "residual login setting")
        invoke("uninstall", NAME)
        f.inspect("unregistered", restart=False)
        f.cfg.write_text(initial)
        f.cfg.chmod(0o600)
        invoke("install", NAME, f.cfg, "--no-restart")
        f.inspect("stopped", restart=False)
        invoke("uninstall", NAME)
        check(f.cfg.read_text() == initial, "removed user input")


def test_permit(f, role, device, backend, client):
    def native(*args):
        result = subprocess.run(
            [f.binary, *args], capture_output=True, text=True, timeout=8, check=False
        )
        check(result.returncode == 0, "native permit fixture setup")
        return result.stdout.strip()

    # Bind both long-lived sockets before choosing ports for the subprocesses.
    # A UDP connect() can otherwise take the peer's port while it is starting.
    backend.bind((LOCAL, 0))
    client.bind((LOCAL, 0))
    origin = backend.getsockname()[1]
    app, left, right = ports(socket.SOCK_DGRAM, 3)
    plan, bundle = f.home / "plan", f.home / "pair"
    auth = "auth device\n" if device else ""
    plan.write_text(
        f"protocol udp\n{auth}probe-ms 75\nservice {LOCAL}:{app} {LOCAL}:{origin}\n"
        f"path 1 local {LOCAL}:{left} {LOCAL}:{right}\nrule {LOCAL}/32 best 1\n"
    )
    native("pair", plan, bundle)
    node = bundle / role
    other = bundle / ("exit" if role == "entry" else "entry")
    f.cfg = node / "flayer.local.conf"
    service = native("device-id", node) if device else native("id", node / "tunnel.key")
    signer = f.home / "issuer"
    issuer = native("signer", signer)
    grant = node / "permit"
    state = Path(str(f.cfg) + ".permit-state" + ("." + service if device else ""))

    def publish(revision, paths):
        expiry = int(time.time()) + 180
        statement = native("grant", signer, service, str(revision), str(expiry), paths)
        candidate = node / "next"
        candidate.write_text(statement + "\n")
        candidate.chmod(0o644)  # A signed statement is public.
        candidate.replace(grant)
        return statement

    peer_log = f.home / "peer.log"
    peer_log.touch(mode=0o600)

    def wait_paths(event, count):
        # The receiving endpoint can confirm its own probe before its peer.
        # Wait for both directions, including the remote loss detection.
        until = time.monotonic() + 8
        while True:
            local = f.log.read_text().count(event)
            remote = peer_log.read_text().count(event)
            if min(local, remote) >= count:
                return
            status = f.child.poll(), peer.poll()
            if status != (None, None) or time.monotonic() >= until:
                raise AssertionError(
                    f"expected {count} × {event.strip()}, got {role}={local}, "
                    f"peer={remote}, exit codes={status}"
                )
            time.sleep(0.03)

    def reload_permit(ack=None):
        output = f.cli("reload-permit", NAME, code=0 if ack else 1)
        if ack:
            check(
                output.splitlines() == [f"permit {ack}", "service reload-permit OK"],
                "missing or incorrect permit acknowledgement",
            )
        else:
            check(not output, "leaked a rejected permit acknowledgement")

    f.cli("install", NAME, node)
    f.cli("start", NAME)
    reload_permit()
    check(not f.hangups, "signalled an endpoint without a permit")
    f.cli("uninstall", NAME)
    initial = publish(1, "1")
    config = f.cfg.read_text() + f"  permit\t{issuer} permit  # signed grant\n"
    f.cfg.write_text(config)
    f.cli("check", node)
    f.cli("install", NAME, node)
    reload_permit()
    check(not f.hangups, "signalled a stopped endpoint")
    if role == "entry":
        # An independent edit during startup can leave a different role
        # running even after the operator puts the accepted file back.
        f.edit_on_start = f"role forward\nmap udp {LOCAL}:{app} {LOCAL}:{origin}\n"
        f.cli("start", NAME, code=1)
        f.cfg.write_text(config)
        f.inspect("running")
        reload_permit()
        check(not f.hangups, "signalled a different live role")
        f.cli("stop", NAME)
    with (
        peer_log.open("wb") as output,
        subprocess.Popen(
            [f.binary, "run", other],
            stdin=subprocess.DEVNULL,
            stdout=output,
            stderr=subprocess.STDOUT,
        ) as peer,
    ):
        try:
            backend.settimeout(4)
            client.connect((LOCAL, app))
            client.settimeout(4)
            f.cli("start", NAME)
            pid = f.child.pid
            wait_paths("path-up id=1 ", 1)
            udp_roundtrip(client, backend, b"authorized")
            reload_permit()  # The running process rejects its current revision.
            check(
                f.hangups == 1
                and "reload-rejected stale permit revision" in f.log.read_text(),
                "stale permit not rejected by running node",
            )
            grant.write_text("invalid private-test\n")
            reload_permit()
            denied = publish(2, "none")
            f.cfg.write_text(config + "# pending\n")
            reload_permit()
            check(f.hangups == 1, "signalled an unvalidated change")
            f.cfg.write_text(config)
            f.cli("reload", NAME)
            check(
                f.hangups == 1 and state.read_text() == initial,
                "config applied new grant",
            )
            udp_roundtrip(client, backend, b"only-config-reloaded")

            f.fail = "SIGHUP"
            reload_permit()
            # A stale line, incorrect mask or a fabricated acknowledgement alone
            # cannot establish that this statement was installed.
            for mask in (1, 0):
                f.hangup_reply = f"permit revision=2 mask={mask}\n".encode()
                reload_permit()
                check(f.hangup_reply is None, "missing simulated signal")
            check(state.read_text() == initial, "service command advanced permit floor")
            reload_permit("revision=2 mask=0")
            check(state.read_text() == denied, "wrong persisted permit")
            client.send(b"denied")
            expect_quiet(backend)
            wait_paths("path-down id=1\n", 1)
            publish(3, "1")
            reload_permit("revision=3 mask=1")
            wait_paths("path-up id=1 ", 2)
            udp_roundtrip(client, backend, b"allowed-again")
            check(f.child.pid == pid and f.cfg.read_text() == config, "replaced node")
            if device:
                pin = next(
                    row for row in config.splitlines() if row.startswith("peer-key ")
                )
                f.cfg.write_text(config.replace(pin, "peer-key revoked"))
                f.cli("reload", NAME)
                count = f.hangups
                publish(4, "1")
                reload_permit()
                check(f.hangups == count, "signalled a revoked peer")
                client.send(b"revoked")
                expect_quiet(backend)
                f.cfg.write_text(config)
                f.cli("reload", NAME)

            # A replacement can load a valid permit at startup and emit exactly
            # the expected line. The PID change must still fail confirmation.
            latest = publish(5, "none")
            f.restart_on_hangup = True
            reload_permit()
            check(
                f.child.pid != pid and state.read_text() == latest,
                "replacement did not load the new permit",
            )
            check(
                (f.root / (NAME + ".accepted")).read_text() == config, "changed backup"
            )
            f.cli("uninstall", NAME)
        finally:
            peer.terminate()
            try:
                peer.wait(timeout=3)
            except subprocess.TimeoutExpired:
                peer.kill()
                raise


def run(binary, platforms):
    device = json.loads(subprocess.check_output([binary, "version", "--json"]))[
        "device_tls"
    ]
    for platform in platforms:
        check(platform in ("linux", "darwin"), "unknown manager fixture")
        with (
            tempfile.TemporaryDirectory(prefix="flayer $%n ") as tmp,
            Manager(Path(tmp).resolve(), platform, binary) as fixture,
        ):
            test(fixture)
        for role in ("entry", "exit"):
            with (
                tempfile.TemporaryDirectory(prefix="flayer permit ") as tmp,
                Manager(Path(tmp).resolve(), platform, binary) as fixture,
                socket.socket(type=socket.SOCK_DGRAM) as backend,
                socket.socket(type=socket.SOCK_DGRAM) as client,
            ):
                test_permit(fixture, role, device and role == "entry", backend, client)
        print(platform, "user manager fixture and loopback OK")


if __name__ == "__main__":
    run(Path(sys.argv[1]).resolve(), sys.argv[2:] or ("linux", "darwin"))
