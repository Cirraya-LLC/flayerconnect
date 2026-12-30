"""Manage a single FlayerConnect node with the current user's service manager."""

import argparse
import json
import os
import re
import subprocess
import sys
from contextlib import ExitStack
from pathlib import Path

if __package__:
    from . import service_files as files
    from . import service_managers as managers
    from . import service_reload as reloads
    from . import service_runtime as runtime
else:
    import service_files as files
    import service_managers as managers
    import service_reload as reloads
    import service_runtime as runtime

# The control CLI also imports these filesystem helpers from service.
Problem = files.Problem
absolute = files.absolute
directory = files.directory
private_info = files.private_info
publish = files.publish
read_private = files.read_private

NAME = r"[a-z0-9][a-z0-9_-]{0,47}"


def install(manager, job, accepted, data, enabled):
    unit = manager.render(job)
    directory(manager.unit.parent, create=True)
    if manager.status().loaded or files.exists(accepted):
        raise Problem("another registration exists under this name")
    with ExitStack() as rollback:
        if not files.exists(manager.log):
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
        state = managers.installed_status(manager)
        if state.autostart or state.state != "stopped":
            raise Problem("unexpected existing job or startup policy")
        if enabled:
            manager.enable(True)
        rollback.pop_all()


def uninstall(manager, status, accepted):
    data = read_private(manager.unit)
    if files.exists(accepted):
        private_info(accepted.lstat())
    runtime.stop(manager, status)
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
    if not files.exists(manager.unit):
        if cmd == "status":
            return report(manager, None, managers.Status("unregistered"), args.json)
        if cmd == "uninstall":
            return
        if cmd != "install":
            raise Problem("service is not registered")
        job = managers.Job(
            args.binary, files.node_config(manager, args.config), not args.no_restart
        )
        data = reloads.validate(job.binary, job.config)
        install(manager, job, accepted, data, args.autostart)
        return

    job = managers.registered(manager)
    if cmd == "logs":
        return runtime.show_logs(manager.log, args.lines)
    status = managers.installed_status(manager)
    if cmd == "status":
        return report(manager, job, status, args.json)
    if cmd == "stop":
        return runtime.stop(manager, status)
    if cmd == "uninstall":
        return uninstall(manager, status, accepted)
    if cmd == "disable":
        if status.autostart:
            manager.enable(False)
        return
    if job.binary != args.binary:
        raise Problem("use the installed executable or uninstall before moving it")
    if cmd != "metrics" and files.node_config(manager, job.config) != job.config:
        raise Problem("configuration path changed")
    if cmd == "install":
        if (
            job.config != files.config_path(args.config)
            or job.restart == args.no_restart
            or status.autostart != args.autostart
        ):
            raise Problem("name already registered with different settings")
        reloads.validate(job.binary, job.config)
    elif cmd == "reload":
        reloads.reload_job(manager, job, status, accepted, args.source)
    elif cmd == "reload-permit":
        reloads.reload_permit(manager, job, status, accepted)
    elif cmd == "restore":
        reloads.restore_job(manager, job, status, accepted)
    elif cmd == "metrics":
        runtime.export_metrics(
            args.binary, runtime.request(manager, status, "metrics"), args.format
        )
    elif cmd == "enable":
        reloads.validate(job.binary, job.config)
        files.ensure_log(manager.log)
        if not status.autostart:
            manager.enable(True)
    elif cmd == "restart" or status.state != "running":
        data = reloads.validate(job.binary, job.config)
        previous = read_private(accepted)
        files.ensure_log(manager.log)
        if cmd == "restart":
            runtime.stop(manager, status)
            status = manager.status()
        if status.state not in ("stopped", "failed"):
            raise Problem("service is changing state, retry after checking status")
        try:
            runtime.request(manager, status)
        except runtime.Rejected:
            runtime.stop(manager, manager.status())
            raise
        reloads.record_accepted(job, accepted, previous, data)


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
            reloads.validate(args.binary, files.config_path(args.config))
            print("Configuration OK")
            return 0
        home = absolute(Path.home().resolve(strict=True))
        if sys.platform == "linux":
            manager = managers.Systemd(home, args.name)
        elif sys.platform == "darwin":
            manager = managers.Launchd(home, args.name)
        else:
            raise Problem("requires Linux systemd --user or a macOS graphical login")
        with files.locked(manager.root):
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
