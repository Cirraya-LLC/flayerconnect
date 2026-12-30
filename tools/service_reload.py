"""Validate and restore node configurations and confirm live permit changes."""

import os
import re
import stat
import tempfile
from pathlib import Path

if __package__:
    from . import service_files as files
    from . import service_managers as managers
    from . import service_runtime as runtime
else:
    import service_files as files
    import service_managers as managers
    import service_runtime as runtime


def validate(binary, config):
    executable = files.absolute(binary)
    files.directory(executable.parent)
    info = executable.lstat()
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid not in (os.getuid(), 0)
        or info.st_mode & 0o022
        or not os.access(executable, os.X_OK)
    ):
        raise files.Problem("unsafe flayer executable")
    if files.config_path(config) != config:
        raise files.Problem("configuration path changed")
    data = files.read_private(config)
    managers.call(binary, "check", config)
    if files.read_private(config) != data:
        raise files.Problem("configuration changed during validation")
    return data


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
        raise files.Problem("stop the service before restoring its configuration")
    if files.config_path(job.config) != job.config:
        raise files.Problem("configuration path changed")
    data = files.read_private(accepted)
    original = files.read_private(job.config) if files.exists(job.config) else None
    if data == original:
        validate(job.binary, job.config)
        return
    # Check beside the real file so relative references resolve as usual.
    with tempfile.NamedTemporaryFile(dir=job.config.parent, suffix=".conf") as draft:
        draft.write(data)
        draft.flush()
        if validate(job.binary, Path(draft.name)) != data:
            raise files.Problem("restore candidate changed during validation")
    if manager.status() != status or files.read_private(accepted) != data:
        raise files.Problem("service or accepted configuration changed during restore")
    if original is not None:
        save_rejected(accepted, original)
    files.publish(job.config, data, replacing=original)
    try:
        if validate(job.binary, job.config) != data:
            raise files.Problem("configuration changed during restore")
    except (OSError, files.Problem):
        # Path-specific permit and pool state can still reject the live file.
        if original is not None:
            files.publish(job.config, original, replacing=data)
        elif files.read_private(job.config) == data:
            job.config.unlink()
        raise


def record_accepted(job, accepted, previous, data):
    # Acknowledgements confirm only that the process finished its operation.
    # On a conflicting edit keep both the new live file and the old backup.
    if (
        files.config_path(job.config) != job.config
        or files.read_private(job.config) != data
    ):
        raise files.Problem(
            "live configuration changed, saved copy unchanged, review the running node"
        )
    if previous != data:
        files.publish(accepted, data, replacing=previous)
    elif files.read_private(accepted) != previous:
        raise files.Problem("saved configuration changed, review before continuing")


def reload_job(manager, job, status, accepted, source):
    if status.state != "running" or not status.pid:
        raise files.Problem("start the service before reloading it")
    files.directory(job.config.parent)
    files.private_info(manager.log.lstat())
    previous = files.read_private(accepted)
    original = files.read_private(job.config)
    if source:
        candidate = files.config_path(source)
        if candidate.parent != job.config.parent or candidate.samefile(job.config):
            raise files.Problem(
                "use a separate candidate beside the installed configuration"
            )
        if original != previous:
            raise files.Problem(
                "live file differs from the last accepted version, review it first"
            )
        data = validate(job.binary, candidate)
        files.publish(job.config, data, replacing=previous)
    else:
        data = original
    validated = False
    try:
        # Check the live path as well. Its permit-state file is path-specific.
        validated = validate(job.binary, job.config) == data
        if not validated:
            raise files.Problem("configuration changed during reload")
        runtime.request(manager, status, "reload")
    except (files.Problem, OSError) as exc:
        # A replacement process may have read the file even before the
        # signal. After validation only undo a definite refusal.
        if validated and not (
            isinstance(exc, runtime.Rejected)
            or (isinstance(exc, managers.ManagerRefused) and manager.status() == status)
        ):
            raise files.Problem(
                "reload unconfirmed, live file left in place, "
                "check status and the private log before retrying"
            ) from exc
        if data != previous:
            if not source:
                save_rejected(accepted, data)
            files.publish(job.config, previous, replacing=data)
            reason = (
                str(exc) if isinstance(exc, files.Problem) else "reload I/O failure"
            )
            raise files.Problem(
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
            raise files.Problem("expected a regular permit file")
        line = f.read(320)
    if not 0 < len(line) < 320:
        raise files.Problem("invalid permit file size")
    return line.removesuffix(b"\n")


def reload_permit(manager, job, status, accepted):
    if status.state != "running" or not status.pid:
        raise files.Problem("start the service before reloading a permit")
    data = validate(job.binary, job.config)
    if files.read_private(accepted) != data:
        raise files.Problem("apply or restore pending configuration changes first")
    # The native check handles syntax, signatures and revision floors. Only
    # inspect the directives needed to route and confirm this operation.
    fields = {}
    for line in data.split(b"\n"):
        parts = line.partition(b"#")[0].split()
        if parts and parts[0] in (b"role", b"permit", b"peer-key"):
            fields[parts[0]] = parts[1:]
    if fields.get(b"role") not in ([b"entry"], [b"exit"]) or b"permit" not in fields:
        raise files.Problem("expected an entry or exit with a signed path permit")
    if fields.get(b"peer-key") == [b"revoked"]:
        raise files.Problem("device peer revoked, review the node configuration")

    # SIGHUP has a different meaning for a direct forwarder. Confirm the
    # live role even if a manager restarted it after an out-of-band edit.
    sample = runtime.request(manager, status, "metrics")
    roles = [row for row in sample.split(b"\n") if row.startswith(b"snapshot ")]
    if roles != [b"snapshot version=1 role=" + fields[b"role"][0]]:
        raise files.Problem(
            "running role differs from configuration, check service status"
        )
    source = job.config.parent / os.fsdecode(fields[b"permit"][1])
    statement = permit_line(source)
    parts = statement.split(b" ")
    if (
        len(parts) != 6
        or not re.fullmatch(rb"[0-9a-f]{32}", parts[1])
        or not parts[2].isdigit()
        or not parts[4].isdigit()
    ):
        raise files.Problem("unexpected permit statement, check the signed file")
    state = str(job.config) + ".permit-state"
    if b"peer-key" in fields:
        state += "." + parts[1].decode("ascii")
    reply = runtime.request(manager, status, "reload-permit")
    # Match the exact signed statement installed by the node. Do not
    # overwrite the permit, its revision floor or either configuration.
    if (
        reply != b"permit revision=" + parts[2] + b" mask=" + parts[4]
        or files.read_private(Path(state)) != statement
        or permit_line(source) != statement
        or files.read_private(job.config) != data
        or files.read_private(accepted) != data
    ):
        raise files.Problem(
            "permit reload unconfirmed, check status and the private log"
        )
    print(reply.decode("ascii"))
