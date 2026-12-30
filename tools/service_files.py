"""Private node files, atomic publication and the per-user service lock."""

import fcntl
import os
import stat
import tempfile
from contextlib import contextmanager
from pathlib import Path

LIMIT = 1024 * 1024


class Problem(Exception):
    """Only these fixed diagnostics are safe to display."""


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
