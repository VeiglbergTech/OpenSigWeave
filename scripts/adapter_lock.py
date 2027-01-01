"""Shared host-local lifecycle lock for the manager, legacy CLI and policy sync.

No daemon, network coordination, or lock-file deletion. Child synchronization
inherits the same open-file description only through an explicit pass_fds.
"""
from __future__ import annotations

from contextlib import contextmanager
import fcntl
import os
from pathlib import Path
import stat

LOCK_DIR = Path("/run/lock/opensigweave-adapter")
FD_ENV = "OSW_ADAPTER_LOCK_FD"
_active_fd: int | None = None


class LockError(Exception):
    def __init__(self, reason: str, *, busy: bool = False):
        super().__init__(reason)
        self.reason = reason
        self.busy = busy


def _check_directory() -> None:
    if os.geteuid() != 0:
        raise LockError("ROOT_REQUIRED")
    current = Path(LOCK_DIR.anchor)
    for name in LOCK_DIR.parts[1:]:
        current /= name
        try:
            meta = current.lstat()
        except FileNotFoundError:
            try:
                current.mkdir(mode=0o700 if current == LOCK_DIR else 0o755)
            except FileExistsError:
                pass
            meta = current.lstat()
        sticky_parent = current == Path("/run/lock") and bool(meta.st_mode & stat.S_ISVTX)
        if (not stat.S_ISDIR(meta.st_mode) or meta.st_uid != 0
                or (meta.st_mode & 0o022 and not sticky_parent)
                or (current == LOCK_DIR and meta.st_mode & 0o077)):
            raise LockError("UNSAFE_LOCK_DIRECTORY")


def _check_fd(fd: int, path: Path) -> None:
    info = os.fstat(fd)
    entry = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) != 0o600
            or (info.st_dev, info.st_ino) != (entry.st_dev, entry.st_ino)):
        raise LockError("UNSAFE_LOCK_FILE")


def _acquire(fd: int) -> None:
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise LockError("LIFECYCLE_BUSY", busy=True) from None


@contextmanager
def hold(*, allow_inherited: bool = False):
    """Acquire one host-wide lock or reuse the verified inherited descriptor."""
    global _active_fd
    if _active_fd is not None:
        yield
        return
    _check_directory()
    path = LOCK_DIR / "lifecycle.lock"
    inherited = os.environ.get(FD_ENV) if allow_inherited else None
    own = inherited is None
    if own:
        fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    else:
        try:
            fd = int(inherited)
            if fd < 3 or str(fd) != inherited:
                raise ValueError
        except (ValueError, TypeError):
            raise LockError("INVALID_INHERITED_LOCK") from None
    try:
        _check_fd(fd, path)
        _acquire(fd)
        _active_fd = fd
        yield
    finally:
        _active_fd = None
        if own:
            os.close(fd)


def sync_subprocess_options() -> dict:
    """Only trusted synchronization subprocesses receive the active fd."""
    env = os.environ.copy()
    env.pop(FD_ENV, None)
    if _active_fd is None:
        return {"env": env}
    env[FD_ENV] = str(_active_fd)
    return {"env": env, "pass_fds": (_active_fd,)}
