"""Cross-platform advisory file locking using only the Python standard library.

Uses fcntl.flock on POSIX (Linux, macOS) and msvcrt.locking on Windows.
Note: lock files must live on local disk on the coordinating host, never on
SMB/NFS network shares where advisory locks are unreliable.
"""
from __future__ import annotations

import os
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

if os.name == "nt":
    import msvcrt  # type: ignore[import-not-found]
else:
    import fcntl


class LockTimeoutError(TimeoutError):
    """Raised when an exclusive file lock cannot be acquired before timeout."""


def _try_lock_posix(fd: int, blocking: bool) -> bool:
    flags = fcntl.LOCK_EX if blocking else (fcntl.LOCK_EX | fcntl.LOCK_NB)
    try:
        fcntl.flock(fd, flags)
        return True
    except BlockingIOError:
        return False


def _unlock_posix(fd: int) -> None:
    fcntl.flock(fd, fcntl.LOCK_UN)


def _try_lock_windows(fd: int, blocking: bool) -> bool:
    os.lseek(fd, 0, os.SEEK_SET)
    mode = msvcrt.LK_LOCK if blocking else msvcrt.LK_NBLCK
    try:
        msvcrt.locking(fd, mode, 1)
        return True
    except OSError:
        return False


def _unlock_windows(fd: int) -> None:
    os.lseek(fd, 0, os.SEEK_SET)
    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)


@contextmanager
def file_lock(path: Path, timeout: float | None = None) -> Iterator[int]:
    """Acquire an exclusive lock on path and release it on exit."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_RDWR | os.O_CREAT | getattr(os, "O_BINARY", 0), 0o644)
    if os.name == "nt" and os.fstat(fd).st_size == 0:
        os.write(fd, b"\0")
    acquired = False
    try:
        if timeout is None:
            if os.name == "nt":
                while not _try_lock_windows(fd, blocking=True):
                    time.sleep(0.05)
            else:
                _try_lock_posix(fd, blocking=True)
            acquired = True
        else:
            deadline = time.monotonic() + timeout
            while True:
                ok = _try_lock_windows(fd, blocking=False) if os.name == "nt" else _try_lock_posix(fd, blocking=False)
                if ok:
                    acquired = True
                    break
                if time.monotonic() >= deadline:
                    raise LockTimeoutError(f"timed out waiting for lock {path}")
                time.sleep(0.05)
        yield fd
    finally:
        try:
            if acquired:
                if os.name == "nt":
                    _unlock_windows(fd)
                else:
                    _unlock_posix(fd)
        finally:
            os.close(fd)
