"""Exclusive advisory lock on a file, shared between processes.

The app, a standalone MCP server and the CLI can run on one machine at once;
a ``threading`` lock only orders threads of one process. This lock is taken
on a small file instead, with the same primitive as the relay and OAuth
locks (:func:`servonaut.services.relay_lock.try_lock_exclusive`: ``flock`` on
POSIX, ``msvcrt.locking`` on Windows). The kernel drops it when the
descriptor closes, so a crashed holder never wedges the file.

By default, two :class:`FileLock` objects on one path exclude each other, within a
process as well as across processes. Waiting is bounded: :meth:`acquire` polls
and gives up with :class:`FileLockTimeout`, an ``OSError``, so callers that
already treat an ``OSError`` as a failed write keep their behaviour.
"""
from __future__ import annotations

import contextlib
import errno
import logging
import os
import stat
import threading
import time
from _thread import LockType
from pathlib import Path
from typing import Iterator, Optional, Union
from weakref import WeakValueDictionary

from servonaut.services.relay_lock import try_lock_exclusive, try_posix_record_lock, unlock

logger = logging.getLogger(__name__)

_DIR_MODE = 0o700
_FILE_MODE = 0o600
_RECORD_MUTEX_GUARD = threading.Lock()
_RECORD_MUTEXES: WeakValueDictionary[Path, LockType] = WeakValueDictionary()
_UNSUPPORTED_RECORD_LOCK_ERRORS = {
    errno.ENOLCK,
    errno.ENOSYS,
    getattr(errno, "ENOTSUP", errno.ENOSYS),
    getattr(errno, "EOPNOTSUPP", errno.ENOSYS),
}

# Warnings already logged in this process, keyed by path and message.
_WARNED: set[tuple[Path, str]] = set()


def _owner_uid() -> Optional[int]:
    """The user a lock folder or file must belong to (``None`` where there are no uids)."""
    geteuid = getattr(os, "geteuid", None)
    return geteuid() if geteuid is not None else None


def _record_mutex(path: Path) -> LockType:
    path = path.parent.resolve() / path.name
    with _RECORD_MUTEX_GUARD:
        lock = _RECORD_MUTEXES.get(path)
        if lock is None:
            lock = threading.Lock()
            _RECORD_MUTEXES[path] = lock
        return lock


class FileLockTimeout(OSError):
    """The lock stayed busy for the whole wait."""


class LockUnsupportedError(FileLockTimeout):
    """This file system cannot lock files, so waiting would not help.

    A :class:`FileLockTimeout`, so callers that only handle that one keep
    treating it as a lock they did not get.
    """


class UnsafeLockError(OSError):
    """A lock folder or file that is not ours or not a plain folder or file."""


def _locking_unsupported(fd: int) -> bool:
    """After a refused lock: whether the file system, not another holder, refused it."""
    if os.name != "posix":
        return False
    import fcntl

    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as exc:
        return exc.errno in _UNSUPPORTED_RECORD_LOCK_ERRORS
    fcntl.flock(fd, fcntl.LOCK_UN)
    return False


class FileLock:
    """One advisory lock on *path*; the file is created 0600 in a 0700 folder.

    With ``private_dir`` the folder must be a real directory (not a link)
    owned by the current user; a looser mode is tightened to 0700. The lock
    file is never opened through a link, must belong to the current user and
    is tightened to 0600. A refusal raises :class:`UnsafeLockError`.

    On POSIX, ``posix_record_lock`` selects a file record lock for mounts
    that do not implement flock. Writers of the same lock path must use
    the same protocol. With ``allow_process_only``, an unavailable record
    lock falls back to its in-process mutex. Callers must check
    ``is_interprocess`` before operations that require cross-process exclusion.

    Not re-entrant: a second :meth:`try_acquire` on the same object while held
    is refused like any other holder. Callers that need re-entrancy count
    their own nesting (see ``MemoryStore.annotation_lock``).
    """

    def __init__(
        self,
        path: Union[str, Path],
        *,
        private_dir: bool = False,
        posix_record_lock: bool = False,
        allow_process_only: bool = False,
    ) -> None:
        self._path = Path(path)
        self._private_dir = private_dir
        self._fd: Optional[int] = None
        self._record_mutex = _record_mutex(self._path) if posix_record_lock and os.name == "posix" else None
        self._allow_process_only = allow_process_only
        self._process_only = False
        self._unsupported = False

    @property
    def held(self) -> bool:
        return self._fd is not None

    @property
    def is_interprocess(self) -> bool:
        """Whether this holder excludes other processes as well as other threads."""
        return self.held and not self._process_only

    def try_acquire(self) -> bool:
        """Take the lock if it is free right now; ``False`` when another holder has it."""
        if self._fd is not None:
            return False
        mutex = self._record_mutex
        # POSIX record locks are owned by a process. Serialize its threads
        # before opening another descriptor, since closing it drops the lock.
        if mutex is not None and not mutex.acquire(blocking=False):
            return False
        try:
            fd = self._open()
            try:
                acquired = self._acquire_file_lock(fd)
                if acquired:
                    self._fd = fd
                return acquired
            finally:
                if self._fd is None:
                    os.close(fd)
        finally:
            if mutex is not None and self._fd is None:
                mutex.release()

    def _acquire_file_lock(self, fd: int) -> bool:
        if self._record_mutex is None:
            if try_lock_exclusive(fd):
                return True
            self._unsupported = _locking_unsupported(fd)
            return False
        try:
            return try_posix_record_lock(fd)
        except OSError as exc:
            if not self._allow_process_only or exc.errno not in _UNSUPPORTED_RECORD_LOCK_ERRORS:
                raise
            self._process_only = True
            self._warn_once("cross-process locking is unavailable (%s)", exc)
            return True

    def acquire(self, timeout: float, poll_seconds: float) -> None:
        """Take the lock, polling every *poll_seconds* for at most *timeout* seconds.

        Raises:
            FileLockTimeout: still busy after *timeout*.
            LockUnsupportedError: at once, where files cannot be locked at all.
            OSError: the lock file cannot be created or opened.
        """
        self.acquire_until(time.monotonic() + max(timeout, 0.0), poll_seconds)

    def acquire_until(self, deadline: float, poll_seconds: float) -> None:
        """Like :meth:`acquire`, with the bound given as a ``time.monotonic()`` deadline.

        Lets a caller that spent part of one budget elsewhere (another lock)
        hand over only what is left. Never sleeps past the deadline.
        """
        while not self.try_acquire():
            if self._unsupported:
                raise LockUnsupportedError(f"{self._path.name} cannot be locked on this file system")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise FileLockTimeout(f"{self._path.name} is held by another process")
            time.sleep(min(poll_seconds, remaining))

    def release(self) -> None:
        """Let go of the lock; safe to call when not held."""
        fd, self._fd = self._fd, None
        if fd is None:
            return
        try:
            if self._record_mutex is None:
                unlock(fd)
            os.close(fd)
        finally:
            self._process_only = False
            if self._record_mutex is not None:
                self._record_mutex.release()

    @contextlib.contextmanager
    def hold(self, timeout: float, poll_seconds: float) -> Iterator[None]:
        """Hold the lock for the ``with`` block (bounded wait, see :meth:`acquire`)."""
        self.acquire(timeout, poll_seconds)
        try:
            yield
        finally:
            self.release()

    def _open(self) -> int:
        directory = self._path.parent
        if self._private_dir:
            self._check_private_dir(directory)
        elif not directory.exists():
            directory.mkdir(parents=True, exist_ok=True)
            # mkdir's mode is cut by the umask; the lock folder is private.
            os.chmod(directory, _DIR_MODE)
        flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(self._path, flags, _FILE_MODE)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                self._refuse("the lock file is a link")
            raise
        try:
            self._check_file(fd)
        except BaseException:
            os.close(fd)
            raise
        return fd

    def _check_private_dir(self, directory: Path) -> None:
        try:
            info = os.lstat(directory)
        except FileNotFoundError:
            directory.mkdir(parents=True, exist_ok=True)
            os.chmod(directory, _DIR_MODE)
            return
        if not stat.S_ISDIR(info.st_mode):
            self._refuse("the lock folder is a link or not a folder")
        uid = _owner_uid()
        if uid is not None and info.st_uid != uid:
            self._refuse("the lock folder belongs to another user")
        # Only take rights away: a folder made read-only on purpose stays so.
        mode = stat.S_IMODE(info.st_mode)
        if uid is not None and mode & _DIR_MODE != mode:
            os.chmod(directory, mode & _DIR_MODE)

    def _check_file(self, fd: int) -> None:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            self._refuse("the lock file is not a plain file")
        uid = _owner_uid()
        if uid is None:
            return
        if info.st_uid != uid:
            self._refuse("the lock file belongs to another user")
        if stat.S_IMODE(info.st_mode) != _FILE_MODE:
            os.fchmod(fd, _FILE_MODE)

    def _refuse(self, reason: str) -> None:
        self._warn_once("refused: %s", reason)
        raise UnsafeLockError(f"{self._path.name}: {reason}")

    def _warn_once(self, message: str, detail: str | OSError) -> None:
        key = (self._path.absolute(), message)
        if key not in _WARNED:
            _WARNED.add(key)
            logger.warning(f"Lock %s {message}", self._path.name, detail)
