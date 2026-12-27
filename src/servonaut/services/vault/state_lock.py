"""One lock for each of the vault's local files.

The app, the relay, the MCP server and the command line run as separate
processes and change these files by reading all of one, changing it and
writing it back. Without a lock the slower writer drops the other's change.
Readers need no lock: a file is always replaced as a whole.
"""
from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import re
import stat
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path

from servonaut.utils.file_lock import FileLock, FileLockTimeout, LockUnsupportedError

from .errors import VaultUserError

# A holder only reads and writes one small file, so a longer wait means that
# something is stuck.
LOCK_WAIT_SECONDS = 5.0
# The wait blocks the caller, so on an event loop (the app, the relay, the MCP
# server) it gives up sooner rather than freeze everything else.
EVENT_LOOP_WAIT_SECONDS = 1.0
_POLL_SECONDS = 0.02

LOCK_BUSY = (
    "another Servonaut process is busy with this computer's vault records; they were not updated, try again"
)
LOCK_UNUSABLE = (
    "the lock file for this computer's vault records cannot be used safely; they were not updated"
)

logger = logging.getLogger(__name__)

# Used where the file system cannot lock files.
_PROCESS_LOCKS: dict[Path, threading.Lock] = {}
_PROCESS_LOCKS_GUARD = threading.Lock()
_warned_unsupported = False

_held = threading.local()


class StateLockError(VaultUserError):
    """The lock was not taken, so this write was not made. The message is fixed client text."""


# Older than any write that could still be running, also one of a version that
# writes without the lock.
STALE_TEMPORARY_SECONDS = 24 * 60 * 60
# The characters ``tempfile.mkstemp`` draws its random part from.
_TEMPORARY_RANDOM_PART = "[a-z0-9_]{8}"


def remove_stale_temporaries(directory: Path, prefix: str) -> None:
    """Remove what killed writers left in *directory*: ``<prefix><random>.tmp``.

    Call it while holding the written file's lock. Only regular files older
    than a day go, symlinks never; a removal that fails is left for next time.
    """
    name = re.compile(re.escape(prefix) + _TEMPORARY_RANDOM_PART + re.escape(".tmp"))
    oldest_kept = time.time() - STALE_TEMPORARY_SECONDS
    try:
        entries = list(os.scandir(directory))
    except OSError:
        return
    for entry in entries:
        if not name.fullmatch(entry.name):
            continue
        with contextlib.suppress(OSError):
            info = entry.stat(follow_symlinks=False)
            if stat.S_ISREG(info.st_mode) and info.st_mtime < oldest_kept:
                os.unlink(entry.path)


@contextlib.contextmanager
def state_lock(data_path: Path) -> Iterator[None]:
    """Hold the lock for *data_path* while it is read, changed and written.

    The lock is taken on a file beside it, which stays: the data file is
    replaced on every write, and deleting the lock file would let a new writer
    lock another file than the one a waiting writer holds open. Threads and
    separate callers of one process exclude each other like processes do.

    Not re-entrant: a nested write would be overwritten by the outer one, so
    taking a lock this thread already holds raises at once.

    Where the file system cannot lock files, only the threads of this process
    are kept apart: refusing would take the vault away from those people.
    """
    path = data_path.with_name(f".{data_path.stem}.lock")
    held: set[Path] = _held.__dict__.setdefault("paths", set())
    if path in held:
        raise RuntimeError("this thread already holds the vault state lock")
    release = _acquire(path)
    held.add(path)
    try:
        yield
    finally:
        held.discard(path)
        release()


def _acquire(path: Path) -> Callable[[], None]:
    """Take the lock on *path* and return what releases it."""
    lock = FileLock(path, private_dir=True)
    wait = _wait_seconds()
    try:
        lock.acquire(wait, _POLL_SECONDS)
    except LockUnsupportedError:
        return _acquire_in_process(path, wait)
    except FileLockTimeout as exc:
        raise StateLockError(LOCK_BUSY) from exc
    except OSError as exc:
        raise StateLockError(LOCK_UNUSABLE) from exc
    return lock.release


def _acquire_in_process(path: Path, wait: float) -> Callable[[], None]:
    global _warned_unsupported
    if not _warned_unsupported:
        _warned_unsupported = True
        logger.warning(
            "This file system cannot lock files: vault records are only protected within one process"
        )
    with _PROCESS_LOCKS_GUARD:
        lock = _PROCESS_LOCKS.setdefault(path, threading.Lock())
    if not lock.acquire(timeout=wait):
        raise StateLockError(LOCK_BUSY)
    return lock.release


def _wait_seconds() -> float:
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return LOCK_WAIT_SECONDS
    return EVENT_LOOP_WAIT_SECONDS
