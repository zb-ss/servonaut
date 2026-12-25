"""Folders and files only the user can read, with no link followed.

For what the app keeps below ``<data root>/connectors``. A file is replaced as a
whole and is on the disk before it takes its name, so a reader sees the old
content or the new, also after a crash.
"""

from __future__ import annotations

import contextlib
import os
import stat
import sys
import tempfile
import time
from pathlib import Path
from typing import Optional

_DIR_MODE = 0o700
# Windows refuses to replace a file that another process has open for a moment.
_REPLACE_ATTEMPTS, _REPLACE_PAUSE_SECONDS = 20 if sys.platform == "win32" else 1, 0.05


class UnsafePathError(OSError):
    """A folder that is a link, not a folder or not the user's."""


def _is_link_like(info: os.stat_result) -> bool:
    """A symbolic link, or a Windows junction or other reparse point."""
    reparse = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0) & reparse)


def check_folder(path: Path) -> os.stat_result:
    """*path* as a folder of this user.

    Raises:
        FileNotFoundError: There is none.
        UnsafePathError: It is a link, not a folder or another user's.
    """
    info = os.lstat(path)
    if _is_link_like(info) or not stat.S_ISDIR(info.st_mode):
        raise UnsafePathError(f"{path} is a link or not a folder.")
    if hasattr(os, "geteuid") and info.st_uid != os.geteuid():
        raise UnsafePathError(f"{path} belongs to another user.")
    return info


def private_folder(path: Path) -> Path:
    """Make *path*, or check it and take away what others may do with it."""
    with contextlib.suppress(FileExistsError):
        os.mkdir(path, _DIR_MODE)
    info = check_folder(path)
    if hasattr(os, "geteuid") and stat.S_IMODE(info.st_mode) != _DIR_MODE:
        # Through a descriptor, so that a link put there meanwhile is refused.
        folder = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fchmod(folder, _DIR_MODE)
        finally:
            os.close(folder)
    return path


def read_plain_file(path: Path, max_bytes: int) -> Optional[bytes]:
    """A regular file that is not a link and holds at most *max_bytes*, or None."""
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        if _is_link_like(os.lstat(path)):
            return None
        with open(path, "rb", opener=lambda name, _: os.open(name, flags)) as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                return None
            data = stream.read(max_bytes + 1)
    except OSError:
        return None
    return data if len(data) <= max_bytes else None


def write_file(path: Path, data: bytes) -> None:
    """Replace *path*, a link included, by a new file of *data*, mode 0600."""
    handle, temporary = tempfile.mkstemp(dir=path.parent, prefix=".", suffix=".tmp")
    try:
        with os.fdopen(handle, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        _replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)
    _sync_folder(path.parent)


def _replace(source: str, target: Path) -> None:
    for attempt in range(1, _REPLACE_ATTEMPTS + 1):
        try:
            os.replace(source, target)
            return
        except PermissionError:
            if attempt == _REPLACE_ATTEMPTS:
                raise
            time.sleep(_REPLACE_PAUSE_SECONDS)


def _sync_folder(folder: Path) -> None:
    """Have the rename on the disk too; Windows has no way to ask."""
    if os.name == "nt":
        return
    with contextlib.suppress(OSError):  # some file systems can't
        handle = os.open(folder, os.O_RDONLY)
        try:
            os.fsync(handle)
        finally:
            os.close(handle)
