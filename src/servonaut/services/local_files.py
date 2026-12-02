"""This computer's side of the Files screen: listing and basic file operations.

Entries use the same keys as the remote listing so a pane can show either.
"""

from __future__ import annotations

import os
import shutil
import time
import uuid
from pathlib import Path
from typing import Dict, Iterable, List, Tuple


class LocalOpError(RuntimeError):
    """A local file operation failed."""


def _format_time(mtime: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(mtime))


def list_folder(path: str) -> List[dict]:
    """Entries of *path*, folders first, then case-insensitive by name."""
    entries: List[dict] = []
    try:
        with os.scandir(path) as scan:
            for entry in scan:
                is_link = entry.is_symlink()
                try:
                    is_dir = entry.is_dir()
                    is_file = entry.is_file()
                    info = entry.stat()
                    size_bytes, mtime = info.st_size, info.st_mtime
                except OSError:
                    is_dir = is_file = False
                    size_bytes, mtime = 0, 0.0
                kind = "directory" if is_dir else "file" if is_file else "other"
                entries.append({
                    "name": entry.name,
                    "type": kind,
                    "size": str(size_bytes),
                    "permissions": "",
                    "path": entry.path,
                    "symlink": is_link,
                    "modified": _format_time(mtime) if mtime else "",
                    "mtime": float(mtime),
                    "size_bytes": int(size_bytes),
                })
    except OSError as error:
        raise LocalOpError(error.strerror or str(error)) from error
    entries.sort(key=lambda e: (e["type"] != "directory", e["name"].lower(), e["name"]))
    return entries


def _check_name(path: str) -> None:
    if not path or "\0" in path:
        raise ValueError("The path is empty or contains a NUL character")
    if os.path.basename(path.rstrip(os.sep)) in ("", ".", ".."):
        raise ValueError("The path must end in a name")


def make_folder(path: str) -> None:
    _check_name(path)
    try:
        os.mkdir(path)
    except OSError as error:
        raise LocalOpError(error.strerror or str(error)) from error


def rename(old: str, new: str) -> None:
    _check_name(old)
    _check_name(new)
    try:
        if os.path.lexists(new):
            if not _is_same_entry(old, new):
                raise LocalOpError("The target already exists")
            _rename_in_two_steps(old, new)
            return
        os.rename(old, new)
    except OSError as error:
        raise LocalOpError(error.strerror or str(error)) from error


def _is_same_entry(old: str, new: str) -> bool:
    """True when *new* is only another spelling of *old* (a case-insensitive filesystem)."""
    if os.path.dirname(os.path.abspath(old)) != os.path.dirname(os.path.abspath(new)):
        return False
    old_name, new_name = os.path.basename(old), os.path.basename(new)
    if old_name == new_name or old_name.lower() != new_name.lower():
        return False
    try:
        # A case-sensitive filesystem lists both spellings: a hard link, not a case alias.
        if new_name in os.listdir(os.path.dirname(os.path.abspath(new))):
            return False
        return os.path.samefile(old, new)
    except OSError:
        return False


def _rename_in_two_steps(old: str, new: str) -> None:
    """Rename through a temporary name: a plain rename of ``a`` to ``A`` is a no-op there."""
    folder = os.path.dirname(os.path.abspath(old))
    temporary = os.path.join(folder, f".{os.path.basename(old)}.{uuid.uuid4().hex[:8]}.rename")
    os.rename(old, temporary)
    try:
        os.rename(temporary, new)
    except OSError:
        os.rename(temporary, old)  # put it back rather than leave a hidden name
        raise


def _check_deletable(path: str) -> str:
    if not path or "\0" in path:
        raise ValueError("The path is empty or contains a NUL character")
    if not os.path.isabs(path):
        raise ValueError("The path must be absolute")
    cleaned = path.rstrip(os.sep) if path.rstrip(os.sep) else path
    parts = Path(cleaned).parts
    if len(parts) <= 1 or Path(cleaned).parent == Path(cleaned):
        raise ValueError("Refusing to delete a root folder")
    if any(part in (".", "..") for part in parts):
        raise ValueError("The path contains '.' or '..'")
    home = Path.home().resolve()
    target = Path(os.path.abspath(cleaned))
    if target == home or target in home.parents:
        raise ValueError("Refusing to delete the home folder")
    if Path(os.path.realpath(cleaned)) == home and not os.path.islink(cleaned):
        raise ValueError("Refusing to delete the home folder")
    return cleaned


def delete(paths: Iterable[str]) -> None:
    cleaned = [_check_deletable(p) for p in paths]
    if not cleaned:
        raise ValueError("Nothing to delete")
    for path in cleaned:
        try:
            if os.path.isdir(path) and not os.path.islink(path):
                shutil.rmtree(path)
            else:
                os.remove(path)
        except FileNotFoundError:
            continue
        except OSError as error:
            raise LocalOpError(error.strerror or str(error)) from error


def stat_many(paths: Iterable[str]) -> Dict[str, Tuple[int, float, bool]]:
    result: Dict[str, Tuple[int, float, bool]] = {}
    for path in paths:
        try:
            info = os.stat(path)
        except OSError:
            continue
        result[path] = (info.st_size, info.st_mtime, os.path.isdir(path))
    return result


def summarise(path: str) -> Tuple[int, int]:
    """(file_count, total_bytes) of everything below *path* (or the file itself)."""
    if not os.path.isdir(path):
        try:
            return 1, os.stat(path).st_size
        except OSError as error:
            raise LocalOpError(error.strerror or str(error)) from error
    count = total = 0
    for root, _dirs, files in os.walk(path):
        for name in files:
            try:
                total += os.lstat(os.path.join(root, name)).st_size
            except OSError:
                continue
            count += 1
    return count, total


def current_size(path: str, is_dir: bool) -> int | None:
    try:
        if is_dir:
            return summarise(path)[1]
        return os.stat(path).st_size
    except (OSError, LocalOpError):
        return None


def local_places() -> List[Tuple[str, str]]:
    home = Path.home()
    places: List[Tuple[str, str]] = [("Home", str(home))]
    for label in ("Downloads", "Documents", "Desktop"):
        candidate = home / label
        if candidate.is_dir():
            places.append((label, str(candidate)))
    places.append(("Root", home.anchor or os.sep))
    return places
