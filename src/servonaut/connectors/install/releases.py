"""Installed releases on disk: names, the record, the digest and removal.

One connector version is built in ``staging/<token>`` and renamed to
``releases/<family>/<release>`` when it is complete. Whoever runs from a
release holds it with :func:`hold`; a held release is not removed. The locks
stand beside the release, not in it, so that a folder can be renamed and
deleted on Windows while they are held. The system drops them when their
process ends.

:func:`new_staging` and :func:`sweep` are for the holder of the install lock.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import logging
import os
import re
import secrets
import shutil
import stat
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import AbstractSet, Any, Dict, Iterator, Mapping, Optional, Tuple

from servonaut.connectors import rules
from servonaut.connectors.private_files import (
    check_folder,
    private_folder,
    read_plain_file,
    write_file,
)
from servonaut.utils.file_lock import FileLock, FileLockTimeout

logger = logging.getLogger(__name__)

RECORD_FILE = "release.json"
_RECORD_MAX_BYTES = 8192
_NAME_RE = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9a-f]{4})?-[0-9a-f]{16}")
_USE_SUFFIX = ".use"
_GONE_PREFIX = ".gone-"
# What a managed Python held when it was installed, in a file beside its folder.
# uv writes the folder's path into it, so the digest says nothing elsewhere.
_NOTE_PREFIX, _NOTE_SUFFIX = ".tree-", ".json"
_NOTE_MAX_BYTES = 1024
UNCHANGED, CHANGED, UNKNOWN = "unchanged", "changed", "unknown"
# A folder of one managed Python, as ``uv`` names it; group 1 is its version.
_PYTHON_RE = re.compile(r"cpython-([0-9]+\.[0-9]+\.[0-9]+)(?:\+[a-z]+)?-")
# Removal and a starting process take the gate only for a moment.
_GATE_SECONDS, _POLL_SECONDS = 10.0, 0.05
# Windows refuses to rename or delete what a virus scanner is still reading.
_RENAME_ATTEMPTS, _RENAME_PAUSE_SECONDS = 20, 0.1


def long_path(path: Path) -> str:
    """*path* so that Windows accepts it beyond 260 characters."""
    text = os.path.abspath(path)
    if sys.platform != "win32" or text.startswith("\\\\"):
        return text
    return "\\\\?\\" + text


def is_own_folder(path: Path) -> bool:
    """A folder the app may clear: there, private and no link."""
    try:
        check_folder(path)
    except FileNotFoundError:
        return False
    except OSError as exc:
        logger.warning("Nothing is removed below %s: %s", path.name, exc)
        return False
    return True


def new_staging(root: Path) -> Path:
    """An empty folder for one install; short, for Windows' path limit."""
    staging = private_folder(private_folder(root) / "staging")
    return private_folder(staging / secrets.token_hex(4))


def _family_folder(root: Path, family: str) -> Path:
    if not rules.is_name(family):
        raise ValueError(f"not a family: {family!r}")
    return root / "releases" / family


def release_path(root: Path, family: str, name: str) -> Path:
    if not _NAME_RE.fullmatch(name):
        raise ValueError(f"not a release name: {name!r}")
    return _family_folder(root, family) / name


def is_release_name(name: str, version: str, wheel_sha256: str, lock_sha256: str) -> bool:
    """Whether *name* is one :func:`new_release_name` gives for these."""
    return bool(
        _NAME_RE.fullmatch(name)
        and name.startswith(f"{version}-")
        and name.endswith(f"-{wheel_sha256[:8]}{lock_sha256[:8]}")
    )


def venv_python(venv: Path) -> Path:
    if sys.platform == "win32":
        return venv / "Scripts" / "python.exe"
    return venv / "bin" / "python"


def site_packages(venv: Path, python_version: str) -> Path:
    if sys.platform == "win32":
        return venv / "Lib" / "site-packages"
    minor = ".".join(python_version.split(".")[:2])
    return venv / "lib" / f"python{minor}" / "site-packages"


@dataclass(frozen=True)
class ReleaseRef:
    """One installed release, for whoever has to :func:`hold` it."""

    root: Path
    family: str
    name: str


def new_release_name(
    root: Path, family: str, version: str, wheel_sha256: str, lock_sha256: str,
    taken: AbstractSet[Tuple[str, str]] = frozenset(),
) -> str:
    """The version and the start of both hashes; more between them when taken.

    An existing release is never overwritten: a process may run from it. Nor is
    a name in *taken*, ``(family, release)`` of every record, used again: the
    record of a release whose files are gone would then name the new one.
    """
    hashes = f"{wheel_sha256[:8]}{lock_sha256[:8]}"
    name = f"{version}-{hashes}"
    while (family, name) in taken or os.path.lexists(release_path(root, family, name)):
        name = f"{version}-{secrets.token_hex(2)}-{hashes}"
    return name


# -- in use --------------------------------------------------------------------


def _gate(folder: Path) -> FileLock:
    return FileLock(folder / ".gate", private_dir=True)


def _held_by_someone(release: Path) -> bool:
    """Under the gate: clears the files of holders that are gone.

    A holder that can't be asked counts as holding.
    """
    holders = release.with_name(release.name + _USE_SUFFIX)
    try:
        files = list(holders.iterdir())
    except FileNotFoundError:
        return False
    except OSError:
        return True
    held = False
    for file in files:
        probe = FileLock(file)
        try:
            if not probe.try_acquire():
                held = True
                continue
            probe.release()
            file.unlink(missing_ok=True)  # its process is gone
        except OSError:
            held = True
    return held


@contextlib.contextmanager
def hold(root: Path, family: str, name: str) -> Iterator[None]:
    """Keep a release from being removed for the length of the block.

    Raises:
        FileNotFoundError: There is no such release.
        OSError: The lock files can't be made.
    """
    release = release_path(root, family, name)
    check_folder(release)
    holders = release.with_name(release.name + _USE_SUFFIX)
    file = holders / secrets.token_hex(8)
    lock = FileLock(file, private_dir=True)
    with _gate(release.parent).hold(_GATE_SECONDS, _POLL_SECONDS):
        check_folder(release)  # it may have gone while this one waited
        _held_by_someone(release)  # for what a crashed holder left
        lock.acquire(0, _POLL_SECONDS)
    try:
        yield
    finally:
        lock.release()
        # One that can't be removed now goes at the next start.
        with contextlib.suppress(OSError):
            file.unlink()


# -- removal -------------------------------------------------------------------


def _is_link(path: str) -> bool:
    """A symbolic link or a Windows junction: never changed, never entered."""
    info = os.lstat(path)
    reparse = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0) & reparse)


def _allow(path: str) -> None:
    with contextlib.suppress(OSError):
        os.chmod(path, stat.S_IMODE(os.lstat(path).st_mode) | stat.S_IRWXU)


def _make_removable(tree: str) -> None:
    """Undo what stops a removal, inside *tree* and nowhere else.

    On POSIX that is a folder's own mode; on Windows also a read-only file.
    """
    _allow(tree)
    for current, folders, files in os.walk(tree):
        folders[:] = [n for n in folders if not _is_link(os.path.join(current, n))]
        entries = [*folders, *files] if sys.platform == "win32" else folders
        for name in entries:  # before the walk goes into them
            path = os.path.join(current, name)
            if not _is_link(path):
                _allow(path)


def remove_tree(path: Path) -> bool:
    """Delete *path*; a link is removed, never followed. False when some is left."""
    try:
        if path.is_symlink() or not path.is_dir():
            path.unlink(missing_ok=True)
        else:
            tree = long_path(path)
            try:
                shutil.rmtree(tree)
            except OSError:
                if _is_link(tree):
                    raise
                _make_removable(tree)
                shutil.rmtree(tree)
    except OSError as exc:
        logger.warning("Could not remove %s: %s", path.name, exc.strerror or exc)
    return not os.path.lexists(path)


def rename_folder(source: Path, target: Path) -> None:
    """``os.rename``, tried again while Windows reports a file in use.

    Raises:
        OSError: It can't be renamed; nothing has moved.
    """
    attempts = _RENAME_ATTEMPTS if sys.platform == "win32" else 1
    for attempt in range(1, attempts + 1):
        try:
            os.rename(long_path(source), long_path(target))
            return
        except PermissionError:
            if attempt == attempts:
                raise
            time.sleep(_RENAME_PAUSE_SECONDS)


def remove_release(root: Path, family: str, name: str) -> bool:
    """Delete a release nobody holds; False when it stays for a later sweep.

    It is renamed first, so it is either whole or no longer a release.
    """
    release = release_path(root, family, name)
    gone = release.with_name(f"{_GONE_PREFIX}{secrets.token_hex(4)}")
    try:
        with _gate(release.parent).hold(_GATE_SECONDS, _POLL_SECONDS):
            if _held_by_someone(release):
                return False
            rename_folder(release, gone)
            remove_tree(release.with_name(release.name + _USE_SUFFIX))
    except (OSError, FileLockTimeout) as exc:
        logger.info("Release %s stays for now: %s", name, exc)
        return False
    remove_tree(gone)
    return True


def _folders(path: Path) -> Iterator[Path]:
    try:
        found = sorted(path.iterdir())
    except (FileNotFoundError, NotADirectoryError):
        return
    yield from found


def sweep(root: Path, named: AbstractSet[Tuple[str, str]]) -> None:
    """Remove what an install that ended early left behind.

    Args:
        named: ``(family, release)`` of every release a record names.

    Only for the holder of the install lock: every staging folder goes.
    """
    if is_own_folder(root / "staging"):
        for leftover in _folders(root / "staging"):
            remove_tree(leftover)
    if not is_own_folder(root / "releases"):
        return
    for family in _folders(root / "releases"):
        if not rules.is_name(family.name) or not is_own_folder(family):
            continue
        for entry in _folders(family):
            if entry.name.startswith(_GONE_PREFIX):
                remove_tree(entry)
            elif _NAME_RE.fullmatch(entry.name) and (family.name, entry.name) not in named:
                remove_release(root, family.name, entry.name)


# -- managed Pythons -------------------------------------------------------------


def _versions_on_disk(root: Path) -> Optional[set]:
    """The Python of every release there is; None when one does not say."""
    found = set()
    if os.path.lexists(root / "releases") and not is_own_folder(root / "releases"):
        return None
    for family in _folders(root / "releases"):
        if family.is_symlink() or not rules.is_name(family.name):
            continue
        for entry in _folders(family):
            if not _NAME_RE.fullmatch(entry.name) or entry.name.endswith(_USE_SUFFIX):
                continue
            record = read_record(entry)
            if record is None or "python" not in record:
                return None
            found.add(record["python"])
    return found


def _folders_used(pythons: Path, interpreters: AbstractSet[str]) -> set:
    """The managed folders that one of *interpreters* is, or is made from."""
    base = os.path.realpath(pythons)
    used = set()
    for interpreter in interpreters:
        places = [os.path.realpath(interpreter)]
        try:
            settings = (Path(interpreter).parents[1] / "pyvenv.cfg").read_text("utf-8")
        except (OSError, ValueError, IndexError):
            settings = ""
        # On Windows the interpreter of an environment is a copy, not a link.
        places += [
            os.path.realpath(line.partition("=")[2].strip())
            for line in settings.splitlines() if line.partition("=")[0].strip() == "home"
        ]
        for place in places:
            if place.startswith(base + os.sep):
                used.add(place[len(base) + 1:].split(os.sep)[0])
    return used


def sweep_pythons(
    root: Path, versions: AbstractSet[str], interpreters: AbstractSet[str],
) -> None:
    """Remove the managed Pythons that nothing uses.

    Args:
        versions: Those the records name. The releases on disk add their own,
            so that one a process still runs from keeps its Python.
        interpreters: Of the records, also of environments made elsewhere.

    Only for the holder of the install lock.
    """
    pythons = root / "python"
    on_disk = _versions_on_disk(root)
    if on_disk is None or not is_own_folder(pythons):
        return
    used = _folders_used(pythons, interpreters)
    for folder in _folders(pythons):
        if folder.name.startswith(_GONE_PREFIX):
            remove_tree(folder)
            continue
        found = _PYTHON_RE.match(folder.name)
        if (
            not found or _is_link(str(folder)) or folder.name in used
            or found[1] in on_disk or found[1] in versions
        ):
            continue
        gone = pythons / f"{_GONE_PREFIX}{secrets.token_hex(4)}"
        try:
            rename_folder(folder, gone)  # refused on Windows while it runs
        except OSError as exc:
            logger.info("Python %s stays for now: %s", found[1], exc)
            continue
        remove_tree(gone)
    for link in _folders(pythons):  # uv's links to what has just gone
        if link.is_symlink() and not link.exists():
            link.unlink(missing_ok=True)
    for note in pythons.glob(f"{_NOTE_PREFIX}*{_NOTE_SUFFIX}"):  # without their folder
        name = note.name[len(_NOTE_PREFIX) : -len(_NOTE_SUFFIX)]
        if name not in used and not os.path.lexists(pythons / name):
            forget_python(pythons / name)


# -- what a managed Python held -----------------------------------------------


def _note_of(folder: Path) -> Path:
    return folder.with_name(f"{_NOTE_PREFIX}{folder.name}{_NOTE_SUFFIX}")


def note_python(folder: Path) -> None:
    """Keep the digest of the freshly installed Python in *folder*.

    Raises:
        OSError: A file can't be read, or the note can't be written.
    """
    data = json.dumps({"sha256": tree_digest(folder)}).encode("utf-8")
    write_file(_note_of(folder), data)


def forget_python(folder: Path) -> None:
    with contextlib.suppress(OSError):
        _note_of(folder).unlink()


def forget_pythons(pythons: Path, version: str) -> None:
    """Drop the notes of *version*, before another folder can take such a name."""
    for note in pythons.glob(f"{_NOTE_PREFIX}cpython-{version}-*{_NOTE_SUFFIX}"):
        with contextlib.suppress(OSError):
            note.unlink()


def move_python_note(folder: Path, to: Path) -> None:
    """The note goes where its folder goes; without one, *to* has none either."""
    try:
        os.replace(_note_of(folder), _note_of(to))
    except OSError:
        forget_python(to)


def python_state(folder: Path) -> str:
    """Whether the Python in *folder* is as it was installed.

    Returns:
        ``UNKNOWN`` when there is no note to compare with, or a file can't be read.
    """
    noted = _read_strings(_note_of(folder), _NOTE_MAX_BYTES)
    if noted is None or "sha256" not in noted:
        return UNKNOWN
    if not folder.is_dir():
        return CHANGED
    try:
        found = tree_digest(folder)
    except OSError as exc:
        logger.warning("%s could not be checked: %s", folder.name, exc)
        return UNKNOWN
    return UNCHANGED if found == noted["sha256"] else CHANGED


def shared_python_state(root: Path, interpreter: Path) -> str:
    """:func:`python_state` of the managed Python *interpreter* is made from."""
    pythons = root / "python"
    if not is_own_folder(pythons):
        return UNKNOWN
    states = {python_state(pythons / n) for n in _folders_used(pythons, {str(interpreter)})}
    if CHANGED in states:
        return CHANGED
    return UNCHANGED if states == {UNCHANGED} else UNKNOWN


# -- the record and the digest -------------------------------------------------


def _file_digest(path: str) -> Tuple[int, str]:
    digest, size = hashlib.sha256(), 0
    with open(path, "rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
            size += len(chunk)
    return size, digest.hexdigest()


def tree_digest(folder: Path) -> str:
    """One hash over the path, size and hash of every file below *folder*.

    A link counts with what it points at, and is not followed.

    Raises:
        OSError: A file can't be read.
    """
    base = long_path(folder)

    def _refuse(error: OSError) -> None:
        raise error

    entries = []
    for current, folders, files in os.walk(base, onerror=_refuse):
        links = [name for name in folders if os.path.islink(os.path.join(current, name))]
        for name in (*files, *links):
            path = os.path.join(current, name)
            relative = os.path.relpath(path, base).replace(os.sep, "/")
            if os.path.islink(path):
                entries.append((relative, "link", os.readlink(path)))
            else:
                entries.append((relative, *_file_digest(path)))
    total = hashlib.sha256()
    for entry in sorted(entries, key=lambda item: item[0]):
        total.update(json.dumps(entry).encode("utf-8") + b"\n")
    return total.hexdigest()


def is_unchanged(release: ReleaseRef) -> bool:
    """Whether the environment of *release* is as it was built.

    True also when that can't be found out: nothing is then held against it.
    """
    folder = release_path(release.root, release.family, release.name)
    try:
        with hold(release.root, release.family, release.name):
            record = read_record(folder)
            if record is None:
                return False
            return tree_digest(folder / "venv") == record.get("tree_sha256")
    except (OSError, FileLockTimeout) as exc:
        logger.warning("The files of %s could not be checked: %s", release.family, exc)
        return True


def write_record(folder: Path, record: Mapping[str, str]) -> None:
    write_file(folder / RECORD_FILE, json.dumps(dict(record), sort_keys=True).encode("utf-8"))


def read_record(folder: Path) -> Optional[Dict[str, str]]:
    """``release.json`` of *folder*, or None when it holds none that reads."""
    return _read_strings(folder / RECORD_FILE, _RECORD_MAX_BYTES)


def _read_strings(path: Path, max_bytes: int) -> Optional[Dict[str, str]]:
    """A JSON object of strings in the plain file *path*, or None."""
    data = read_plain_file(path, max_bytes)
    try:
        record = json.loads(data.decode("utf-8")) if data is not None else None
    except (ValueError, RecursionError):
        return None
    if not isinstance(record, dict) or not all(isinstance(v, str) for v in record.values()):
        return None
    return record


def flush(folder: Path) -> None:
    """Ask the system to write *folder*'s renames and files to the disk."""
    if not hasattr(os, "sync"):
        return  # Windows: each file written here is flushed by itself
    os.sync()
    with contextlib.suppress(OSError):
        handle = os.open(folder, os.O_RDONLY)
        try:
            os.fsync(handle)
        finally:
            os.close(handle)
