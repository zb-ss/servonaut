"""What the app keeps on disk for connectors, below ``<data root>/connectors``.

``installed.json`` holds one record per installed connector. ``supervisor/``
holds the script that starts a connector, named by its content and checked
before each start. ``homes/<family>/<uid>/`` is the private folder of one
account.

Folders made here are readable by the user only, and no link below the root
is followed.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import logging
import os
import re
import shutil
import stat
import tempfile
import uuid
from dataclasses import asdict, dataclass, fields
from importlib import resources
from pathlib import Path
from typing import Any, Iterator, List, Optional, Tuple

from servonaut.connectors import rules
from servonaut.connectors.manifest import MODULE_NAME_RE, Manifest
from servonaut.runtime import data_root_for_home
from servonaut.utils.atomic_file import write_json_atomic
from servonaut.utils.file_lock import FileLock

logger = logging.getLogger(__name__)

#: Where a connector came from. No other origin exists yet, so a record that
#: claims one, and with it a review it never had, is not used.
ORIGIN_FOLDER = "folder"
_FORMAT_VERSION = 1
_DIR_MODE = 0o700
_LOCK_POLL_SECONDS = 0.05
_UID_RE = re.compile(r"[0-9a-f]{32}")
_SHA256_RE = re.compile(r"[0-9a-f]{64}")


class StoreError(Exception):
    """The connector files on this computer can't be used as they are."""


@dataclass(frozen=True)
class Record:
    """One installed connector."""

    family: str
    id: str
    title: str
    version: str
    origin: str
    path: str  # the folder that holds the manifest
    python: str  # the interpreter that runs it
    module: str
    manifest_sha256: str
    added_at: str


def outdated_message(record: Record, manifest: Manifest) -> Optional[str]:
    """Why *manifest* is not the one that was added; None when it is."""
    recorded = (record.id, record.family, record.module, record.manifest_sha256)
    if (manifest.id, manifest.family, manifest.module, manifest.sha256) == recorded:
        return None
    folder = f'"{record.path}"' if " " in record.path else record.path
    return (
        f"{record.title} has changed since it was added. Run "
        f"`servonaut connector run {folder} --keep` again."
    )


def new_uid() -> str:
    """The name of a new account's private folder."""
    return uuid.uuid4().hex


def default_root() -> Path:
    return data_root_for_home(Path.home()) / "connectors"


def _is_absolute(value: object) -> bool:
    return isinstance(value, str) and "\0" not in value and os.path.isabs(value)


def _is_usable(record: Record) -> bool:
    return (
        all(isinstance(getattr(record, item.name), str) for item in fields(Record))
        and rules.is_name(record.family)
        and not rules.is_reserved_family(record.family)
        and rules.is_connector_id(record.id)
        and record.id.endswith(f"/{record.family}")
        and rules.is_text(record.title, 64)
        and rules.is_version(record.version)
        and record.origin == ORIGIN_FOLDER
        and _is_absolute(record.path)
        and _is_absolute(record.python)
        and MODULE_NAME_RE.fullmatch(record.module) is not None
        and _SHA256_RE.fullmatch(record.manifest_sha256) is not None
    )


def _record_from(entry: Any) -> Optional[Record]:
    if not isinstance(entry, dict):
        return None
    try:
        record = Record(**{item.name: entry[item.name] for item in fields(Record)})
    except KeyError:
        return None
    return record if _is_usable(record) else None


def _is_link_like(info: os.stat_result) -> bool:
    """A symbolic link, or a Windows junction or other reparse point."""
    reparse = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0) & reparse)


def _check_folder(path: Path) -> os.stat_result:
    """*path* as a folder of this user; raises when it is a link or not ours."""
    info = os.lstat(path)
    if _is_link_like(info) or not stat.S_ISDIR(info.st_mode):
        raise StoreError(f"{path} is a link or not a folder. Remove it and try again.")
    if hasattr(os, "geteuid") and info.st_uid != os.geteuid():
        raise StoreError(f"{path} belongs to another user. Remove it and try again.")
    return info


def _private_folder(path: Path) -> Path:
    """Make *path*, or check it and take away what others may do with it."""
    with contextlib.suppress(FileExistsError):
        os.mkdir(path, _DIR_MODE)
    info = _check_folder(path)
    if hasattr(os, "geteuid") and stat.S_IMODE(info.st_mode) != _DIR_MODE:
        # Through a descriptor, so that a link put there meanwhile is refused.
        folder = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fchmod(folder, _DIR_MODE)
        finally:
            os.close(folder)
    return path


def _read_plain_file(path: Path) -> Optional[bytes]:
    """The content of a regular file that is not a link; None otherwise."""
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        if _is_link_like(os.lstat(path)):
            return None
        with open(path, "rb", opener=lambda name, _: os.open(name, flags)) as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                return None
            return stream.read()
    except OSError:
        return None


def _write_file(path: Path, data: bytes) -> None:
    """Replace *path*, a link included, by a new file of *data*, mode 0600."""
    handle, temporary = tempfile.mkstemp(dir=path.parent, prefix=".", suffix=".tmp")
    try:
        with os.fdopen(handle, "wb") as stream:
            stream.write(data)
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)


@contextlib.contextmanager
def _disk_errors(what: str) -> Iterator[None]:
    try:
        yield
    except OSError as exc:
        reason = exc.strerror or type(exc).__name__
        raise StoreError(f"{what} failed: {reason}. Check the folder and try again.") from exc


class ConnectorStore:
    """The records, the supervisor file and the private folders."""

    def __init__(self, root: Path, lock_timeout_seconds: float) -> None:
        self._root = Path(root)
        self._lock_timeout = lock_timeout_seconds

    @property
    def _records_path(self) -> Path:
        return self._root / "installed.json"

    def records(self) -> List[Record]:
        """The usable records, one per family. A broken file reads as empty."""
        try:
            return self.scan()[0]
        except StoreError as exc:
            logger.warning("%s", exc)
            return []

    def scan(self) -> Tuple[List[Record], List[str]]:
        """The usable records, and what the others give as their family.

        The second list is as the file has it: clean it before showing it.

        Raises:
            StoreError: The list can't be read at all.
        """
        found: dict = {}
        unusable: List[str] = []
        for entry in self._entries():
            record = _record_from(entry)
            if record is None:
                logger.warning("Ignoring a connector record that can't be used")
                family = entry.get("family") if isinstance(entry, dict) else None
                unusable.append(family if isinstance(family, str) else "")
            else:
                found.setdefault(record.family, record)
        return list(found.values()), unusable

    def record(self, family: str) -> Optional[Record]:
        return next((item for item in self.records() if item.family == family), None)

    def add(self, record: Record) -> None:
        """Save *record*, replacing the one of the same family."""
        if not _is_usable(record):
            raise StoreError("This connector's details are not valid and were not saved.")
        with self._changing() as entries:
            entries[:] = [*self._without(entries, record.family), asdict(record)]

    def remove(self, family: str) -> bool:
        """Delete the record of *family*; whether there was one."""
        with self._changing() as entries:
            kept = self._without(entries, family)
            removed = len(kept) != len(entries)
            entries[:] = kept
        return removed

    @staticmethod
    def _without(entries: list, family: str) -> list:
        return [
            entry for entry in entries
            if not (isinstance(entry, dict) and entry.get("family") == family)
        ]

    def _entries(self) -> list:
        """The records as they are in the file, usable or not."""
        try:
            data = json.loads(self._records_path.read_text(encoding="utf-8"))
            entries = data["connectors"]
            if not isinstance(entries, list):
                raise ValueError("not a list")
        except FileNotFoundError:
            return []
        except (OSError, ValueError, KeyError, TypeError, RecursionError) as exc:
            raise StoreError(
                f"The list of installed connectors can't be read. "
                f"Fix or remove {self._records_path}."
            ) from exc
        return entries

    @contextlib.contextmanager
    def _changing(self) -> Iterator[list]:
        """The entries under the lock; what the block leaves in them is saved."""
        with _disk_errors("Saving the list of installed connectors"):
            self._folder()
            lock = FileLock(self._root / "lock", private_dir=True)
            lock.acquire(self._lock_timeout, _LOCK_POLL_SECONDS)
            try:
                entries = self._entries()
                before = list(entries)
                yield entries
                if entries != before:
                    write_json_atomic(
                        self._records_path,
                        {"version": _FORMAT_VERSION, "connectors": entries},
                    )
            finally:
                lock.release()

    def _folder(self, *parts: str) -> Path:
        """The private folder at *parts* below the root, each level checked."""
        self._root.parent.mkdir(parents=True, exist_ok=True)
        folder = _private_folder(self._root)
        for part in parts:
            folder = _private_folder(folder / part)
        return folder

    def supervisor_file(self) -> Path:
        """The script that starts a connector, as this version of the app has it."""
        with _disk_errors("Writing the connector supervisor"):
            data = resources.files("servonaut.connectors").joinpath("supervisor.py").read_bytes()
            target = self._folder("supervisor") / f"{hashlib.sha256(data).hexdigest()}.py"
            if _read_plain_file(target) != data:
                _write_file(target, data)
        return target

    @staticmethod
    def _home_parts(family: str, uid: str) -> tuple:
        """Where an account's folder is; only names the app makes are accepted."""
        if not rules.is_name(family) or rules.is_reserved_family(family):
            raise StoreError("This is not a connector's name.")
        if not isinstance(uid, str) or not _UID_RE.fullmatch(uid):
            raise StoreError("This account has no valid ID. Remove it and add it again.")
        return ("homes", family, uid)

    def private_home(self, family: str, uid: str) -> Path:
        """The private folder of an account, with its ``tmp``; made if missing."""
        parts = self._home_parts(family, uid)
        with _disk_errors("Preparing the connector's private folder"):
            home = self._folder(*parts)
            _private_folder(home / "tmp")
            if os.name == "nt":
                for part in (("AppData",), ("AppData", "Roaming"), ("AppData", "Local")):
                    _private_folder(home.joinpath(*part))
        return home

    def remove_home(self, family: str, uid: str) -> None:
        """Delete an account's private folder, if there is one.

        Raises:
            StoreError: A level of the way to it is a link; nothing is deleted.
        """
        self._remove_folder(self._home_parts(family, uid))

    def remove_family_homes(self, family: str) -> None:
        """Delete the private folders of every account of a connector."""
        if not rules.is_name(family) or rules.is_reserved_family(family):
            raise StoreError("This is not a connector's name.")
        self._remove_folder(("homes", family))

    def _remove_folder(self, parts: tuple) -> None:
        with _disk_errors("Removing the connector's private folder"):
            folder = self._root
            try:
                _check_folder(folder)
                for part in parts:
                    folder = folder / part
                    _check_folder(folder)
            except FileNotFoundError:
                return
            shutil.rmtree(folder)
