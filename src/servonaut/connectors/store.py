"""What the app keeps on disk for connectors, below ``<data root>/connectors``.

``installed.json`` holds one record per installed connector. A connector from a
folder records where it is and which Python runs it. One from the signed list
records its release instead: both paths are computed from that, so that nothing
in the file can point elsewhere. ``supervisor/``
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
import uuid
from dataclasses import asdict, dataclass, fields
from importlib import resources
from pathlib import Path
from typing import TYPE_CHECKING, Any, Iterator, List, Optional, Set, Tuple

from servonaut.connectors import rules
from servonaut.connectors.manifest import MODULE_NAME_RE, Manifest
from servonaut.connectors.rules import ORIGIN_FOLDER, ORIGIN_INDEX
from servonaut.connectors.private_files import (
    UnsafePathError,
    check_folder,
    private_folder,
    read_plain_file,
    write_file,
)
from servonaut.runtime import data_root_for_home
from servonaut.utils.atomic_file import write_json_atomic
from servonaut.utils.file_lock import FileLock

if TYPE_CHECKING:  # loaded only for an install from the list
    from servonaut.connectors.install import releases

logger = logging.getLogger(__name__)

_FORMAT_VERSION = 1
_LOCK_POLL_SECONDS = 0.05
_UID_RE = re.compile(r"[0-9a-f]{32}")
_SHA256_RE = re.compile(r"[0-9a-f]{64}")
_KEY_ID_RE = re.compile(r"[0-9a-f]{16}")
_NUMBERS_RE = re.compile(r"[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}")
# What a record of the signed list does not hold: computed when it is read.
_COMPUTED = ("path", "python", "install")


class StoreError(Exception):
    """The connector files on this computer can't be used as they are."""


@dataclass(frozen=True)
class IndexInstall:
    """What a connector from the signed list was installed from, and as."""

    release: str  # the folder below ``releases/<family>``
    wheel_sha256: str
    lock_sha256: str
    key_id: str
    index_sequence: int
    keys_version: int
    python: str  # the version of the managed Python
    uv: str
    tree_sha256: str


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
    install: Optional[IndexInstall] = None  # only for ``index``


def index_record(root: Path, install: IndexInstall, **named: str) -> Record:
    """The record of an installed release, with its two paths computed.

    Args:
        root: The connectors folder.
        named: ``family``, ``id``, ``title``, ``version``, ``module``,
            ``manifest_sha256`` and ``added_at``.

    Raises:
        ValueError: The family or the release is not a name the app makes.
    """
    from servonaut.connectors.install import releases

    venv = releases.release_path(root, named["family"], install.release) / "venv"
    return Record(
        origin=ORIGIN_INDEX,
        path=str(releases.site_packages(venv, install.python) / named["module"]),
        python=str(releases.venv_python(venv)),
        install=install,
        **named,
    )


def release_of(record: Record) -> Optional[releases.ReleaseRef]:
    """The release *record* runs from; None for a connector from a folder."""
    if record.install is None:
        return None
    from servonaut.connectors.install import releases

    venv = Path(record.python).parents[1]  # <release>/venv/<bin>/python
    root = venv.parents[3]  # <root>/releases/<family>/<release>
    return releases.ReleaseRef(root, record.family, record.install.release)


def _installed_anew(record: Record) -> str:
    return (
        f"Remove it (`servonaut connector remove {record.family}`) and install it again."
    )


def release_problem(record: Record) -> Optional[str]:
    """Why the files of *record* are not what was installed; None when they are.

    Only for a connector from the signed list: no link may stand on the way to
    its manifest, and the release has to say it is the recorded one.
    """
    ref = release_of(record)
    if ref is None:
        return None
    from servonaut.connectors.install import releases

    folder = releases.release_path(ref.root, ref.family, ref.name)
    levels = [ref.root, folder.parent.parent, folder.parent, folder]
    for part in Path(record.path).relative_to(folder).parts:
        levels.append(levels[-1] / part)
    try:
        for level in levels:
            check_folder(level)
    except FileNotFoundError:
        return f"Files of {record.title} are missing. {_installed_anew(record)}"
    except OSError as exc:
        return f"{record.title} is not used: {exc} {_installed_anew(record)}"
    install = record.install
    said = releases.read_record(folder) or {}
    expected = {
        "id": record.id, "version": record.version, "python": install.python,
        "wheel_sha256": install.wheel_sha256, "lock_sha256": install.lock_sha256,
    }
    if any(said.get(name) != value for name, value in expected.items()):
        return (
            f"The installed files of {record.title} are not those of its record. "
            f"{_installed_anew(record)}"
        )
    return None


def outdated_message(record: Record, manifest: Manifest) -> Optional[str]:
    """Why *manifest* is not the one that was added; None when it is."""
    recorded = (record.id, record.family, record.module, record.manifest_sha256)
    same = (manifest.id, manifest.family, manifest.module, manifest.sha256) == recorded
    if record.install is not None:
        # The version too: the list's blocks go by it.
        if same and manifest.version == record.version:
            return None
        return f"{record.title} has changed since it was installed. {_installed_anew(record)}"
    if same:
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


def _texts(value: object) -> bool:
    return all(
        isinstance(getattr(value, item.name), str)
        for item in fields(value) if item.name not in ("install", "index_sequence", "keys_version")
    )


def _is_install(install: IndexInstall, version: str) -> bool:
    from servonaut.connectors.install import releases

    return (
        _texts(install)
        and all(type(n) is int and n >= 0 for n in (install.index_sequence, install.keys_version))
        and all(_SHA256_RE.fullmatch(digest) for digest in (
            install.wheel_sha256, install.lock_sha256, install.tree_sha256,
        ))
        and _KEY_ID_RE.fullmatch(install.key_id) is not None
        and _NUMBERS_RE.fullmatch(install.python) is not None
        and _NUMBERS_RE.fullmatch(install.uv) is not None
        and releases.is_release_name(
            install.release, version, install.wheel_sha256, install.lock_sha256,
        )
    )


def _is_usable(record: Record) -> bool:
    return (
        _texts(record)
        and rules.is_name(record.family)
        and not rules.is_reserved_family(record.family)
        and rules.is_connector_id(record.id)
        and record.id.endswith(f"/{record.family}")
        and rules.is_text(record.title, 64)
        and rules.is_version(record.version)
        and (
            record.origin == ORIGIN_FOLDER and record.install is None
            or record.origin == ORIGIN_INDEX and isinstance(record.install, IndexInstall)
            and _is_install(record.install, record.version)
        )
        and _is_absolute(record.path)
        and _is_absolute(record.python)
        and MODULE_NAME_RE.fullmatch(record.module) is not None
        and _SHA256_RE.fullmatch(record.manifest_sha256) is not None
    )


def _index_record_from(entry: dict, root: Path) -> Optional[Record]:
    """A record of the signed list; a ``path`` or ``python`` in it is not read."""
    try:
        stored = entry["install"]
        install = IndexInstall(**{item.name: stored[item.name] for item in fields(IndexInstall)})
        named = {
            item.name: entry[item.name] for item in fields(Record)
            if item.name not in (*_COMPUTED, "origin")
        }
        # Checked before the paths are made of them.
        if not (
            all(isinstance(value, str) for value in named.values())
            and rules.is_name(named["family"])
            and MODULE_NAME_RE.fullmatch(named["module"])
            and _is_install(install, named["version"])
        ):
            return None
        return index_record(root, install, **named)
    except (KeyError, TypeError):
        return None


def _record_from(entry: Any, root: Path) -> Optional[Record]:
    if not isinstance(entry, dict):
        return None
    if entry.get("origin") == ORIGIN_INDEX:
        record = _index_record_from(entry, root)
    else:
        try:
            record = Record(**{
                item.name: entry[item.name] for item in fields(Record) if item.name != "install"
            })
        except KeyError:
            return None
    return record if record is not None and _is_usable(record) else None


def _entry_of(record: Record) -> dict:
    """*record* as it is stored. A folder record is as older versions read it."""
    entry = asdict(record)
    for name in _COMPUTED if record.install is not None else ("install",):
        del entry[name]
    if record.install is not None:
        entry["install"] = asdict(record.install)
    return entry


@contextlib.contextmanager
def _disk_errors(what: str) -> Iterator[None]:
    try:
        yield
    except UnsafePathError as exc:
        raise StoreError(f"{exc} Remove it and try again.") from exc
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
            record = _record_from(entry, self._root)
            if record is None:
                logger.warning("Ignoring a connector record that can't be used")
                family = entry.get("family") if isinstance(entry, dict) else None
                unusable.append(family if isinstance(family, str) else "")
            else:
                found.setdefault(record.family, record)
        return list(found.values()), unusable

    def named_releases(self) -> Set[Tuple[str, str]]:
        """``(family, release)`` of every record, also of one that can't be used.

        What a newer version of the app wrote must keep its files.

        Raises:
            StoreError: The list can't be read at all.
        """
        found = set()
        for entry in self._entries():
            install = entry.get("install") if isinstance(entry, dict) else None
            if isinstance(install, dict):
                named = entry.get("family"), install.get("release")
                if all(isinstance(value, str) for value in named):
                    found.add(named)
        return found

    def named_pythons(self) -> Tuple[Set[str], Set[str]]:
        """The managed versions and the interpreters that any record names.

        Raises:
            StoreError: The list can't be read at all.
        """
        versions: Set[str] = set()
        interpreters: Set[str] = set()
        for entry in self._entries():
            if not isinstance(entry, dict):
                continue
            install = entry.get("install")
            if isinstance(install, dict) and isinstance(install.get("python"), str):
                versions.add(install["python"])
            if isinstance(entry.get("python"), str):
                interpreters.add(entry["python"])
        return versions, interpreters

    def record(self, family: str) -> Optional[Record]:
        return next((item for item in self.records() if item.family == family), None)

    def add(self, record: Record) -> None:
        """Save *record*, replacing the one of the same family."""
        # A record of the signed list is taken only with the paths made here.
        if not _is_usable(record) or _record_from(_entry_of(record), self._root) != record:
            raise StoreError("This connector's details are not valid and were not saved.")
        with self._changing() as entries:
            entries[:] = [*self._without(entries, record.family), _entry_of(record)]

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
        folder = private_folder(self._root)
        for part in parts:
            folder = private_folder(folder / part)
        return folder

    def supervisor_file(self) -> Path:
        """The script that starts a connector, as this version of the app has it."""
        with _disk_errors("Writing the connector supervisor"):
            data = resources.files("servonaut.connectors").joinpath("supervisor.py").read_bytes()
            target = self._folder("supervisor") / f"{hashlib.sha256(data).hexdigest()}.py"
            if read_plain_file(target, len(data)) != data:
                write_file(target, data)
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
            private_folder(home / "tmp")
            if os.name == "nt":
                for part in (("AppData",), ("AppData", "Roaming"), ("AppData", "Local")):
                    private_folder(home.joinpath(*part))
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
                check_folder(folder)
                for part in parts:
                    folder = folder / part
                    check_folder(folder)
            except FileNotFoundError:
                return
            shutil.rmtree(folder)
