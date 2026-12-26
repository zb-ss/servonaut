"""The accepted key list and index on this computer.

``<root>/index/`` holds the files byte for byte as they were served, and
``state.json``, which names them and keeps the numbers a newer file must reach.
``state.json`` is written last, so it is the one point where anything changes,
and it holds no keys: those are read again from the signed key list each time,
so that editing this folder can't add one.

The blocks of the last accepted index stand in ``state.json`` itself, so that no
lost file, changed key or newer app loses them::

    "blocks": [{"id", "family", "title", "versions", "action", "reason", "since"}]

Beside them stand the versions a list was found not to have, each as
``[id, version, wheel_sha256, lock_sha256]``, in ``"not_listed"``.

Every later format of the file keeps these two parts as they are (it may add keys to an
entry), and an app that does not know the format still reads it. ``null`` means
"not known", which it is until an index was accepted: also without a
``state.json``, which may have been lost. Whoever installs or starts a connector from the marketplace asks
:meth:`IndexStore.blocks` first, and does neither while it raises
:class:`BlocksUnknown`.

The store judges no file itself; :mod:`~.reader` does. All changes go through
:meth:`IndexStore.writing`, one process at a time.
"""

from __future__ import annotations

import contextlib
import json
import logging
import os
import re
import stat
import time
from dataclasses import asdict, astuple, dataclass
from pathlib import Path
from typing import Any, Dict, FrozenSet, Iterator, Optional, Tuple

from servonaut.connectors.market import reader
from servonaut.connectors.market.model import (
    Block,
    FileResult,
    HeldKeys,
    IndexView,
    InstalledVersion,
    ReaderSettings,
    State,
    Stored,
)
from servonaut.connectors.private_files import (
    check_folder,
    private_folder,
    read_plain_file,
    write_file,
)
from servonaut.utils.file_lock import FileLock

logger = logging.getLogger(__name__)

#: The error of :meth:`IndexStore.usable` when no index was ever accepted.
NO_LIST = "no_list"
_FORMAT_VERSION = 1
# The blocks of an index are part of it, so this holds any accepted ones.
_STATE_MAX_BYTES = 4 * reader.INDEX_MAX_BYTES
_BLOCK_TEXTS = ("id", "family", "title", "action", "reason", "since")
_LOCK_POLL_SECONDS = 0.05
_KEYS_NAME_RE = re.compile(r"keys-[0-9]{1,16}-[0-9a-f]{16}\.json")
_INDEX_NAME_RE = re.compile(r"index-[0-9]{1,16}-[0-9a-f]{16}\.json")
_SHA256_RE = re.compile(r"[0-9a-f]{64}")

# Why the state file can't be used.
STATE_DAMAGED = "list_damaged"  # its content; a refresh replaces it
STATE_UNREADABLE = "list_unreadable"  # it could not be read; nothing is changed
STATE_NEWER = "written_by_newer_version"  # never overwritten


class BlocksUnknown(Exception):
    """It can't be said what is blocked. Never the same as "nothing is".

    Attributes:
        code: ``no_list`` (no index was accepted yet, or the state is gone),
            ``list_damaged``, ``list_unreadable`` or
            ``written_by_newer_version``.
    """

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class NewerState(Exception):
    """``state.json`` was written by a newer version and is left alone."""


@dataclass(frozen=True)
class Attempts:
    """When the files were last asked for and accepted; times as in the index.

    Attributes:
        last_error: The error name of the last refresh, "" when it was fine.
        count: How many refreshes have ended; a process that waited for
            another one sees from it whether that one refreshed.
    """

    accepted_at: str = ""
    last_attempt_at: str = ""
    last_error: str = ""
    count: int = 0


def _iso(now: int) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now))


def _is_count(value: object) -> bool:
    return type(value) is int and 0 <= value < 2**53


def _matches(pattern: "re.Pattern[str]", value: object) -> bool:
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _is_keys_entry(value: object) -> bool:
    return (
        isinstance(value, dict)
        and _is_count(value.get("version"))
        and _matches(_SHA256_RE, value.get("payload_sha256"))
        and isinstance(value.get("expires_at"), str)
        and _matches(_KEYS_NAME_RE, value.get("file"))
    )


def _is_block(value: object) -> bool:
    return (
        isinstance(value, dict)
        and all(isinstance(value.get(name), str) for name in _BLOCK_TEXTS)
        and isinstance(value.get("versions"), list) and bool(value["versions"])
        and all(isinstance(item, str) for item in value["versions"])
    )


def _are_blocks(value: object) -> bool:
    return isinstance(value, list) and all(map(_is_block, value))


def _block_of(entry: Dict[str, Any]) -> Block:
    texts = {name: entry[name] for name in _BLOCK_TEXTS}
    if texts["action"] != "warn":
        texts["action"] = "disable"
    return Block(versions=tuple(entry["versions"]), **texts)


def _is_document(value: object) -> bool:
    """Whether *value* is a state file: no name in it can leave the folder."""
    if not isinstance(value, dict) or value.get("format") != _FORMAT_VERSION:
        return False
    digest, index = value.get("index_sha256"), value.get("index_file")
    return (
        (value.get("keys") is None or _is_keys_entry(value["keys"]))
        and "blocks" in value
        and (value["blocks"] is None or _are_blocks(value["blocks"]))
        and _is_count(value.get("sequence"))
        and (digest is None or _matches(_SHA256_RE, digest))
        and (index is None or _matches(_INDEX_NAME_RE, index))
        and _are_identities(value.get("not_listed", []))
    )


def _are_identities(value: object) -> bool:
    return isinstance(value, list) and all(
        isinstance(item, list) and len(item) == 4
        and all(isinstance(text, str) for text in item)
        for item in value
    )


def _empty_document() -> Dict[str, Any]:
    return {
        "format": _FORMAT_VERSION, "keys": None, "sequence": 0, "index_sha256": None,
        "index_file": None, "blocks": None,
    }


@dataclass(frozen=True)
class _Loaded:
    """``state.json`` as it could be read: ``problem`` "" or a ``STATE_`` code."""

    document: Dict[str, Any]
    problem: str = ""
    blocks: Optional[list] = None


class IndexStore:
    """What is stored below *root*, the connectors folder. Reading makes nothing."""

    def __init__(self, root: Path, settings: ReaderSettings) -> None:
        self._root = Path(root)
        self._folder = self._root / "index"
        self._settings = settings

    # -- reading ---------------------------------------------------------------

    def _read(self, name: Optional[str], max_bytes: int) -> Optional[bytes]:
        if name is None:
            return None
        try:
            check_folder(self._root)
            check_folder(self._folder)
        except FileNotFoundError:
            return None
        except OSError as exc:
            logger.warning("The stored connector list is not used: %s", exc)
            return None
        return read_plain_file(self._folder / name, max_bytes)

    def _load(self) -> _Loaded:
        """The state file. An empty document stands for one that can't be used."""
        data, problem = self._state_bytes()
        if not problem and data is None:
            return _Loaded(_empty_document())
        document: Any = None
        if data is not None:
            with contextlib.suppress(ValueError, RecursionError):
                document = json.loads(data.decode("utf-8"))
        if _is_document(document):
            return _Loaded(document, blocks=document["blocks"])
        unknown = _empty_document()
        kept = document if isinstance(document, dict) else {}
        version = kept.get("format")
        if type(version) is int and version > _FORMAT_VERSION:
            blocks, stopped = kept.get("blocks"), kept.get("not_listed", [])
            if not _are_blocks(blocks) or not _are_identities(stopped):
                return _Loaded(unknown, STATE_NEWER)  # what is stopped is not known
            unknown["not_listed"] = stopped
            return _Loaded(unknown, STATE_NEWER, blocks)
        return _Loaded(unknown, problem or STATE_DAMAGED)

    def _state_bytes(self) -> Tuple[Optional[bytes], str]:
        """The bytes of ``state.json``; neither when there is none."""
        path = self._folder / "state.json"
        try:
            check_folder(self._root)
            check_folder(self._folder)
            info = os.lstat(path)
        except FileNotFoundError:
            return None, ""
        except OSError as exc:
            logger.warning("The stored connector list can't be read: %s", exc)
            return None, STATE_UNREADABLE
        data = read_plain_file(path, _STATE_MAX_BYTES)
        if data is not None:
            return data, ""
        sound = stat.S_ISREG(info.st_mode) and info.st_size <= _STATE_MAX_BYTES
        return None, STATE_UNREADABLE if sound else STATE_DAMAGED

    def _current(self) -> Dict[str, Any]:
        loaded = self._load()
        if loaded.problem:
            logger.warning("The stored connector list is not used: %s.", loaded.problem)
        return loaded.document

    def _keys_in(self, name: Optional[str]) -> Optional[HeldKeys]:
        data = self._read(name, reader.KEYS_MAX_BYTES)
        if data is None:
            return None
        try:
            return reader.stored_keys(data, self._settings)
        except reader.Refused as refused:
            logger.warning("A stored key list is not used: %s", refused.error)
            return None

    def _state_of(self, document: Dict[str, Any]) -> State:
        kept = document["keys"]
        keys = None
        if kept is not None:
            keys = self._keys_in(kept["file"])
            if keys is None or (keys.version, keys.payload_sha256) != (
                kept["version"], kept["payload_sha256"],
            ):
                # No key is taken, and the version still can't go back.
                keys = HeldKeys(
                    kept["version"], kept["payload_sha256"], kept["expires_at"], {},
                )
        return State(keys, document["sequence"], document["index_sha256"])

    def state(self) -> State:
        """What the next file is read against."""
        return self._state_of(self._current())

    def attempts(self) -> Attempts:
        document = self._current()
        count = document.get("count")
        texts = {
            name: value for name in Attempts.__dataclass_fields__
            if name != "count" and isinstance(value := document.get(name), str)
        }
        return Attempts(count=count if _is_count(count) else 0, **texts)

    def index_bytes(self) -> Optional[bytes]:
        """The stored index as served; also what a 304 answer stands for."""
        return self._snapshot()[1]

    def _snapshot(self) -> Tuple[_Loaded, Optional[bytes], State]:
        """The state, the index and the keys it names, taken together."""
        for last in (False, True):
            loaded = self._load()
            data = self._read(loaded.document["index_file"], reader.INDEX_MAX_BYTES)
            state = self._state_of(loaded.document)
            lost = data is None and loaded.document["index_file"] is not None
            lost = lost or (state.keys is not None and not state.keys.trusted)
            if last or not lost:  # a refresh may have replaced them meanwhile
                break
        if loaded.problem:
            logger.warning("The stored connector list is not used: %s.", loaded.problem)
        return loaded, data, state

    def usable(self, now: int) -> Stored:
        """The stored index, if it would be accepted now. Changes nothing.

        The error is one of the reader's, :data:`NO_LIST` or a ``STATE_`` code.
        """
        loaded, data, state = self._snapshot()
        if data is None:
            return Stored(None, loaded.problem or NO_LIST)
        try:
            return Stored(reader.read_index(data, now, state, self._settings)[1])
        except reader.Refused as refused:
            return Stored(None, refused.error)

    def browse(self, now: int) -> Optional[IndexView]:
        """What may be shown: also a copy that only its age is against."""
        _, data, state = self._snapshot()
        if data is None:
            return None
        try:
            return reader.browse(data, now, state, self._settings)
        except reader.Refused:
            return None

    def not_listed(self) -> FrozenSet[InstalledVersion]:
        """Versions a list was found not to have, until one has them again."""
        kept = self._load().document.get("not_listed", [])
        return frozenset(InstalledVersion(*item) for item in kept)

    def blocks(self) -> Tuple[Block, ...]:
        """The blocks of the last accepted index, however old it is.

        Raises:
            BlocksUnknown: They can't be said. Then no connector from the
                marketplace is installed or started until a refresh worked.
        """
        loaded = self._load()
        if loaded.blocks is None:
            raise BlocksUnknown(loaded.problem or NO_LIST)
        return tuple(map(_block_of, loaded.blocks))

    # -- changing ----------------------------------------------------------------

    @contextlib.contextmanager
    def writing(self, timeout_seconds: float) -> Iterator["IndexWriter"]:
        """Change the store while no other process does.

        Raises:
            NewerState: A newer version wrote the state; nothing is changed.
            FileLockTimeout: Another process kept the lock for the whole wait.
            OSError: The folder can't be made or isn't safe to write to.
        """
        self._root.parent.mkdir(parents=True, exist_ok=True)
        private_folder(private_folder(self._root) / "index")
        lock = FileLock(self._folder / "refresh.lock", private_dir=True)
        lock.acquire(timeout_seconds, _LOCK_POLL_SECONDS)
        try:
            writer = IndexWriter(self, self._folder)
            writer._base()  # refuses before anything is fetched
            yield writer
        finally:
            lock.release()


class IndexWriter:
    """The changes, made under the lock of :meth:`IndexStore.writing`.

    Every method raises OSError when the disk refuses or the state can't be
    read; what was stored before then stays in force.
    """

    def __init__(self, store: IndexStore, folder: Path) -> None:
        self._store = store
        self._folder = folder
        self._settings = store._settings

    def _base(self) -> Dict[str, Any]:
        """The document a change starts from: never one that could not be read."""
        loaded = self._store._load()
        if loaded.problem == STATE_NEWER:
            raise NewerState(STATE_NEWER)
        if loaded.problem == STATE_UNREADABLE:
            raise OSError("state.json can't be read")
        if loaded.problem:
            logger.warning(
                "The stored connector list is damaged and is replaced; what was "
                "blocked is not known until an index is accepted.",
            )
        return loaded.document

    def _commit(self, document: Dict[str, Any]) -> None:
        data = json.dumps(
            document, ensure_ascii=False, separators=(",", ":"), sort_keys=True,
        ).encode("utf-8")
        write_file(self._folder / "state.json", data)

    def accept_keys(self, data: bytes, now: int) -> FileResult:
        """Read a fetched ``keys.json`` and keep it if it is accepted."""
        document = self._base()
        try:
            state = reader.read_keys(data, now, self._store._state_of(document), self._settings)
        except reader.Refused as refused:
            return FileResult("refused", refused.error)
        keys = state.keys
        name = f"keys-{keys.version}-{keys.payload_sha256[:16]}.json"
        write_file(self._folder / name, data)
        entry = {
            "version": keys.version, "payload_sha256": keys.payload_sha256,
            "expires_at": keys.expires_at, "file": name,
        }
        self._commit({
            **document, "keys": entry, "sequence": state.sequence,
            "index_sha256": state.index_sha256,
        })
        self.sweep()
        return FileResult("accepted")

    def accept_index(self, data: bytes, now: int) -> Tuple[FileResult, Optional[IndexView]]:
        """Read a fetched ``index.json`` and keep it if it is accepted."""
        document = self._base()
        state = self._store._state_of(document)
        try:
            state, view = reader.read_index(data, now, state, self._settings)
        except reader.Refused as refused:
            return FileResult("refused", refused.error), None
        name = f"index-{state.sequence}-{state.index_sha256[:16]}.json"
        write_file(self._folder / name, data)
        listed = {(r.id, r.version, r.wheel_sha256, r.lock_sha256) for r in view.listed}
        self._commit({
            **document, "sequence": state.sequence, "index_sha256": state.index_sha256,
            "index_file": name, "accepted_at": _iso(now),
            "not_listed": [
                item for item in document.get("not_listed", []) if tuple(item) not in listed
            ],
            "blocks": [
                {**asdict(block), "versions": list(block.versions)}
                for block in view.blocked
            ],
        })
        self.sweep()
        return FileResult("accepted"), view

    def note_not_listed(self, installed: InstalledVersion, index_sha256: str) -> None:
        """Keep that the list *index_sha256* does not have *installed*.

        Nothing is kept when another list was accepted meanwhile.
        """
        document = self._base()
        entry = list(astuple(installed))
        kept = document.get("not_listed", [])
        if document["index_sha256"] == index_sha256 and entry not in kept:
            self._commit({**document, "not_listed": [*kept, entry]})

    def forget_not_listed(self, connector_id: str) -> None:
        """For a connector that is removed."""
        document = self._base()
        kept = document.get("not_listed", [])
        left = [item for item in kept if item[0] != connector_id]
        if left != kept:
            self._commit({**document, "not_listed": left})

    def note_attempt(self, now: int, error: str = "") -> None:
        """Keep when a refresh ran and how it ended, for every process to see."""
        document = self._base()
        count = self._store.attempts().count + 1
        self._commit({
            **document, "last_attempt_at": _iso(now), "last_error": error, "count": count,
        })

    def sweep(self) -> None:
        """Remove files the state no longer names, and what a dead writer left.

        With a state file that can't be used nothing is removed.
        """
        loaded = self._store._load()
        if loaded.problem:
            return
        kept = {loaded.document["index_file"]}
        if loaded.document["keys"] is not None:
            kept.add(loaded.document["keys"]["file"])
        found = []
        with contextlib.suppress(OSError):  # the next sweep does it
            found = list(self._folder.iterdir())
        for path in found:
            name = path.name
            listed = _KEYS_NAME_RE.fullmatch(name) or _INDEX_NAME_RE.fullmatch(name)
            unfinished = name.startswith(".") and name.endswith(".tmp")
            if unfinished or (listed and name not in kept):
                with contextlib.suppress(OSError):
                    path.unlink()
