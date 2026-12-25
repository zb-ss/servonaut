"""The accepted key list and index on this computer.

``<root>/index/`` holds the files byte for byte as they were served, and
``state.json``, which names them and keeps the numbers a newer file must reach.
``state.json`` is written last, so it is the one point where anything changes,
and it holds no keys: those are read again from the signed key list each time,
so that editing this folder can't add one.

The store judges no file itself; :mod:`~.reader` does. All changes go through
:meth:`IndexStore.writing`, one process at a time.
"""

from __future__ import annotations

import contextlib
import json
import logging
import re
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterator, Optional, Tuple

from servonaut.connectors.market import reader
from servonaut.connectors.market.model import (
    Block,
    FileResult,
    HeldKeys,
    IndexView,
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
_STATE_MAX_BYTES = 65_536
_LOCK_POLL_SECONDS = 0.05
_KEYS_NAME_RE = re.compile(r"keys-[0-9]{1,16}-[0-9a-f]{16}\.json")
_INDEX_NAME_RE = re.compile(r"index-[0-9]{1,16}-[0-9a-f]{16}\.json")
_SHA256_RE = re.compile(r"[0-9a-f]{64}")


@dataclass(frozen=True)
class Attempts:
    """When the files were last asked for and accepted; times as in the index.

    Attributes:
        last_error: The error name of the last refresh, "" when it was fine.
        etag: Of the stored index, "" when the server gave none.
        count: How many refreshes have ended; a process that waited for
            another one sees from it whether that one refreshed.
    """

    accepted_at: str = ""
    last_attempt_at: str = ""
    last_error: str = ""
    etag: str = ""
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


def _is_document(value: object) -> bool:
    """Whether *value* is a state file: no name in it can leave the folder."""
    if not isinstance(value, dict) or value.get("format") != _FORMAT_VERSION:
        return False
    digest, index, its_keys = (
        value.get(name) for name in ("index_sha256", "index_file", "index_keys_file")
    )
    return (
        (value.get("keys") is None or _is_keys_entry(value["keys"]))
        and _is_count(value.get("sequence"))
        and (digest is None or _matches(_SHA256_RE, digest))
        and (index is None or _matches(_INDEX_NAME_RE, index))
        and (its_keys is None or _matches(_KEYS_NAME_RE, its_keys))
    )


def _empty_document() -> Dict[str, Any]:
    return {
        "format": _FORMAT_VERSION, "keys": None, "sequence": 0, "index_sha256": None,
        "index_file": None, "index_keys_file": None,
    }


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

    def _document(self) -> Optional[Dict[str, Any]]:
        """The state file; None when there is one that can't be used."""
        path = self._folder / "state.json"
        data = self._read(path.name, _STATE_MAX_BYTES)
        if data is None:
            return None if path.exists() else _empty_document()
        try:
            document = json.loads(data.decode("utf-8"))
        except (ValueError, RecursionError):
            return None
        return document if _is_document(document) else None

    def _current(self) -> Dict[str, Any]:
        document = self._document()
        if document is None:
            logger.warning("The stored connector list is unreadable; nothing is stored.")
            return _empty_document()
        return document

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

    def _snapshot(self) -> Tuple[Dict[str, Any], Optional[bytes]]:
        """The state and the index it names, taken together."""
        document = self._current()
        data = self._read(document["index_file"], reader.INDEX_MAX_BYTES)
        if data is None and document["index_file"] is not None:
            # A refresh replaced it between the two reads.
            document = self._current()
            data = self._read(document["index_file"], reader.INDEX_MAX_BYTES)
        return document, data

    def usable(self, now: int) -> Stored:
        """The stored index, if it would be accepted now. Changes nothing."""
        document, data = self._snapshot()
        state = self._state_of(document)
        if data is None:
            return Stored(None, NO_LIST)
        try:
            return Stored(reader.read_index(data, now, state, self._settings)[1])
        except reader.Refused as refused:
            return Stored(None, refused.error)

    def browse(self, now: int) -> Optional[IndexView]:
        """What may be shown: also a copy that only its age is against."""
        document, data = self._snapshot()
        if data is None:
            return None
        try:
            return reader.browse(data, now, self._state_of(document), self._settings)
        except reader.Refused:
            return None

    def blocks(self) -> Tuple[Block, ...]:
        """The blocks of the stored index, also when it is no longer usable.

        A copy that the keys held now don't verify is checked with the list it
        was accepted under; nothing but its blocks is taken.
        """
        document, data = self._snapshot()
        if data is None:
            return ()
        held = self._state_of(document).keys
        for keys in (held, self._keys_in(document["index_keys_file"])):
            if keys is None:
                continue
            with contextlib.suppress(reader.Refused):
                return reader.stored_blocks(data, keys)
        return ()

    # -- changing ----------------------------------------------------------------

    @contextlib.contextmanager
    def writing(self, timeout_seconds: float) -> Iterator["IndexWriter"]:
        """Change the store while no other process does.

        Raises:
            FileLockTimeout: Another process kept the lock for the whole wait.
            OSError: The folder can't be made or isn't safe to write to.
        """
        self._root.parent.mkdir(parents=True, exist_ok=True)
        private_folder(private_folder(self._root) / "index")
        lock = FileLock(self._folder / "refresh.lock", private_dir=True)
        lock.acquire(timeout_seconds, _LOCK_POLL_SECONDS)
        try:
            yield IndexWriter(self, self._folder)
        finally:
            lock.release()


class IndexWriter:
    """The changes, made under the lock of :meth:`IndexStore.writing`.

    Every method raises OSError when the disk refuses; what was stored before
    then stays in force.
    """

    def __init__(self, store: IndexStore, folder: Path) -> None:
        self._store = store
        self._folder = folder
        self._settings = store._settings

    def _commit(self, document: Dict[str, Any]) -> None:
        data = json.dumps(document, indent=2, sort_keys=True).encode("utf-8")
        write_file(self._folder / "state.json", data)

    def accept_keys(self, data: bytes, now: int) -> FileResult:
        """Read a fetched ``keys.json`` and keep it if it is accepted."""
        document = self._store._current()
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
        return FileResult("accepted")

    def accept_index(
        self, data: bytes, now: int, etag: str = "",
    ) -> Tuple[FileResult, Optional[IndexView]]:
        """Read a fetched ``index.json`` and keep it if it is accepted."""
        document = self._store._current()
        state = self._store._state_of(document)
        try:
            state, view = reader.read_index(data, now, state, self._settings)
        except reader.Refused as refused:
            return FileResult("refused", refused.error), None
        name = f"index-{state.sequence}-{state.index_sha256[:16]}.json"
        write_file(self._folder / name, data)
        self._commit({
            **document, "sequence": state.sequence, "index_sha256": state.index_sha256,
            "index_file": name, "index_keys_file": document["keys"]["file"],
            "accepted_at": _iso(now), "etag": etag,
        })
        self.sweep()
        return FileResult("accepted"), view

    def note_attempt(self, now: int, error: str = "") -> None:
        """Keep when a refresh ran and how it ended, for every process to see."""
        document = self._store._current()
        count = self._store.attempts().count + 1
        self._commit({
            **document, "last_attempt_at": _iso(now), "last_error": error, "count": count,
        })

    def sweep(self) -> None:
        """Remove files the state no longer names, and what a dead writer left.

        With a state file that can't be read nothing is removed.
        """
        document = self._store._document()
        if document is None:
            return
        kept = {document["index_file"], document["index_keys_file"]}
        if document["keys"] is not None:
            kept.add(document["keys"]["file"])
        for path in list(self._folder.iterdir()):
            name = path.name
            listed = _KEYS_NAME_RE.fullmatch(name) or _INDEX_NAME_RE.fullmatch(name)
            unfinished = name.startswith(".") and name.endswith(".tmp")
            if unfinished or (listed and name not in kept):
                with contextlib.suppress(OSError):
                    path.unlink()
