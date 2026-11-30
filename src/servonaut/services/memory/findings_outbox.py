"""Which servers have findings saved on this computer that are not uploaded yet.

A finding is saved in the local memory store first, by whichever process
holds it: the app, the standalone MCP server or the CLI. Only a process with
Memory Sync unlocked can upload it, and that may be another process, or the
same one later. So every save adds the server here, and the next process
that drains Memory Sync uploads the server's findings and takes it off.

The file holds the server's id, name and provider and a stamp, never a
finding's text (that stays in the memory store). It is shared by every
process of the user, under a file lock, and written atomically.
"""
from __future__ import annotations

import json
import logging
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional

from servonaut.utils.atomic_file import write_json_atomic
from servonaut.utils.file_lock import FileLock

logger = logging.getLogger(__name__)

#: How long a save or an upload waits for another process holding the file.
LOCK_WAIT_SECONDS = 2.0
_LOCK_POLL_SECONDS = 0.05


def default_outbox_path() -> Path:
    """``~/.servonaut/memory/findings_outbox.json`` (resolved when asked)."""
    return Path.home() / ".servonaut" / "memory" / "findings_outbox.json"


class FindingsOutbox:
    """The servers whose saved findings still have to be uploaded.

    Args:
        path: The outbox file (default :func:`default_outbox_path`).
    """

    def __init__(self, path: Optional[Path] = None) -> None:
        self._path = Path(path) if path is not None else default_outbox_path()

    @property
    def path(self) -> Path:
        return self._path

    def add(self, instance_id: str, name: str = "", provider: str = "") -> Optional[str]:
        """Note that *instance_id* has findings to upload; returns the new stamp.

        Each call gives the server a new stamp, so a finding saved while an
        upload of the server runs is not taken off by that upload. ``None``
        when the file could not be written. Never raises.
        """
        if not instance_id:
            return None
        stamp = uuid.uuid4().hex
        try:
            with self._lock().hold(LOCK_WAIT_SECONDS, _LOCK_POLL_SECONDS):
                entries = self._read()
                entries[instance_id] = {
                    "name": str(name or instance_id),
                    "provider": str(provider or ""),
                    "stamp": stamp,
                }
                self._write(entries)
            return stamp
        except OSError as exc:
            logger.warning("Saved findings not marked for upload (%s)", type(exc).__name__)
            return None

    def entries(self) -> Dict[str, Dict[str, str]]:
        """``{instance_id: {"name", "provider", "stamp"}}``; empty when unreadable."""
        try:
            return self._read()
        except OSError as exc:
            logger.debug("Findings outbox not read (%s)", type(exc).__name__)
            return {}

    def entries_or_none(self) -> Optional[Dict[str, Dict[str, str]]]:
        """Like :meth:`entries`, but ``None`` when the file could not be read.

        For callers that must tell "nothing waits" from "cannot tell".
        """
        try:
            return self._read()
        except OSError as exc:
            logger.debug("Findings outbox not read (%s)", type(exc).__name__)
            return None

    def remove(self, instance_id: str, stamp: str) -> bool:
        """Take *instance_id* off when its stamp is still *stamp*. Never raises."""
        try:
            with self._lock().hold(LOCK_WAIT_SECONDS, _LOCK_POLL_SECONDS):
                entries = self._read()
                held = entries.get(instance_id)
                if held is None or held.get("stamp") != stamp:
                    return False
                del entries[instance_id]
                self._write(entries)
            return True
        except OSError as exc:
            logger.debug("Findings outbox not updated (%s)", type(exc).__name__)
            return False

    def _lock(self) -> FileLock:
        return FileLock(self._path.with_name(self._path.name + ".lock"))

    def _read(self) -> Dict[str, Dict[str, str]]:
        if not self._path.exists():
            return {}
        try:
            data = json.loads(self._path.read_text(encoding="utf-8"))
        except ValueError:
            logger.warning("Findings outbox is not valid JSON; starting a new one")
            return {}
        servers = data.get("servers") if isinstance(data, dict) else None
        if not isinstance(servers, dict):
            return {}
        return {
            str(key): {k: str(v) for k, v in value.items() if isinstance(k, str)}
            for key, value in servers.items()
            if isinstance(key, str) and key and isinstance(value, dict)
        }

    def _write(self, entries: Dict[str, Dict[str, Any]]) -> None:
        write_json_atomic(self._path, {"servers": entries})


def outbox_instances(outbox: FindingsOutbox) -> List[Dict[str, str]]:
    """The outbox as instance dicts (``id``, ``name``, ``provider``, ``stamp``)."""
    return [
        {"id": key, "name": value.get("name") or key, "provider": value.get("provider") or "",
         "stamp": value.get("stamp") or ""}
        for key, value in outbox.entries().items()
    ]
