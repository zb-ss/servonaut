"""Where each server is, and which ones were just acted on.

The rest of the app knows a server by its ``vmId`` only, while Azure addresses
it by subscription, resource group and name. A listing learns all of them. They
are kept in a small file, so that a new process acting on a cached server finds
it without searching, and knows which states a listing may still report as they
were before a power action. Losing the file only costs that search.
"""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Mapping, Optional, Pattern

from servonaut.config.azure_accounts import SUBSCRIPTION_ID_RE, resource_group_problem
from servonaut.services.cloud_common.account_files import delete_file
from servonaut.utils.atomic_file import write_json_atomic

logger = logging.getLogger(__name__)

# Azure writes a machine's id the way it writes a subscription's.
VM_ID_RE: Pattern[str] = SUBSCRIPTION_ID_RE
# It becomes one segment of a URL path, so it may not be "." or "..".
_VM_NAME_RE = re.compile(r"(?!\.+$)[^/\\]{1,90}")


@dataclass(frozen=True)
class Place:
    subscription: str
    resource_group: str
    name: str


@dataclass(frozen=True)
class _Entry:
    place: Place
    acted_at: Optional[float] = None


def checked_place(subscription: Any, resource_group: Any, name: Any) -> Optional[Place]:
    """The place these name, or None: all of it goes into request URLs."""
    if not (
        isinstance(subscription, str) and SUBSCRIPTION_ID_RE.fullmatch(subscription)
        and resource_group_problem(resource_group) is None
        and isinstance(name, str) and name.isprintable() and _VM_NAME_RE.fullmatch(name)
    ):
        return None
    return Place(subscription.lower(), resource_group, name)


class AzureLocationStore:
    """One account's map from ``vmId`` to :class:`Place`.

    The file is read on every call, because another process may have acted on a
    server since. What could not be written is kept in memory instead.
    """

    def __init__(self, path: Path) -> None:
        self._path = path
        self._entries: Dict[str, _Entry] = {}
        self._unsaved = False

    def get(self, vm_id: str) -> Optional[Place]:
        entry = self._load().get(vm_id.lower())
        return entry.place if entry else None

    def add(self, vm_id: str, place: Place) -> None:
        """Record one server, keeping when it was last acted on."""
        entries = self._load()
        known = entries.get(vm_id.lower())
        entries[vm_id.lower()] = _Entry(place, known.acted_at if known else None)
        self._store(entries)

    def replace(self, listed: Mapping[str, Place]) -> None:
        """Take over a new listing; action times of listed servers stay."""
        known = self._load()
        self._store({
            vm_id.lower(): _Entry(
                place, known[vm_id.lower()].acted_at if vm_id.lower() in known else None,
            )
            for vm_id, place in listed.items()
        })

    def mark_acted(self, vm_id: str, at: float) -> None:
        """Note a power action; a server with no known place is not noted."""
        entries = self._load()
        entry = entries.get(vm_id.lower())
        if entry is None:
            return
        entries[vm_id.lower()] = _Entry(entry.place, at)
        self._store(entries)

    def acted_since(self, cutoff: float) -> Dict[str, Place]:
        """The servers acted on at *cutoff* or later."""
        return {
            vm_id: entry.place
            for vm_id, entry in self._load().items()
            if entry.acted_at is not None and entry.acted_at >= cutoff
        }

    def forget(self) -> None:
        """Drop everything, as for an account that is gone."""
        self._entries, self._unsaved = {}, False
        delete_file(self._path)

    def _load(self) -> Dict[str, _Entry]:
        """A copy of the current entries, which the caller may change."""
        if not self._unsaved:
            self._entries = self._read()
        return dict(self._entries)

    def _store(self, entries: Dict[str, _Entry]) -> None:
        self._entries = entries
        data = {vm_id: _as_json(entry) for vm_id, entry in entries.items()}
        try:
            write_json_atomic(self._path, data)
        except OSError as exc:
            # The path in the error's text holds the account's label.
            logger.warning("Failed to save where Azure servers are: %s", type(exc).__name__)
            self._unsaved = True
        else:
            self._unsaved = False

    def _read(self) -> Dict[str, _Entry]:
        """The file's usable entries; a missing or broken file reads as empty."""
        try:
            data = json.loads(self._path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {}
        except (OSError, ValueError, RecursionError) as exc:
            logger.debug("Where Azure servers are cannot be read: %s", type(exc).__name__)
            return {}
        if not isinstance(data, dict):
            return {}
        entries = {key.lower(): _entry(key, value) for key, value in data.items()}
        return {key: entry for key, entry in entries.items() if entry is not None}


def _as_json(entry: _Entry) -> Dict[str, Any]:
    data: Dict[str, Any] = {
        "subscription": entry.place.subscription,
        "resource_group": entry.place.resource_group,
        "name": entry.place.name,
    }
    if entry.acted_at is not None:
        data["acted_at"] = entry.acted_at
    return data


def _entry(vm_id: str, value: Any) -> Optional[_Entry]:
    """A checked entry of the file."""
    if not (VM_ID_RE.fullmatch(vm_id) and isinstance(value, dict)):
        return None
    place = checked_place(
        value.get("subscription"), value.get("resource_group"), value.get("name"),
    )
    if place is None:
        return None
    acted_at = value.get("acted_at")
    return _Entry(place, acted_at if type(acted_at) in (int, float) else None)
