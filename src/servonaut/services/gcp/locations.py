"""Which project and zone each server is in.

The rest of the app knows a server by its numeric id only, while Google
addresses it by project, zone and id. A listing learns all three. They are
also kept in a small file, so that a new process acting on a cached server
finds it without listing every project again. The file holds ids, project ids
and zone names, nothing else, and losing it only costs that search.
"""

from __future__ import annotations

import json
import logging
import re
from pathlib import Path
from typing import Any, Collection, Dict, Mapping, Optional

from servonaut.config.gcp_accounts import ZONE_RE, project_problem
from servonaut.services.gcp.client import Location
from servonaut.services.gcp.mapping import INSTANCE_ID_RE
from servonaut.utils.atomic_file import write_json_atomic

logger = logging.getLogger(__name__)


class LocationStore:
    """One account's map from server id to :class:`Location`."""

    def __init__(self, path: Optional[Path] = None) -> None:
        """Keep the map in memory, and in *path* when one is given."""
        self._path = path
        self._entries: Dict[str, Location] = {}

    def get(self, instance_id: str) -> Optional[Location]:
        """The known place of a server; the file is read when memory has none."""
        if instance_id not in self._entries:
            self._entries = {**self._read(), **self._entries}
        return self._entries.get(instance_id)

    def add(self, found: Mapping[str, Location]) -> None:
        """Record servers that were just seen, keeping every other entry."""
        self._store({**self._read(), **self._entries, **found})

    def replace(self, listed: Mapping[str, Location], *, keep: Collection[str]) -> None:
        """Take over a new listing.

        Args:
            listed: Every server the listing saw.
            keep: Projects that were not read completely; what is known about
                their servers stays.
        """
        known = {**self._read(), **self._entries}
        kept = {key: place for key, place in known.items() if place.project in keep}
        self._store({**kept, **listed})

    def forget(self, instance_id: str) -> None:
        """Drop a place that turned out to be wrong."""
        entries = {**self._read(), **self._entries}
        entries.pop(instance_id, None)
        self._store(entries)

    def _store(self, entries: Dict[str, Location]) -> None:
        self._entries = entries
        if self._path is None:
            return
        data = {key: [place.project, place.zone] for key, place in entries.items()}
        try:
            write_json_atomic(self._path, data)
        except OSError as exc:
            logger.warning("Failed to save where Google Cloud servers are: %s", exc)

    def _read(self) -> Dict[str, Location]:
        """The file's usable entries; a missing or broken file reads as empty."""
        if self._path is None:
            return {}
        try:
            data = json.loads(self._path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {}
        except (OSError, ValueError, RecursionError) as exc:
            logger.debug("Where Google Cloud servers are cannot be read: %s", exc)
            return {}
        if not isinstance(data, dict):
            return {}
        entries = {key: _location(key, value) for key, value in data.items()}
        return {key: place for key, place in entries.items() if place is not None}


def _location(instance_id: str, value: Any) -> Optional[Location]:
    """A checked entry: all of it goes into request URLs."""
    if not (isinstance(value, list) and len(value) == 2):
        return None
    project, zone = value
    if not (
        re.fullmatch(INSTANCE_ID_RE, instance_id)
        and project_problem(project) is None
        and isinstance(zone, str) and re.fullmatch(ZONE_RE, zone)
    ):
        return None
    return Location(project, zone, instance_id)
