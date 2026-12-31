"""Who held a team vault's current key when this computer last read it.

Kept in the local state per vault, by account id with the name and address
shown.  A key change names those of them who are not listed at all any more.
The record is only ever information: nothing is decided or stopped by it.
"""
from __future__ import annotations

import logging
from collections.abc import Callable, Iterable, Mapping
from typing import Any

from .held_back import holds_key

logger = logging.getLogger(__name__)

#: The section of the local state; an app that doesn't know it keeps it as it is.
SECTION = "key_holders"
#: The most people kept for one vault, and the longest name or address of one.
MAX_PEOPLE = 500
_TEXT_LENGTH = 200

Note = Callable[[dict[str, Any]], None]


def noting(vault_id: str, vault: Mapping[str, Any], version: int) -> Note | None:
    """What a verified read of *vault* adds to the state; None where there is nothing to say."""
    rows = _rows(vault)
    if rows is None:
        return None
    holders = [row for row in rows if _holds(row, version)]
    return lambda state: _put(state, vault_id, version, holders, _ids(rows))


def note_change(
    state_store: Any, vault: Mapping[str, Any], version: int, user_ids: Iterable[Any], answer: Mapping[str, Any],
) -> None:
    """After a key change that isn't read again: who was given the new key.  Never raises.

    Whoever the service left out by its *answer* holds nothing.  An answer that
    doesn't say so, or a read of the new version since, leaves this to the reads.
    """
    rows, left_out = _rows(vault), answer.get("skipped_recipients")
    if rows is None or not isinstance(left_out, list) or not all(
            isinstance(row, Mapping) and type(row.get("user_id")) is int for row in left_out):
        return
    given = {str(user_id) for user_id in user_ids} - _ids(left_out)
    holders = [row for row in rows if str(row.get("user_id")) in given]
    vault_id = str(vault["vault_id"])

    def put(state: dict[str, Any]) -> None:
        if _version_held(state, vault_id) != version:
            _put(state, vault_id, version, holders, _ids(rows))

    _update(state_store, put)


def note_granted(state_store: Any, vault: Mapping[str, Any], version: int, user_ids: Iterable[Any]) -> None:
    """After a grant run: whoever was given the current key holds it, also before the next read.  Never raises.

    Nobody else's entry changes, and nothing is noted once another version was read.
    They stay noted while the key is the same, whatever a read says: a list from
    before the grant may be looked at again, and they have the key either way.
    """
    given = {str(user_id) for user_id in user_ids}
    holders = [row for row in _rows(vault) or () if str(row.get("user_id")) in given]
    vault_id = str(vault["vault_id"])

    def put(state: dict[str, Any]) -> None:
        if _version_held(state, vault_id) in (None, version):
            _put(state, vault_id, version, holders, _ids(holders), given=True)

    if holders:
        _update(state_store, put)


def _version_held(state: Mapping[str, Any], vault_id: str) -> Any:
    known = state.get(SECTION)
    entry = known.get(vault_id) if isinstance(known, Mapping) else None
    return entry.get("version") if isinstance(entry, Mapping) else None


def _update(state_store: Any, put: Note) -> None:
    try:
        state_store.update(put)
    except Exception as exc:  # noqa: BLE001 - the service has it; the next read notes it
        logger.warning("Who holds the vault key was not remembered: %s", type(exc).__name__)


def no_longer_listed(state_store: Any, vault: Mapping[str, Any], own_user_id: int) -> list[dict[str, Any]]:
    """Holders of the current key, as remembered here, whom the member list no longer names at all."""
    rows = _rows(vault)
    if rows is None:
        return []
    try:
        entry = state_store.load().get(SECTION, {}).get(str(vault.get("vault_id")))
        if entry["version"] != vault.get("current_version"):
            return []
        listed = _ids(rows) | {str(own_user_id)}
        return [
            {"user_id": int(user_id), "display_name": str(person["name"]), "email": str(person["email"])}
            for user_id, person in sorted(entry["people"].items(), key=lambda item: int(item[0]))
            if user_id not in listed
        ]
    except Exception as exc:  # noqa: BLE001 - nothing remembered, or nothing readable: nothing is said
        if not isinstance(exc, (KeyError, TypeError)):
            logger.debug("Who held the vault key could not be read: %s", type(exc).__name__)
        return []


def _rows(vault: Mapping[str, Any]) -> list[Mapping[str, Any]] | None:
    """The member rows of a team vault; None for a personal one or an answer without a list."""
    roster = vault.get("roster")
    if str(vault.get("scope", "")).startswith("user:") or not isinstance(roster, list):
        return None
    return [row for row in roster if isinstance(row, Mapping)]


def _holds(row: Mapping[str, Any], version: int) -> bool:
    grant = row.get("grant")
    of_another = isinstance(grant, Mapping) and grant.get("version") not in (None, version)
    return holds_key(row) and not of_another


def _ids(rows: list[Mapping[str, Any]]) -> set[str]:
    return {str(row.get("user_id")) for row in rows}


def _put(
    state: dict[str, Any], vault_id: str, version: int, holders: list[Mapping[str, Any]], listed: set[str],
    *, given: bool = False,
) -> None:
    """While the key stays the same, somebody who is gone from the list still holds it.

    Somebody who is *listed* is kept only as far as this read shows them holding it,
    or as this computer has *given* it to them.
    """
    section = state.get(SECTION)
    section = dict(section) if isinstance(section, Mapping) else {}
    before = section.get(vault_id)
    people: dict[str, Any] = {}
    if isinstance(before, Mapping) and before.get("version") == version and isinstance(before.get("people"), Mapping):
        people.update((key, value) for key, value in before["people"].items()
                      if key not in listed or (isinstance(value, Mapping) and value.get("given")))
    for row in holders:
        user_id = row.get("user_id")
        if type(user_id) is int and user_id > 0:
            known = people.pop(str(user_id), None)  # the newest name, at the end
            here = given or (isinstance(known, Mapping) and bool(known.get("given")))
            people[str(user_id)] = {
                "name": str(row.get("display_name") or row.get("name") or "")[:_TEXT_LENGTH],
                "email": str(row.get("email") or "")[:_TEXT_LENGTH],
                **({"given": True} if here else {}),
            }
    section.pop(vault_id, None)
    if people:
        section[vault_id] = {"version": version, "people": dict(list(people.items())[-MAX_PEOPLE:])}
    if section:
        state[SECTION] = section
    else:
        state.pop(SECTION, None)
