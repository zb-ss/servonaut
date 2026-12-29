"""Who gets a vault key from this computer for the first time.

The person at this computer is shown them before a change of the key and told of
them afterwards.  Somebody counts until this computer and account have sealed
this vault's key to their identity, unless the person approved them themself.
Nothing is asked here.
"""
from __future__ import annotations

from collections.abc import Collection, Mapping
from dataclasses import dataclass
from datetime import date, timedelta
from typing import Any

from .identity_approval import shown_of
from . import newer_grants
from .display import NAME_LENGTH, shown_text
from .identity_approval import given_already
from .key_change_items import switched_on

#: How long somebody counts as new on this computer.
NEW_FOR = timedelta(days=30)


def new_since(state: Any, user_id: int, first_shown: Collection[int], today: date) -> date | None:
    """The day of a person this computer has only known for a short while.

    Who the first read of the vault showed here was not added since then, as far
    as this computer can say.
    """
    first = state.first_seen(user_id)
    if user_id not in first_shown and first is not None and today - first < NEW_FOR:
        return first
    return None


def mark(user_id: int, fingerprint: bytes, keys_fingerprint: bytes | None = None) -> str:
    """How one identity is noted; a vault of the newer format notes both fingerprints."""
    parts = [str(user_id), fingerprint.hex()]
    if keys_fingerprint is not None:
        parts.append(keys_fingerprint.hex())
    return ":".join(parts)


@dataclass(frozen=True)
class Judged:
    """What sealing to these people means for this computer."""

    #: Those who get the key for the first time: ``user_id``, ``name``,
    #: ``safety_number``, ``first_seen`` (the day this computer first saw them,
    #: if it is noted) and ``new_since`` (that day while they still count as new).
    first: list[dict[str, Any]]
    #: What to note about everybody, once the service took it.
    marks: tuple[str, ...]


def judge(
    client: Any, vault: Mapping[str, Any], identity_ids: Collection[str], *, newer: bool,
    approved: Collection[Mapping[str, Any]] = (),
) -> Judged:
    """Judge the members listed with *identity_ids*, oneself not among them.

    *approved* are the rows the person said yes to in this call.
    """
    vault_id = str(vault["vault_id"])
    own = client._signed_in_user()
    noted = client._state.named_recipients(vault_id, own) if own is not None else frozenset()
    confirmed = client.confirmed_access(vault_id) or ()
    read = client._state.first_read(vault_id)
    first: list[dict[str, Any]] = []
    marks: list[str] = []
    for entry in vault.get("roster") or ():
        shown = entry.get("identity") if isinstance(entry, Mapping) else None
        if not isinstance(shown, Mapping) or str(shown.get("identity_id")) not in identity_ids:
            continue
        fingerprint = client._pins.verify_identity(shown)
        keys = None
        if newer:
            to = newer_grants.recipient(client, vault, entry, pin=False)
            if to is None:
                continue
            keys = to.keys_fingerprint
        user_id = int(entry["user_id"])
        marks.append(mark(user_id, fingerprint, keys))
        if (marks[-1] in noted or fingerprint.hex() in confirmed or given_already(list(approved), entry)
                or client.approved_by_me(vault_id, entry, fingerprint, vault=vault)):
            continue
        seen = client._state.first_seen(user_id)
        recent = new_since(client._state, user_id, () if read is None else read[1], date.today())
        numbers = shown_of(client, vault, shown).numbers
        older = {"safety_number_older": numbers.older or None} if client._switch.ready else {}
        first.append({
            **older,
            "user_id": user_id,
            "name": shown_text(entry.get("display_name") or entry.get("name") or "", limit=NAME_LENGTH)
            or shown_text(entry.get("email") or ""),
            "safety_number": numbers.number or None,
            "first_seen": None if seen is None else seen.isoformat(),
            "new_since": None if recent is None else recent.isoformat(),
        })
    return Judged(first, tuple(marks))


def sealed_to(grants: Collection[Mapping[str, Any]], own_identity_id: str) -> set[str]:
    """The identities the grants of a request are for, without one's own."""
    return {str(grant["recipient_identity_id"]) for grant in grants} - {own_identity_id}


def note(client: Any, vault_id: str, marks: Collection[str]) -> None:
    """Note whom the service took a grant for, where no other write goes along."""
    own = client._signed_in_user()
    if own is not None and marks:
        client._state.note_named_recipients(vault_id, own, marks)
