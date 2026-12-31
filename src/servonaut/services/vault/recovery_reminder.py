"""What to say about vault recovery keys after a command: owed, half-made, not wanted.

Only vaults this computer holds a note about are read.  Nothing is removed and
nothing is asked.
"""
from __future__ import annotations

import logging
from typing import Any

from .display import shown_text, terminal_safe, unquoted
from .recovery_key_v2 import listed_digests
from .recovery_setup import NOT_UNASKED, Case, finished_keys, kept_as_made, read_case
from .recovery_use import key_change_owed
from .removed_keys import live_keys, short_id

logger = logging.getLogger(__name__)

_OWED = (
    "No recovery key that this computer can check opens {vault}. Make one with `servonaut vault escrow setup "
    '--vault {id} --label "Recovery key"`, or keep the vault without one with `servonaut vault escrow setup '
    "--vault {id} --not-wanted`."
)
#: The words that mark the reminder of a key change that is still owed.
NOT_CHANGED_WORDS = "was not changed yet after its recovery"
_NOT_CHANGED = (
    "The key of {vault} was not changed yet after its recovery. Change it with `servonaut vault rotate --vault {id}`."
)
_HALF = (
    "A recovery key of {vault} that was kept on this computer is not shown to open it yet (id {key}). "
    "`servonaut vault grants process --vault {id}` finishes it."
)
_CHANGED = (
    "A recovery key of {vault} that was kept on this computer is listed otherwise than it was made (id {key}). "
    "`servonaut vault rotate --vault {id}` asks about it."
)
_WAITS = (
    "A recovery key of {vault} that was kept on this computer waits (id {key}): the service lists your vault "
    "identity as one that may not be given a key."
)
_UNFINISHED = (
    "The service lists a recovery key of {vault} that nothing shows was ever given the vault key (id {key}). "
    "`servonaut vault escrow setup --vault {id} --label \"Recovery key\"` asks about it, then makes a new one."
)
_LISTED = (
    "Warning: you said that {vault} stays without a recovery key, but the service lists one (id {key}). If you "
    "did not make it, remove it: `servonaut vault escrow remove --vault {id} --key {key}`."
)


async def lines(client: Any) -> list[str]:
    """The sentences to show; a vault that cannot be read says nothing."""
    return [sentence for _note, sentence in await _said(client)]


async def notes(client: Any) -> list[dict[str, str]]:
    """What :func:`lines` would say, one entry per sentence, as codes.

    ``key`` is the id of the recovery key a sentence is about, or empty. Like
    :func:`lines` it counts as said: a warning given once is not given again.
    """
    return [note for note, _sentence in await _said(client)]


async def _said(client: Any) -> list[tuple[dict[str, str], str]]:
    said: list[tuple[dict[str, str], str]] = []
    for vault_id in client._state.recovery_reminder_vaults():
        try:
            said += [
                ({"vault_id": vault_id, "code": code, "key": key}, sentence)
                for code, key, sentence in _about(await read_case(client, vault_id))]
        except Exception as exc:  # noqa: BLE001 - a reminder never fails the command it follows
            logger.debug("No word about a recovery key: %s", type(exc).__name__)
    return said


def _half(case: Case, escrow_id: str) -> tuple[str, str]:
    """The code of a half-made key, and the command that finishes it, only where it does."""
    if case.me.identity_id in case.client.roster.gone(case.vault):
        return "waits", _WAITS
    noted = case.client._state.registered_recovery_keys(case.vault_id)
    if listed_digests(case.records()).get(escrow_id) != noted.get(escrow_id):
        return "changed", _CHANGED
    # Listed as made and still not taken unasked: the grant run's sentence.
    return ("half", _HALF) if escrow_id in kept_as_made(case) else ("not_unasked", NOT_UNASKED)


def _about(case: Case) -> list[tuple[str, str, str]]:
    name = case.vault.get("name")
    names = {
        "vault": f'the vault "{unquoted(shown_text(name))}"' if name else "a vault",
        "id": terminal_safe(case.vault_id),
    }
    # An admin can recover a vault too; what follows about its recovery keys is for the owner.
    said = [("not_changed", "", _NOT_CHANGED.format(**names))] if key_change_owed(case.client, case.vault) else []
    return said + (_about_keys(case, names) if case.is_owner else [])


def _about_keys(case: Case, names: dict[str, str]) -> list[tuple[str, str, str]]:
    state, vault_id = case.client._state, case.vault_id
    rows = {str(row.get("escrow_id")): row for row in live_keys(case.vault)}
    listed = sorted(rows)
    if state.recovery_key_unwanted(vault_id):
        new = sorted(set(listed) - state.unwanted_warned(vault_id))  # each key is warned about once
        if new:
            state.note_unwanted_warned(vault_id, new)
        return [("listed_unwanted", key, _LISTED.format(key=terminal_safe(short_id(key)), **names)) for key in new]
    proven = {key.escrow_id for key in case.proven()}
    noted = state.registered_recovery_keys(vault_id)
    half = [key for key in sorted(noted) if key in listed and key not in finished_keys(case)]
    said = []
    for key in half:
        code, sentence = _half(case, key)
        # The grant run's sentence has the vault's id where these have its name.
        of_vault = names["id"] if sentence is NOT_UNASKED else names["vault"]
        said.append((code, key, sentence.format(key=terminal_safe(short_id(key)), id=names["id"], vault=of_vault)))
    said += [
        ("unfinished", key, _UNFINISHED.format(key=terminal_safe(short_id(key)), **names)) for key in listed
        if key not in half and rows[key].get("granted_version", 0) is None]
    if state.had_recovery_key(vault_id) is True:
        if proven:
            state.record_had_recovery_key(vault_id, False)  # there is one again: the reminding ends
        elif not half:
            said.append(("owed", "", _OWED.format(**names)))
    return said
