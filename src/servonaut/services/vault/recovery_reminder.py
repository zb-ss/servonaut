"""What to say about vault recovery keys after a command: owed, half-made, not wanted.

Only vaults this computer holds a note about are read.  Nothing is removed and
nothing is asked.
"""
from __future__ import annotations

import logging
from typing import Any

from .display import shown_text, terminal_safe, unquoted
from .recovery_setup import Case, read_case
from .removed_keys import live_keys, short_id

logger = logging.getLogger(__name__)

_OWED = (
    "No recovery key that this computer can check opens {vault}. Make one with `servonaut vault escrow setup "
    '--vault {id} --label "Recovery key"`, or keep the vault without one with `servonaut vault escrow setup '
    "--vault {id} --not-wanted`."
)
_HALF = (
    "A recovery key of {vault} that was kept on this computer is not shown to open it yet (id {key}). "
    "`servonaut vault grants process --vault {id}` finishes it."
)
_UNFINISHED = (
    "The service lists a recovery key of {vault} that nothing shows was ever given the vault key (id {key}). "
    "`servonaut vault escrow setup --vault {id} --label \"Recovery key\"` asks about it."
)
_LISTED = (
    "Warning: you said that {vault} stays without a recovery key, but the service lists one (id {key}). If you "
    "did not make it, remove it: `servonaut vault escrow remove --vault {id} --key {key}`."
)


async def lines(client: Any) -> list[str]:
    """The sentences to show; a vault that cannot be read says nothing."""
    said: list[str] = []
    for vault_id in client._state.recovery_reminder_vaults():
        try:
            said += _about(await read_case(client, vault_id))
        except Exception as exc:  # noqa: BLE001 - a reminder never fails the command it follows
            logger.debug("No word about a recovery key: %s", type(exc).__name__)
    return said


def _about(case: Case) -> list[str]:
    if not case.is_owner:
        return []
    state, vault_id = case.client._state, case.vault_id
    name = case.vault.get("name")
    names = {
        "vault": f'the vault "{unquoted(shown_text(name))}"' if name else "a vault",
        "id": terminal_safe(vault_id),
    }
    rows = {str(row.get("escrow_id")): row for row in live_keys(case.vault)}
    listed = sorted(rows)
    if state.recovery_key_unwanted(vault_id):
        if listed:  # said once: a key that is listed all the same ends the note
            state.mark_recovery_key_unwanted(vault_id, False)
        return [_LISTED.format(key=terminal_safe(short_id(key)), **names) for key in listed]
    proven = {key.escrow_id for key in case.proven()}
    half = [key for key in sorted(state.registered_recovery_keys(vault_id)) if key in listed and key not in proven]
    said = [_HALF.format(key=terminal_safe(short_id(key)), **names) for key in half]
    said += [
        _UNFINISHED.format(key=terminal_safe(short_id(key)), **names) for key in listed
        if key not in half and rows[key].get("granted_version", 0) is None]
    if state.had_recovery_key(vault_id) is True:
        if proven:
            state.record_had_recovery_key(vault_id, False)  # there is one again: the reminding ends
        elif not half:
            said.append(_OWED.format(**names))
    return said
