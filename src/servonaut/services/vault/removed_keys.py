"""Which recovery keys never, or not without a yes, get a vault key: removed here, or vanished and back."""
from __future__ import annotations

import enum
import inspect
import logging
from collections.abc import Awaitable, Callable, Mapping
from typing import Any

from .chain import FORMAT_ONE
from .display import terminal_safe

logger = logging.getLogger(__name__)

_NOT_CHANGED = "The vault key was not changed: "

#: Asked about a key that had vanished from a vault's list: its label and short id.
RecoveryKeyAnswer = Callable[[str, str], "bool | Awaitable[bool]"]


class Revocation(enum.Enum):
    LIVE = "live"
    REMOVED = "removed"
    UNREADABLE = "unreadable"


def revocation(record: Mapping[str, Any]) -> Revocation:
    """Whether the list says a key is removed: nothing is live, a date is removed."""
    said = record.get("revoked_at")
    if said is None:
        return Revocation.LIVE
    return Revocation.REMOVED if isinstance(said, str) and said else Revocation.UNREADABLE


def short_id(escrow_id: str) -> str:
    return escrow_id.replace("-", "")[:8]


def listed_rows(vault: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    """Every listed recovery key, whatever the list says about it."""
    listed = vault.get("escrow")
    rows = listed if isinstance(listed, list) else []
    return [row for row in rows if isinstance(row, Mapping)]


def live_keys(vault: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    return [row for row in listed_rows(vault) if revocation(row) is Revocation.LIVE]


def may_remove(vault: Mapping[str, Any]) -> bool:
    """A team's recovery keys are removed by its owner, a personal vault's by the person."""
    return str(vault.get("scope", "")).startswith("user:") or vault.get("my_role") == "owner"


def remove_command(vault: Mapping[str, Any], escrow_id: str) -> str:
    return (f"`servonaut vault escrow remove --vault {terminal_safe(vault.get('vault_id'))} "
            f"--key {terminal_safe(short_id(escrow_id))}`")


def describe(row: Mapping[str, Any]) -> str:
    label = terminal_safe(row.get("label") or "")
    named = f'the vault recovery key "{label}"' if label else "a vault recovery key"
    return f"{named} (id {terminal_safe(short_id(str(row.get('escrow_id'))))})"


def unreadable_sentence(vault: Mapping[str, Any], row: Mapping[str, Any], *, granting: bool = False) -> str:
    """For a key that is listed neither as usable nor as removed: at a key change, or when granting to it."""
    advice = (f"Remove it with {remove_command(vault, str(row.get('escrow_id')))}."
              if may_remove(vault) else "Ask the team's owner to remove it.")
    listed = f"the service lists {describe(row)} with a removal note that cannot be read"
    if granting:
        return f"{listed[0].upper()}{listed[1:]}, so it did not get the vault key. {advice}"
    return f"{_NOT_CHANGED}{listed}, so nothing was sealed to it. {advice}"


def note_listed(state: Any, vault: Mapping[str, Any], *, vault_format: int) -> None:
    """Remember what a verified vault lists; only a complete list says that a key is gone.

    Never raises: a record that could not be written must not stop reading a vault.
    """
    note = getattr(state, "note_listed_recovery_keys", None)
    listed = vault.get("escrow")
    if note is None or not isinstance(listed, list) or not isinstance(vault.get("my_grant"), Mapping):
        return
    if not all(isinstance(row, Mapping) and isinstance(row.get("escrow_id"), str)
               and revocation(row) is not Revocation.UNREADABLE for row in listed):
        return
    try:
        vault_id, live = str(vault["vault_id"]), [row["escrow_id"] for row in live_keys(vault)]
        note(vault_id, live, vault_format=vault_format)
        # A key added since an upgrade was last tried here: "it had none" no longer holds.
        if vault_format == FORMAT_ONE and live and state.had_recovery_key(vault_id) is False:
            state.record_had_recovery_key(vault_id, True)
    except Exception as exc:  # the next read notes it again
        logger.warning("The vault's recovery keys were not remembered: %s", type(exc).__name__)


def _ids(vaults: Any, name: str, vault_id: str) -> frozenset[str]:
    read = getattr(getattr(vaults, "_state", None), name, None)
    return frozenset() if read is None else frozenset(read(vault_id))


def excluded_ids(vaults: Any, vault_id: str) -> frozenset[str]:
    """The recovery keys of this vault that get no vault key without the person."""
    return _ids(vaults, "removed_recovery_keys", vault_id) | _ids(vaults, "gone_recovery_keys", vault_id)


def still_listed(vaults: Any, vault: Mapping[str, Any]) -> str | None:
    """The sentence that stops a key change while a removed key is listed; None without one."""
    removed = _ids(vaults, "removed_recovery_keys", str(vault["vault_id"]))
    for row in listed_rows(vault):
        escrow_id = str(row.get("escrow_id"))
        # Listed with its removal date the service agrees: it is never sealed to, and nothing stops.
        if escrow_id not in removed or revocation(row) is Revocation.REMOVED:
            continue
        advice = (
            f"Remove it again with {remove_command(vault, escrow_id)}, which changes the vault key too."
            if may_remove(vault) else "Ask the team's owner to remove it again, then change the vault key."
        )
        return f"{_NOT_CHANGED}{describe(row)} was removed on this computer, but the service still lists it. {advice}"
    return None


async def returned_keys(vaults: Any, vault: Mapping[str, Any], ask: RecoveryKeyAnswer | None) -> str | None:
    """Ask about every key that vanished and is listed again; the sentence that stops the change on a no.

    Without somebody to ask nothing is changed either.  Only somebody who may
    remove the key is asked: nobody else can say whether it is still wanted.
    """
    vault_id = str(vault["vault_id"])
    gone = _ids(vaults, "gone_recovery_keys", vault_id)
    for row in listed_rows(vault):
        escrow_id = str(row.get("escrow_id"))
        if escrow_id not in gone or revocation(row) is Revocation.REMOVED:
            continue
        answer: Any = False
        if ask is not None and may_remove(vault):
            answer = ask(terminal_safe(row.get("label") or ""), short_id(escrow_id))
            if inspect.isawaitable(answer):
                answer = await answer
        if answer is not True:
            how = (
                f"Remove it with {remove_command(vault, escrow_id)}, or run "
                f"`servonaut vault rotate --vault {terminal_safe(vault_id)}` in a terminal and say whether to keep it."
                if may_remove(vault) else "Ask the team's owner whether this key is theirs."
            )
            return (f"{_NOT_CHANGED}{describe(row)} was no longer listed for this vault, and now it is again. "
                    f"{how}")
        vaults._state.accept_gone_recovery_key(vault_id, escrow_id)
    return None
