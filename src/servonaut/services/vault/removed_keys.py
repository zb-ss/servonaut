"""Which recovery keys never, or not without a yes, get a vault key: removed here, or vanished and back."""
from __future__ import annotations

import enum
import inspect
import logging
from dataclasses import dataclass
from datetime import date
from collections.abc import Awaitable, Callable, Mapping
from typing import Any

from .chain import FORMAT_ONE
from .display import command_word, quoted_key_label, shown_text, terminal_safe, unquoted
from .errors import CONTACT_URL

logger = logging.getLogger(__name__)

_NOT_CHANGED = "The vault key was not changed: "


@dataclass(frozen=True)
class ReturnedKey:
    """A recovery key that gets no new vault key unasked: what is said, the question, and the facts."""

    lines: tuple[str, ...]
    prompt: str
    #: ``back``, ``removal_refused``, ``removed_listed`` or ``kept_and_back``.
    kind: str
    escrow_id: str
    #: Safe to show; empty without a readable label.
    label: str
    confirmed_on: str
    kept_on: str
    #: Whether this person may remove it.
    owner: bool


RecoveryKeyAnswer = Callable[[ReturnedKey], "bool | Awaitable[bool]"]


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
    return shown_text(escrow_id.replace("-", ""))[:8]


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


def command_key(escrow_id: str) -> str:
    """The id of a recovery key as the ``--key`` of a command."""
    return command_word(short_id(escrow_id))


def remove_command(vault: Mapping[str, Any], escrow_id: str) -> str:
    return (f"`servonaut vault escrow remove --vault {command_word(vault.get('vault_id'))} "
            f"--key {command_key(escrow_id)}`")


def quoted_label(label: object) -> str:
    """A recovery key's label inside quotation marks: short, and unable to close them."""
    shown = unquoted(shown_text(label or ""))
    return quoted_key_label(str(label), shown) if shown else shown


def another_stays(escrow_id: str) -> str:
    """After a no: the id lists other public keys by now, and those had the vault key already."""
    return (f"The service lists another recovery key under the ID {short_id(escrow_id)} than the one you turned "
            "down. It already had the vault key, so it stays. Remove it if you don't want it.")


def listed_twice(vault: Mapping[str, Any]) -> str | None:
    """The sentence that stops a key change while two standing keys share an id; None without one.

    An answer and a removal go by the id, so they could not tell the two apart.
    """
    seen: set[str] = set()
    for row in listed_rows(vault):
        if revocation(row) is Revocation.REMOVED:
            continue
        escrow_id = str(row.get("escrow_id"))
        if escrow_id in seen:
            return (f"{_NOT_CHANGED}the service lists two recovery keys under one ID "
                    f"({terminal_safe(short_id(escrow_id))}), and they cannot be told apart. "
                    f"Contact support at {CONTACT_URL}.")
        seen.add(escrow_id)
    return None


def describe(row: Mapping[str, Any]) -> str:
    label = quoted_label(row.get("label"))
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
    vault_id = str(vault["vault_id"])
    # A removal the service refused to repeat is asked about instead, in ``returned_keys``.
    removed = _ids(vaults, "removed_recovery_keys", vault_id) - _ids(vaults, "removals_refused_again", vault_id)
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


def _asked(
    row: Mapping[str, Any], lines: tuple[str, ...], prompt: str, kind: str, *, owner: bool,
    confirmed_on: str = "", kept_on: str = "",
) -> ReturnedKey:
    return ReturnedKey(
        lines, prompt, kind, str(row.get("escrow_id")), quoted_label(row.get("label")),
        terminal_safe(confirmed_on), terminal_safe(kept_on), owner)


def returned_question(row: Mapping[str, Any], *, refused: bool, owner: bool) -> ReturnedKey:
    """What is asked about a key whose removal was refused, or that vanished and is listed again."""
    label = quoted_label(row.get("label"))
    named = f'"{label}" ' if label else ""
    named = f"{named}(id {terminal_safe(short_id(str(row.get('escrow_id'))))})"
    if refused:
        return _asked(
            row, (f"You wanted the vault recovery key {named} removed, and the service refused that.",),
            "Keep it after all?", "removal_refused", owner=owner)
    said = f"The vault recovery key {named} was no longer listed for this vault, and now it is again."
    if owner:
        return _asked(row, (said,), "Do you still have this key and want to keep it?", "back", owner=owner)
    return _asked(
        row, (said, "The team's owner has to tell you two things: that they still have this recovery key, and that "
                    "they did not remove it. If they removed it, it must not get the new key: ask them to remove "
                    "it again."),
        "Did the owner tell you both, and do you want to keep it?", "back", owner=owner)


def _returned_refusal(vault: Mapping[str, Any], row: Mapping[str, Any], *, refused: bool) -> str:
    """Why the key change stops, and both ways on."""
    owner, rotate = may_remove(vault), f"`servonaut vault rotate --vault {terminal_safe(vault.get('vault_id'))}`"
    what = (f"you wanted {describe(row)} removed, and the service refused that."
            if refused else f"{describe(row)} was no longer listed for this vault, and now it is again.")
    remove = remove_command(vault, str(row.get("escrow_id")))
    if owner:
        how = f"Remove it with {remove}, or run {rotate} in a terminal and say whether to keep it."
    elif refused:
        how = f"Ask the team's owner to remove it, or run {rotate} in a terminal and say whether to keep it."
    else:
        how = (f"Ask the team's owner to change the vault key, or ask them whether they still have this key and "
               f"did not remove it, and then run {rotate} in a terminal.")
    return f"{_NOT_CHANGED}{what} {how}"


_STILL_GIVE = (
    "Give this key the new vault key anyway? Only say yes if you know where it is and nobody else had it."
)


def removed_question(row: Mapping[str, Any], *, confirmed_on: str, owner: bool) -> ReturnedKey:
    """What is asked about a removed key that is listed and cannot be removed again."""
    if confirmed_on:
        said = (f"The service confirmed on {terminal_safe(confirmed_on)} that {describe(row)} was removed. Now it "
                "lists the key again and refuses to remove it. That should not happen.")
    else:
        said = f"This computer noted {describe(row)} as removed, and the service lists it."
    return _asked(row, (said,), _STILL_GIVE, "removed_listed", owner=owner, confirmed_on=confirmed_on)


def kept_and_back_question(
    row: Mapping[str, Any], *, confirmed_on: str, kept_on: str, refused: bool, owner: bool,
) -> ReturnedKey:
    """What is asked about a key kept after its removal that is not simply listed any more."""
    removal = (f"The service confirmed on {terminal_safe(confirmed_on)} that {describe(row)} was removed."
               if confirmed_on else f"This computer noted {describe(row)} as removed.")
    since = ("and removing it again was refused since" if refused else "was not listed since, and is again")
    said = f"{removal} It was kept by you on {terminal_safe(kept_on)}, {since}. That should not happen."
    return _asked(
        row, (said,), _STILL_GIVE, "kept_and_back", owner=owner, confirmed_on=confirmed_on, kept_on=kept_on)


def _removed_refusal(vault: Mapping[str, Any], row: Mapping[str, Any], said: str) -> str:
    remove = remove_command(vault, str(row.get("escrow_id")))
    rotate = f"`servonaut vault rotate --vault {terminal_safe(vault.get('vault_id'))}`"
    who = f"Remove it with {remove}" if may_remove(vault) else "Ask the team's owner to remove it"
    return f"{_NOT_CHANGED}{said} {who}, or run {rotate} in a terminal and say there what happens to it."


async def _yes(ask: RecoveryKeyAnswer | None, question: ReturnedKey) -> bool:
    if ask is None:
        return False
    answer: Any = ask(question)
    if inspect.isawaitable(answer):
        answer = await answer
    return answer is True


async def returned_keys(vaults: Any, vault: Mapping[str, Any], ask: RecoveryKeyAnswer | None) -> str | None:
    """Ask about every key that gets no new key unasked; the sentence that stops the change on a no.

    These vanished and are listed again, or their removal was refused, also
    once more for a key that already counted as removed.  Without somebody to
    ask nothing is changed either.  Someone who may not remove a
    key is asked to have the owner's word first.
    """
    vault_id = str(vault["vault_id"])
    gone = _ids(vaults, "gone_recovery_keys", vault_id)
    marked = _ids(vaults, "refused_recovery_removals", vault_id)
    again = _ids(vaults, "removals_refused_again", vault_id)
    read_kept = getattr(getattr(vaults, "_state", None), "recovery_keys_kept_after_removal", None)
    kept = {} if read_kept is None else read_kept(vault_id)
    for row in listed_rows(vault):
        escrow_id = str(row.get("escrow_id"))
        if escrow_id not in gone | again or revocation(row) is Revocation.REMOVED:
            continue
        if escrow_id in again:
            day = vaults._state.removal_confirmed_on(vault_id, escrow_id)
            question = removed_question(row, confirmed_on=day, owner=may_remove(vault))
            if not await _yes(ask, question):
                return _removed_refusal(vault, row, question.lines[0])
            vaults._state.keep_removed_recovery_key(vault_id, escrow_id, day=date.today().isoformat())
            continue
        if escrow_id in kept:  # never the mild question: its removal was once asked for
            question = kept_and_back_question(
                row, confirmed_on=vaults._state.removal_confirmed_on(vault_id, escrow_id), kept_on=kept[escrow_id],
                refused=escrow_id in marked,  # a removal can only be refused for a key that is listed
                owner=may_remove(vault))
            if not await _yes(ask, question):
                return _removed_refusal(vault, row, question.lines[0])
            vaults._state.accept_gone_recovery_key(vault_id, escrow_id)
            continue
        refused = escrow_id in marked
        if not await _yes(ask, returned_question(row, refused=refused, owner=may_remove(vault))):
            return _returned_refusal(vault, row, refused=refused)
        vaults._state.accept_gone_recovery_key(vault_id, escrow_id)
    return None
