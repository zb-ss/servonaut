"""Listing a vault's recovery keys and removing one.  Neither needs the vault key."""
from __future__ import annotations

import inspect
import json
import logging
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from datetime import date
from typing import Any

from servonaut.services.api_client import APIError

from .app_update import client_switch
from .chain import FORMAT_TWO, VerifiedChain
from .display import terminal_safe
from .errors import CONTACT_URL, VaultUserError, add_done_before, vault_failure_reason
from .format2_state import removal_refused
from .recovery_key_v2 import readable_digest
from .removed_keys import (
    Revocation, command_key, excluded_ids, listed_rows, live_keys, may_remove, quoted_label, revocation, short_id,
)
from .start_over import ANOTHER_ADMIN, ESCROW, HELD_BY_MEMBER, access_state, is_closed
from .state_note import disk_failed, removal_not_noted
from .team_vault_client import VaultRotationBlockedError, current_identity

#: Shown the label and short id of the key as just read, whether another one stays to open the
#: vault, and whether this computer noted a removal of exactly these public keys before.
RemovalConfirmation = Callable[[str, str, bool, bool], "bool | Awaitable[bool]"]
#: Whether a reset of this person's vault identity waits for its e-mail.
ResetWaits = Callable[[], Awaitable[bool]]

logger = logging.getLogger(__name__)

_UNKNOWN_KEY = (
    "This vault has no vault recovery key with this id. Run `servonaut vault escrow list --vault {vault}`."
)
_AMBIGUOUS_KEY = (
    "More than one vault recovery key has an id that starts like this. Use the full id, which "
    "`servonaut vault escrow list --vault {vault} --json` shows."
)
_NOT_OWNER = "Only the team's owner can remove a vault recovery key: ask the team's owner."
_ONLY_WAY_IN = (
    "This vault can only be opened with a vault recovery key right now, so none is removed. Nothing was changed. "
    "First open it with `servonaut vault escrow recover --vault {vault}`."
)
_ONLY_WAY_IN_PERSONAL = (
    "Your personal vault can only be opened with its own vault recovery key right now, so none is removed. "
    "Nothing was changed."
)
_NO_OTHER_WAY_KNOWN = (
    "This computer can't open this vault, and the service doesn't say that somebody else can. So no recovery key is "
    "removed. Nothing was changed. Get access to the vault first, then remove the key."
)
_ACCESS_GONE = (
    "This computer can't open this vault any more. The vault key was not changed, and no recovery key is removed now."
)
_KEY_CHANGED = (
    "The service lists this recovery key differently than when you were asked, so it isn't removed. Nothing was "
    "changed. Look at the list of recovery keys again."
)
_TWO_UNDER_ONE_ID = (
    "The service lists two recovery keys under one ID ({key}), and they cannot be told apart. So none is removed. "
    "Nothing was changed. Contact support at {url}."
)
#: What a listed key says about who gave it the vault key; the rest is the key itself.
_GRANT_FIELDS = frozenset({"granted_version", "grant_proof"})
_RESET_WAITS = (
    "A reset of your vault identity is waiting, and afterwards you may need this recovery key to open the vault. So "
    "it isn't removed. Nothing was changed. Finish or cancel the reset first."
)
_NEWER_FORMAT = (
    "A vault recovery key of this vault cannot be removed yet: this version of Servonaut cannot change "
    "this vault's key afterwards. Nothing was changed."
)
_NOT_CONFIRMED = (
    "The service did not confirm the removal, so it is not known whether the key is removed. This computer "
    "{noted}, and the vault key is still the old one. Run `servonaut vault escrow list --vault "
    "{vault}`: if the key is still listed, repeat `servonaut vault escrow remove --vault {vault} --key {key}`; "
    "if not, run `servonaut vault rotate --vault {vault}`."
)


_REFUSED = (
    "The recovery key was not removed: it still opens the vault. {reason}.{later} This computer keeps it marked "
    "to be removed: try again with `servonaut vault escrow remove --vault {vault} --key {key}`."
)
_NO_VAULT = (
    "The service did not find this vault, so nothing is known about the recovery key. Check with "
    "`servonaut vault list`."
)


class RemovalRefused(VaultUserError):
    """The service clearly said no to a removal; the text is safe to show."""


@dataclass
class Removals:
    """The recovery keys one run asked the service to remove, by id, however the run ends.

    Kept beside this computer's notes: those can be of an earlier run, and
    they can fail to be read when they are needed.
    """

    #: The request was sent and not clearly refused.
    sent: set[str] = field(default_factory=set)
    #: The service confirmed it.
    confirmed: set[str] = field(default_factory=set)


def _holds_current(row: Mapping[str, Any], vault: Mapping[str, Any]) -> bool | None:
    """Whether the key can open the current vault key; None when the service does not say."""
    if "granted_version" not in row:
        return None
    granted, current = row.get("granted_version"), vault.get("current_version")
    return type(granted) is int and type(current) is int and granted >= current


def _standing(vault: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    """The keys that can be listed and removed: all the list does not clearly show as removed."""
    return [row for row in listed_rows(vault) if revocation(row) is not Revocation.REMOVED]


async def list_keys(vaults: Any, vault_id: str) -> dict[str, Any]:
    vault = await vaults.get_vault(vault_id)
    # An app that cannot read the vault gets no list of its keys: that is not "none".
    getattr(vaults, "require_openable", lambda _vault: None)(vault)
    removed = vaults._state.removed_recovery_keys(vault_id)
    gone = vaults._state.gone_recovery_keys(vault_id)
    refused = vaults._state.refused_recovery_removals(vault_id)
    kept = vaults._state.recovery_keys_kept_after_removal(vault_id)
    keys = []
    for row in _standing(vault):
        escrow_id = str(row.get("escrow_id"))
        day = None  # the date the sentence names, where it names one
        if escrow_id in removed:
            state, code = "removed here, but still listed", "removed_listed"
        elif escrow_id in refused:
            code, day = "removal_refused", terminal_safe(refused[escrow_id])
            state = (f"removal was refused on {terminal_safe(refused[escrow_id])}; try again with "
                     f"`servonaut vault escrow remove --vault {terminal_safe(vault_id)} "
                     f"--key {command_key(escrow_id)}`")
        elif escrow_id in kept:
            code, day = "kept_after_removal", terminal_safe(kept[escrow_id])
            state = f"kept after a removal, on {day}"
            if escrow_id in gone:
                state, code = state + "; was no longer listed, and now is again", "kept_and_back"
        elif escrow_id in gone:
            state, code = "was no longer listed, and now is again", "back"
        elif revocation(row) is Revocation.LIVE:
            state = code = "listed"
        else:
            state, code = "cannot be read", "unreadable"
        keys.append({
            "id": short_id(escrow_id), "escrow_id": escrow_id, "label": row.get("label"),
            "added": row.get("created_at"), "opens_current_vault_key": _holds_current(row, vault), "state": state,
            "state_code": code, "day": day,
        })
    return {"vault_id": vault_id, "recovery_keys": keys, "may_remove": may_remove(vault)}


def _named(vault: Mapping[str, Any], key: str) -> Mapping[str, Any]:
    """The one listed key that *key*, an id or its short form, names."""
    rows = {str(row.get("escrow_id")): row for row in _standing(vault)}
    if key in rows:
        return rows[key]
    found = [row for escrow_id, row in rows.items() if key == short_id(escrow_id)]
    if len(found) != 1:
        message = _AMBIGUOUS_KEY if found else _UNKNOWN_KEY
        raise VaultUserError(message.format(vault=terminal_safe(vault.get("vault_id"))))
    return found[0]


def _newer_format(vaults: Any, vault: Mapping[str, Any]) -> bool:
    versions = vault.get("versions") or ()
    return any(isinstance(row, Mapping) and row.get("key_commitment") is not None for row in versions)


def _opens_here(vaults: Any, vault: Mapping[str, Any]) -> bool:
    """Whether this person holds the vault's current key; the key is really opened, not only listed.

    Raises:
        Exception: The key is listed and can't be opened here, with the reason; nothing was sent.
    """
    grant, current = vault.get("my_grant"), vault.get("current_version")
    if not (isinstance(grant, Mapping) and type(current) is int and grant.get("version") == current
            and not is_closed(vault, client_switch(vaults))):
        return False
    if _newer_chain(vaults, str(vault.get("vault_id"))) is None:
        vaults.open_my_grant(vault)
    else:
        vaults.open_my_grant(vault, for_newer=True)
    return True


async def _require_another_way_in(vaults: Any, vault: Mapping[str, Any], reset_waits: ResetWaits) -> None:
    """Refuse a removal unless it is known that the vault can still be opened without a recovery key.

    What the service doesn't say, or says in a way that can't be read, is no proof.

    Raises:
        VaultUserError: No other way in is known, or a reset waits; nothing was sent.
    """
    if not _opens_here(vaults, vault):
        state = access_state(vault)
        if state not in {ANOTHER_ADMIN, HELD_BY_MEMBER}:
            said = _NO_OTHER_WAY_KNOWN
            if state == ESCROW:
                said = _ONLY_WAY_IN_PERSONAL if vault.get("kind") == "personal" else _ONLY_WAY_IN
            raise VaultUserError(said.format(vault=terminal_safe(vault.get("vault_id"))))
    # A finished reset takes this person's own way in, and can take other recovery keys with it.
    if await reset_waits():
        raise VaultUserError(_RESET_WAITS)


def _require_removable(vaults: Any, vault: Mapping[str, Any]) -> None:
    """Refuse where this app could not change the vault key afterwards, or this person may not remove a key."""
    if _newer_chain(vaults, str(vault.get("vault_id"))) is None and _newer_format(vaults, vault):
        raise VaultUserError(_NEWER_FORMAT)
    if not may_remove(vault):
        raise VaultUserError(_NOT_OWNER)


def _another_stays(vaults: Any, vault: Mapping[str, Any], escrow_id: str) -> bool:
    """Whether another recovery key stays, and so gets the changed vault key."""
    left_out = excluded_ids(vaults, str(vault.get("vault_id"))) | {escrow_id}
    return any(str(other.get("escrow_id")) not in left_out for other in live_keys(vault))


async def readable_vault(vaults: Any, vault_id: str) -> Mapping[str, Any]:
    vault = await vaults.get_vault(vault_id)
    getattr(vaults, "require_openable", lambda _vault: None)(vault)  # its list is empty here, not its keys gone
    return vault


def _listed_as(vault: Mapping[str, Any], escrow_id: str) -> tuple[str, ...]:
    """How a key is listed, whoever gave it the vault key; empty if it is not.

    The yes to a removal is for exactly this: another record under the same id
    is another key.  The same record listed twice is one key.
    """
    return tuple(sorted({
        json.dumps({name: value for name, value in row.items() if name not in _GRANT_FIELDS},
                   sort_keys=True, default=str)
        for row in _standing(vault) if str(row.get("escrow_id")) == escrow_id}))


def two_under_one_id(vault: Mapping[str, Any], escrow_id: str) -> bool:
    """Whether different standing keys share this id, so that a removal could not tell them apart."""
    return len(_listed_as(vault, escrow_id)) > 1


def require_opens_here(vaults: Any, vault: Mapping[str, Any]) -> None:
    """Before a key is removed in a run that changes the vault key: *vault*, read just now, opens here.

    Raises:
        VaultRotationBlockedError: It can't be opened here any more, so its key could not be changed afterwards.
    """
    if not _opens_here(vaults, vault):
        raise VaultRotationBlockedError(_ACCESS_GONE)


async def remove_key(
    vaults: Any, vault_id: str, key: str, *, confirm: RemovalConfirmation, reset_waits: ResetWaits,
) -> dict[str, Any] | None:
    """Remove one recovery key and remember it; None when the person said no.

    The caller changes the vault key next: only that ends what the removed key
    can open.  A key already removed at the service counts as removed.  So does
    one whose removal was not clearly refused: the person asked for it, and it
    must get no new key.  A key is removed only while another way into the
    vault is known and no reset of this person's identity waits.  Both are
    looked at again after the answer, because a question can stay open for
    long, and it is asked again when no other recovery key stays any more.  The
    answer is for the key as it was listed then, not for another under its id.
    """
    vault = await readable_vault(vaults, vault_id)
    _require_removable(vaults, vault)
    row = _named(vault, key)
    escrow_id = str(row["escrow_id"])
    await _require_another_way_in(vaults, vault, reset_waits)
    label = quoted_label(row.get("label"))
    others = _another_stays(vaults, vault, escrow_id)
    asked_about = _listed_as(vault, escrow_id)
    if two_under_one_id(vault, escrow_id):
        raise VaultUserError(_TWO_UNDER_ONE_ID.format(key=terminal_safe(short_id(escrow_id)), url=CONTACT_URL))
    keys_digest = readable_digest(row)
    asked_before = (
        keys_digest is not None and escrow_id in vaults._state.removed_recovery_keys(vault_id)
        and vaults._state.removed_as(vault_id).get(escrow_id) == keys_digest)
    while True:
        answer = confirm(label, short_id(escrow_id), others, asked_before)
        if inspect.isawaitable(answer):
            answer = await answer
        if answer is not True:
            return None
        vault = await readable_vault(vaults, vault_id)
        _require_removable(vaults, vault)
        if _listed_as(vault, escrow_id) not in (asked_about, ()):
            raise VaultUserError(_KEY_CHANGED)
        await _require_another_way_in(vaults, vault, reset_waits)
        if not others or _another_stays(vaults, vault, escrow_id):
            break
        others = False  # the yes was for a vault that keeps a recovery key
    unnoted = await send_removal(vaults, vault_id, escrow_id, keys_digest=keys_digest)
    removed = {"removed": label, "id": short_id(escrow_id), "vault_id": vault_id}
    if unnoted:
        removed["state_note"] = unnoted
    return removed


async def send_removal(
    vaults: Any, vault_id: str, escrow_id: str, *, keys_digest: bytes | None, removals: Removals | None = None,
) -> str | None:
    """Send the removal and remember it; a sentence if it went through and could not be noted.

    For a vault of the newer format the change of its key is noted first, so
    that it is made also when this run stops, and with it the public keys the
    removal is for (*keys_digest*, ``None`` if they can't be read): only those are
    removed again unasked.  A clear refusal drops the first note and leaves the
    key marked to be removed.  *removals* gets what became of it in this run.
    """
    made = Removals() if removals is None else removals
    path = f"/api/v1/vaults/{vault_id}/escrow/{escrow_id}"
    vaults.refuse_change("DELETE", path)  # what stops here was never sent
    vaults._state.note_removed_as(vault_id, escrow_id, keys_digest)
    chain = _newer_chain(vaults, vault_id)
    user_id = None
    if chain is not None:
        user_id = int(current_identity(vaults._identity_store).user_id)
        owed = vaults._state.removal_rotation_owed(vault_id, user_id)
        earlier = owed is not None and escrow_id in owed.escrow_ids  # an accepted removal still owes its change
        vaults._state.owe_removal_rotation(vault_id, escrow_id, version=chain.head.version, user_id=user_id)
    asked_before = escrow_id in made.sent
    made.sent.add(escrow_id)
    try:
        await vaults._signed("DELETE", path)
    except APIError as exc:
        if removal_refused(exc.status, exc.code):
            if not asked_before:
                made.sent.discard(escrow_id)
            if chain is not None and not earlier:
                vaults._state.forget_removal_rotation(
                    vault_id, escrow_id, user_id=user_id, status=exc.status, code=exc.code)
            vaults._state.mark_removal_refused(vault_id, escrow_id, day=date.today().isoformat())
            raise _refused(vault_id, escrow_id, exc) from exc
        # "Not found" can be said about the vault, or by something on the way: the list decides.
        if exc.status != 404 or await _still_stands(vaults, vault_id, escrow_id):
            raise _not_confirmed(vaults, vault_id, escrow_id) from exc
    except Exception as exc:
        raise _not_confirmed(vaults, vault_id, escrow_id) from exc
    except BaseException as exc:  # stopped while the request was out
        add_done_before(exc, [str(_not_confirmed(vaults, vault_id, escrow_id))])
        raise
    made.confirmed.add(escrow_id)
    try:
        vaults._state.remember_removed_recovery_key(vault_id, escrow_id, confirmed_on=date.today().isoformat())
    except Exception as exc:  # noqa: BLE001 - the key is removed; only the note is missing
        if not disk_failed(exc):
            raise
        return removal_not_noted(exc, vault_id)
    return None


def mark_to_remove(
    vaults: Any, vault_id: str, escrow_id: str, *, keys_digest: bytes | None, user_id: int, had_vault_key: bool,
) -> None:
    """Instead of a removal that must not be sent now: the key is never given the vault key again.

    The next change of the vault key removes it first, if the public keys of
    *keys_digest* are listed then, and asks about others.  One that may have the
    vault key makes that change due, noted for *user_id*.  Its version is the
    one stored here, because after a read that failed no chain is at hand.
    """
    vaults._state.note_removed_as(vault_id, escrow_id, keys_digest)
    if had_vault_key:
        vaults._state.owe_removal_rotation(
            vault_id, escrow_id, version=vaults._state.known_head(vault_id).version, user_id=user_id)
    vaults._state.remember_removed_recovery_key(vault_id, escrow_id)


async def take_back_unused(vaults: Any, vault_id: str, escrow_id: str, *, keys_digest: bytes) -> bool:
    """Remove a key registered a moment ago that was never given the vault key.

    Nothing was sealed to it, so no change of the vault key follows.  It is
    remembered as removed whatever the service answers, and is never given
    the vault key.  False: the removal is not confirmed.
    """
    path = f"/api/v1/vaults/{vault_id}/escrow/{escrow_id}"
    confirmed = ""
    vaults._state.note_removed_as(vault_id, escrow_id, keys_digest)
    try:
        vaults.refuse_change("DELETE", path)
        await vaults._signed("DELETE", path)
        confirmed = date.today().isoformat()
    except Exception as exc:  # noqa: BLE001 - the caller says that it may still be listed
        logger.warning("A recovery key was not removed: %s", type(exc).__name__)
    try:
        vaults._state.remember_removed_recovery_key(vault_id, escrow_id, confirmed_on=confirmed)
    except Exception as exc:  # noqa: BLE001 - what became of the key is said either way
        logger.warning("A removal could not be noted: %s", type(exc).__name__)
    return bool(confirmed)


async def _still_stands(vaults: Any, vault_id: str, escrow_id: str) -> bool:
    """Whether the vault still lists this key without a removal date."""
    try:
        vault = await vaults.get_vault(vault_id)
    except APIError as exc:
        if exc.status == 404:
            raise VaultUserError(_NO_VAULT) from exc
        raise _not_confirmed(vaults, vault_id, escrow_id) from exc
    except Exception as exc:
        raise _not_confirmed(vaults, vault_id, escrow_id) from exc
    return any(str(row.get("escrow_id")) == escrow_id for row in _standing(vault))


def _refused(vault_id: str, escrow_id: str, exc: APIError) -> RemovalRefused:
    later = ""
    if exc.status == 429:
        headers = exc.response_headers or {}
        wait = str(headers.get("Retry-After") or headers.get("retry-after") or "")
        later = f" Try again later{f', in {int(wait)} seconds' if wait.isdigit() else ''}."
    reason = vault_failure_reason(exc).rstrip(".")
    return RemovalRefused(_REFUSED.format(
        reason=f"{reason[:1].upper()}{reason[1:]}", later=later, vault=terminal_safe(vault_id),
        key=command_key(escrow_id)))


def _newer_chain(vaults: Any, vault_id: str) -> VerifiedChain | None:
    """The verified chain of a vault of the newer format, if the last read was one."""
    read = getattr(vaults, "newer_chain", None)
    chain = None if read is None else read(vault_id)
    return chain if isinstance(chain, VerifiedChain) and chain.format == FORMAT_TWO else None


def _not_confirmed(vaults: Any, vault_id: str, escrow_id: str) -> VaultUserError:
    noted = "treats it as removed"
    try:
        vaults._state.remember_removed_recovery_key(vault_id, escrow_id)
    except Exception as exc:  # noqa: BLE001 - that the removal may have gone through is said either way
        logger.warning("A removal could not be noted: %s", type(exc).__name__)
        noted = f"could not note that ({vault_failure_reason(exc).rstrip('.')})"
    return VaultUserError(_NOT_CONFIRMED.format(
        noted=noted, vault=terminal_safe(vault_id), key=command_key(escrow_id)))
