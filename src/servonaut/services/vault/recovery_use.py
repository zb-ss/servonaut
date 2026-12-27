"""Get back into a vault of the newer format with its printed recovery key.

The key change follows the recovery in the same run.  Until it went through,
nothing else is written and nothing is called done.
"""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable, Mapping
from datetime import date
from typing import Any

from servonaut.services.api_client import APIError

from . import newer_grants, newer_items, recovery_setup, rotation2, upgrade
from .chain import VaultRefused
from .crypto import IntegrityError, VaultCryptoError
from .display import terminal_safe
from .errors import CONTACT_URL, VaultUserError, vault_failure_reason
from .format2_state import clearly_refused
from .formats import FORMAT_TWO, TWO, recovery_keys_digest
from .identity_map import identities_of
from .key_change_questions import KeyChangeAnswer, KeyChangeQuestion, about_recovery_key, answer_of
from .newer_grants import own_identity
from .recovery_key_v2 import (
    FoundRecoveryKey,
    RecoveryKeyQuestion,
    RecoveryRefused,
    answer_challenge,
    find_recovery_key,
    require_able,
    typed_key,
    uncheckable_keys,
)
from .removed_keys import excluded_ids, short_id
from .roster_pins import IdentityPinChangedError, decode_b64
from .rotation import _live_rows, _ReadWaits
from .team_vault_client import VaultRotationBlockedError, VaultStateError, require_current_grant
from .typed_recovery_key import digest_if_typed

logger = logging.getLogger(__name__)

#: Changes the vault key: what is asked, and the keys whose paper was typed.
KeyChange = Callable[["KeyChangeAnswer | None", "dict[str, bytes]"], Awaitable[Mapping[str, Any]]]

_OPEN_ALREADY = "This vault can be opened here already; nothing was done."
_REPLACED = 'This is the paper of the recovery key "{label}", {what}; it opens nothing any more.'
_UNKNOWN_GIVER = (
    "The vault key was given to this recovery key by somebody this computer does not know ({number}), so nothing "
    "was recovered. Ask another owner or admin to change the vault key."
)
_OWN_EARLIER = (
    " If it was an earlier vault identity of yours, run `servonaut vault grants process --vault {vault}` first: it "
    "asks you to confirm it. Compare its safety number with a computer or a note that still shows it."
)
_NOT_GRANTED = (
    "The service says the vault key was already given to you, but this computer finds no grant that opens the "
    "vault, so nothing was recovered. Try again later or ask support: {url}"
)
_FOUND_REPORTED = "The recovery key {label} was registered with a vault identity that was reported as lost or stolen."
_STOPPED = "the key change stopped unexpectedly"
_REPORTED_GRANTER = (
    "The vault key was given to this recovery key with a vault identity that was reported as lost or stolen, so "
    "this computer does not accept it, and nothing was recovered. Ask somebody else who holds the vault to let "
    "you in; without anybody, ask support: {url}"
)
_ASK_SOMEBODY = (
    "Nothing was sent: somebody has to say what happens to the other recovery keys this computer cannot check "
    "({keys}). Run `servonaut vault escrow recover --vault {vault}` in a terminal."
)
_NOT_DECIDED = "Nothing was sent: nothing was decided about the recovery key {key}."
_NO_ITEM_OPENS = (
    "not one item of the vault opens with what the recovery key gave, so it may not be the key your items were "
    "saved with. Ask another owner or admin who can open the vault to change the vault key, or ask support"
)
_EMPTY = (
    "This vault has no items, so nothing shows that what the recovery key opened is the vault key that was used "
    "before."
)
_EMPTY_NOT_CONFIRMED = "the vault has no items and going on was not confirmed"
_UNKNOWN_OWNER = (
    "The recovery key {label} was registered by an identity this computer does not know, so its name is only the "
    "service's word."
)
_OTHERS_FIRST = {
    "another_admin": (
        "Another owner or admin can let you back in: ask them to approve your vault identity. That keeps what "
        "this computer knows about the members."
    ),
    "held_by_member": (
        "A member of the team holds the vault key: made an admin, they can approve your vault identity and let "
        "you back in."
    ),
}


class Recovered(dict):
    """What a recovery with a printed key did; no answer of the service is one of these."""


class VaultNoItemOpensError(VaultRotationBlockedError):
    """The vault key held opens nothing that was saved; no key change and no grant may be made with it."""


async def notice(client: Any, vault_id: str) -> list[str]:
    """What to say before the key is typed; raises where typing it could not help."""
    case = await recovery_setup.read_case(client, vault_id)
    client.require_own_not_reported(case.vault, case.identity)
    own_record, exposed = await upgrade._own_record(client, case.me)
    require_able(case.chain, case.me, case.is_owner, own_record, exposed)
    access = case.vault.get("access_recovery")
    said = []
    first = _OTHERS_FIRST.get(str(access.get("state"))) if isinstance(access, Mapping) else None
    if first:
        said.append(first)
    # From the member list: a first read pins whoever is listed, which confirms nobody.
    others = {
        entry.get("user_id") for entry in case.vault.get("roster") or ()
        if isinstance(entry, Mapping) and entry.get("status") == "granted" and entry.get("user_id") != case.me.user_id
    }
    if others and not case.chain.head.personal:
        whom = "that member" if len(others) == 1 else "each of them"
        said.append(
            f"This computer has not confirmed {len(others)} of the members: {whom} has to be approved again after "
            "the recovery.")
    said.append("The vault key is changed right after the recovery.")
    return said


def key_change_owed(client: Any, vault: Mapping[str, Any]) -> bool:
    """Whether a recovery still waits for its key change.

    The note of the recovery says so here.  The vault says it too, to the
    owner's other computers: our own grant of the current version is one we gave
    ourselves, and whoever made that version is nobody's current identity.
    """
    read = getattr(client, "newer_chain", None)  # None with the newer format switched off
    chain = None if read is None else read(str(vault.get("vault_id")))
    grant = vault.get("my_grant")
    me = None if chain is None else own_identity(client)
    if me is None or not isinstance(grant, Mapping):
        return False
    note = client._state.rotation_owed(str(vault.get("vault_id")), me.user_id)
    if note is not None and note.version == chain.head.version:
        return True
    if grant.get("version") != vault.get("current_version") or grant.get("granter_identity_id") != me.identity_id:
        return False
    creator = chain.head.creator_identity_id
    listed = {
        str(entry["identity"].get("identity_id")) for entry in vault.get("roster") or ()
        if isinstance(entry, Mapping) and isinstance(entry.get("identity"), Mapping) and entry.get("role") != "viewer"
    }
    return creator != me.identity_id and creator not in listed


async def recover(
    service: Any, vault_id: str, printed: str, *, ask: KeyChangeAnswer | None, key_change: KeyChange,
) -> dict[str, Any]:
    """Recover with the typed key, then change the vault key; *service* is the rotation service."""
    client = service._vaults
    case = await recovery_setup.read_case(client, vault_id)
    client.require_own_not_reported(case.vault, case.identity)
    _require_not_replaced(client, vault_id, typed_key(printed, vault_format=FORMAT_TWO))
    found = await _find(client, case, printed)
    typed = {found.escrow_id: recovery_keys_digest(found.recovery.public_key, found.recovery.proof_public_key)}
    declined: set[str] = set()
    if _holds_the_key(client, case):
        # An earlier recovery went through and its key change did not.
        if not key_change_owed(client, case.vault):
            raise VaultUserError(_OPEN_ALREADY)
        client._state.settle_recovery_mark(vault_id, case.me.user_id, went_through=True)
    else:
        kept, declined = await _decide_others(client, case, found, ask)
        typed.update(kept)
        await _send(client, case, found)
    return await _change_key(service, vault_id, found, typed, declined, ask=ask, key_change=key_change)


def _require_not_replaced(client: Any, vault_id: str, secret: bytes) -> None:
    """Say of an old paper that it is one, rather than that the key is wrong."""
    state = client._state
    thrown_away = state.thrown_away_recovery_keys(vault_id)
    for escrow_id, (label, digest, day) in state.replaced_recovery_keys(vault_id).items():
        if escrow_id in thrown_away or TWO.recovery_keys_digest_of(secret, escrow_id) != digest:
            continue
        what = f"replaced on {day}" if day else "which was removed"
        raise VaultUserError(_REPLACED.format(label=terminal_safe(label), what=what))


async def _find(client: Any, case: recovery_setup.Case, printed: str) -> FoundRecoveryKey:
    own_record, exposed = await upgrade._own_record(client, case.me)
    access = case.vault.get("access_recovery")
    usable = access.get("escrow_ids") if isinstance(access, Mapping) else None
    found = find_recovery_key(
        printed, chain=case.chain, records=case.records(), me=case.me, is_owner=case.is_owner,
        own_record=own_record, exposed=exposed, signers=case.signers(), owners=case.owners(),
        usable_ids=usable or None)
    if found.escrow_id in excluded_ids(client, case.vault_id):
        raise RecoveryRefused("recovery_key_removed")
    return found


def _holds_the_key(client: Any, case: recovery_setup.Case) -> bool:
    grant = case.vault.get("my_grant")
    if not isinstance(grant, Mapping) or grant.get("version") != case.vault.get("current_version"):
        return False
    client.open_my_grant(case.vault, for_newer=True)
    return True


async def _decide_others(
    client: Any, case: recovery_setup.Case, found: FoundRecoveryKey, ask: KeyChangeAnswer | None,
) -> tuple[dict[str, bytes], set[str]]:
    """Before anything is sent: each other key this computer cannot check is typed or removed."""
    # The recovery marks the vault, so its rule holds from here on.
    recorded = {*client._state.known_recovery_keys(case.vault_id),
                *client._state.registered_recovery_keys(case.vault_id)}
    others = [
        record for record in uncheckable_keys(
            case.chain, case.records(), case.owners(), recorded=recorded,
            unrecorded_owners=rotation2.owners_without_a_record(client, case.vault, case.me, recovering=True))
        if record["escrow_id"] not in {found.escrow_id, *excluded_ids(client, case.vault_id)}
    ]
    kept: dict[str, bytes] = {}
    declined: set[str] = set()
    if others and ask is None:
        keys = ", ".join(short_id(str(record["escrow_id"])) for record in others)
        raise VaultUserError(_ASK_SOMEBODY.format(keys=keys, vault=terminal_safe(case.vault_id)))
    for record in others:
        escrow_id = str(record["escrow_id"])
        shown = about_recovery_key(RecoveryKeyQuestion(escrow_id, None, "owner_unknown"), type_to_keep=True)
        answer = await digest_if_typed(ask, case.chain, record, shown)
        if answer is None:
            raise VaultUserError(_NOT_DECIDED.format(key=short_id(escrow_id)))
        if answer is False:
            declined.add(escrow_id)
        else:
            kept[escrow_id] = answer
    return kept, declined


async def _send(client: Any, case: recovery_setup.Case, found: FoundRecoveryKey) -> None:
    """The challenge and the recover request; the note of the key change is written between them."""
    vault_id = case.vault_id
    path = f"/api/v1/vaults/{vault_id}/escrow/{found.escrow_id}"
    client.refuse_change("POST", f"{path}/recover")
    try:
        response = await client._signed("POST", f"{path}/recovery-challenge", {})
    except APIError as exc:
        if exc.code != "already_granted":  # else an earlier try went through
            raise
        await _require_granted(client, vault_id)
        return
    try:
        recovery = answer_challenge(found, response, pinned=_givers(client, case))
    except RecoveryRefused as exc:
        if exc.code != "recovery_granter_unknown":
            raise
        if _reported_granter(client, case, response):  # confirming it would not make it count
            raise VaultUserError(_REPORTED_GRANTER.format(url=CONTACT_URL)) from exc
        raise VaultUserError(_unknown_giver(case, response)) from exc
    client._state.owe_recovery_key_change(recovery.owed)
    try:
        await client._signed("POST", f"{path}/recover", recovery.body)
    except APIError as exc:
        if exc.code != "already_granted":
            if clearly_refused(exc.status, exc.code):
                client._state.settle_recovery_mark(vault_id, case.me.user_id, went_through=False)
            raise
        await _require_granted(client, vault_id)
    client._state.settle_recovery_mark(vault_id, case.me.user_id, went_through=True)
    if found.recovery.owner_verified:
        client._state.remember_known_recovery_key(found.recovery, day=date.today().isoformat())


async def _require_granted(client: Any, vault_id: str) -> None:
    """"Already given to you" counts only once the vault opens here."""
    case = await recovery_setup.read_case(client, vault_id)
    try:
        opens = _holds_the_key(client, case)
    except (VaultRefused, VaultStateError, VaultCryptoError):
        opens = False
    if not opens:
        raise VaultUserError(_NOT_GRANTED.format(url=CONTACT_URL))


def _givers(client: Any, case: recovery_setup.Case) -> dict[str, Any]:
    """Who may have given the vault key to the recovery key, whatever their role is today.

    The key that comes out is checked against the version in any case.  A
    reported identity counts only where it did before.
    """
    signers = case.signers()
    pinned = {member.identity.identity_id: member.identity
              for member in signers.members if member.role in ("owner", "admin")}
    pinned.update({identity.identity_id: identity for identity in case.owners()})
    listed = identities_of(case.vault) or {}
    reported = signers.compromised() | client.roster.reported(case.vault, listed)
    for identity in (*(member.identity for member in signers.members), *(former.identity for former in signers.former)):
        if identity.identity_id not in reported:
            pinned.setdefault(identity.identity_id, identity)
    creator = case.chain.head.creator_identity_id  # the chain check accepted them
    if creator not in pinned and creator not in reported and isinstance(listed.get(creator), Mapping):
        try:
            pinned[creator] = newer_grants.trusted(client, listed[creator])
        except (VaultRefused, IdentityPinChangedError, VaultCryptoError, ValueError):
            pass
    return pinned


def _unknown_giver(case: recovery_setup.Case, response: Mapping[str, Any]) -> str:
    granter = str((response.get("escrow_grant") or {}).get("granter_identity_id"))
    said = _UNKNOWN_GIVER.format(number=terminal_safe(short_id(granter)))
    listed = (identities_of(case.vault) or {}).get(granter)
    if isinstance(listed, Mapping) and listed.get("user_id") == case.me.user_id:
        said += _OWN_EARLIER.format(vault=terminal_safe(case.vault_id))
    return said


def _reported_granter(client: Any, case: recovery_setup.Case, response: Mapping[str, Any]) -> bool:
    granter = str((response.get("escrow_grant") or {}).get("granter_identity_id"))
    listed = identities_of(case.vault) or {}
    return granter in case.signers().compromised() | client.roster.reported(case.vault, listed)


async def _change_key(
    service: Any, vault_id: str, found: FoundRecoveryKey, typed: dict[str, bytes], declined: set[str], *,
    ask: KeyChangeAnswer | None, key_change: KeyChange,
) -> dict[str, Any]:
    label = found.recovery.label
    result = Recovered(
        vault_id=vault_id, escrow_id=found.escrow_id, label=label, recovered=True, vault_key_changed=False)
    notes = []
    if found.problem == "owner_compromised":
        notes.append(_FOUND_REPORTED.format(label=f'"{terminal_safe(label)}"'))
    elif not found.recovery.owner_verified and found.problem is None:
        notes.append(_UNKNOWN_OWNER.format(label=f'"{terminal_safe(label)}"'))
    try:
        await _require_an_item_opens(service, vault_id, ask)

        def answering(question: KeyChangeQuestion) -> Any:
            key = question.recovery
            # Decided before anything was sent: not asked a second time.
            return False if key is not None and key.escrow_id in declined else ask(question)

        changed = await key_change(None if ask is None else answering, typed)
    except Exception as exc:  # the recovery stands; say what is left to do
        logger.warning("The vault key was not changed after a recovery: %s", type(exc).__name__)
        reason = vault_failure_reason(exc)
        if reason == type(exc).__name__:  # never a class name as the reason
            reason = str(exc) if isinstance(exc, VaultStateError) else _STOPPED
        result["reason"] = reason
        if not isinstance(exc, VaultNoItemOpensError):  # a key change would stop at the first item
            result["next"] = f"servonaut vault rotate --vault {terminal_safe(vault_id)}"
    else:
        result["vault_key_changed"] = True
        result["rotation"] = changed
        if declined:
            result["recovery_keys_removed"] = sorted(declined)
    if notes:
        result["notes"] = notes
    return result


async def _require_an_item_opens(service: Any, vault_id: str, ask: KeyChangeAnswer | None) -> None:
    """A key of the service's own making opens none of the items saved before."""
    client = service._vaults
    case = await recovery_setup.read_case(client, vault_id)
    vault_key = client.open_my_grant(case.vault, for_newer=True)
    require_current_grant(case.vault)
    waits = _ReadWaits()
    rows = _live_rows(await service._all_item_metadata(vault_id, waits))
    if rows:
        await require_one_opens(service, case.chain, vault_key, rows, waits)
        return
    question = KeyChangeQuestion((_EMPTY,), "Change the vault key and go on?")
    if ask is None or await answer_of(ask, question) is not True:
        raise VaultUserError(_EMPTY_NOT_CONFIRMED)


async def require_one_opens(
    service: Any, chain: Any, vault_key: bytes, rows: list[dict[str, Any]], waits: _ReadWaits, *, lead: str = "",
) -> None:
    """Refuse when there are items and *vault_key* opens none of them; *lead* starts the sentence."""
    if not rows:
        return
    for row in rows:
        try:
            if "wrapped_item_key" not in row:
                row = await waits.read(
                    lambda item=row["item_id"]: service._items.get_item(chain.vault_id, item))
            newer_items.unwrap(
                chain, vault_key, decode_b64(row["wrapped_item_key"], "item.wrapped_item_key"),
                str(row["item_id"]), int(row["revision"]))
        except (VaultRefused, VaultCryptoError, IntegrityError, KeyError, ValueError):
            continue
        return
    raise VaultNoItemOpensError(lead + _NO_ITEM_OPENS)
