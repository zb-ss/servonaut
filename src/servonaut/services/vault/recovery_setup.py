"""Making a recovery key for a vault of the newer format, and finishing a half-made one.

The key is shown once, on a terminal.  That the person kept it is noted here
before it is registered, so a run that stops in between leaves something the
next one finishes: it gives that key the vault key, and never throws it away.
"""
from __future__ import annotations

import inspect
import logging
from collections.abc import Awaitable, Callable, Collection
from dataclasses import dataclass
from datetime import date
from typing import Any

from servonaut.services.api_client import APIError

from . import key_change_items, recovery_key_admin, rotation2, upgrade
from .chain import VaultRefused, VerifiedChain, VerifiedRecoveryKey
from .crypto import VaultCryptoError
from .display import terminal_safe
from .errors import VaultUserError, vault_failure_reason
from .format2_state import clearly_refused
from .formats import TWO
from .key_change_questions import KeyChangeAnswer, about_recovery_key, answer_of
from .newer_grants import own_identity
from .recovery_key_v2 import (
    Owed,
    OwedRecovery,
    RecoveryKeyQuestion,
    kept_keys_as_made,
    make_recovery_key,
    owed_recovery_key,
    owner_verified_keys,
    proven_recovery_keys,
)
from .recovery_keys import check_label
from .recovery_line import current_line
from .removed_keys import excluded_ids, live_keys, short_id
from .team_vault_client import VaultStateError, current_identity, require_current_grant

logger = logging.getLogger(__name__)

#: Shown the printed key; true once the person proved they kept it.
Confirmation = Callable[[str], "bool | Awaitable[bool]"]
#: Changes the vault key after a recovery key was removed.
KeyChange = Callable[[], Awaitable[Any]]

_NO_TERMINAL = (
    "A vault recovery key is shown once, on a terminal: run this in one. Nothing was made."
)
_UNREGISTERED = (
    "The vault recovery key was not registered, so the printed key opens nothing: throw it away. {reason}."
)
_UNKNOWN = (
    "It is not known whether the service took the vault recovery key. Keep the printed key and run "
    "`servonaut vault grants process --vault {vault}`, which gives it the vault key if it was registered."
)
_NOT_THERE = (
    "The service does not list the vault recovery key {key} that was kept on this computer: it was removed "
    "elsewhere, or never registered."
)
_FINISHED = "The vault recovery key {key}, kept here before, opens this vault now."
_NOT_UNASKED = (
    "The vault recovery key {key} kept here does not get the vault key without your answer. "
    "`servonaut vault rotate --vault {vault}` asks about it."
)
_NEWER_ONLY = "--not-wanted is for a vault of the newer format. Nothing was noted."
_NOT_THE_OWNER = "Only the owner of a vault says whether it has a recovery key. Nothing was noted."
_REMOVE_FIRST = (
    "Nothing was noted: the service lists a recovery key of this vault (id {key}). Remove it with "
    "`servonaut vault escrow remove --vault {vault} --key {key}`."
)
_FINISH_FIRST = (
    "Nothing was noted: a recovery key kept on this computer is not shown to open the vault yet (id {key}). "
    "`servonaut vault grants process --vault {vault}` finishes it."
)
_HALF = "The service lists it, and nothing shows that it was ever given the vault key."


@dataclass
class Case:
    """One vault of the newer format as just read by its owner or a member."""

    client: Any
    vault: Any
    chain: VerifiedChain
    me: Any
    identity: Any

    @property
    def vault_id(self) -> str:
        return self.chain.vault_id

    @property
    def is_owner(self) -> bool:
        return upgrade._my_role(self.vault, self.me) == "owner"

    def owners(self) -> list[Any]:
        return rotation2._owners(self)

    def signers(self) -> Any:
        return key_change_items.signers_for_change(self.client, self.vault)

    def records(self) -> list[Any]:
        return list(self.vault.get("escrow") or ())

    def proven(self) -> list[VerifiedRecoveryKey]:
        """The listed keys with a proof of the current grant."""
        keys = owner_verified_keys(self.chain, self.records(), self.owners())
        proven = proven_recovery_keys(self.chain, keys=keys, records=self.records(), signers=self.signers())
        return [key for key in keys if key.escrow_id in proven]

    def line(self) -> str:
        return current_line(self.vault, self.proven(), self.chain.head.version)


async def read_case(client: Any, vault_id: str) -> Case:
    vault = await client.get_vault(vault_id)
    client.require_openable(vault)
    chain = client.newer_chain(vault_id)
    me = own_identity(client)
    if chain is None or me is None:
        raise VaultStateError("this vault could not be verified")
    return Case(client, vault, chain, me, current_identity(client._identity_store))


def _listed(case: Case) -> set[str]:
    return {str(row.get("escrow_id")) for row in live_keys(case.vault)}


def forget_unlisted(case: Case) -> list[str]:
    """Drop the notes about kept keys this vault does not list, and say so."""
    state = case.client._state
    listed = _listed(case)
    said = []
    for escrow_id in sorted(state.registered_recovery_keys(case.vault_id)):
        if escrow_id not in listed:
            state.forget_registered_recovery_key(case.vault_id, escrow_id)
            said.append(_NOT_THERE.format(key=short_id(escrow_id)))
    return said


async def grant(client: Any, vault_id: str, escrow_ids: Collection[str]) -> tuple[set[str], str | None]:
    """Give the current vault key to the owner's own keys with these ids.

    Returns those proven to have it afterwards, and why the request failed if it
    did.  A lost answer is settled by reading the vault again.
    """
    problem = None
    for attempt in (1, 2):
        try:
            case = await read_case(client, vault_id)
            vault_key = client.open_my_grant(case.vault, for_newer=True)
            require_current_grant(case.vault)
            client.require_no_key_change_due(vault_id)
            client.require_may_write(case.vault)
            keys = [
                key for key in owner_verified_keys(case.chain, case.records(), case.owners())
                if key.escrow_id in escrow_ids]
            if keys:
                await client._signed("POST", f"/api/v1/vaults/{vault_id}/grants", {
                    "format": 2, "version": case.chain.head.version, "grants": [],
                    "escrow_grants": [
                        TWO.seal_recovery_grant(vault_key, case.chain.head, key, case.me) for key in keys],
                })
            problem = None
        except APIError as exc:
            if exc.code == "version_conflict" and attempt == 1:
                continue
            problem = vault_failure_reason(exc)
        except Exception as exc:  # the key is registered: the person must hear that it cannot open yet
            problem = vault_failure_reason(exc)
        break
    try:
        case = await read_case(client, vault_id)
        proven = {key.escrow_id for key in case.proven()} & set(escrow_ids)
        for escrow_id in proven:
            client._state.forget_registered_recovery_key(vault_id, escrow_id)
    except Exception as exc:  # noqa: BLE001 - the next run looks again
        return set(), problem or vault_failure_reason(exc)
    return proven, problem


def _owed(case: Case, answers: dict[RecoveryKeyQuestion, bool]) -> OwedRecovery:
    state, vault_id = case.client._state, case.vault_id
    return owed_recovery_key(
        case.chain, me=case.me, is_owner=case.is_owner,
        had_recovery_key=state.had_recovery_key(vault_id), records=case.records(),
        my_identity_ids=[owner.identity_id for owner in case.owners()], owners=case.owners(),
        signers=case.signers(), removed_ids=excluded_ids(case.client, vault_id),
        registered_here=rotation2.kept_unasked(case.client, case.vault, case.me),
        known=state.known_recovery_keys(vault_id), answers=answers,
        note=state.rotation_owed(vault_id, case.me.user_id),
        removal=state.removal_rotation_owed(vault_id, case.me.user_id), every_unfinished=True)


async def _decide(ask: KeyChangeAnswer | None, question: RecoveryKeyQuestion) -> bool:
    said = _HALF if question.problem is None else None
    shown = about_recovery_key(question, said, opens_now=True)
    answer = None if ask is None else await answer_of(ask, shown)
    if answer is True and shown.may_keep:
        return True
    if answer is False:
        return False
    raise VaultUserError(f"Nothing was made: {shown.lines[0]} Nothing was decided about it.")


async def _settle(
    client: Any, vault_id: str, ask: KeyChangeAnswer | None, key_change: KeyChange,
) -> list[str]:
    """Deal with half-made keys before another one is made; what to say about them."""
    case = await read_case(client, vault_id)
    if not case.is_owner:
        return []
    said = forget_unlisted(case)
    answers: dict[RecoveryKeyQuestion, bool] = {}
    owed = _owed(case, answers)
    while owed.step is Owed.ASK:
        for question in owed.questions:
            answers[question] = await _decide(ask, question)
        owed = _owed(case, answers)
    if owed.step is Owed.REMOVE:
        for escrow_id in owed.declined:
            unnoted = await recovery_key_admin.send_removal(client, vault_id, escrow_id)
            said += [unnoted] if unnoted else []
        await key_change()
        said.append("Removed, and the vault key was changed.")
        case = await read_case(client, vault_id)
        owed = _owed(case, answers)
    if owed.step is Owed.GRANT:
        proven, problem = await grant(client, vault_id, owed.grant)
        said += [_FINISHED.format(key=short_id(escrow_id)) for escrow_id in sorted(proven)]
        if problem:
            said.append(f"A vault recovery key kept here still cannot open this vault: {problem}.")
    return said


async def finish_noted(client: Any, vault_id: str) -> dict[str, Any]:
    """At a later run: give the keys the person kept here the vault key.  Nothing is removed."""
    state = client._state
    if not state.registered_recovery_keys(vault_id):
        return {}
    case = await read_case(client, vault_id)
    if not case.is_owner:
        return {}
    said: dict[str, Any] = {}
    if gone := forget_unlisted(case):
        said["recovery_key_notes"] = gone
    noted = state.registered_recovery_keys(vault_id)
    if not noted:
        return said
    # Each key for itself: a question about another one does not hold this one back.
    already = {key.escrow_id for key in case.proven()} & set(noted)
    wanted = set(kept_keys_as_made(
        case.chain, case.records(), case.me, rotation2.kept_unasked(client, case.vault, case.me))) - already
    for escrow_id in already:
        state.forget_registered_recovery_key(vault_id, escrow_id)
    if held := sorted(set(noted) - wanted - already):
        said["recovery_key_notes"] = [*said.get("recovery_key_notes", []), *(
            _NOT_UNASKED.format(key=short_id(escrow_id), vault=terminal_safe(vault_id)) for escrow_id in held)]
        said["recovery_keys_failed"] = len(held)
    if wanted:
        proven, problem = await grant(client, vault_id, wanted)
        if proven:
            said["recovery_keys_granted"] = len(proven)
        if wanted - proven:
            said["recovery_keys_failed"] = said.get("recovery_keys_failed", 0) + len(wanted - proven)
        if problem:
            said["recovery_keys_error"] = problem
    return said


async def keep_without(client: Any, vault_id: str) -> None:
    """Note that the owner wants no recovery key for this vault, if it has none."""
    vault = await client.get_vault(vault_id)
    client.require_openable(vault)
    if client.newer_chain(vault_id) is None:
        raise VaultUserError(_NEWER_ONLY)
    case = await read_case(client, vault_id)
    if not case.is_owner:
        raise VaultUserError(_NOT_THE_OWNER)
    if listed := sorted(_listed(case)):
        proven = {key.escrow_id for key in case.proven()}
        half = [key for key in listed if key in client._state.registered_recovery_keys(vault_id) and key not in proven]
        said = _FINISH_FIRST if half else _REMOVE_FIRST
        raise VaultUserError(said.format(
            key=terminal_safe(short_id((half or listed)[0])), vault=terminal_safe(vault_id)))
    client._state.record_had_recovery_key(vault_id, False)
    client._state.mark_recovery_key_unwanted(vault_id, True)


async def make(
    client: Any, vault_id: str, label: str, *, confirm: Confirmation | None, ask: KeyChangeAnswer | None,
    terminal: bool, key_change: KeyChange,
) -> dict[str, Any]:
    """Show a new recovery key, then register it and give it the vault key."""
    check_label(label)
    if not terminal or confirm is None:
        raise VaultUserError(_NO_TERMINAL)
    case = await read_case(client, vault_id)
    client.require_own_not_reported(case.vault, case.identity)
    notes = await _settle(client, vault_id, ask, key_change)
    case = await read_case(client, vault_id)
    # What would stop the registration here stops it before a key is shown.
    client.refuse_change("POST", f"/api/v1/vaults/{vault_id}/escrow")
    vault_key = client.open_my_grant(case.vault, for_newer=True)
    require_current_grant(case.vault)
    client.require_no_key_change_due(vault_id)
    client.require_may_write(case.vault)
    state = client._state
    own_record, exposed = await upgrade._own_record(client, case.me)
    made = make_recovery_key(
        case.chain, vault_key=vault_key, label=label, me=case.me, is_owner=case.is_owner,
        own_record=own_record, exposed=exposed, signers=case.signers(),
        note=state.rotation_owed(vault_id, case.me.user_id),
        removal=state.removal_rotation_owed(vault_id, case.me.user_id))
    kept = confirm(made.printed)
    if inspect.isawaitable(kept):
        kept = await kept
    if kept is not True:
        raise VaultUserError("escrow recovery key was not confirmed")
    escrow_id = made.facts.escrow_id
    # Noted before the request: a stop after it must not leave the kept key unknown.
    state.remember_registered_recovery_key(made.facts)
    state.remember_known_recovery_key(made.facts, day=date.today().isoformat())
    state.mark_recovery_key_unwanted(vault_id, False)
    taken = await _register(client, vault_id, escrow_id, made.registration)
    proven, problem = await grant(client, vault_id, {escrow_id})
    if taken and escrow_id not in proven and escrow_id not in _listed(await read_case(client, vault_id)):
        raise VaultUserError(_UNKNOWN.format(vault=terminal_safe(vault_id)))
    result: dict[str, Any] = {
        "vault_id": vault_id, "escrow_id": escrow_id, "label": label, "can_open_vault": escrow_id in proven,
    }
    if problem and escrow_id not in proven:
        result["grant_error"] = problem
    if notes:
        result["notes"] = notes
    try:
        result["recovery_keys_line"] = (await read_case(client, vault_id)).line()
    except (VaultRefused, VaultCryptoError, VaultUserError, APIError) as exc:
        logger.warning("Which recovery keys open the vault could not be read: %s", type(exc).__name__)
    return result


async def _register(client: Any, vault_id: str, escrow_id: str, body: dict[str, Any]) -> bool:
    """Send the registration; true if the service says the id exists already.

    That is an earlier try that went through, so the paper is kept and the vault
    looked at.
    """
    try:
        await client._signed("POST", f"/api/v1/vaults/{vault_id}/escrow", body)
    except APIError as exc:
        if exc.code == "id_conflict":
            return True
        if not clearly_refused(exc.status, exc.code):
            raise VaultUserError(_UNKNOWN.format(vault=terminal_safe(vault_id))) from exc
        client._state.forget_registered_recovery_key(vault_id, escrow_id)
        reason = vault_failure_reason(exc).rstrip(".")
        raise VaultUserError(_UNREGISTERED.format(reason=f"{reason[:1].upper()}{reason[1:]}")) from exc
    except Exception as exc:
        raise VaultUserError(_UNKNOWN.format(vault=terminal_safe(vault_id))) from exc
    return False
