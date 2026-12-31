"""Making a recovery key for a vault of the newer format, and finishing a half-made one.

The key is shown once, on a terminal.  That the person kept it is noted here
before it is registered, so a run that stops in between leaves something the
next one finishes: it gives that key the vault key, and never throws it away.
"""
from __future__ import annotations

import base64
import inspect
import logging
from collections.abc import Awaitable, Callable, Collection, Mapping
from dataclasses import dataclass
from datetime import date
from typing import Any

from servonaut.services.api_client import APIError

from . import key_change_items, recovery_key_admin, rotation2, upgrade
from .chain import VerifiedChain, VerifiedRecoveryKey
from .display import (
    first_recipients_sentence, key_change_notes, no_longer_listed_sentence, note_people, note_said,
    reported_recovery_keys_sentence, terminal_safe,
)
from .change_record import KeyChange
from .errors import (
    CONTACT_URL, VaultUserError, add_done_before, done_before, key_change_of, say_key_changed, vault_failure_reason,
)
from .format2_state import clearly_refused
from .formats import TWO, is_label, recovery_keys_digest
from .key_change_questions import KeyChangeAnswer, about_recovery_key, answer_of
from .newer_grants import own_identity
from .owner_tags import listed_tags, record_of
from .recovery_key_v2 import (
    Owed,
    OwedRecovery,
    RecoveryKeyQuestion,
    another_than_declined,
    kept_keys_as_made,
    listed_digests,
    readable_digest,
    make_recovery_key,
    owed_recovery_key,
    owner_verified_keys,
    proven_recovery_keys,
)
from .recovery_keys import ShownRecoveryKey, check_label
from .recovery_line import current_line
from .removed_keys import another_stays, command_key, describe, excluded_ids, live_keys, short_id
from .rotation import after_removal, removed_and_changed
from .team_vault_client import (
    VaultChangedMeanwhileError, VaultRotationBlockedError, VaultStateError, current_identity, require_current_grant,
)

logger = logging.getLogger(__name__)

#: Shown the printed key; true once the person proved they kept it.
Confirmation = Callable[[str], "bool | Awaitable[bool]"]
#: Changes the vault key after a recovery key was removed.
ChangeKey = Callable[[], Awaitable[Any]]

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
_UNTAGGED = (
    "The recovery key was not kept: the service didn't store the proof of which identity made it. Throw the paper "
    "away and make the key again. If it happens again, ask support: {url}"
)
_UNTAGGED_KEPT = (
    "The recovery key {name} was not kept: the service didn't store the proof of which identity made it. Throw the "
    "paper for that key away and make the key again. If it happens again, ask support: {url}"
)
_SENT = " It may already have been given the vault key, so the vault key "
_CHANGE_DUE = _SENT + "has to be changed: `servonaut vault rotate --vault {vault}`."
_CHANGE_UNSURE = (
    _SENT + "has to be changed. If it was not changed just now, run `servonaut vault rotate --vault {vault}`."
)
_CHANGE_DONE = _SENT + "was changed."
_STILL_LISTED = (
    " It may still be listed: remove it with `servonaut vault escrow remove --vault {vault} --key {key}`."
)
_NOT_THERE = (
    "The service does not list the vault recovery key {key} that was kept on this computer. Unless it appears "
    "later, its paper opens nothing; `servonaut vault escrow setup --vault {vault} --label \"Recovery key\"` "
    "makes a new one."
)
_OTHER_KEY = (
    "The service lists the vault recovery key {key} with another key than the one made here, so the printed key "
    "does not open the vault. `servonaut vault rotate --vault {vault}` asks about the listed one."
)
_WAITS = (
    "The vault recovery key {key} kept here waits: the service lists your vault identity as one that may not be "
    "given a key."
)
_FINISHED = "The vault recovery key {key}, kept here before, opens this vault now."
NOT_UNASKED = (
    "The vault recovery key {key} kept here does not get the vault key without your answer. "
    "`servonaut vault rotate --vault {vault}` asks about it."
)
#: Said of a personal vault's recovery keys where a new one would help nobody yet.
PERSONAL_KEY_LIMIT = (
    "A recovery key can't open your personal vault after an identity reset yet. What brings it back on a "
    "new computer is your identity recovery key."
)


def new_key_helps(vault: Mapping[str, Any]) -> bool:
    """Whether a new recovery key of *vault* is worth making.

    The one place that says a personal vault cannot be opened with one after a reset.
    """
    return vault.get("kind") != "personal"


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
_HALF = "The service lists it, and nothing shows that it has the current vault key."
_CHANGED_WHEN_ASKED = (
    "The service lists the recovery key {key} otherwise than when you were asked about it. It got no vault key."
)
_TAKEN_NOT_LISTED = "The service took the key but does not list it."
_TAKEN_NOT_AS_MADE = "The service lists the key otherwise than it was made. It got no vault key."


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


def tell_unlisted(case: Case) -> tuple[list[str], list[str]]:
    """What to say of kept keys that are not listed, and their ids for :func:`mark_told`.

    One read without a key proves nothing, so its note stays until the key was
    removed here, or until the vault key was changed without it and an earlier
    run has said so.
    """
    state, vault_id = case.client._state, case.vault_id
    listed = _listed(case)
    said, ids = [], []
    for escrow_id in sorted(state.registered_recovery_keys(vault_id)):
        if escrow_id in listed:
            continue
        version, told = state.unlisted_recovery_key_note(vault_id, escrow_id)
        if not told:
            said.append(_NOT_THERE.format(key=short_id(escrow_id), vault=terminal_safe(vault_id)))
            ids.append(escrow_id)
        elif version is not None and case.chain.head.version > version:
            state.forget_registered_recovery_key(vault_id, escrow_id)
    return said, ids


def mark_told(client: Any, vault_id: str, ids: list[str]) -> None:
    """Only once the command hands its result over: a run that stops before says it again."""
    for escrow_id in ids:
        client._state.note_unlisted_said(vault_id, escrow_id)


def waiting_for_identity(client: Any, vault_id: str) -> list[str]:
    """What a grant run says about kept keys while the own identity gets nothing sealed."""
    return [_WAITS.format(key=short_id(key)) for key in sorted(client._state.registered_recovery_keys(vault_id))]


def finished_keys(case: Case) -> set[str]:
    """The kept keys proven to have the vault key, under the public keys made here."""
    noted = case.client._state.registered_recovery_keys(case.vault_id)
    return {key.escrow_id for key in case.proven() if noted.get(key.escrow_id) == _digest(key)}


def kept_as_made(case: Case) -> frozenset[str]:
    """The kept keys that may be given the vault key without a question, on this read."""
    return kept_keys_as_made(
        case.chain, case.records(), case.me, rotation2.kept_unasked(case.client, case.vault, case.me))


def _digest(key: VerifiedRecoveryKey) -> bytes:
    return recovery_keys_digest(key.public_key, key.proof_public_key)


@dataclass(frozen=True)
class Sealable:
    """What one id may be sealed under: these public keys, and who said so."""

    digest: bytes
    #: ``None``: made or noted here.  Else the signing identity shown in a question answered with yes.
    signed_by: str | None = None


@dataclass(frozen=True)
class Granted:
    #: Proven to have the vault key under the very public keys asked for.
    proven: frozenset[str]
    problem: str | None
    #: Listed with other public keys than asked for: nothing was sealed to those.
    other: frozenset[str] = frozenset()
    #: Listed without the owner tag registered with it: nothing was sealed to those.
    untagged: frozenset[str] = frozenset()


def _untagged(case: Case, tags: Mapping[str, bytes]) -> frozenset[str]:
    """The listed keys that do not show the tag this identity registered them with."""
    listed = _listed(case)
    return frozenset(
        escrow_id for escrow_id, tag in tags.items()
        if escrow_id in listed
        and listed_tags(record_of(case.records(), escrow_id)).get(case.me.identity_id) != tag)


def _sealable(case: Case, wanted: Mapping[str, Sealable]) -> list[VerifiedRecoveryKey]:
    """The listed records that are exactly what was asked for, judged on this read."""
    as_made = kept_as_made(case)
    noted = case.client._state.registered_recovery_keys(case.vault_id)
    removed = excluded_ids(case.client, case.vault_id)
    keys = []
    for key in owner_verified_keys(case.chain, case.records(), case.owners()):
        allowed = wanted.get(key.escrow_id)
        if allowed is None or key.escrow_id in removed or _digest(key) != allowed.digest:
            continue
        if allowed.signed_by is None:
            if key.escrow_id in as_made and noted.get(key.escrow_id) == allowed.digest:
                keys.append(key)
        elif key.owner_identity_id == allowed.signed_by:
            keys.append(key)
    return keys


async def grant(
    client: Any, vault_id: str, wanted: Mapping[str, Sealable], *, tags: Mapping[str, bytes] | None = None,
) -> Granted:
    """Give the current vault key to the recovery keys that are exactly as *wanted*.

    *tags* are the owner tags noted when keys were registered here: such a key is
    given the vault key only if the read it is sealed on lists it with its tag.  A lost
    answer is settled by reading the vault again.
    """
    problem = None
    tags = tags or {}
    for attempt in (1, 2):
        try:
            case = await read_case(client, vault_id)
            vault_key = client.open_my_grant(case.vault, for_newer=True)
            require_current_grant(case.vault)
            client.require_no_key_change_due(vault_id)
            client.require_may_write(case.vault)
            unsealed = _untagged(case, tags)
            if keys := [key for key in _sealable(case, wanted) if key.escrow_id not in unsealed]:
                client._state.mark_kept_keys_sent(vault_id, [key.escrow_id for key in keys])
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
        proven = frozenset(
            key.escrow_id for key in case.proven()
            if key.escrow_id in wanted and _digest(key) == wanted[key.escrow_id].digest)
        for escrow_id in proven:
            client._state.forget_registered_recovery_key(vault_id, escrow_id)
        other = frozenset(
            escrow_id for escrow_id, digest in listed_digests(case.records()).items()
            if escrow_id in wanted and digest != wanted[escrow_id].digest)
        # Other keys under an id are not the key made here; one that has the vault key stays.
        untagged = _untagged(case, tags) - other - proven
    except Exception as exc:  # noqa: BLE001 - the next run looks again
        return Granted(frozenset(), problem or vault_failure_reason(exc))
    return Granted(proven, problem, other, untagged)


def _owed(case: Case, answers: dict[RecoveryKeyQuestion, bool]) -> OwedRecovery:
    state, vault_id = case.client._state, case.vault_id
    return owed_recovery_key(
        case.chain, me=case.me, is_owner=case.is_owner,
        had_recovery_key=state.had_recovery_key(vault_id), records=case.records(),
        my_identity_ids=[owner.identity_id for owner in case.owners()], owners=case.owners(),
        unrecorded_owners=rotation2.owners_without_a_record(case.client, case.vault, case.me),
        signers=case.signers(), removed_ids=excluded_ids(case.client, vault_id),
        registered_here=rotation2.kept_unasked(case.client, case.vault, case.me),
        known=state.known_recovery_keys(vault_id), answers=answers,
        note=state.rotation_owed(vault_id, case.me.user_id),
        removal=state.removal_rotation_owed(vault_id, case.me.user_id), every_unfinished=True)


async def _decide(ask: KeyChangeAnswer | None, question: RecoveryKeyQuestion, thrown_away: bool) -> bool:
    said = _HALF if question.problem is None else None
    shown = about_recovery_key(question, said, opens_now=True, thrown_away=thrown_away)
    answer = None if ask is None else await answer_of(ask, shown)
    if answer is True and shown.may_keep:
        return True
    if answer is False:
        return False
    raise VaultUserError(f"Nothing was made: {shown.lines[0]} Nothing was decided about it.")


def _noted_tags(client: Any, vault_id: str, escrow_ids: set[str]) -> dict[str, bytes]:
    tags = client._state.registered_owner_tags(vault_id)
    return {escrow_id: tag for escrow_id, tag in tags.items() if escrow_id in escrow_ids}


def untagged_kept(case: Case) -> list[str]:
    """Kept keys, listed as made, that lack their noted tag and are not proven to have the vault key."""
    tags = _noted_tags(case.client, case.vault_id, kept_as_made(case))
    return sorted(_untagged(case, tags) - finished_keys(case))


def kept_sentence(case: Case, escrow_id: str) -> str:
    """For a key kept from an earlier run: the sentence says which paper is meant."""
    label = record_of(case.records(), escrow_id).get("label")
    note_said("key", label)
    name = f'"{terminal_safe(label)}" ({short_id(escrow_id)})' if is_label(label) else short_id(escrow_id)
    return _UNTAGGED_KEPT.format(name=name, url=CONTACT_URL)


def _change_due(vault_id: str, said: str = _CHANGE_DUE) -> str:
    """A key that may have the vault key was taken back: what is left to do, and what not to do before it."""
    return f"{said.format(vault=terminal_safe(vault_id))} {rotation2.DO_NOT_RESET}"


def _found_by(changed: Any) -> str:
    """What the key change found, to go on with a sentence: who got it for the first time and which keys to mind."""
    answer = changed if isinstance(changed, Mapping) else {}
    note_people(answer)
    said = [first_recipients_sentence(answer.get("first_recipients")),
            no_longer_listed_sentence(answer.get("no_longer_listed")),
            reported_recovery_keys_sentence(answer.get("reported_recovery_keys")), *key_change_notes(answer)]
    return "".join(f" {sentence}" for sentence in said if sentence)


def _removed_and_changed(removed: list[str], changed: Any) -> str:
    return f"{removed_and_changed(removed)}{_found_by(changed)}"


async def _remove_declined(
    client: Any, vault_id: str, declined: Mapping[str, Mapping[str, Any]], refused: Collection[tuple[str, bytes]],
    key_change: ChangeKey, said: list[str],
) -> set[str]:
    """Remove the keys the person turned down, then change the vault key; what is said goes to *said*.

    *declined* are the records the last no was about, by id.  *refused* are the
    ids with the digest of the public keys that were asked about: a no is for
    those, whatever else the record says by then.  Each key is removed on its own
    read, and only while the vault opens here.  Returned are the ids that list
    other public keys by now: those stay, and are asked about anew.
    """
    changed: set[str] = set()
    removed: list[str] = []
    try:
        for escrow_id, record in declined.items():
            case = await read_case(client, vault_id)
            rows = [row for row in live_keys(case.vault) if str(row.get("escrow_id")) == escrow_id]
            if rows and (len(rows) > 1 or (escrow_id, listed_digests(rows)[escrow_id]) not in refused):
                changed.add(escrow_id)
                continue
            recovery_key_admin.require_opens_here(client, case.vault)
            digest = readable_digest(rows[0] if rows else record)  # not listed any more: as it was then
            unnoted = await recovery_key_admin.send_removal(client, vault_id, escrow_id, keys_digest=digest)
            removed.append(describe(record_of(case.records(), escrow_id) or {"escrow_id": escrow_id}))
            said += [unnoted] if unnoted else []
        if removed:
            said.append(_removed_and_changed(removed, await key_change()))
    except BaseException as exc:
        if not removed:
            raise
        if key_change_of(exc) is KeyChange.MADE:  # stopped after it
            say_key_changed(exc, [removed_and_changed(removed)])
            raise
        if not isinstance(exc, Exception):  # stopped by the person
            add_done_before(exc, [after_removal(vault_id, removed, None)])
            raise
        raise VaultRotationBlockedError(after_removal(vault_id, removed, exc)) from exc
    return changed


async def _settle(
    client: Any, vault_id: str, ask: KeyChangeAnswer | None, key_change: ChangeKey, said: list[str],
) -> tuple[list[str], list[str]]:
    """Deal with half-made keys before another one is made.

    What is done to them goes to *said* at once, because this can stop at any
    point.  Returned is what to say of keys that are not listed, and their ids.
    """
    case = await read_case(client, vault_id)
    if not case.is_owner:
        return [], []
    unlisted, told = tell_unlisted(case)
    answers: dict[RecoveryKeyQuestion, bool] = {}
    put_off: set[str] = set()
    while (owed := _owed(case, answers)).step in {Owed.ASK, Owed.REMOVE}:
        if owed.step is Owed.ASK:
            for question in owed.questions:
                thrown = question.escrow_id in client._state.thrown_away_recovery_keys(vault_id)
                answers[question] = await _decide(ask, question, thrown)
            continue
        refused = {(asked.escrow_id, asked.keys_digest) for asked, kept in answers.items() if not kept}
        declined = {escrow_id: record_of(case.records(), escrow_id) for escrow_id in owed.declined}
        changed = await _remove_declined(client, vault_id, declined, refused, key_change, said)
        if changed & put_off:
            raise VaultChangedMeanwhileError()
        put_off |= changed
        case = await read_case(client, vault_id)
    said += [another_stays(key.escrow_id) for key in case.proven()
             if another_than_declined(answers, key.escrow_id, _digest(key))]
    if owed.step is Owed.GRANT:
        unasked = {escrow_id for escrow_id, _digest_, signed_by in owed.sealable if signed_by is None}
        done = await grant(client, vault_id, {
            escrow_id: Sealable(digest, signed_by) for escrow_id, digest, signed_by in owed.sealable},
            tags=_noted_tags(client, vault_id, unasked))
        for escrow_id in sorted(done.untagged):
            taken = await _take_back(client, vault_id, escrow_id, kept_sentence(case, escrow_id))
            if taken is None:
                continue
            sentence, sent = taken
            if sent:
                try:
                    changed = await key_change()
                except BaseException as exc:  # the paper is thrown away: that must still be said
                    how_far = key_change_of(exc)
                    if how_far is KeyChange.MADE:  # stopped after it
                        say_key_changed(exc, [f"{sentence}{_CHANGE_DONE}"])
                        raise
                    due = _change_due(vault_id, _CHANGE_UNSURE if how_far is KeyChange.SENT else _CHANGE_DUE)
                    if not isinstance(exc, Exception):  # stopped by the person
                        add_done_before(exc, [f"{sentence}{due}"])
                        raise
                    reason = vault_failure_reason(exc)
                    raise VaultUserError(f"{sentence}{due} {reason}") from exc
                sentence += _CHANGE_DONE + _found_by(changed)
            said.append(sentence)
        said += [_FINISHED.format(key=short_id(escrow_id)) for escrow_id in sorted(done.proven)]
        answered = {escrow_id for escrow_id, _digest_, signed_by in owed.sealable if signed_by is not None}
        said += [
            (_CHANGED_WHEN_ASKED if escrow_id in answered else _OTHER_KEY).format(
                key=short_id(escrow_id), vault=terminal_safe(vault_id))
            for escrow_id in sorted(done.other)]
        if done.problem:
            said.append(f"A vault recovery key kept here still cannot open this vault: {done.problem}.")
    return unlisted, told


async def finish_noted(
    client: Any, vault_id: str, untold: list[tuple[str, list[str]]] | None = None, *, take_back: bool = True,
) -> dict[str, Any]:
    """At a later run: give the keys the person kept here the vault key.

    A key listed without its noted tag is removed and said.  Without
    *take_back* it only gets nothing: in a run nobody is shown, the person would
    go on believing in the paper.  A run over several vaults passes *untold* and
    marks what was said when it hands everything over.
    """
    state = client._state
    if not state.registered_recovery_keys(vault_id):
        return {}
    case = await read_case(client, vault_id)
    if not case.is_owner:
        return {}
    said: dict[str, Any] = {}
    gone, told = tell_unlisted(case)

    def handed_over() -> None:
        if untold is None:
            mark_told(client, vault_id, told)
        else:
            untold.append((vault_id, told))

    if gone:
        said["recovery_key_notes"] = gone
    noted = {key: digest for key, digest in state.registered_recovery_keys(vault_id).items() if key in _listed(case)}
    if not noted:
        handed_over()
        return said
    # Each key for itself: a question about another one does not hold this one back.
    already = finished_keys(case) & set(noted)
    wanted = set(kept_as_made(case)) & set(noted) - already
    for escrow_id in already:
        state.forget_registered_recovery_key(vault_id, escrow_id)
    if held := sorted(set(noted) - wanted - already):
        listed = listed_digests(case.records())
        said["recovery_key_notes"] = [*said.get("recovery_key_notes", []), *(
            (NOT_UNASKED if listed.get(escrow_id) == noted[escrow_id] else _OTHER_KEY).format(
                key=short_id(escrow_id), vault=terminal_safe(vault_id)) for escrow_id in held)]
        said["recovery_keys_failed"] = len(held)
    if wanted:
        done = await grant(
            client, vault_id, {escrow_id: Sealable(noted[escrow_id]) for escrow_id in wanted},
            tags=_noted_tags(client, vault_id, wanted))
        for escrow_id in sorted(done.untagged) if take_back else ():
            taken = await _take_back(client, vault_id, escrow_id, kept_sentence(case, escrow_id))
            if taken is None:
                continue
            sentence, sent = taken
            if sent:
                sentence += _change_due(vault_id)
            said["recovery_key_notes"] = [*said.get("recovery_key_notes", []), sentence]
        if done.proven:
            said["recovery_keys_granted"] = len(done.proven)
        if wanted - done.proven:
            said["recovery_keys_failed"] = said.get("recovery_keys_failed", 0) + len(wanted - done.proven)
        if done.other:
            said["recovery_key_notes"] = [*said.get("recovery_key_notes", []), *(
                _OTHER_KEY.format(key=short_id(escrow_id), vault=terminal_safe(vault_id))
                for escrow_id in sorted(done.other))]
        if done.problem:
            said["recovery_keys_error"] = done.problem
    handed_over()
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
        proven = finished_keys(case)
        half = [key for key in listed if key in client._state.registered_recovery_keys(vault_id) and key not in proven]
        said = _FINISH_FIRST if half else _REMOVE_FIRST
        raise VaultUserError(said.format(
            key=command_key((half or listed)[0]), vault=terminal_safe(vault_id)))
    client._state.record_had_recovery_key(vault_id, False)
    client._state.mark_recovery_key_unwanted(vault_id, True)


async def make(
    client: Any, vault_id: str, label: str, *, confirm: Confirmation | None, ask: KeyChangeAnswer | None,
    terminal: bool, key_change: ChangeKey,
) -> dict[str, Any]:
    """Show a new recovery key, then register it and give it the vault key."""
    check_label(label)
    if not terminal or confirm is None:
        raise VaultUserError(_NO_TERMINAL)
    case = await read_case(client, vault_id)
    client.require_own_not_reported(case.vault, case.identity)
    done: list[str] = []
    gone: list[Any] = []

    async def changing() -> Any:
        changed = await key_change()
        if isinstance(changed, Mapping):
            gone.extend(changed.get("no_longer_listed") or ())
        return changed

    try:
        unlisted, told = await _settle(client, vault_id, ask, changing, done)
        result = await _make_another(client, vault_id, label, confirm, [*unlisted, *done], told)
    except BaseException as exc:  # also when the person stops it
        add_done_before(exc, done)
        raise
    if gone:
        result["no_longer_listed"] = gone
    return result


async def _make_another(
    client: Any, vault_id: str, label: str, confirm: Confirmation, notes: list[str], told: list[str],
) -> dict[str, Any]:
    """A new key, once nothing is left to settle; *notes* are said with it, *told* is marked then."""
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
    kept = confirm(ShownRecoveryKey(made.printed, made.short_id))
    if inspect.isawaitable(kept):
        kept = await kept
    if kept is not True:
        raise VaultUserError("escrow recovery key was not confirmed")
    escrow_id = made.facts.escrow_id
    # Noted before the request: a stop after it must not leave the kept key unknown.
    tag = base64.b64decode(made.registration["owner_tag"])
    state.remember_registered_recovery_key(made.facts, version=case.chain.head.version, tag=tag)
    state.remember_known_recovery_key(made.facts, day=date.today().isoformat())
    state.mark_recovery_key_unwanted(vault_id, False)
    taken = await _register(client, vault_id, escrow_id, made.registration)
    done = await grant(client, vault_id, {escrow_id: Sealable(_digest(made.facts))}, tags={escrow_id: tag})
    if escrow_id in done.untagged and (
            back := await _take_back(client, vault_id, escrow_id, _UNTAGGED.format(url=CONTACT_URL))) is not None:
        sentence, sent = back
        raise VaultUserError(sentence + (_change_due(vault_id) if sent else ""))
    proven, problem = done.proven, done.problem
    if escrow_id in done.other:
        notes = [*notes, _OTHER_KEY.format(key=short_id(escrow_id), vault=terminal_safe(vault_id))]
    if taken and escrow_id not in proven and escrow_id not in _listed(await read_case(client, vault_id)):
        raise VaultUserError(_UNKNOWN.format(vault=terminal_safe(vault_id)))
    result: dict[str, Any] = {
        "vault_id": vault_id, "escrow_id": escrow_id, "label": label, "can_open_vault": escrow_id in proven,
        # None: the vault could not be read afterwards.
        "listed_as_made": False if escrow_id in done.other else None,
    }
    if problem and escrow_id not in proven:
        result["grant_error"] = problem
    try:
        after = await read_case(client, vault_id)
        as_made = escrow_id in proven or escrow_id in kept_keys_as_made(
            after.chain, after.records(), after.me, {escrow_id: _digest(made.facts)})
        result["listed_as_made"] = as_made and escrow_id not in done.other
        result["can_open_vault"] = escrow_id in proven or escrow_id in finished_keys(after)
        if not as_made:
            if escrow_id not in _listed(after):
                notes = [*notes, _TAKEN_NOT_LISTED]
            elif escrow_id not in done.other:
                notes = [*notes, _TAKEN_NOT_AS_MADE]
        result["recovery_keys_line"] = after.line()
    except Exception as exc:  # noqa: BLE001 - the new key is made, and what is known of it is said
        logger.warning("Which recovery keys open the vault could not be read: %s", type(exc).__name__)
    if notes:
        result["notes"] = notes
    try:
        mark_told(client, vault_id, told)
    except Exception as exc:  # noqa: BLE001 - it is said once more by the next run
        logger.warning("What was said about recovery keys could not be noted: %s", type(exc).__name__)
    return result


async def _take_back(client: Any, vault_id: str, escrow_id: str, said: str) -> tuple[str, bool] | None:
    """Remove a key listed without its owner tag: the sentence, and whether a key change follows.

    One the vault key was sent to is removed as any key that may have it,
    whatever the service shows of it.  Neither is removed unless the vault was
    just read and opens here; it is marked then, and never gets the vault key.
    None: it has the vault key or is listed with its tag by now, or as another key, so it stays.
    """
    made = client._state.registered_recovery_keys(vault_id).get(escrow_id)
    sent = escrow_id in client._state.sent_kept_keys(vault_id)
    user_id = int(current_identity(client._identity_store).user_id)  # a locked identity stops before any note
    opens = False
    try:
        now = await read_case(client, vault_id)
        # A removal goes by the id, and is for the key made here.
        if made is None or recovery_key_admin.two_under_one_id(now.vault, escrow_id):
            raise VaultChangedMeanwhileError()
        tags = _noted_tags(client, vault_id, {escrow_id})
        if escrow_id in finished_keys(now) or tags and escrow_id in _listed(now) and (
                not _untagged(now, tags) or listed_digests(now.records()).get(escrow_id) != made):
            return None
        recovery_key_admin.require_opens_here(client, now.vault)
        opens = True
    except Exception as exc:  # noqa: BLE001 - then nothing is removed, and it is said
        logger.warning("The vault could not be opened before a removal: %s", type(exc).__name__)
    client._state.throw_away_recovery_key(vault_id, escrow_id)
    if not opens:
        recovery_key_admin.mark_to_remove(
            client, vault_id, escrow_id, keys_digest=made, user_id=user_id, had_vault_key=sent)
        removed = False
    elif not sent:
        removed = await recovery_key_admin.take_back_unused(client, vault_id, escrow_id, keys_digest=made)
    else:
        try:
            unnoted = await recovery_key_admin.send_removal(client, vault_id, escrow_id, keys_digest=made)
            said += f" {unnoted}" if unnoted else ""
            removed = True
        except Exception as exc:  # noqa: BLE001 - the removal is noted and stays owed
            logger.warning("A recovery key was not removed: %s", type(exc).__name__)
            removed = False
        except BaseException as stop:  # stopped while the removal was out: what it says ends with what not to do
            stop.done_before = (*done_before(stop), rotation2.DO_NOT_RESET)  # type: ignore[attr-defined]
            raise
    if not removed:
        said += _STILL_LISTED.format(vault=terminal_safe(vault_id), key=command_key(escrow_id))
    return said, sent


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
        # Looked at once: a refusal and a listed key can both be true of a repeated request.
        try:
            case = await read_case(client, vault_id)
        except Exception as unread:  # noqa: BLE001 - nothing is thrown away on a vault not read
            raise VaultUserError(_UNKNOWN.format(vault=terminal_safe(vault_id))) from unread
        if escrow_id in kept_keys_as_made(
                case.chain, case.records(), case.me, client._state.registered_recovery_keys(vault_id)):
            return False
        client._state.throw_away_recovery_key(vault_id, escrow_id)
        reason = vault_failure_reason(exc).rstrip(".")
        raise VaultUserError(_UNREGISTERED.format(reason=f"{reason[:1].upper()}{reason[1:]}")) from exc
    except Exception as exc:
        raise VaultUserError(_UNKNOWN.format(vault=terminal_safe(vault_id))) from exc
    return False
