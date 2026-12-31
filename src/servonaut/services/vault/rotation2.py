"""Changing the key of a vault of the newer format.

:mod:`.rotation` reads the vault and branches here.  Everything that needs a
person is asked first, through one callback; without somebody to ask, a change
that has a question is not made.  Recovery keys that have to go are removed
before the new key is sealed, and a note written before each removal keeps the
change owed if a run stops in between.
"""

from __future__ import annotations

import asyncio
import base64
import logging
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import date
from typing import TYPE_CHECKING, Any

from servonaut.services.api_client import APIError

from . import first_recipients, key_change_items, key_holders, newer_grants, newer_items, recovery_key_admin
from . import left_out as left_out_holders
from .chain import FORMAT_TWO, OwnIdentity, TrustedIdentity, VaultRefused, VerifiedChain, VerifiedVersion
from .crypto import VaultCryptoError
from .display import member_label, terminal_safe
from .formats import TWO, recovery_keys_digest
from .identity_map import identities_of
from .key_change_questions import (
    KeyChangeAnswer,
    about_recovery_key,
    about_returned_key,
    answer_of,
)
from .change_record import ChangeRecord, KeyChange, Why
from .format2_state import clearly_refused
from .newer_vault import own_identity
from .recovery_line import line_for
from .recovery_key_v2 import (
    RecoveryKeyQuestion,
    RecoveryRotation,
    RotationStep,
    another_than_declined,
    compromised_key_question,
    readable_digest,
    recovery_keys_at_rotation,
)
from .recovery_keys import keys_of_reported_identities
from .state_note import disk_failed, not_noted
from .owner_tags import record_of
from .removed_keys import (
    ReturnedKey, Revocation, another_stays, describe, excluded_ids, listed_rows, listed_twice, live_keys, may_remove,
    quoted_label, remove_command, returned_keys, revocation, short_id,
)
from .reported_holder import reported_identity_ids
from .identity_approval import Shown, approval_body, send_approval
from .roster_pins import IdentityPinChangedError, decode_b64
from .typed_recovery_key import digest_if_typed
from .team_vault_client import (
    VaultChangedMeanwhileError,
    VaultKeyChangeSuperseded,
    VaultRotationBlockedError,
    current_identity,
    is_personal_scope,
    require_current_grant,
)

if TYPE_CHECKING:
    from .team_vault_client import TeamVaultClient

logger = logging.getLogger(__name__)

_NOT_CHANGED = "The vault key was not changed: "


def takes(client: TeamVaultClient, vault_id: str) -> bool:
    """Whether the vault just read is one of the newer format."""
    chain = getattr(client, "newer_chain", lambda _vault_id: None)(vault_id)
    return isinstance(chain, VerifiedChain) and chain.format == FORMAT_TWO


_OTHER_KEYS_REMOVED = (
    'The recovery key "{label}" is listed with other keys than the ones on your paper. It was removed, so the '
    "new vault key isn't given to keys you don't hold. Make a new recovery key now: `servonaut vault escrow "
    "setup --vault {vault} --label …`"
)
_OTHER_KEYS_STAY = (
    'Recovered, but the vault key was not changed: the recovery key "{label}" is listed with other keys than the '
    "ones on your paper, and the service didn't remove it. Remove it with `servonaut vault escrow remove --vault "
    "{vault}`, then run `servonaut vault rotate --vault {vault}`."
)
_OTHER_KEYS_UNSURE = (
    'The recovery key "{label}" is listed with other keys than the ones on your paper, so its removal was asked for.'
)
DO_NOT_RESET = "Don't reset your vault identity before the vault key is changed."
REPORTED_TYPED_KEY = (
    "This recovery key was made with a vault identity that was reported as lost or stolen. Its paper may be lost "
    "too. Make a new recovery key and remove this one."
)


class OtherKeysNotRemovedError(VaultRotationBlockedError):
    """The key to be removed first still stands, so the next step is its removal."""

@dataclass
class _Run:
    """One attempt at one vault."""

    service: Any
    client: TeamVaultClient
    vault: Mapping[str, Any]
    chain: VerifiedChain
    me: OwnIdentity
    ask: KeyChangeAnswer | None
    #: The users without published keys that were named before anything was asked.
    named: set[Any] = field(default_factory=set)
    #: The users with access who were named as getting no new key.
    named_held: set[Any] = field(default_factory=set)
    #: Recovery keys whose printed key was typed: the digests of their public keys.
    typed: dict[str, bytes] = field(default_factory=dict)
    #: What to say about recovery keys whose printed key was typed or used.
    key_notes: list[str] = field(default_factory=list)
    #: What the person said about recovery keys; kept across attempts, and there only a no stands.
    answered: dict[RecoveryKeyQuestion, bool] = field(default_factory=dict)
    #: Typed recovery keys the person is told about, that the identity behind them was reported.
    told_reported: set[str] = field(default_factory=set)
    #: The vault as it was read after the change; ``None``: it was not.
    changed: Mapping[str, Any] | None = None
    #: What was done at the service so far; kept across attempts.
    record: ChangeRecord = field(default_factory=ChangeRecord)

    @property
    def vault_id(self) -> str:
        return self.chain.vault_id

    def command(self) -> str:
        return f"`servonaut vault rotate --vault {terminal_safe(self.vault_id)}`"

    def settle(self, **made: Any) -> None:
        """Drop the notes the chain read settles."""
        self.client._state.settle_rotation(
            self.chain, me=self.me, records=self.vault.get("escrow"), **made)

    async def reread(self) -> None:
        """Read again after a removal; the key version must still be the one judged."""
        head = self.chain.head
        self.vault = await self.client.get_vault(self.vault_id)
        chain = self.client.newer_chain(self.vault_id)
        if chain is None or chain.head.record_hash != head.record_hash or listed_twice(self.vault):
            raise VaultChangedMeanwhileError()
        self.chain = chain


async def rotate_once(
    service: Any, vault: Mapping[str, Any], *, approval: Any, ask: KeyChangeAnswer | None, waits: Any,
    approved: list[Any], typed: dict[str, bytes], answered: dict[RecoveryKeyQuestion, bool],
    record: ChangeRecord, unattended: bool = False,
) -> dict[str, Any]:
    """Give a vault of the newer format a new key version.

    *service* is the rotation service, for the reads and the choice of
    recipients both formats share.
    """
    client = service._vaults
    old_key = client.open_my_grant(vault, for_newer=True)
    require_current_grant(vault)
    me = own_identity(client)
    if me is None:
        raise VaultRotationBlockedError(f"{_NOT_CHANGED}unlock your vault identity first.")
    identity = current_identity(client._identity_store)
    # Compared before anything is sent: a read after the change notes the new holders.
    gone = key_holders.no_longer_listed(client._state, vault, identity.user_id)
    run = _Run(service, client, vault, client.newer_chain(str(vault["vault_id"])), me, ask, typed=typed,
               answered=answered, record=record)
    run.settle()
    _ask_everybody_after_recovery(run)
    if unattended:
        _require_nothing_to_take_back(run)
    await _returned(run)
    metadata = await service._all_item_metadata(run.vault_id, waits)
    digest = service._refusal_digest(run.vault, metadata, identity)
    if ask is None:  # somebody who can answer is not told what was refused before
        await service._repeat_refusal(run.vault, run.vault_id, digest, waits)
    await _require_what_was_saved_opens(run, metadata, old_key, waits)
    said: list[str] = []
    try:
        items = await key_change_items.items_for_change(
            service, run.vault, _live(metadata), old_key=old_key, waits=waits, ask=ask, said=said)
        _never_had_keys(run)  # refuses before a recovery key is removed
        recovery = await _recovery_keys(run)
        without = _never_had_keys(run)  # from the last read, as the grants are
    except VaultRotationBlockedError as exc:
        service._refusals[run.vault_id] = (digest, _now(), str(exc), exc.item_id)
        raise
    service._refusals.pop(run.vault_id, None)
    made = TWO.new_version(
        vault_id=run.vault_id, scope=str(run.vault["scope"]), creator=me, previous=run.chain.head,
        previous_key=old_key)
    waiting: list[str] = []
    left_out: list[dict[str, Any]] = []
    held_for_approval: list[Mapping[str, Any]] = []
    grants = await _grants(run, made, identity, approval, waiting, left_out, held_for_approval, approved)
    escrow_grants = [TWO.seal_recovery_grant(made.vault_key, made.facts, key, me) for key in recovery.seal]
    rewraps = []
    for item in items:
        await asyncio.sleep(0)
        rewraps.append(_rewrap(run, item, old_key, made.vault_key, made.facts))
    found = left_out_holders.unkeyed(
        client, run.vault, grants, held_for_approval=held_for_approval, named_apart=without)
    count = left_out_holders.unnamed_holders(run.vault, grants, found, named_apart=without)
    unnamed = left_out_holders.unnamed_line(count)
    await _confirm_left_out(run, without, found, grants, approved, unnamed, count)
    left_out = left_out_holders.replace_rows(left_out, found)
    met = first_recipients.judge(
        client, run.vault, first_recipients.sealed_to(grants, str(identity.identity_id)), newer=True,
        approved=approved)
    judged = run.vault  # what the new key is sealed to, whatever is listed after the change
    known_reported = service._reported_ids(judged)
    await _send(run, {
        "expected_version": run.chain.head.version, "version": made.record, "grants": grants,
        "escrow_grants": escrow_grants, "item_rewraps": rewraps,
    }, made.facts.record_hash, met.marks)
    unnoted = None
    try:
        for key in recovery.verified:
            client._state.remember_known_recovery_key(key, day=date.today().isoformat())
    except Exception as exc:  # noqa: BLE001 - the change was made
        unnoted = not_noted(exc)
    try:
        from . import recovery_use  # it reaches back into the key change

        if not unattended:  # nobody is shown: the next run somebody started says it
            run.key_notes.extend(recovery_use.take_recognised(client, run.vault_id))
    except Exception as exc:  # noqa: BLE001 - the change was made
        unnoted = not_noted(exc)
    unnoted = await _settle_after(run, made.facts, [key.escrow_id for key in recovery.seal]) or unnoted
    unnoted = _forget_kept(client, run.vault_id, recovery.seal) or unnoted
    reported, unread = service._reported_by_now(known_reported, judged, run.changed)
    unnoted = unnoted or unread
    result: dict[str, Any] = {
        "vault_id": run.vault_id, "version": made.facts.version, "recovery_keys_line": line_for(recovery.seal),
        "first_recipients": met.first}
    notes = [*record.unnoted, *([unnoted] if unnoted else [])]
    if notes:
        result["state_note"] = " ".join(dict.fromkeys(notes))
    key_notes = [*record.taken_back, *run.key_notes, *(
        other_keys_removed_note(removal.label, run.vault_id) for removal in record.listed_with_other_keys())]
    if key_notes:
        result["recovery_key_change_notes"] = list(dict.fromkeys(key_notes))
    # The list may name another owner than the one whose signature was checked.
    signers = {key.escrow_id: str(key.owner_identity_id) for key in recovery.seal if key.owner_identity_id}
    # A read from before the change says nothing about what is listed since.
    now = run.changed if any(
        version.record_hash == made.facts.record_hash for version in run.chain.versions) else None
    if keys := keys_of_reported_identities(
            judged, {key.escrow_id for key in recovery.seal if not _told_of_report(run, key)}, reported,
            signers=signers, now=now, public_keys=readable_digest):
        result["reported_recovery_keys"] = keys
    if waiting:
        result["pending"] = waiting
    if left_out:
        result["skipped"] = left_out
    if unnamed:
        result["unnamed_holders_note"] = unnamed
    if said:
        result["reported_items_note"] = said[0]
    if gone:
        result["no_longer_listed"] = gone
    key_holders.note_change(
        client._state, run.vault, made.facts.version, [grant.get("recipient_user_id") for grant in grants])
    return result


def _told_of_report(run: _Run, key: Any) -> bool:
    """Whether this run told the person that the identity behind this very key was reported."""
    digest = recovery_keys_digest(key.public_key, key.proof_public_key)
    return key.escrow_id in run.told_reported or any(
        question.escrow_id == key.escrow_id and question.keys_digest == digest
        and question.problem == "owner_compromised" for question in run.answered)


def _ask_everybody_after_recovery(run: _Run) -> None:
    """Whichever command finishes a recovery, and on whichever computer, everybody is asked about."""
    from . import recovery_use  # it reaches back into the key change

    if recovery_use.key_change_owed(run.client, run.vault):
        run.client._state.ask_everybody_again(run.vault_id, run.me.user_id)


def _forget_kept(client: Any, vault_id: str, sealed: Any) -> str | None:
    """A kept key that was sealed to is finished; a sentence if that could not be noted."""
    try:
        noted = client._state.registered_recovery_keys(vault_id)
        for key in sealed:
            # Only the key made here is finished: a yes to another one under its id is not.
            if noted.get(key.escrow_id) == recovery_keys_digest(key.public_key, key.proof_public_key):
                client._state.forget_registered_recovery_key(vault_id, key.escrow_id)
    except Exception as exc:  # noqa: BLE001 - the change was made
        return not_noted(exc)
    return None


def _now() -> float:
    import time

    return time.monotonic()


def _live(metadata: list[dict[str, Any]]) -> list[dict[str, Any]]:
    from .rotation import _live_rows

    return _live_rows(metadata)


async def _returned(run: _Run) -> None:
    """A recovery key that vanished and is listed again is asked about, as for the first format."""

    async def keep(question: ReturnedKey) -> bool:
        return run.ask is not None and await answer_of(run.ask, about_returned_key(question)) is True

    stopped = await returned_keys(run.client, run.vault, None if run.ask is None else keep)
    if stopped is not None:
        raise VaultRotationBlockedError(stopped)


# --- Members without published keys ------------------------------------------


def _never_had_keys(run: _Run) -> list[Mapping[str, Any]]:
    """Members who get no new key until they update.

    Raises for somebody who had the key here and now shows no published keys:
    that is never taken for an app that has to be updated.
    """
    if is_personal_scope(run.vault):
        return []
    without = []
    for entry in run.vault.get("roster") or ():
        if not isinstance(entry, Mapping) or entry.get("role") not in {"member", "admin", "owner"}:
            continue
        identity = entry.get("identity") or {}
        if identity.get("identity_id") == run.me.identity_id or not newer_grants.awaits_update(run.vault, entry):
            continue
        fingerprint = identity.get("fingerprint")
        try:
            raw = bytes.fromhex(fingerprint) if isinstance(fingerprint, str) else None
        except ValueError:
            raise VaultRefused("malformed") from None
        if entry.get("status") == "granted" or (
            raw is not None and run.client._state.pinned_keys(entry.get("user_id"), raw) is not None
        ):
            raise VaultRefused("keys_vanished", identity_id=str(identity.get("identity_id")))
        without.append(entry)
    return without


async def _confirm_left_out(
    run: _Run, without: list[Mapping[str, Any]], found: list[left_out_holders.Unkeyed],
    grants: list[dict[str, Any]], approved: list[Any], unnamed: str | None, unnamed_count: int,
) -> None:
    """The last question before the request: who gets no new key, from what is about to be sent."""
    if run.ask is None or not (without or found or unnamed):
        return
    names = [f"  {key_change_items.named_person(entry)}" for entry in without]
    nobody_else = all(grant.get("recipient_identity_id") == run.me.identity_id for grant in grants)
    question = left_out_holders.question(
        run.vault_id, names, found, key_change_items.named_person, nobody_else=nobody_else, unnamed=unnamed,
        unnamed_count=unnamed_count)
    if await answer_of(run.ask, question) is not True:
        raise VaultRotationBlockedError(left_out_holders.refusal(approved))


# --- Recovery keys ------------------------------------------------------------


def noted_still_listed(client: Any, vault: Mapping[str, Any], user_id: int) -> list[str]:
    """The recovery keys a removal was noted for that the vault still lists as live."""
    note = client._state.removal_rotation_owed(str(vault["vault_id"]), user_id)
    if note is None:
        return []
    return sorted(
        str(row.get("escrow_id")) for row in live_keys(vault) if str(row.get("escrow_id")) in note.escrow_ids)


def _owners(run: _Run) -> list[TrustedIdentity]:
    """The pinned identities of the owner, earlier ones included."""
    if is_personal_scope(run.vault):
        return [run.me.with_keys]
    roster = [entry for entry in run.vault.get("roster") or () if isinstance(entry, Mapping)]
    users = {entry.get("user_id") for entry in roster if entry.get("role") == "owner"}
    if run.me.user_id in users:
        users = {run.me.user_id}  # a team has one owner
    # While a key taken back has to be changed, a reported identity's recovery keys are not taken on trust.
    taken_back = run.client.reported_grant_note(run.vault_id) is not None
    reported = reported_identity_ids(run.vault) if taken_back else set()
    owners = [run.me.with_keys] if run.me.user_id in users else []
    for identity_id, wire in (identities_of(run.vault) or {}).items():
        if not isinstance(wire, Mapping) or wire.get("user_id") not in users or str(identity_id) in reported:
            continue
        try:
            if str(identity_id) != run.me.identity_id and run.client._pins.is_pinned(wire):
                owners.append(newer_grants.trusted(run.client, wire))
        except (VaultRefused, IdentityPinChangedError, VaultCryptoError, ValueError):
            continue  # nothing it signed counts, which leaves its keys to be asked about
    return owners


def owners_without_a_record(
    client: Any, vault: Mapping[str, Any], me: OwnIdentity, *, recovering: bool = False,
) -> set[str] | None:
    """Whose word is taken about a recovery key this computer has no record of.

    ``None``: every pinned identity of the owner.  In a vault where everybody is
    asked about again, only one's current identity and owners let in since; an
    earlier identity of one's own does not count, however it was approved.
    """
    confirmed = client.confirmed_access(str(vault["vault_id"]))
    if confirmed is None:
        if not recovering:
            return None
        confirmed = set()
    believed = {me.identity_id}
    for identity_id, wire in (identities_of(vault) or {}).items():
        if not isinstance(wire, Mapping) or wire.get("user_id") == me.user_id:
            continue
        try:
            if client._pins.verify_identity(wire).hex() in confirmed:
                believed.add(str(identity_id))
        except (VaultRefused, VaultCryptoError, ValueError):
            continue
    return believed


def _owner_name(run: _Run) -> str | None:
    """The owner as people know them; None where the reader is the owner."""
    if may_remove(run.vault):
        return None
    for entry in run.vault.get("roster") or ():
        if isinstance(entry, Mapping) and entry.get("role") == "owner":
            return terminal_safe(member_label(entry))
    return "the team's owner"


def _plan(run: _Run, answers: Mapping[RecoveryKeyQuestion, bool]) -> RecoveryRotation:
    state, vault_id = run.client._state, run.vault_id
    removal = state.removal_rotation_owed(vault_id, run.me.user_id)
    # A removal that was asked for and is still listed is sent again; a key that only vanished is asked about.
    sent = state.removed_recovery_keys(vault_id) | (frozenset() if removal is None else removal.escrow_ids)
    removed = excluded_ids(run.client, vault_id) | sent
    removed_as = {escrow_id: digest for escrow_id, digest in state.removed_as(vault_id).items() if escrow_id in sent}
    return recovery_keys_at_rotation(
        run.chain, records=run.vault.get("escrow") or (), owners=_owners(run),
        signers=key_change_items.signers_for_change(run.client, run.vault), may_remove=may_remove(run.vault),
        removed_ids=removed, removed_as=removed_as,
        known=state.known_recovery_keys(vault_id), answers=answers,
        note=state.rotation_owed(vault_id, run.me.user_id),
        registered_here=kept_unasked(run.client, run.vault, run.me), own_identity_id=run.me.identity_id,
        typed=run.typed, unrecorded_owners=owners_without_a_record(run.client, run.vault, run.me))


def kept_unasked(client: Any, vault: Mapping[str, Any], me: OwnIdentity) -> dict[str, bytes]:
    """The keys noted as kept here that may get the vault key without a question.

    None of them once the own identity is reported, and none whose removal was
    asked for.
    """
    state, vault_id = client._state, str(vault["vault_id"])
    if me.identity_id in client.roster.gone(vault):
        return {}
    removal = state.removal_rotation_owed(vault_id, me.user_id)
    asked = excluded_ids(client, vault_id) | frozenset(state.refused_recovery_removals(vault_id))
    asked |= state.removals_refused_again(vault_id)
    if removal is not None:
        asked |= removal.escrow_ids
    return {
        escrow_id: digest for escrow_id, digest in state.registered_recovery_keys(vault_id).items()
        if escrow_id not in asked}


async def _recovery_keys(run: _Run) -> RecoveryRotation:
    """Which keys the new version is sealed to; asks, then removes what has to go."""
    answers = {question: said for question, said in run.answered.items() if said is False}
    put_off: set[str] = set()
    if run.ask is None and (still := noted_still_listed(run.client, run.vault, run.me.user_id)):
        raise VaultRotationBlockedError(
            f"{_NOT_CHANGED}a recovery key that was to be removed is still listed. Remove it with "
            f"{remove_command(run.vault, still[0])}.")
    await _remove_untagged(run)
    while True:
        plan = _plan(run, answers)
        if plan.step is RotationStep.ASK:
            for question in plan.questions:
                answers[question] = run.answered[question] = await _decide(run, question)
            continue
        if plan.step is RotationStep.ASK_OWNER:
            raise VaultRotationBlockedError(
                f"{_NOT_CHANGED}only the team's owner can remove a recovery key. Ask the owner to change the "
                "vault key.")
        if plan.step is RotationStep.OWNER_MUST_REMOVE:
            listed = ", ".join(short_id(key) for key in plan.left_out)
            raise VaultRotationBlockedError(
                f"{_NOT_CHANGED}a recovery key removed on this computer is listed again ({listed}). Ask the "
                "team's owner to remove it.")
        if not _to_remove(plan):
            if plan.reported_typed and plan.step is RotationStep.ROTATE:
                run.key_notes.append(REPORTED_TYPED_KEY)
                run.told_reported |= plan.reported_typed
            run.key_notes += [
                another_stays(key.escrow_id) for key in plan.seal
                if key.escrow_id in plan.proven and another_than_declined(
                    run.answered, key.escrow_id, recovery_keys_digest(key.public_key, key.proof_public_key))]
            return plan
        # One at a time, each on its own read, and only if the plan still says so: a no is for the
        # public keys that were asked about, and another key under the same id is asked about anew.
        escrow_id = _to_remove(plan)[0]
        keys_digest = _digest_listed(run, escrow_id)
        await run.reread()
        run.settle()
        if _listed(run, escrow_id) and escrow_id not in _to_remove(_plan(run, answers)):
            if escrow_id in put_off:
                raise VaultChangedMeanwhileError()
            put_off.add(escrow_id)
            continue
        keys_digest = _digest_listed(run, escrow_id) or keys_digest  # not listed on this read: as it was before
        if escrow_id in plan.other_keys:
            await _remove_other_keys(run, escrow_id, keys_digest)
        else:
            row = record_of(run.vault.get("escrow") or (), escrow_id)
            await _remove(run, escrow_id, keys_digest, describe(row or {"escrow_id": escrow_id}))
        await run.reread()
        run.settle()
        if _listed(run, escrow_id):
            raise VaultChangedMeanwhileError()


def _digest_listed(run: _Run, escrow_id: str) -> bytes | None:
    """Of the public keys this read lists for the key; ``None``: not listed, or they can't be read."""
    return next((readable_digest(row) for row in live_keys(run.vault) if str(row.get("escrow_id")) == escrow_id), None)


def _listed(run: _Run, escrow_id: str) -> bool:
    """Whether the key stands; also where its note of a removal can't be read, as in the plan."""
    return any(str(row.get("escrow_id")) == escrow_id and revocation(row) is not Revocation.REMOVED
               for row in listed_rows(run.vault))


def _to_remove(plan: RecoveryRotation) -> tuple[str, ...]:
    return (*plan.declined, *plan.left_out, *plan.other_keys)


def _case(run: _Run) -> Any:
    from . import recovery_setup  # it reaches back into the key change

    return recovery_setup.Case(
        run.client, run.vault, run.chain, run.me, current_identity(run.client._identity_store))


def _require_nothing_to_take_back(run: _Run) -> None:
    """In a run nobody is shown no key is removed, so the change waits for one somebody started."""
    from . import recovery_setup  # it reaches back into the key change

    if recovery_setup.untagged_kept(_case(run)):
        raise VaultRotationBlockedError(
            f"{_NOT_CHANGED}a recovery key kept on this computer has to be removed first. Run {run.command()} "
            "in a terminal.")


async def _remove_untagged(run: _Run) -> None:
    """A kept key that lacks its noted owner tag never gets the new vault key: it is removed first."""
    from . import recovery_setup  # it reaches back into the key change

    handled: set[str] = set()
    put_off: set[str] = set()
    while gone := [key for key in recovery_setup.untagged_kept(_case(run)) if key not in handled]:
        escrow_id = gone[0]
        await run.reread()
        run.settle()
        case = _case(run)
        if escrow_id not in recovery_setup.untagged_kept(case):
            if escrow_id in put_off:
                raise VaultChangedMeanwhileError()
            put_off.add(escrow_id)
            continue
        recovery_key_admin.require_opens_here(run.client, run.vault)
        handled.add(escrow_id)
        sentence = recovery_setup.kept_sentence(case, escrow_id)
        label = listed_label(run.vault, escrow_id)
        run.client._state.throw_away_recovery_key(run.vault_id, escrow_id)
        run.record.taken_back.append(sentence)  # before the request: it is said however this ends
        await _remove(
            run, escrow_id, _digest_listed(run, escrow_id), f'the recovery key "{label}"', Why.NO_TAG)
        await run.reread()
        run.settle()


async def _keep_by_typing(run: _Run, question: RecoveryKeyQuestion) -> bool:
    """A key this computer cannot check stays only for the person who types it."""
    record = next(row for row in run.vault.get("escrow") or ()
                  if str(row.get("escrow_id")) == question.escrow_id and not row.get("revoked_at"))
    shown = about_recovery_key(
        question, type_to_keep=True,
        thrown_away=question.escrow_id in run.client._state.thrown_away_recovery_keys(run.vault_id))
    answer = await digest_if_typed(run.ask, run.chain, record, shown)
    if answer is None:
        raise VaultRotationBlockedError(f"{_NOT_CHANGED}{shown.lines[0]} Nothing was decided about it.")
    if answer is False:
        return False
    run.typed[question.escrow_id] = answer
    return True


async def _decide(run: _Run, question: RecoveryKeyQuestion) -> bool:
    """The person's yes (keep) or no (remove); raises without one."""
    if question.problem == "owner_unknown" and run.ask is not None and may_remove(run.vault):
        return await _keep_by_typing(run, question)
    said = None
    if question.problem == "owner_compromised":
        said = compromised_key_question(question, _owner_name(run))
    shown = about_recovery_key(
        question, said, may_remove=may_remove(run.vault),
        thrown_away=question.escrow_id in run.client._state.thrown_away_recovery_keys(run.vault_id))
    if run.ask is None:
        raise VaultRotationBlockedError(
            f"{_NOT_CHANGED}somebody has to say what happens to {shown.lines[0]} Run {run.command()} in a "
            "terminal.")
    if not may_remove(run.vault) and not shown.may_keep:
        raise VaultRotationBlockedError(
            f"{_NOT_CHANGED}{shown.lines[0]} {shown.lines[1]} Ask the team's owner to remove it.")
    answer = await answer_of(run.ask, shown)
    if answer is True and shown.may_keep:
        return True
    if answer is False:
        return False
    raise VaultRotationBlockedError(f"{_NOT_CHANGED}{shown.lines[0]} Nothing was decided about it.")


async def _remove(
    run: _Run, escrow_id: str, keys_digest: bytes | None, named: str, why: Why = Why.ASKED,
) -> None:
    """Remove a key, meant with the public keys of *keys_digest*; the vault was read just before."""
    recovery_key_admin.require_opens_here(run.client, run.vault)
    removal = run.record.removal(escrow_id, named, listed_label(run.vault, escrow_id), why)
    try:
        unnoted = await recovery_key_admin.send_removal(
            run.client, run.vault_id, escrow_id, keys_digest=keys_digest, removal=removal)
    except recovery_key_admin.RemovalRefused as exc:
        raise VaultRotationBlockedError(f"{_NOT_CHANGED}{exc}") from exc
    except APIError as exc:
        raise VaultRotationBlockedError(
            f"{_NOT_CHANGED}a recovery key could not be removed. Remove it with "
            f"{remove_command(run.vault, escrow_id)}.") from exc
    if unnoted:
        run.record.unnoted.append(unnoted)


async def _remove_other_keys(run: _Run, escrow_id: str, keys_digest: bytes | None) -> None:
    """Remove a key that is listed with other keys than the printed ones."""
    label = listed_label(run.vault, escrow_id)
    try:
        await _remove(run, escrow_id, keys_digest, f'the recovery key "{label}"', Why.OTHER_KEYS)
    except VaultRotationBlockedError as exc:
        if not isinstance(exc.__cause__, recovery_key_admin.RemovalRefused):
            raise
        raise OtherKeysNotRemovedError(
            f"{_OTHER_KEYS_STAY.format(label=label, vault=terminal_safe(run.vault_id))} {DO_NOT_RESET}") from exc


def listed_label(vault: Mapping[str, Any], escrow_id: str) -> str:
    """The label the list shows for a key: the service's word, safe to print."""
    return next(
        (quoted_label(row.get("label")) for row in vault.get("escrow") or ()
         if str(row.get("escrow_id")) == escrow_id), "")


def other_keys_removed_note(label: str, vault_id: str) -> str:
    return _OTHER_KEYS_REMOVED.format(label=label, vault=terminal_safe(vault_id))


def other_keys_unsure_note(label: str) -> str:
    """The service did not confirm that the key was removed."""
    return _OTHER_KEYS_UNSURE.format(label=label)


# --- The new version ------------------------------------------------------------


async def _require_what_was_saved_opens(
    run: _Run, metadata: list[dict[str, Any]], old_key: bytes, waits: Any,
) -> None:
    """After a recovery: the key it gave must open something before it is carried into a new one."""
    from . import recovery_use  # it reaches back into the key change

    if recovery_use.key_change_owed(run.client, run.vault):
        await recovery_use.require_one_opens(
            run.service, run.chain, old_key, _live(metadata), waits, lead=_NOT_CHANGED)


async def _grants(
    run: _Run, made: Any, identity: Any, approval: Any, waiting: list[str], left_out: list[dict[str, Any]],
    held_for_approval: list[Mapping[str, Any]], approved: list[Any],
) -> list[dict[str, Any]]:
    """The grants of the new key; members without published keys are left out and named."""
    client, vault = run.client, run.vault
    roster = [entry for entry in vault.get("roster") or () if isinstance(entry, Mapping)]
    without = _never_had_keys(run)
    left_out.extend(newer_grants.left_out(entry) for entry in without)
    chosen = {**vault, "roster": [entry for entry in roster if entry not in without]}

    said_yes: dict[str, TrustedIdentity] = {}

    async def approve(_vault: Any, entry: Mapping[str, Any], shown: Shown, by: Any) -> None:
        to = shown.numbers.recipient
        if not newer_grants.may_be_sealed_to(entry, to):
            raise VaultRotationBlockedError(
                f"{_NOT_CHANGED}{terminal_safe(member_label(entry))} cannot be approved as listed.")
        await send_approval(client, run.vault_id, entry["user_id"], approval_body(shown, run.vault_id, by))
        said_yes[shown.identity_id] = to
        approved.append(entry)

    recipients = await run.service._recipients(
        chosen, identity, approval, waiting, left_out, approve, held_for_approval=held_for_approval)
    entries = {
        str((entry.get("identity") or {}).get("identity_id")): entry for entry in chosen["roster"]
    }
    grants = [TWO.seal_grant(made.vault_key, made.facts, run.me.with_keys, run.me)]
    for wire in recipients[1:]:
        entry = entries.get(str(wire.get("identity_id")))
        to = said_yes.get(str(wire.get("identity_id")))
        if to is None and entry is not None:
            to = newer_grants.recipient(client, vault, entry)
        if to is None:
            if entry is not None and entry.get("status") == "granted":
                raise VaultChangedMeanwhileError()  # who holds the key is never only listed afterwards
            left_out.append(newer_grants.left_out(entry or wire))
            continue
        grants.append(TWO.seal_grant(made.vault_key, made.facts, to, run.me))
    return grants


def _rewrap(
    run: _Run, item: Mapping[str, Any], old_key: bytes, new_key: bytes, version: VerifiedVersion,
) -> dict[str, Any]:
    item_id, revision = str(item["item_id"]), int(item["revision"])
    item_key = newer_items.unwrap(
        run.chain, old_key, decode_b64(item["wrapped_item_key"], "item.wrapped_item_key"), item_id, revision)
    wrapped = TWO.wrap_item_key(new_key, version, item_key, item_id=item_id, revision=revision)
    message = TWO.wrap_message(
        version, item_id=item_id, revision=revision, wrapped_item_key=wrapped,
        ciphertext_sha256=decode_b64(item["ciphertext_sha256"], "item.ciphertext_sha256"),
        wrapper_identity_id=run.me.identity_id)
    return {
        "item_id": item_id, "revision": revision, "wrapped_item_key": base64.b64encode(wrapped).decode(),
        "wrap_signature": run.me.sign(message),
    }


async def _send(run: _Run, body: dict[str, Any], record_hash: bytes, named: tuple[str, ...]) -> None:
    from .rotation import _coverage_refusal

    if (removal := run.client._state.removal_rotation_owed(run.vault_id, run.me.user_id)) is not None:
        run.client._state.note_removal_change(
            run.vault_id, user_id=removal.user_id, version=body["version"]["version"],
            record_hash=base64.b64encode(record_hash).decode(),
            sealed_ids=[row["escrow_id"] for row in body["escrow_grants"]])
    run.client._state.mark_kept_keys_sent(run.vault_id, [row["escrow_id"] for row in body["escrow_grants"]])

    async def send() -> Any:
        run.record.key = KeyChange.SENT
        return await run.client._signed("POST", f"/api/v1/vaults/{run.vault_id}/rotate", body)

    try:
        await run.client.send_key_change(
            run.vault_id, body["version"]["version"], record_hash, send, named=named)
        run.record.made(vault_id=run.vault_id, version=body["version"]["version"])
    except VaultKeyChangeSuperseded:
        run.record.key = KeyChange.OVERTAKEN
        raise
    except APIError as exc:
        if clearly_refused(exc.status, exc.code):
            run.record.key = KeyChange.NOT_SENT
        refusal = _coverage_refusal(run.vault, exc)
        if refusal is None:
            raise
        raise VaultRotationBlockedError(refusal) from exc


async def _settle_after(run: _Run, made: VerifiedVersion, sealed_ids: list[str]) -> str | None:
    """Read the changed vault once, so that the notes asking for this change are dropped.

    Returns what to say if the state file could not be written.
    """
    try:
        run.vault = run.changed = await run.client.get_vault(run.vault_id)
        chain = run.client.newer_chain(run.vault_id)
        if chain is not None:
            run.chain = chain
            run.settle(made_here=made, sealed_ids=sealed_ids)
    except Exception as exc:  # noqa: BLE001 - the change was made; the next reading settles it
        logger.info("Could not read the changed vault yet (%s)", type(exc).__name__)
        return not_noted(exc) if disk_failed(exc) else None
    return None
