"""Get back into a vault of the newer format with its printed recovery key.

The key change follows the recovery in the same run.  Until it went through,
nothing else is written and nothing is called done.
"""

from __future__ import annotations

import asyncio
import base64
import logging
from collections.abc import Awaitable, Callable, Iterable, Mapping
from dataclasses import replace
from datetime import date
from typing import Any

from servonaut.services.api_client import APIError

from . import newer_grants, newer_items, newer_vault, recovery_read, recovery_setup, rotation2, upgrade
from .chain import VaultRefused
from .change_record import ChangeRecord, KeyChange, Why
from .crypto import FINGERPRINT_BYTES, IntegrityError, VaultCryptoError
from .display import shown_text, terminal_safe, unquoted
from .errors import (
    CONTACT_URL, IF_KEY_NOT_CHANGED, KEY_CHANGED, OWN_IDENTITY_REPORTED, VaultUserError, add_done_before, done_before,
    loggable_failure, vault_failure_reason,
)
from .format2_state import RotationOwed, clearly_refused
from .formats import FORMAT_TWO, TWO, recovery_keys_digest, wire_bytes
from .key_change_questions import KeyChangeAnswer, KeyChangeQuestion, about_giver, about_recovery_key, answer_of
from .newer_grants import own_identity
from .owner_tags import listed_tags, own_tag, record_of
from .recovery_key_v2 import (
    FoundRecoveryKey,
    RecoveryKeyQuestion,
    RecoveryRefused,
    build_recovery,
    find_recovery_key,
    listed_digests,
    open_challenge,
    require_able,
    typed_key,
    uncheckable_keys,
)
from .recovery_trust import (
    AcceptedRecovery, Binding, GiverFacts, Standing, giver_facts, standing, tagged_owners,
)
from .removed_keys import excluded_ids, quoted_label, short_id
from .roster_pins import decode_b64
from .rotation import _live_rows, _ReadWaits
from .team_vault_client import (
    VaultRecoveryUnknown, VaultRotationBlockedError, VaultStateError, require_current_grant,
)
from .typed_recovery_key import digest_if_typed

logger = logging.getLogger(__name__)

#: Changes the vault key: what is asked, the keys whose paper was typed, those turned down,
#: and where what it did at the service goes.
ChangeKey = Callable[
    ["KeyChangeAnswer | None", "dict[str, bytes]", "Mapping[str, bytes]", ChangeRecord], Awaitable[Mapping[str, Any]]]

_OPEN_ALREADY = "This vault can be opened here already; nothing was done."
_REPLACED = 'This is the paper of the recovery key "{label}", {what}; it opens nothing any more.'
_NO_GIVER_KEYS = (
    "Nothing was recovered. The service names a vault identity that gave the vault key to this recovery key, but "
    "doesn't show keys this computer can check for it. Try again later. If it stays like this, ask support: {url}"
)
_NOT_CONFIRMED = "Nothing was recovered and nothing was changed."
_NOBODY_TO_ASK = (
    "Nothing was sent: somebody has to say whether to go on with an identity this computer can't confirm. Run "
    "`servonaut vault escrow recover --vault {vault}` in a terminal."
)
_CHALLENGE_EXPIRED = "recovery_challenge_expired"
#: Refusals of ``recover`` that a new sign-in answers: what was agreed to is kept for that run.
_SECOND_FACTOR = frozenset({"mfa_required", "step_up_required"})
_CHANGED_AGAIN = (
    "Recovered, but the vault key was not changed: it was changed again while you were recovering. Run "
    "`servonaut vault escrow recover --vault {vault}` again. It may ask you about that change."
)
#: Our own change went out and its answer was lost: only a verified read can tell whose the newer key is.
_NEWER_KEY_SHOWN = (
    "The service now shows a newer vault key and no access to it for you. That can be your own change or somebody "
    "else's, so look at the vault again. Only if it still doesn't open, run "
    "`servonaut vault escrow recover --vault {vault}` again."
)
_NOT_GRANTED = (
    "The service says the vault key was already given to you, but this computer finds no grant that opens the "
    "vault, so nothing was recovered. Try again later or ask support: {url}"
)
_APPROVE_THE_MAKER = (
    "Before you can finish the recovery here, approve who changed this vault's key: "
    "`servonaut vault grants process`. Then run this again."
)
_CANNOT_CHECK_THE_GIVER = (
    "This computer can't check who gave this recovery key the current vault key. Finish on the computer where you "
    "recovered, or ask an owner or admin to change the vault key."
)
_TAG_NOT_KEPT = (
    "The service didn't store the proof that links your vault identity to this recovery key. This recovery isn't "
    "affected. After another loss the app may ask you about this identity."
)
_RECOGNISED = "An earlier vault identity of yours was recognised by this recovery key ({number})."
_LISTED_DIFFERENTLY = "The service listed it differently than it used it a moment ago."
_STOPPED = "the key change stopped unexpectedly"
_LEFT_OPEN = (
    "The vault was recovered, but its key was not changed yet. Change it with `servonaut vault rotate --vault {vault}`."
)
_NOT_CHANGED = "The vault was recovered, but its key was not changed."
_NO_ANSWER = (
    "No answer came to the recovery, so it is not known whether it went through. "
    "Run it again with the same recovery key: it goes on from there."
)
_STOPPED_MIDWAY = (
    "The vault was recovered. The change of its key was stopped and may not have gone through: run "
    "`servonaut vault rotate --vault {vault}`."
)
_WHERE = {
    KeyChange.NOT_SENT: _LEFT_OPEN, KeyChange.SENT: _STOPPED_MIDWAY,
    KeyChange.OVERTAKEN: "The vault was recovered, and its key was changed by somebody else meanwhile.",
    KeyChange.MADE: "The vault was recovered and its key was changed.",
}
_REMOVED_AS_ASKED = (
    'The recovery key "{label}" was removed, because that was asked for before. Its paper opens nothing any more.'
)
_ASKED_AGAIN = 'The removal of the recovery key "{label}" was asked for before, so it was asked for again.'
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
    case = await recovery_read.read(client, vault_id)
    return await _said_before(client, case)


async def _said_before(client: Any, case: recovery_setup.Case) -> list[str]:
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
    ourselves, for a version another identity made.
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
    return newer_vault.recovered_elsewhere(vault, me.identity_id)


async def recover(
    service: Any, vault_id: str, printed: str, *, ask: KeyChangeAnswer | None, key_change: ChangeKey,
) -> dict[str, Any]:
    """Recover with the typed key, then change the vault key; *service* is the rotation service."""
    client = service._vaults
    case = await recovery_read.read(client, vault_id)
    found, typed, declined = await _up_to_the_key_change(client, case, vault_id, printed, ask)
    return await _change_key(service, vault_id, found, typed, declined, ask=ask, key_change=key_change)


async def _up_to_the_key_change(
    client: Any, case: recovery_setup.Case, vault_id: str, printed: str, ask: KeyChangeAnswer | None,
) -> tuple[FoundRecoveryKey, dict[str, bytes], dict[str, bytes]]:
    """Everything a recovery asks and sends before the vault key is changed.

    The key used, and by their ids the public keys that were typed and those turned down.
    """
    client.require_own_not_reported(case.vault, case.identity)
    _require_not_replaced(client, vault_id, typed_key(printed, vault_format=FORMAT_TWO))
    found = await _find(client, case, printed)
    typed = {found.escrow_id: recovery_keys_digest(found.recovery.public_key, found.recovery.proof_public_key)}
    declined: dict[str, bytes] = {}

    async def decide_others() -> None:
        kept, removed = await _decide_others(client, case, found, ask)
        typed.update(kept)
        declined.update(removed)

    if isinstance(case, recovery_read.ProvisionalCase) and _has_live_grant(case):
        await _take_up(client, case, found, ask, first=decide_others)
    elif isinstance(case, recovery_read.ProvisionalCase):
        await _send(client, case, found, ask, first=decide_others)
    elif _holds_the_key(client, case):
        # An earlier recovery went through and its key change did not.
        if not key_change_owed(client, case.vault):
            raise VaultUserError(_OPEN_ALREADY)
        client._state.owe_recovery_key_change(_owed(case, found))  # noted here too, should it fail once more
    else:
        await decide_others()
        await _send(client, case, found, ask)
    return found, typed, declined


def _require_not_replaced(client: Any, vault_id: str, secret: bytes) -> None:
    """Say of an old paper that it is one, rather than that the key is wrong."""
    state = client._state
    thrown_away = state.thrown_away_recovery_keys(vault_id)
    for escrow_id, (label, digest, day) in state.replaced_recovery_keys(vault_id).items():
        if escrow_id in thrown_away or TWO.recovery_keys_digest_of(secret, escrow_id) != digest:
            continue
        what = f"replaced on {day}" if day else "which was removed"
        raise VaultUserError(_REPLACED.format(label=quoted_label(label), what=what))


async def _find(client: Any, case: recovery_setup.Case, printed: str) -> FoundRecoveryKey:
    own_record, exposed = await upgrade._own_record(client, case.me)
    access = case.vault.get("access_recovery")
    usable = access.get("escrow_ids") if isinstance(access, Mapping) else None
    if not usable and isinstance(access, Mapping) and access.get("state") == "another_admin":
        usable = recovery_read.usable_keys(case.vault)
    elif usable and not isinstance(usable, list):
        usable = []  # it names no key
    else:
        usable = usable or None
    secret = typed_key(printed, vault_format=FORMAT_TWO)
    found = find_recovery_key(
        printed, chain=case.chain, records=case.records(), me=case.me, is_owner=case.is_owner,
        own_record=own_record, exposed=exposed, signers=case.signers(),
        owners=[*case.owners(), *tagged_owners(client, case, secret)], usable_ids=usable)
    if found.escrow_id in excluded_ids(client, case.vault_id):
        raise RecoveryRefused("recovery_key_removed")
    return found


def _has_live_grant(case: recovery_setup.Case) -> bool:
    grant = case.vault.get("my_grant")
    return isinstance(grant, Mapping) and grant.get("version") == case.vault.get("current_version")


def _holds_the_key(client: Any, case: recovery_setup.Case) -> bool:
    if not _has_live_grant(case):
        return False
    client.open_my_grant(case.vault, for_newer=True)
    return True


async def _decide_others(
    client: Any, case: recovery_setup.Case, found: FoundRecoveryKey, ask: KeyChangeAnswer | None,
) -> tuple[dict[str, bytes], dict[str, bytes]]:
    """Before anything is sent: each other key this computer cannot check is typed or removed.

    Both answers are for the public keys listed now, not for others under the same id.
    """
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
    declined: dict[str, bytes] = {}
    if others and ask is None:
        keys = ", ".join(short_id(str(record["escrow_id"])) for record in others)
        raise VaultUserError(_ASK_SOMEBODY.format(keys=keys, vault=terminal_safe(case.vault_id)))
    for record in others:
        escrow_id = str(record["escrow_id"])
        digests = listed_digests([record])
        shown = about_recovery_key(
            RecoveryKeyQuestion(escrow_id, None, None, "owner_unknown", keys_digest=digests[escrow_id]),
            type_to_keep=True)
        answer = await digest_if_typed(ask, case.chain, record, shown)
        if answer is None:
            raise VaultUserError(_NOT_DECIDED.format(key=short_id(escrow_id)))
        if answer is False:
            declined.update(digests)
        else:
            kept[escrow_id] = answer
    return kept, declined


async def _send(
    client: Any, case: recovery_setup.Case, found: FoundRecoveryKey, ask: KeyChangeAnswer | None, *,
    first: Callable[[], Awaitable[None]] | None = None,
) -> None:
    """The challenge and the recover request; what it goes on with is noted between them.

    A challenge that expired while the person looked is asked for once more.  *first*
    asks what else has to be decided, once it is known that there is something to ask.
    """
    vault_id = case.vault_id
    path = f"/api/v1/vaults/{vault_id}/escrow/{found.escrow_id}"
    records = case.only_offered if isinstance(case, recovery_read.ProvisionalCase) else ()
    # No answer about the giver covers two makers: stop before the service is asked for anything.
    if len(recovery_read.makers_not_covered(case, _tagged_makers(client, case, found))) > 1:
        raise case.stop
    with client.recovering(found.chain if isinstance(case, recovery_read.ProvisionalCase) else None):
        client.refuse_change("POST", f"{path}/recover")
        noted = client._state.recovery_accepted(vault_id, case.me.user_id)
        # A yes is asked for again by a later run, unless only the second factor stopped one today.
        agreed = noted if noted is not None and noted.by == "yes" and noted.second_factor_only \
            and noted.day == date.today().isoformat() else None
        unsaid = () if noted is None else noted.say
        for last_try in (False, True):
            try:
                response = await client._signed("POST", f"{path}/recovery-challenge", {})
            except APIError as exc:
                if exc.code != "already_granted":  # else an earlier try went through
                    raise
                await _require_granted(client, vault_id)
                return
            facts, opened = await _judge(client, case, found, response)
            binding = Binding(
                vault_id, found.escrow_id, facts.identity_id, facts.fingerprint, facts.keys_fingerprint,
                opened.version, opened.sealed_key_sha256)
            # Records accepted for this very grant stay accepted by the note written now.
            accepted = records or (noted.records if noted is not None and noted.binding == binding else ())
            tagged = _tagged_makers(client, case, found, [record.identity_id for record in accepted])
            if recovery_read.makers_not_covered(case, {facts.identity_id, *tagged}):
                raise case.stop  # neither a tag nor an answer about the giver covers these
            if first is not None:
                await first()
                first = None
            verdict = standing(facts)
            if verdict is Standing.REFUSE:
                raise VaultUserError(OWN_IDENTITY_REPORTED)
            same = agreed is not None and (agreed.binding, agreed.head_hash, agreed.reported) == (
                binding, found.chain.head.record_hash, facts.reported)
            # Records no tag covers are accepted by a yes and by nothing else.
            untagged = any(record.identity_id not in tagged for record in accepted)
            asks = verdict is Standing.ASK or untagged
            if asks and not same:
                await _ask_about_giver(ask, case, facts, made_versions=untagged)
            recovery = build_recovery(found, opened)
            noted = AcceptedRecovery(
                binding, found.chain.head.record_hash, _accepted_by(asks, facts, accepted), facts.reported,
                date.today().isoformat(), accepted, say=_to_say(unsaid, None if asks else facts, tagged))
            client._state.accept_recovery(noted, recovery.owed)
            agreed = noted if asks else None
            try:
                await client._signed("POST", f"{path}/recover", recovery.body)
            except APIError as exc:
                if exc.code == "already_granted":
                    await _require_granted(client, vault_id)
                elif exc.code == _CHALLENGE_EXPIRED and not last_try:
                    continue
                else:
                    if exc.code in _SECOND_FACTOR:
                        client._state.accept_recovery(replace(noted, second_factor_only=True), recovery.owed)
                    elif clearly_refused(exc.status, exc.code):
                        client._state.drop_recovery_accepted(vault_id, case.me.user_id)
                    else:
                        raise _unknown(exc) from exc
                    raise
            except VaultUserError:  # refused here, before anything was sent
                raise
            except Exception as exc:  # no answer: the note stays for the next run
                raise _unknown(exc) from exc
            except BaseException as exc:  # stopped while the request was out
                add_done_before(exc, [_NO_ANSWER])
                raise
            break
    if found.recovery.owner_verified:
        # The recovery went through: a note that fails here must not hide that.
        _noted(None, lambda: client._state.remember_known_recovery_key(
            found.recovery, day=date.today().isoformat()))


def _noted(otherwise: Any, access: Callable[[], Any]) -> Any:
    """What *access* to this computer's notes gives after a recovery, or *otherwise* where it fails."""
    try:
        return access()
    except Exception as exc:  # noqa: BLE001 - what the recovery did is said either way
        logger.warning("The notes about a recovery could not be used: %s", type(exc).__name__)
        return otherwise


def _unknown(exc: Exception) -> VaultRecoveryUnknown:
    logger.warning("No answer came to a recovery: %s", loggable_failure(exc))
    return VaultRecoveryUnknown(_NO_ANSWER)


def _tagged_makers(
    client: Any, case: recovery_setup.Case, found: FoundRecoveryKey, accepted: Iterable[str] = (),
) -> dict[str, GiverFacts]:
    """Of the makers no ordinary reading verifies: those a tag covers, unless reported.

    *accepted* are the makers of records an earlier run already accepted.
    """
    baseline = client._state.baseline(case.vault_id, case.me.user_id)
    shown = (
        giver_facts(client, case, found, maker, baseline)
        for maker in sorted({*recovery_read.makers_not_covered(case, ()), *accepted}))
    return {
        facts.identity_id: facts for facts in shown
        if facts is not None and facts.tag == "verified" and not facts.reported}


def _accepted_by(asks: bool, facts: GiverFacts, records: tuple[Any, ...]) -> str:
    if asks:
        return "yes"
    return "tag" if records or facts.tag == "verified" else "known"


def _to_say(
    unsaid: tuple[str, ...], giver: GiverFacts | None, tagged: Mapping[str, GiverFacts],
) -> tuple[str, ...]:
    """With what an earlier run left unsaid, the identities a tag alone let through and nobody knew here.

    *giver* is ``None`` where the person was asked about it.
    """
    silent = dict(tagged)
    if giver is not None and giver.tag == "verified":
        silent[giver.identity_id] = giver
    new = (facts.safety_number for _, facts in sorted(silent.items()) if not facts.known_before)
    return tuple(dict.fromkeys((*unsaid, *new)))


def take_recognised(client: Any, vault_id: str) -> list[str]:
    """What is still to be said of the identities a recovery recognised; said once."""
    me = own_identity(client)
    if me is None:
        return []
    return [_RECOGNISED.format(number=number) for number in client._state.take_recognised(vault_id, me.user_id)]


async def _take_up(
    client: Any, case: recovery_read.ProvisionalCase, found: FoundRecoveryKey, ask: KeyChangeAnswer | None, *,
    first: Callable[[], Awaitable[None]],
) -> None:
    """A recovery sent from elsewhere whose key change is owed: ask about the giver here and note it.

    Nothing is sent.  The recovery key's record says who gave it the vault key;
    where this computer cannot check that, or a maker is somebody else, what is
    said names the way on.  A wrong proof, or a grant of our own that does not
    hold, is refused.
    """
    if not newer_vault.recovered_elsewhere(case.vault, case.me.identity_id):
        raise case.stop
    newer_grants.open_key(client, case.vault, found.chain, None)  # signed by us, and the key of this version
    head = found.chain.head
    record = record_of(case.records(), found.escrow_id)
    proof = record.get("grant_proof")
    if not isinstance(proof, Mapping) or proof.get("version") != head.version:
        raise VaultUserError(_CANNOT_CHECK_THE_GIVER)
    facts = giver_facts(
        client, case, found, str(proof.get("granter_identity_id")),
        client._state.baseline(case.vault_id, case.me.user_id))
    if facts is None or not TWO.verify_grant_proof(record, head, found.recovery, facts.identity):
        raise VaultUserError(_CANNOT_CHECK_THE_GIVER)
    tagged = _tagged_makers(client, case, found)
    if others := recovery_read.makers_not_covered(case, {facts.identity_id, *tagged}):
        # A yes about the giver says nothing about another maker.
        waiting = {pending.identity_id for pending in getattr(case.stop, "identities", ())}
        raise VaultUserError(_APPROVE_THE_MAKER if others <= waiting else _CANNOT_CHECK_THE_GIVER)
    await first()
    verdict = standing(facts)
    if verdict is Standing.REFUSE:
        raise VaultUserError(OWN_IDENTITY_REPORTED)
    untagged = any(record.identity_id not in tagged for record in case.only_offered)
    asks = verdict is Standing.ASK or untagged
    earlier = client._state.recovery_accepted(case.vault_id, case.me.user_id)
    if asks:
        await _ask_about_giver(ask, case, facts, made_versions=untagged)
    binding = Binding(
        case.vault_id, found.escrow_id, facts.identity_id, facts.fingerprint, facts.keys_fingerprint,
        head.version, wire_bytes(proof.get("sealed_key_sha256"), FINGERPRINT_BYTES))
    client._state.accept_recovery(AcceptedRecovery(
        binding, head.record_hash, _accepted_by(asks, facts, case.only_offered), facts.reported,
        date.today().isoformat(), case.only_offered,
        say=_to_say(() if earlier is None else earlier.say, None if asks else facts, tagged)), _owed(case, found))


def _owed(case: recovery_setup.Case, found: FoundRecoveryKey) -> RotationOwed:
    """The key change a recovery with the *found* key leaves for the vault as read."""
    return RotationOwed(
        case.vault_id, found.chain.head.version, found.escrow_id,
        recovery_keys_digest(found.recovery.public_key, found.recovery.proof_public_key), case.me.user_id)


async def _judge(
    client: Any, case: recovery_setup.Case, found: FoundRecoveryKey, response: Any,
) -> tuple[Any, Any]:
    """What is known about who gave the key, and the key itself, from one answer to the challenge request."""
    grant = response.get("escrow_grant") if isinstance(response, Mapping) else None
    if not isinstance(grant, Mapping):
        open_challenge(found, response, givers={})  # raises what is wrong with it
        raise RecoveryRefused("recovery_challenge_invalid")
    giver_id = str(grant.get("granter_identity_id"))
    baseline = client._state.baseline(case.vault_id, case.me.user_id)
    facts = giver_facts(client, case, found, giver_id, baseline)
    if facts is None:  # the list may have been read before the grant was made
        case = await recovery_read.read(client, case.vault_id)
        facts = giver_facts(client, case, found, giver_id, baseline)
    if facts is None:
        raise VaultUserError(_NO_GIVER_KEYS.format(url=CONTACT_URL))
    return facts, open_challenge(found, response, givers={giver_id: facts.identity})


async def _ask_about_giver(
    ask: KeyChangeAnswer | None, case: recovery_setup.Case, facts: Any, *, made_versions: bool,
) -> None:
    """Nothing but a yes goes on; with nobody to ask nothing is sent."""
    if ask is None:
        raise VaultUserError(_NOBODY_TO_ASK.format(vault=terminal_safe(case.vault_id)))
    access = case.vault.get("access_recovery")
    state = str(access.get("state")) if isinstance(access, Mapping) else ""
    name = unquoted(shown_text(case.vault.get("name") or "")) or terminal_safe(case.vault_id)
    question = about_giver(facts, name, others_can_help=state in _OTHERS_FIRST, made_versions=made_versions)
    if await answer_of(ask, question) is not True:
        raise VaultUserError(_NOT_CONFIRMED)


async def _require_granted(client: Any, vault_id: str) -> None:
    """"Already given to you" counts only once the vault opens here."""
    case = await recovery_setup.read_case(client, vault_id)
    try:
        opens = _holds_the_key(client, case)
    except (VaultRefused, VaultStateError, VaultCryptoError):
        opens = False
    if not opens:
        raise VaultUserError(_NOT_GRANTED.format(url=CONTACT_URL))


async def _change_key(
    service: Any, vault_id: str, found: FoundRecoveryKey, typed: dict[str, bytes], declined: Mapping[str, bytes], *,
    ask: KeyChangeAnswer | None, key_change: ChangeKey,
) -> dict[str, Any]:
    label = found.recovery.label
    result = Recovered(
        vault_id=vault_id, escrow_id=found.escrow_id, label=label, recovered=True, vault_key_changed=False)
    notes: list[str] = []
    record = ChangeRecord()
    if found.problem == "owner_compromised":
        notes.append(rotation2.REPORTED_TYPED_KEY)
    elif not found.recovery.owner_verified and found.problem is None:
        notes.append(_UNKNOWN_OWNER.format(label=f'"{quoted_label(label)}"'))
    other_proof = tag_lost = False

    def stands(said: Iterable[str]) -> list[str]:
        """What a stop says beside where the vault key stands."""
        lines = [*said, *_about_typed_key(vault_id, found, record)]
        advised = record.key is KeyChange.MADE or any(rotation2.DO_NOT_RESET in line for line in lines)
        if not advised and _paper_may_be_void(service._vaults, vault_id, found, record):
            lines.append(rotation2.DO_NOT_RESET)
        return list(dict.fromkeys(line for line in lines if line != KEY_CHANGED))

    try:
        case = await _require_an_item_opens(service, vault_id, ask)
        other_proof = _lists_another_proof_key(case, found)
        tag_lost = not _lists_own_tag(case, found)

        changed = await key_change(ask, typed, declined, record)
    except KeyboardInterrupt as stop:  # Ctrl-C at one of the questions: the recovery stands
        again = type(stop)(f"Stopped. {_where_the_key_stands(vault_id, record)}")
        add_done_before(again, stands(done_before(stop)))
        raise again from None
    except asyncio.CancelledError as stop:  # Ctrl-C while a request was out
        stop.done_before = (  # type: ignore[attr-defined]
            _where_the_key_stands(vault_id, record), *stands(done_before(stop)))
        raise
    except Exception as exc:  # the recovery stands; say what is left to do
        logger.warning("The vault key was not changed after a recovery: %s", type(exc).__name__)
        reason = vault_failure_reason(exc)
        if reason == type(exc).__name__:  # never a class name as the reason
            reason = str(exc) if isinstance(exc, VaultStateError) else _STOPPED
        # A key change would stop at the first item, or at the key that was not removed.
        # The removal of another key in the same run wraps what stopped the change.
        may_help = not any(isinstance(error, (VaultNoItemOpensError, rotation2.OtherKeysNotRemovedError))
                           for error in (exc, exc.__cause__))
        try:
            changed_again = await _changed_again(service._vaults, vault_id)
        except (asyncio.CancelledError, KeyboardInterrupt) as stop:
            where = _where_the_key_stands(vault_id, record) if may_help else _NOT_CHANGED
            add_done_before(stop, [where, *stands([f"{reason[:1].upper()}{reason[1:].rstrip('.')}."])])
            raise
        unknown = record.key is KeyChange.SENT
        result["reason"] = _CHANGED_AGAIN.format(
            vault=terminal_safe(vault_id)) if changed_again and not unknown else reason
        notes += _about_typed_key(vault_id, found, record)
        if _paper_may_be_void(service._vaults, vault_id, found, record) and (
                rotation2.DO_NOT_RESET not in result["reason"]):
            said = result["reason"].rstrip(".")
            result["reason"] = f"{said}. {rotation2.DO_NOT_RESET}"
        if unknown:  # no step to take without looking
            result["vault_key_changed"] = None
            if may_help or changed_again:
                look = _NEWER_KEY_SHOWN if changed_again else IF_KEY_NOT_CHANGED
                said = result["reason"].rstrip(".")
                result["reason"] = f"{said}. {look.format(vault=terminal_safe(vault_id))}"
        elif may_help and not changed_again and record.key is not KeyChange.OVERTAKEN:
            # Overtaken: that reason says what to look at first.
            result["next"] = f"servonaut vault rotate --vault {terminal_safe(vault_id)}"
    else:
        result["vault_key_changed"] = True
        rotated = dict(changed or {})
        notes.extend(rotated.pop("recovery_key_change_notes", ()))
        if (removal := record.last(found.escrow_id)) is not None and removal.why is Why.ASKED:
            notes += _about_typed_key(vault_id, found, record)
        result["rotation"] = rotated
    if gone := record.removed_ids():
        result["recovery_keys_removed"] = gone
    if tag_lost and record.last(found.escrow_id) is None:
        notes.append(_TAG_NOT_KEPT)
    notes = [*_noted([], lambda: take_recognised(service._vaults, vault_id)), *notes]
    if other_proof:
        notes = [f"{note} {_LISTED_DIFFERENTLY}" if "other keys than the ones on your paper" in note else note
                 for note in notes]
    if notes:
        result["notes"] = list(dict.fromkeys(notes))
    return result


def _where_the_key_stands(vault_id: str, record: ChangeRecord) -> str:
    return _WHERE[record.key].format(vault=terminal_safe(vault_id))


def _about_typed_key(vault_id: str, found: FoundRecoveryKey, record: ChangeRecord) -> list[str]:
    """What became of the typed key itself, if its removal was asked for in this run."""
    removal = record.last(found.escrow_id)
    if removal is None or removal.why is Why.NO_TAG:  # that is said of all such keys
        return []
    label = quoted_label(found.recovery.label)
    if removal.why is Why.OTHER_KEYS:
        return [rotation2.other_keys_removed_note(label, vault_id) if removal.confirmed
                else rotation2.other_keys_unsure_note(label)]
    return [(_REMOVED_AS_ASKED if removal.confirmed else _ASKED_AGAIN).format(label=label)]


def _paper_may_be_void(client: Any, vault_id: str, found: FoundRecoveryKey, record: ChangeRecord) -> bool:
    """Whether the typed key may be gone, also by a removal an earlier run asked for."""
    return record.last(found.escrow_id) is not None or _noted(
        False, lambda: _removal_sent(client, vault_id, found.escrow_id))


def _removal_sent(client: Any, vault_id: str, escrow_id: str) -> bool:
    """Whether the removal of the typed key itself was asked for and the change that follows is still owed."""
    me = own_identity(client)
    owed = None if me is None else client._state.removal_rotation_owed(vault_id, me.user_id)
    return owed is not None and escrow_id in owed.escrow_ids


def _lists_own_tag(case: recovery_setup.Case, found: FoundRecoveryKey) -> bool:
    """Whether the typed key, as listed after the recovery, shows the tag of this identity."""
    record = record_of(case.records(), found.escrow_id)
    if not record:
        return True  # not listed: there is no record to say anything about
    head = found.chain.head
    tag = own_tag(found.secret, vault_id=head.vault_id, scope=head.scope, escrow_id=found.escrow_id, me=found.me)
    return listed_tags(record).get(found.me.identity_id) == tag


def _lists_another_proof_key(case: recovery_setup.Case, found: FoundRecoveryKey) -> bool:
    """Whether the typed key is listed with its sealing key and another proof key."""
    for row in case.records():
        if isinstance(row, Mapping) and row.get("escrow_id") == found.escrow_id:
            return (row.get("kem_public_key") == base64.b64encode(found.recovery.public_key).decode("ascii")
                    and row.get("proof_public_key")
                    != base64.b64encode(found.recovery.proof_public_key).decode("ascii"))
    return False


async def _changed_again(client: Any, vault_id: str) -> bool:
    """Whether the vault key was changed again since the recovery, leaving this person without it.

    The answer is not verified: it says that something newer is shown, not who made it or that ours failed.
    """
    me = own_identity(client)
    accepted = None if me is None else _noted(None, lambda: client._state.recovery_accepted(vault_id, me.user_id))
    if accepted is None:
        return False
    try:
        vault = await client.fetch_vault(vault_id)
    except Exception as exc:  # noqa: BLE001 - the recovery is said with the reason known already
        logger.info("Whether the vault key was changed again could not be read: %s", type(exc).__name__)
        return False
    current, grant = vault.get("current_version"), vault.get("my_grant")
    held = grant.get("version") if isinstance(grant, Mapping) else None
    return type(current) is int and current > accepted.binding.version and held != current


async def _require_an_item_opens(
    service: Any, vault_id: str, ask: KeyChangeAnswer | None,
) -> recovery_setup.Case:
    """A key of the service's own making opens none of the items saved before."""
    client = service._vaults
    case = await recovery_setup.read_case(client, vault_id)
    vault_key = client.open_my_grant(case.vault, for_newer=True)
    require_current_grant(case.vault)
    waits = _ReadWaits()
    rows = _live_rows(await service._all_item_metadata(vault_id, waits))
    if rows:
        await require_one_opens(service, case.chain, vault_key, rows, waits)
        return case
    question = KeyChangeQuestion((_EMPTY,), "Change the vault key and go on?", kind="item_opens")
    if ask is None or await answer_of(ask, question) is not True:
        raise VaultUserError(_EMPTY_NOT_CONFIRMED)
    return case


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
