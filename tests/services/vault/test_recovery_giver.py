"""Who gave the vault key to the recovery key: taken silently, asked about, or refused."""
from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from servonaut.services import format2_switch
from servonaut.services.api_client import APIError
from servonaut.services.vault import chain, crypto
from servonaut.services.vault.formats import TWO
from servonaut.services.vault.recovery_key_v2 import RecoveryRefused, typed_key
from servonaut.services.vault.recovery_trust import GiverFacts, Standing, standing
from servonaut.services.vault.team_vault_client import VaultUserError

from test_formats import ALICE, BOB, random_identity
from test_newer_grants import CAROL, SCOPE, VAULT, entry, keyed
from test_newer_rotation import b64
from test_recovery_use import Loser, says_yes

pytestmark = pytest.mark.skipif(not format2_switch.FORMAT2_READY, reason="needs the newer format")

#: An identity this account had before the one on this computer.
EARLIER = chain.OwnIdentity("66666666-6666-4666-8666-666666666666", ALICE.user_id, b"g" * 32, b"h" * 32)  # leak-guard:allow
_QUESTION = "Go on with the recovery?"


def listed(owner: Loser, who: chain.OwnIdentity, role: str | None = None, **changes: Any) -> None:
    """Show *who* in the vault's identities, and on the roster if they have a *role*."""
    owner.service.answer["identities"][who.identity_id] = {**keyed(who), **changes}
    if role is not None:
        owner.service.answer["roster"].append(entry(who, "granted", role))


def recovery_record(owner: Loser) -> Any:
    record = next(row for row in owner.keys() if row["escrow_id"] == owner.key)
    secret = typed_key(owner.paper, vault_format=2)
    return TWO.proved_recovery_key(record, version=owner.team.made.facts, secret=secret, owner=None)


def granted_by(owner: Loser, who: chain.OwnIdentity, *, key: bytes | None = None) -> None:
    """The recovery key got the vault key from *who*; another *key* than the vault's, if given."""
    recovery, facts = recovery_record(owner), owner.team.made.facts
    sealed = TWO._seal_recovery(owner.team.made.vault_key if key is None else key, facts, recovery)
    message = TWO.recovery_grant_message(facts, recovery, sealed, who.identity_id)
    owner.service.sealed[owner.key] = {
        "escrow_id": owner.key, "sealed_private_key": b64(sealed), "signature": who.sign(message),
        "version": 1, "granter_identity_id": who.identity_id}


async def lost(path: Path, who: chain.OwnIdentity | None = None, role: str | None = None) -> Loser:
    """An owner locked out; *who* was listed, and so known here, before that happened."""
    owner = Loser(path)
    if who is not None:
        listed(owner, who, role)
    await owner.lose()
    return owner


def pinned_earlier(owner: Loser, who: chain.OwnIdentity) -> None:
    listed(owner, who, trust_status="retired")
    owner.client._pins.approve_retired(owner.service.answer["identities"][who.identity_id])


def text_of(asked: list[Any]) -> str:
    (question,) = [question for question in asked if question.giver is not None]
    assert question.prompt == _QUESTION
    return "\n".join(question.lines)


async def recovered(owner: Loser, asked: list[Any]) -> str:
    done = await owner.recover(ask=says_yes(asked))
    assert done["vault_key_changed"] is True, done
    return text_of(asked) if any(question.giver is not None for question in asked) else ""


@pytest.mark.asyncio
@pytest.mark.parametrize("role", ["admin", "owner"])
async def test_a_current_admin_known_before_the_loss_gives_without_a_question(tmp_path: Path, role: str) -> None:
    owner = await lost(tmp_path, BOB, role)
    granted_by(owner, BOB)
    asked: list[Any] = []

    assert await recovered(owner, asked) == ""


@pytest.mark.asyncio
@pytest.mark.parametrize("role", ["admin", "member"])
async def test_a_giver_this_computer_has_only_just_seen_is_asked_about(tmp_path: Path, role: str) -> None:
    owner = await lost(tmp_path)
    listed(owner, BOB, role)
    granted_by(owner, BOB)

    said = await recovered(owner, asked := [])

    assert f"The service says it was person {BOB.user_id}, {role} of this team." in said
    assert "only just seen" in said and "No report about that identity is known here." in said
    assert f"Safety number: {asked[0].giver.safety_number}" in said


@pytest.mark.asyncio
async def test_a_member_who_is_no_admin_is_asked_about_even_when_known(tmp_path: Path) -> None:
    owner = await lost(tmp_path, BOB, "member")
    granted_by(owner, BOB)

    said = await recovered(owner, [])

    assert "a member of this team who is no owner or admin" in said


@pytest.mark.asyncio
async def test_a_reported_admin_who_is_still_listed_is_asked_about_with_the_report(tmp_path: Path) -> None:
    owner = await lost(tmp_path, BOB, "admin")
    granted_by(owner, BOB)
    owner.service.answer["identities"][BOB.identity_id]["trust_status"] = "compromised"

    said = await recovered(owner, [])

    assert "admin of this team. This computer knew their vault identity before." in said
    assert "was reported as lost or stolen" in said and "No report" not in said


@pytest.mark.asyncio
@pytest.mark.parametrize("reported", [False, True], ids=["left", "left and reported"])
async def test_somebody_who_is_no_longer_a_member_is_asked_about(tmp_path: Path, reported: bool) -> None:
    owner = await lost(tmp_path, BOB, "admin")
    granted_by(owner, BOB)
    del owner.service.answer["roster"][1]
    if reported:
        owner.service.answer["identities"][BOB.identity_id]["trust_status"] = "compromised"

    said = await recovered(owner, [])

    assert "who is no longer a member. This computer knew their vault identity before." in said
    assert ("was reported as lost or stolen" in said) is reported


@pytest.mark.asyncio
async def test_a_giver_never_seen_is_a_question(tmp_path: Path) -> None:
    owner = await lost(tmp_path, CAROL, "admin")
    listed(owner, BOB)
    granted_by(owner, BOB)

    said = await recovered(owner, [])

    assert f"somebody who is no longer a member (user {BOB.user_id})" in said
    assert "Compare it with a note or a device from before the loss." in said


@pytest.mark.asyncio
@pytest.mark.parametrize("approved", [True, False], ids=["approved here", "never seen"])
async def test_an_earlier_identity_of_ones_own_is_asked_about(tmp_path: Path, approved: bool) -> None:
    owner = await lost(tmp_path)
    if approved:
        pinned_earlier(owner, EARLIER)
    else:
        listed(owner, EARLIER, trust_status="retired")
    granted_by(owner, EARLIER)

    said = await recovered(owner, [])

    assert "an earlier vault identity of yours" in said
    assert ("which this computer approved before" in said) is approved


@pytest.mark.asyncio
async def test_on_a_computer_that_knew_nobody_the_question_says_it_rests_on_the_service(tmp_path: Path) -> None:
    owner = await lost(tmp_path)
    listed(owner, BOB, "admin")
    granted_by(owner, BOB)

    said = await recovered(owner, [])

    assert said.startswith('Vault "')
    assert "this computer knows nobody from before the loss" in said
    assert "your yes rests on the service's word alone" in said
    assert "If you wrote that number down before the loss, compare it now." in said
    assert "sound" not in said


@pytest.mark.asyncio
async def test_with_another_admin_the_question_first_says_what_is_better(tmp_path: Path) -> None:
    owner = await lost(tmp_path)
    listed(owner, BOB, "admin")
    granted_by(owner, BOB)
    owner.service.answer["access_recovery"]["state"] = "another_admin"

    said = await recovered(owner, [])

    assert "Another owner or admin can still let you back in." in said


@pytest.mark.asyncio
async def test_a_giver_missing_from_the_identities_is_read_once_more_and_then_refused(tmp_path: Path) -> None:
    owner = await lost(tmp_path)
    granted_by(owner, BOB)
    asked: list[Any] = []

    with pytest.raises(VaultUserError, match="doesn't show keys this computer can check"):
        await owner.recover(ask=says_yes(asked))

    methods = [(method, path.rsplit("/", 1)[-1]) for method, path, _ in owner.service.sent]
    after = methods[methods.index(("POST", "recovery-challenge")) + 1:]
    assert [method for method, _ in after] == ["GET"] and asked == []


@pytest.mark.asyncio
async def test_a_giver_listed_by_the_second_read_goes_on(tmp_path: Path) -> None:
    owner = await lost(tmp_path)
    granted_by(owner, BOB)
    answer = owner.service.request_signed

    async def listed_late(method: str, path: str, **kwargs: Any) -> dict:
        got = await answer(method, path, **kwargs)
        if path.endswith("recovery-challenge"):
            listed(owner, BOB, "admin")
        return got

    owner.service.request_signed = listed_late

    assert "only just seen" in await recovered(owner, [])


@pytest.mark.asyncio
async def test_a_giver_whose_keys_record_does_not_verify_is_refused(tmp_path: Path) -> None:
    owner = await lost(tmp_path)
    listed(owner, BOB, keys_v2={**keyed(BOB)["keys_v2"], "kem_public_key": keyed(CAROL)["keys_v2"]["kem_public_key"]})
    granted_by(owner, BOB)

    with pytest.raises(VaultUserError, match="doesn't show keys this computer can check"):
        await owner.recover(ask=says_yes([]))

    assert owner.asked_for() == ["recovery-challenge"]


@pytest.mark.asyncio
@pytest.mark.parametrize("wrong", ["signature", "vault key"])
async def test_a_grant_that_does_not_verify_is_refused_without_a_question(tmp_path: Path, wrong: str) -> None:
    owner = await lost(tmp_path)
    listed(owner, BOB, "admin")
    granted_by(owner, BOB, key=b"o" * 32 if wrong == "vault key" else None)
    if wrong == "signature":
        owner.service.sealed[owner.key]["signature"] = b64(b"\0" * 64)
    asked: list[Any] = []

    with pytest.raises(RecoveryRefused) as caught:
        await owner.recover(ask=says_yes(asked))

    assert caught.value.code == "recovery_grant_invalid" and asked == []
    assert owner.asked_for() == ["recovery-challenge"]


@pytest.mark.asyncio
@pytest.mark.parametrize("answer", [False, None, "yes"], ids=["no", "nothing", "a text"])
async def test_without_a_yes_nothing_is_sent_and_nothing_is_noted(tmp_path: Path, answer: Any) -> None:
    owner = await lost(tmp_path)
    listed(owner, BOB, "admin")
    granted_by(owner, BOB)

    with pytest.raises(VaultUserError, match="Nothing was recovered and nothing was changed."):
        await owner.recover(ask=lambda _question: answer)

    assert owner.asked_for() == ["recovery-challenge"]
    assert owner.state.rotation_owed(VAULT, ALICE.user_id) is None
    assert owner.state.recovery_accepted(VAULT, ALICE.user_id) is None


@pytest.mark.asyncio
async def test_without_a_terminal_nothing_is_sent_and_the_command_is_named(tmp_path: Path) -> None:
    owner = await lost(tmp_path)
    listed(owner, BOB, "admin")
    granted_by(owner, BOB)

    with pytest.raises(VaultUserError) as caught:
        await owner.recover(ask=None)

    assert "Nothing was sent" in str(caught.value)
    assert f"servonaut vault escrow recover --vault {VAULT}" in str(caught.value)
    assert owner.asked_for() == ["recovery-challenge"]


@pytest.mark.asyncio
async def test_the_yes_is_noted_with_what_it_was_given_for_before_recover_is_sent(tmp_path: Path) -> None:
    owner = await lost(tmp_path)
    listed(owner, BOB, "admin")
    granted_by(owner, BOB)
    noted: list[Any] = []
    answer = owner.service.request_signed

    async def watched(method: str, path: str, **kwargs: Any) -> dict:
        if path.endswith("/recover"):
            noted.append(owner.state.recovery_accepted(VAULT, ALICE.user_id))
        return await answer(method, path, **kwargs)

    owner.service.request_signed = watched

    await recovered(owner, [])

    (accepted,) = noted
    binding = accepted.binding
    assert (binding.vault_id, binding.escrow_id, binding.version) == (VAULT, owner.key, 1)
    assert (binding.giver_id, binding.fingerprint) == (BOB.identity_id, BOB.public.fingerprint)
    assert binding.keys_fingerprint == BOB.with_keys.keys_fingerprint
    assert len(binding.sealed_key_sha256) == 32 and accepted.by == "yes" and accepted.reported is False
    assert accepted.head_hash == owner.team.made.facts.record_hash


@pytest.mark.asyncio
async def test_the_yes_pins_nobody(tmp_path: Path) -> None:
    owner = await lost(tmp_path, CAROL, "admin")
    listed(owner, BOB)
    granted_by(owner, BOB)
    tables = ("identity_pins", "keys_pins", "identity_ids", "pin_names", "pin_days", "identity_id_proofs")
    seen: dict[str, Any] = {}

    def pins() -> dict[str, Any]:
        state = owner.state.load()
        return {name: state.get(name) for name in tables}

    def ask(_question: Any) -> bool:
        seen["asked"] = pins()
        return True

    answer = owner.service.request_signed

    async def watched(method: str, path: str, **kwargs: Any) -> dict:
        if path.endswith("/recover"):
            seen["sent"] = pins()
        return await answer(method, path, **kwargs)

    owner.service.request_signed = watched

    await owner.recover(ask=ask)

    assert seen["sent"] == seen["asked"] and str(BOB.user_id) not in seen["sent"]["identity_pins"]


@pytest.mark.asyncio
async def test_a_second_run_asks_again(tmp_path: Path) -> None:
    owner = await lost(tmp_path)
    listed(owner, BOB, "admin")
    granted_by(owner, BOB)
    owner.service.fail[("POST", "recover")] = (ConnectionError("gone"), False)
    asked: list[Any] = []
    with pytest.raises(ConnectionError):
        await owner.recover(ask=says_yes(asked))

    await owner.recover(ask=says_yes(asked))

    assert len([question for question in asked if question.giver is not None]) == 2


def expired() -> APIError:
    return APIError(status=410, code="recovery_challenge_expired", message="expired")


@pytest.mark.asyncio
async def test_a_renewed_challenge_with_the_same_grant_is_not_asked_about_twice(tmp_path: Path) -> None:
    owner = await lost(tmp_path)
    listed(owner, BOB, "admin")
    granted_by(owner, BOB)
    owner.service.fail[("POST", "recover")] = (expired(), False)
    asked: list[Any] = []

    await recovered(owner, asked)

    assert owner.asked_for() == ["recovery-challenge", "recover", "recovery-challenge", "recover", "rotate"]


@pytest.mark.asyncio
async def test_a_renewed_challenge_with_another_giver_is_asked_about_again(tmp_path: Path) -> None:
    owner = await lost(tmp_path)
    listed(owner, BOB, "admin")
    listed(owner, CAROL, "admin")
    granted_by(owner, BOB)
    owner.service.fail[("POST", "recover")] = (expired(), False)
    asked: list[Any] = []

    def ask(question: Any) -> bool:
        asked.append(question)
        granted_by(owner, CAROL)
        return True

    await owner.recover(ask=ask)

    assert [question.giver.identity_id for question in asked if question.giver is not None] == [BOB.identity_id, CAROL.identity_id]


@pytest.mark.asyncio
@pytest.mark.parametrize(("status", "code"), [
    (403, "forbidden"), (409, "conflict"), (422, "invalid"), (410, "recovery_challenge_expired"),
])
async def test_a_clearly_refused_recover_takes_the_note_back(tmp_path: Path, status: int, code: str) -> None:
    owner = await lost(tmp_path)
    refused = APIError(status=status, code=code, message="no")
    answer = owner.service.request_signed

    async def refusing(method: str, path: str, **kwargs: Any) -> dict:
        if path.endswith("/recover"):
            raise refused
        return await answer(method, path, **kwargs)

    owner.service.request_signed = refusing

    with pytest.raises(APIError):
        await owner.recover(ask=says_yes([]))

    assert owner.state.recovery_accepted(VAULT, ALICE.user_id) is None


@pytest.mark.asyncio
async def test_the_note_is_closed_by_the_key_change(tmp_path: Path) -> None:
    owner = await lost(tmp_path)

    await recovered(owner, [])

    assert owner.state.load()["recovery_accepted"][VAULT][str(ALICE.user_id)]["open"] is False


@pytest.mark.asyncio
@pytest.mark.parametrize("matches", [True, False], ids=["the vault key", "another key"])
async def test_a_known_giver_vouches_for_a_version_made_by_an_admin_only_just_seen(
    tmp_path: Path, matches: bool,
) -> None:
    owner = await lost(tmp_path, CAROL, "admin")
    listed(owner, BOB, "admin")
    made = TWO.new_version(
        vault_id=VAULT, scope=SCOPE, creator=BOB, previous=owner.team.made.facts,
        previous_key=owner.team.made.vault_key)
    owner.service.answer["versions"].append({
        **made.record, "record_hash": b64(made.facts.record_hash), "creator_identity_id": BOB.identity_id})
    owner.service.answer["current_version"] = 2
    recovery = recovery_record(owner)
    sealed = TWO._seal_recovery(made.vault_key if matches else b"o" * 32, made.facts, recovery)
    message = TWO.recovery_grant_message(made.facts, recovery, sealed, CAROL.identity_id)
    owner.service.sealed[owner.key] = {
        "escrow_id": owner.key, "sealed_private_key": b64(sealed), "signature": CAROL.sign(message),
        "version": 2, "granter_identity_id": CAROL.identity_id}
    owner.keys()[0]["granted_version"] = 2
    owner.keys()[0]["grant_proof"] = {
        "version": 2, "granter_identity_id": CAROL.identity_id,
        "sealed_key_sha256": b64(crypto.sha256(sealed)), "signature": CAROL.sign(message)}
    asked: list[Any] = []

    if matches:
        await owner.recover(ask=says_yes(asked))
        assert owner.asked_for()[:2] == ["recovery-challenge", "recover"]
    else:
        with pytest.raises(RecoveryRefused):
            await owner.recover(ask=says_yes(asked))
        assert owner.asked_for() == ["recovery-challenge"]

    assert not [question for question in asked if question.giver is not None]


def facts(**changes: Any) -> GiverFacts:
    return GiverFacts(**{
        "identity_id": "x", "user_id": 1, "fingerprint": b"f" * 32, "keys_fingerprint": None,
        "safety_number": "0", "name": "n", "role": "admin", "whose": "owner_or_admin", "known_before": True,
        "reported": False, "tag": "none", "registered_the_key": False, "nothing_known": False, "identity": None,
        **changes})


@pytest.mark.parametrize(("changes", "expected"), [
    ({}, Standing.SILENT),
    ({"known_before": False}, Standing.ASK),
    ({"whose": "member", "role": "member"}, Standing.ASK),
    ({"whose": "member", "known_before": False}, Standing.ASK),
    ({"whose": "own_now", "known_before": False}, Standing.SILENT),
    ({"whose": "own_now", "reported": True}, Standing.REFUSE),
    ({"whose": "own_earlier", "tag": "verified"}, Standing.SILENT),
    ({"whose": "own_earlier", "tag": "missing", "registered_the_key": True}, Standing.ASK),
    ({"whose": "own_earlier", "tag": "missing"}, Standing.ASK),
    ({"whose": "own_earlier", "tag": "wrong"}, Standing.ASK),
    ({"whose": "own_earlier", "tag": "none"}, Standing.ASK),
    ({"whose": "own_earlier", "tag": "verified", "known_before": False}, Standing.SILENT),
    ({"whose": "own_earlier", "tag": "wrong", "known_before": False}, Standing.ASK),
    ({"whose": "own_earlier", "tag": "verified", "reported": True}, Standing.ASK),
    ({"reported": True}, Standing.ASK),
    ({"reported": True, "known_before": False}, Standing.ASK),
    ({"whose": "gone"}, Standing.ASK),
    ({"whose": "gone", "reported": True}, Standing.ASK),
    ({"whose": "gone", "known_before": False}, Standing.ASK),
    ({"tag": "verified", "known_before": False}, Standing.ASK),
])
def test_standing_follows_the_table(changes: dict, expected: Standing) -> None:
    assert standing(facts(**changes)) is expected
