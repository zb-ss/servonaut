"""Tests for making and using a vault's own recovery key in the second format."""

from __future__ import annotations

import base64
import dataclasses
import json
import pickle
from functools import partial
from typing import Any

import pytest

from servonaut.services.vault import crypto, crypto_v2, hybrid_kem
from servonaut.services.vault import recovery_key_v2 as rk
from servonaut.services.vault.chain import VaultRefused
from servonaut.services.vault.formats import recovery_keys_digest
from servonaut.services.vault.identity_keys import OwnRecord
from servonaut.services.vault.rewrap_rule import Former, Member, Signers

from test_formats import (
    ALICE, BOB, ONE, SCOPE, TWO, V2, VAULT_ID, b64, chain_of, raw, forge, random_identity, upgraded_chain,
)
from test_format_upgrade import format1_chain

#: ``Signers`` for tests that are not about the remembered marks, which it requires.
Signers = partial(Signers, compromised_fingerprints=frozenset(), compromised_signing_keys=frozenset())

CHAIN = upgraded_chain()
KEY = raw(V2["vault"]["upgraded_record"]["vault_key_hex"])
STORED = V2["recovery_key"]
MALLORY = random_identity(66)
#: BOB made the current version and owns the vault; ALICE stands for another admin.
SIGNERS = Signers(members=(Member(BOB.with_keys, "owner"), Member(ALICE.with_keys, "admin")))


def refused(code: str, call, *args: Any, **kwargs: Any) -> None:
    with pytest.raises(rk.StepRefused) as error:
        call(*args, **kwargs)
    assert error.value.code == code


def make(chain=CHAIN, **changes: Any) -> rk.MadeRecoveryKey:
    given: dict[str, Any] = {
        "vault_key": KEY, "label": "office safe", "me": BOB, "is_owner": True,
        "own_record": OwnRecord.PUBLISHED, "exposed": False, "signers": SIGNERS, "note": None, "removal": None}
    given.update(changes)
    return rk.make_recovery_key(chain, **given)


def listed(made: rk.MadeRecoveryKey, **changes: Any) -> dict[str, Any]:
    """The record as the vault object lists it."""
    return {**made.registration, "owner_identity_id": BOB.identity_id, "revoked_at": None, **changes}


def find(text: str, records: list, **changes: Any) -> rk.FoundRecoveryKey:
    given: dict[str, Any] = {
        "chain": CHAIN, "records": records, "owners": [BOB.with_keys], "me": BOB, "is_owner": True,
        "own_record": OwnRecord.PUBLISHED, "exposed": False, "signers": SIGNERS}
    given.update(changes)
    return rk.find_recovery_key(text, **given)


def challenge_answer(made: rk.MadeRecoveryKey, **changes: Any) -> dict[str, Any]:
    grant = {**made.grant, "version": CHAIN.head.version, "granter_identity_id": BOB.identity_id}
    answer = {"escrow_id": made.facts.escrow_id, "version": CHAIN.head.version, "escrow_grant": grant,
              "challenge": {"value": b64(b"c" * 40), "expires_at": "2027-01-01T00:00:00Z"}}
    answer.update(changes)
    return answer


PINNED = {BOB.identity_id: BOB.with_keys}
FACTS = make().facts


def answer_challenge(found, response, *, pinned):
    """Both steps of a recovery, as the app takes them."""
    return rk.build_recovery(found, rk.open_challenge(found, response, givers=pinned))


def test_a_key_is_made_registered_and_used_again() -> None:
    made = make()
    assert made.printed.startswith("SVTR2-") and made.printed not in repr(made)
    assert made.registration["format"] == 2 and "enc_public_key" not in made.registration
    assert made.grant["escrow_id"] == made.facts.escrow_id
    found = find(made.printed.lower(), [listed(made)])
    assert found.escrow_id == made.facts.escrow_id and str(found.secret) not in repr(found)
    done = answer_challenge(found, challenge_answer(made), pinned=PINNED)
    assert done.vault_key == KEY and done.version == CHAIN.head.version
    assert set(done.body) == {"proof", "proof_signature", "grant", "owner_tag"}
    assert done.body["proof"] == b64(b"c" * 40)
    message = crypto_v2.escrow_proof_message(
        VAULT_ID, CHAIN.head.version, found.escrow_id, BOB.user_id, BOB.identity_id,
        BOB.with_keys.keys_fingerprint, b"c" * 40)
    assert crypto.verify(made.facts.proof_public_key, message,
                         base64.b64decode(done.body["proof_signature"]))
    grant = {**done.body["grant"], "version": done.version, "granter_identity_id": BOB.identity_id}
    assert TWO.open_grant(grant, CHAIN.head, BOB.with_keys, BOB) == KEY


def test_the_proof_of_the_vectors() -> None:
    record = {
        "escrow_id": STORED["escrow_id"], "label": STORED["label"], "owner_identity_id": BOB.identity_id,
        "kem_public_key": b64(raw(STORED["kem_public_key_hex"])),
        "proof_public_key": b64(raw(STORED["proof_public_key_hex"])),
        "signature": b64(raw(STORED["registration_signature_hex"]))}
    found = find(STORED["display"], [record], me=ALICE, owners=[BOB.with_keys])
    answer = {
        "escrow_id": STORED["escrow_id"], "version": 3,
        "escrow_grant": {"version": 3, "granter_identity_id": BOB.identity_id,
                         "sealed_private_key": b64(raw(STORED["sealed_key_hex"])),
                         "signature": b64(raw(STORED["grant_signature_hex"]))},
        "challenge": {"value": b64(raw(STORED["challenge_hex"]))}}
    done = answer_challenge(found, answer, pinned=PINNED)
    assert done.vault_key == KEY
    assert base64.b64decode(done.body["proof_signature"]).hex() == STORED["proof_signature_hex"]


@pytest.mark.parametrize(("changes", "code"), [
    ({"is_owner": False}, "owner_only"),
    ({"exposed": True}, "identity_exposed"),
    ({"exposed": None}, "identity_exposed"),
    ({"own_record": OwnRecord.NOT_PUBLISHED}, "own_keys_missing"),
    ({"own_record": OwnRecord.DAMAGED}, "own_keys_missing"),
])
def test_no_key_is_shown_or_used_when_it_cannot_work(changes: dict, code: str) -> None:
    made = make()
    refused(code, make, **changes)
    refused(code, find, made.printed, [listed(made)], **changes)


def test_the_library_is_needed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(hybrid_kem, "is_usable", lambda: False)
    refused("kem_unavailable", make)


def test_an_older_vault_has_other_recovery_keys() -> None:
    old = ONE.new_version(vault_id=VAULT_ID, scope=SCOPE, creator=BOB)
    chain = chain_of([old.record], vault_id=VAULT_ID, scope=SCOPE, creator=BOB)
    refused("older_format", make, chain)


def test_a_personal_vault_of_another_account_is_not_ours() -> None:
    born = TWO.new_version(vault_id=VAULT_ID, scope=f"user:{ALICE.user_id}", creator=ALICE)
    chain = chain_of([born.record], vault_id=VAULT_ID, scope=f"user:{ALICE.user_id}", creator=ALICE)
    refused("owner_only", make, chain, vault_key=born.vault_key)


@pytest.mark.parametrize("label", ["", " safe", "safe ", "a" * 101, "a\nb", None])
def test_a_label_is_checked_before_a_key_exists(label: Any) -> None:
    refused("label_invalid", make, label=label)


def test_the_longest_label_is_taken() -> None:
    assert make(label="a" * 100).facts.label == "a" * 100


def test_no_key_for_another_vault_key_or_under_a_creator_who_left() -> None:
    with pytest.raises(crypto.IntegrityError):
        make(vault_key=b"x" * 32)
    with pytest.raises(VaultRefused) as error:
        make(signers=Signers(members=(Member(ALICE.with_keys, "admin"),), former=(Former(BOB.with_keys),)))
    assert error.value.code == "creator_left"


@pytest.mark.parametrize(("text", "vault_format", "code"), [
    (crypto.format_recovery_key(b"k" * 32), 2, "identity_recovery_key_typed"),
    (crypto.format_recovery_key(b"k" * 32), 1, "identity_recovery_key_typed"),
    (crypto.format_recovery_key(b"k" * 32, prefix="SVTR1"), 2, "format1_recovery_key_typed"),
    (crypto_v2.format_vault_recovery_key(b"k" * 32), 1, "format2_recovery_key_typed"),
    ("SVTR2-AAAAA", 2, "recovery_key_unreadable"),
    ("hello", 2, "recovery_key_unreadable"),
    ("", 2, "recovery_key_unreadable"),
    (None, 2, "recovery_key_unreadable"),
])
def test_a_key_of_another_kind_says_which_it_is(text: Any, vault_format: int, code: str) -> None:
    refused(code, rk.typed_key, text, vault_format=vault_format)


def test_both_formats_of_typed_keys_are_read() -> None:
    for vault_format, prefix in ((1, "SVTR1"), (2, "SVTR2")):
        text = f"  {crypto.format_recovery_key(b'k' * 32, prefix=prefix).lower()} "
        assert rk.typed_key(text, vault_format=vault_format) == b"k" * 32


def test_wrong_key_removed_key_and_unlisted_key_differ() -> None:
    made, other = make(), make()
    refused("recovery_key_wrong", find, other.printed, [listed(made)])
    refused("recovery_key_wrong", find, other.printed, [listed(made)], remembered=[made.facts])
    refused("recovery_key_removed", find, made.printed, [], remembered=[made.facts])
    refused("recovery_key_removed", find, made.printed, [listed(made, revoked_at="2027-01-01T00:00:00Z")])
    refused("recovery_key_wrong", find, made.printed, [],
            remembered=[forge(made.facts, vault_id="another")])
    refused("recovery_not_current", find, made.printed, [listed(made)], usable_ids=[])
    assert find(made.printed, [listed(made)], usable_ids=[made.facts.escrow_id])


def test_the_right_record_is_picked_among_several_and_broken_ones() -> None:
    made, other = make(), make()
    records = [None, {}, {"kem_public_key": "!", "escrow_id": 1}, {**listed(other), "escrow_id": "x"},
               listed(other), listed(made)]
    assert find(made.printed, records).escrow_id == made.facts.escrow_id


@pytest.mark.parametrize("changes", [
    {"label": "other"}, {"signature": b64(b"s" * 64)}, {"proof_public_key": b64(b"p" * 32)},
])
def test_a_record_that_does_not_verify_is_not_used(changes: dict) -> None:
    made = make()
    refused("recovery_record_invalid", find, made.printed, [listed(made, **changes)])


@pytest.mark.parametrize("owners", [[], [ALICE.with_keys]])
def test_the_typed_key_is_enough_without_the_owner(owners: list) -> None:
    """A computer added after the owner's reset has no pin of the earlier identity."""
    made = make()
    found = find(made.printed, [listed(made, signature=b64(b"s" * 64))], owners=owners)
    assert not found.recovery.owner_verified
    assert answer_challenge(found, challenge_answer(made), pinned=PINNED).vault_key == KEY
    assert find(made.printed, [listed(made)]).recovery.owner_verified


def test_a_record_with_another_proof_key_is_refused_without_the_owner_too() -> None:
    made = make()
    refused("recovery_record_invalid", find, made.printed,
            [listed(made, proof_public_key=b64(b"p" * 32))], owners=[])


def test_only_the_reduced_older_part_takes_no_recovery_key() -> None:
    refused("update_needed", make, forge(CHAIN, update_needed=True))


def test_no_shortcut_to_a_found_key_or_a_recovery() -> None:
    made = make()
    found = find(made.printed, [listed(made)])
    done = answer_challenge(found, challenge_answer(made), pinned=PINNED)
    for value in (found, done):
        refused("not_checked", dataclasses.replace, value)
        with pytest.raises(TypeError):
            pickle.dumps(value)


@pytest.mark.parametrize(("changes", "code"), [
    ({"escrow_id": "other"}, "recovery_challenge_invalid"),
    ({"escrow_grant": None}, "recovery_challenge_invalid"),
    ({"challenge": None}, "recovery_challenge_invalid"),
    ({"challenge": {"value": b64(b"c" * 39)}}, "recovery_challenge_invalid"),
    ({"challenge": {"value": b64(b"c" * 41)}}, "recovery_challenge_invalid"),
    ({"challenge": {"sealed": b64(b"c" * 40)}}, "recovery_challenge_invalid"),
    ({"version": 2}, "recovery_not_current"),
    ({"version": "3"}, "recovery_not_current"),
    ({"version": 4}, "vault_moved_on"),
])
def test_an_answer_that_is_not_the_expected_one(changes: dict, code: str) -> None:
    made = make()
    found = find(made.printed, [listed(made)])
    refused(code, answer_challenge, found, challenge_answer(made, **changes), pinned=PINNED)


def test_a_grant_of_another_version_granter_key_or_vault_is_refused() -> None:
    made, other = make(), make()
    found = find(made.printed, [listed(made)])

    def answer(**grant: Any) -> dict[str, Any]:
        base = challenge_answer(made)
        base["escrow_grant"].update(grant)
        return base

    refused("recovery_not_current", answer_challenge, found, answer(version=2), pinned=PINNED)
    refused("recovery_granter_unknown", answer_challenge, found,
            answer(granter_identity_id=MALLORY.identity_id), pinned=PINNED)
    refused("recovery_granter_unknown", answer_challenge, found, answer(), pinned={})
    for swapped in (
        {"sealed_private_key": other.grant["sealed_private_key"], "signature": other.grant["signature"]},
        {"signature": other.grant["signature"]},
        {"sealed_private_key": b64(b"x" * 1714)},
    ):
        refused("recovery_grant_invalid", answer_challenge, found, answer(**swapped), pinned=PINNED)


def test_a_grant_of_another_vault_key_is_refused() -> None:
    """Well signed, but what it holds does not fit the version's commitment."""
    made = make()
    version = CHAIN.head
    info = crypto_v2.escrow_seal_info(
        VAULT_ID, version.scope, version.version, version.key_commitment, made.facts.escrow_id,
        made.facts.public_key)
    sealed = hybrid_kem.seal(b"w" * 32, made.facts.public_key, info)
    grant = {"sealed_private_key": b64(sealed), "signature": BOB.sign(
        TWO.recovery_grant_message(version, made.facts, sealed, BOB.identity_id))}
    answer = challenge_answer(made)
    answer["escrow_grant"].update(grant)
    refused("recovery_grant_invalid", answer_challenge, find(made.printed, [listed(made)]), answer,
            pinned=PINNED)


def test_nothing_else_is_written_before_the_rotation() -> None:
    made = make()
    done = answer_challenge(find(made.printed, [listed(made)]), challenge_answer(made), pinned=PINNED)
    refused("rotate_first", rk.require_rotated_since, done, CHAIN)
    refused("rotate_first", rk.require_no_rotation_owed, done.owed, CHAIN)
    refused("other_vault", rk.require_rotated_since, done, forge(CHAIN, vault_id="another"))
    rk.require_no_rotation_owed(None, CHAIN)
    newer = forge(CHAIN, versions=(*CHAIN.versions, forge(CHAIN.head, version=4)))
    rk.require_rotated_since(done, newer)


def test_only_checked_values_are_used() -> None:
    made = make()
    refused("not_checked", answer_challenge, {}, challenge_answer(made), pinned=PINNED)
    refused("not_checked", rk.FoundRecoveryKey, made.facts, CHAIN, BOB, b"s")
    refused("not_checked", make, {})


def test_only_what_contradicts_is_an_integrity_error() -> None:
    assert isinstance(rk.RecoveryRefused("recovery_grant_invalid"), crypto.IntegrityError)
    assert not isinstance(rk.RecoveryRefused("owner_only"), crypto.IntegrityError)


def test_every_code_has_a_sentence() -> None:
    assert all(rk.RecoveryRefused(code).args[0] for code in rk.RecoveryRefused.texts)


def test_the_rotation_after_a_recovery_covers_the_key_used() -> None:
    made = make()
    done = answer_challenge(find(made.printed, [listed(made)], owners=[]), challenge_answer(made),
                               pinned=PINNED)
    note = rk.RotationOwed(**dataclasses.asdict(done.owed))  # as read back from the state
    plan = rotation([listed(made)], owners=[], note=note)
    (key,) = plan.seal
    assert key.public_key == made.facts.public_key and not key.owner_verified
    assert TWO.seal_recovery_grant(KEY, CHAIN.head, key, BOB)["escrow_id"] == made.facts.escrow_id


@pytest.mark.parametrize("note", [{}, "owed", rk.RotationOwed("v", 0, "e", b"", 1),
                                  rk.RotationOwed("v", "1", "e", b"", 1)])
def test_a_damaged_note_is_ours_and_lets_nothing_be_written(note) -> None:
    with pytest.raises(VaultRefused) as error:
        rk.require_no_rotation_owed(note, CHAIN)
    assert error.value.code == "local_state"


@pytest.mark.parametrize("damaged", [
    {"kem_public_key": b64(b"short")}, {"kem_public_key": 7}, {"kem_public_key": "not base64!"},
    {"kem_public_key": None}, {"escrow_id": "x"}, {"escrow_id": 1},
])
def test_a_damaged_record_before_the_right_one_is_passed_over(damaged: dict) -> None:
    made = make()
    records = [listed(made, **damaged), listed(made)]
    assert find(made.printed, records).escrow_id == made.facts.escrow_id


def test_the_revocation_counts_only_on_a_record_that_verifies() -> None:
    made = make()
    removed = "2027-01-01T00:00:00Z"
    broken = listed(made, proof_public_key=b64(b"p" * 32), revoked_at=removed)
    refused("recovery_record_invalid", find, made.printed, [broken])
    for records in ([listed(made, revoked_at=removed), listed(made)], [broken, listed(made)]):
        assert find(made.printed, records).escrow_id == made.facts.escrow_id


@pytest.mark.parametrize("join", [" ", "", "  "])
@pytest.mark.parametrize(("text", "code"), [
    (crypto.format_recovery_key(b"k" * 32), "identity_recovery_key_typed"),
    (crypto.format_recovery_key(b"k" * 32, prefix="SVTR1"), "format1_recovery_key_typed"),
])
def test_the_kind_of_a_key_is_named_however_it_is_typed(text: str, code: str, join: str) -> None:
    refused(code, rk.typed_key, join.join(text.split("-")).lower(), vault_format=2)


def test_a_new_key_is_tried_with_its_printed_text(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(rk, "typed_key", lambda text, *, vault_format: b"w" * 32)
    with pytest.raises(VaultRefused):
        make()


@pytest.mark.parametrize("is_owner", [1, "yes", None])
def test_the_owner_is_said_with_a_plain_yes(is_owner) -> None:
    refused("owner_only", make, is_owner=is_owner)


def test_the_grant_to_oneself_names_the_caller() -> None:
    made = make()
    done = answer_challenge(find(made.printed, [listed(made)]), challenge_answer(made), pinned=PINNED)
    assert done.body["grant"]["recipient_identity_id"] == BOB.identity_id
    assert done.body["grant"]["recipient_user_id"] == BOB.user_id


def proof_of(made: rk.MadeRecoveryKey, by=BOB, **changes: Any) -> dict[str, Any]:
    """What the service shows of a grant: its signature and the hash of the sealed key."""
    sealed = base64.b64decode(made.grant["sealed_private_key"])
    message = TWO.recovery_grant_message(CHAIN.head, made.facts, sealed, by.identity_id)
    return {"version": CHAIN.head.version, "granter_identity_id": by.identity_id, "signature": by.sign(message),
            "sealed_key_sha256": b64(crypto.sha256(sealed)), **changes}


def test_the_message_is_the_same_from_the_key_and_from_its_hash() -> None:
    sealed = raw(STORED["sealed_key_hex"])
    version = CHAIN.head
    args = (VAULT_ID, version.scope, version.version, version.key_commitment, STORED["escrow_id"],
            raw(STORED["kem_public_key_hex"]))
    assert crypto_v2.escrow_grant_message(*args, sealed, BOB.identity_id) == \
        crypto_v2.escrow_grant_message_of_hash(*args, crypto.sha256(sealed), BOB.identity_id)


def proven(made: rk.MadeRecoveryKey, signers: Signers = SIGNERS, keys=None, **changes: Any) -> frozenset:
    return rk.proven_recovery_keys(
        CHAIN, keys=[made.facts] if keys is None else keys, records=[listed(made, **changes)], signers=signers)


def test_only_a_proof_of_the_current_grant_counts() -> None:
    made = make()
    assert proven(made, grant_proof=proof_of(made)) == {made.facts.escrow_id}
    assert proven(made) == proven(made, grant_proof=None) == frozenset()
    assert proven(made, grant_proof=proof_of(made, version=2)) == frozenset()
    assert proven(made, grant_proof=proof_of(made, by=MALLORY)) == frozenset()
    bad = Signers(members=(Member(BOB.with_keys, "owner", compromised=True),))
    assert proven(made, bad, grant_proof=proof_of(made)) == frozenset()
    assert proven(made, grant_proof=proof_of(made), revoked_at="2027-01-01T00:00:00Z") == frozenset()
    assert proven(made, keys=[], grant_proof=proof_of(made)) == frozenset()


@pytest.mark.parametrize("changes", [
    {"signature": b64(b"s" * 64)}, {"signature": "!"}, {"sealed_key_sha256": b64(b"h" * 32)},
    {"sealed_key_sha256": "ab" * 32}, {"sealed_key_sha256": None}, {"version": "3"},
    {"granter_identity_id": None},
])
def test_a_wrong_proof_is_refused_and_not_read_as_none(changes: dict) -> None:
    made = make()
    with pytest.raises(VaultRefused) as error:
        proven(made, grant_proof=proof_of(made, **changes))
    assert error.value.code == "grant_proof_invalid" and isinstance(error.value, crypto.IntegrityError)


@pytest.mark.parametrize("proof", ["yes", 1, []])
def test_a_proof_of_another_shape_is_refused(proof) -> None:
    with pytest.raises(VaultRefused):
        proven(make(), grant_proof=proof)


def listed_digest(record: dict) -> "bytes | None":
    return rk._listed_digest(record)


def answered(answers: dict, shown, records: list) -> dict:
    """Answers by id, as answers to the questions shown.

    For a key nobody was asked about, the question is the shortest one of its
    listed keys; only a no counts there.
    """
    by_question = {}
    for identifier, answer in answers.items():
        questions = [q for q in shown if q.escrow_id == identifier]
        questions = questions or [
            rk.RecoveryKeyQuestion(identifier, None, None, keys_digest=listed_digest(record))
            for record in records if isinstance(record, dict) and record.get("escrow_id") == identifier
        ]
        by_question.update({question: answer for question in questions})
    return by_question


def rotation(records: list, **changes: Any) -> rk.RecoveryRotation:
    given: dict[str, Any] = {
        "records": records, "owners": [BOB.with_keys], "signers": SIGNERS, "may_remove": True, "removed_ids": [],
        "known": {}, "note": None}
    given.update(changes)
    if given["removed_ids"]:  # noted as they are listed, unless a test says otherwise
        given.setdefault("removed_as", rk.listed_digests(records))
    answers = given.pop("answers", None)
    if answers:
        given["answers"] = answered(answers, rk.recovery_keys_at_rotation(CHAIN, **given).questions, records)
    return rk.recovery_keys_at_rotation(CHAIN, **given)


def plain(questions) -> tuple:
    """Questions without the digest and the signer, which a checked record carries."""
    return tuple(dataclasses.replace(question, keys_digest=None, signed_by=None) for question in questions)


def known_key(made: rk.MadeRecoveryKey, label: str = "office safe") -> rk.KnownRecoveryKey:
    digest = recovery_keys_digest(made.facts.public_key, made.facts.proof_public_key)
    return rk.KnownRecoveryKey(label, "2027-01-01", digest)


def test_a_proven_key_is_sealed_to_unasked_and_the_others_are_asked_about() -> None:
    good, open_ = make(), make(label="drawer")
    records = [listed(good, grant_proof=proof_of(good)), listed(open_, created_at="2027-01-02T00:00:00Z")]
    plan = rotation(records)
    assert plan.step is rk.RotationStep.ASK and plan.seal == ()
    assert plain(plan.questions) == (rk.RecoveryKeyQuestion(open_.facts.escrow_id, "drawer", "2027-01-02T00:00:00Z"),)
    yes = rotation(records, answers={open_.facts.escrow_id: True})
    assert yes.step is rk.RotationStep.ROTATE
    assert {key.escrow_id for key in yes.seal} == {good.facts.escrow_id, open_.facts.escrow_id}


@pytest.mark.parametrize("is_owner, step", [
    (True, rk.RotationStep.REMOVE_FIRST), (False, rk.RotationStep.ASK_OWNER), (1, rk.RotationStep.ASK_OWNER),
])
def test_a_no_depends_on_who_can_remove(is_owner, step) -> None:
    made = make()
    plan = rotation([listed(made)], may_remove=is_owner, answers={made.facts.escrow_id: False})
    assert (plan.step, plan.seal, plan.declined) == (step, (), (made.facts.escrow_id,))


@pytest.mark.parametrize("answer", ["yes", 1, None, 0, ""])
def test_only_a_plain_yes_or_no_answers(answer) -> None:
    made = make()
    assert rotation([listed(made)], answers={made.facts.escrow_id: answer}).step is rk.RotationStep.ASK


def test_keys_that_are_never_sealed_to() -> None:
    made = make()
    proof = proof_of(made)
    record, identifier = listed(made, grant_proof=proof), made.facts.escrow_id
    removed = rotation([record], removed_ids=[identifier], answers={identifier: True})
    assert (removed.step, removed.seal, removed.questions, removed.left_out) == (
        rk.RotationStep.ROTATE, (), (), (identifier,))
    gone = rotation([listed(made, revoked_at="2027-01-01T00:00:00Z")])
    assert (gone.step, gone.seal, gone.left_out, gone.questions) == (rk.RotationStep.ROTATE, (), (), ())


def test_the_key_of_a_recovery_is_sealed_to_unasked() -> None:
    made = make()
    done = answer_challenge(find(made.printed, [listed(made)]), challenge_answer(made), pinned=PINNED)
    plan = rotation([listed(made)], owners=[], note=done.owed)
    assert plan.step is rk.RotationStep.ROTATE and [key.escrow_id for key in plan.seal] == [made.facts.escrow_id]
    assert rotation([listed(made)], note=done.owed, removed_ids=[made.facts.escrow_id]).seal == ()
    refused("other_vault", rotation, [listed(made)], note=dataclasses.replace(done.owed, vault_id="x"))


@pytest.mark.parametrize("record", [None, {}, {"escrow_id": 1}, {"escrow_id": "x"}, {"escrow_id": ""}])
def test_a_record_without_a_usable_id_stops_the_rotation(record) -> None:
    refused("recovery_record_invalid", rotation, [record])


def test_the_same_record_twice_is_one_key() -> None:
    made = make()
    assert len(rotation([listed(made), listed(made)]).questions) == 1


def broken(kind: str) -> tuple[rk.MadeRecoveryKey, list[dict], str, "str | None"]:
    """A recovery key that cannot be checked: its records, the problem and the label shown."""
    made = make(label="drawer")
    if kind == "record":
        return made, [listed(made, signature=b64(b"s" * 64))], "recovery_record_invalid", None
    if kind == "two records":
        return made, [listed(made), listed(made, label="other")], "recovery_record_invalid", None
    raise AssertionError(kind)


@pytest.mark.parametrize("kind", ["record", "two records"])
@pytest.mark.parametrize("is_owner, step", [
    (True, rk.RotationStep.REMOVE_FIRST), (False, rk.RotationStep.ASK_OWNER),
])
def test_a_key_that_cannot_be_checked_is_asked_about_and_only_a_no_goes_on(kind, is_owner, step) -> None:
    good = make()
    bad, records, problem, label = broken(kind)
    records = [listed(good, grant_proof=proof_of(good)), *records]
    identifier = bad.facts.escrow_id
    expected = (rk.RecoveryKeyQuestion(identifier, label, None, problem),)
    for answers in ({}, {identifier: True}):
        plan = rotation(records, may_remove=is_owner, answers=answers)
        assert (plan.step, plain(plan.questions), plan.seal) == (rk.RotationStep.ASK, expected, ())
    no = rotation(records, may_remove=is_owner, answers={identifier: False})
    assert (no.step, no.declined, no.seal) == (step, (identifier,), ())
    removed = rotation(records, may_remove=is_owner, removed_ids=[identifier])
    if kind == "two records":  # a removal goes by the id, so it can't be sent again unasked
        assert (removed.step, removed.seal, removed.left_out) == (rk.RotationStep.ASK, (), ())
    elif is_owner:
        assert removed.step is rk.RotationStep.ROTATE
        assert [key.escrow_id for key in removed.seal] == [good.facts.escrow_id]
    else:
        assert (removed.step, removed.seal, removed.left_out) == (
            rk.RotationStep.OWNER_MUST_REMOVE, (), (identifier,))


@pytest.mark.parametrize("noted, problem", [
    ("the same keys", None), ("other keys", "record_changed"), ("nothing", "listed_again"),
    ("keys that can't be read", "recovery_record_invalid"),
])
def test_a_removed_key_goes_again_unasked_only_with_the_keys_it_had(noted: str, problem: "str | None") -> None:
    made = make()
    identifier, records = made.facts.escrow_id, [listed(made, grant_proof=proof_of(made))]
    if noted == "keys that can't be read":
        records[0]["kem_public_key"] = "?"
    digest = b"o" * 32 if noted == "other keys" else rk.listed_digests(records)[identifier]
    removed_as = {} if noted == "nothing" else {identifier: digest}

    def plan(**kwargs):
        return rotation(records, removed_ids=[identifier], removed_as=removed_as, **kwargs)

    if problem is None:
        assert (plan().step, plan().left_out) == (rk.RotationStep.ROTATE, (identifier,))
        return
    asked = plan()
    assert (asked.step, asked.left_out, asked.seal) == (rk.RotationStep.ASK, (), ())
    assert [question.problem for question in asked.questions] == [problem]
    assert plan(answers={identifier: True}).step is rk.RotationStep.ASK  # it never gets the vault key
    assert plan(answers={identifier: False}).declined == (identifier,)


def test_a_no_to_keys_that_cannot_be_read_is_for_no_others() -> None:
    made = make()
    identifier = made.facts.escrow_id
    asked = rotation([listed(made, kem_public_key="?")])
    answers = {question: False for question in asked.questions}

    def plan(kem: str) -> rk.RecoveryRotation:
        return rk.recovery_keys_at_rotation(
            CHAIN, records=[listed(made, kem_public_key=kem, label="other")], owners=[BOB.with_keys],
            signers=SIGNERS, may_remove=True, removed_ids=[], known={}, note=None, answers=answers)

    assert plan("?").declined == (identifier,)
    assert (plan("!").step, plan("!").declined) == (rk.RotationStep.ASK, ())


@pytest.mark.parametrize("damage", [{"signature": b64(b"s" * 64)}, {"sealed_key_sha256": "ab" * 32}])
def test_a_wrong_proof_is_asked_about_and_a_yes_seals(damage: dict) -> None:
    made = make(label="drawer")
    identifier = made.facts.escrow_id
    records = [listed(made, grant_proof=proof_of(made, **damage))]
    asked = rotation(records)
    assert (asked.step, asked.seal) == (rk.RotationStep.ASK, ())
    assert plain(asked.questions) == (rk.RecoveryKeyQuestion(identifier, "drawer", None, "grant_proof_invalid"),)
    yes = rotation(records, answers={identifier: True})
    assert yes.step is rk.RotationStep.ROTATE and [key.escrow_id for key in yes.seal] == [identifier]
    no = rotation(records, answers={identifier: False})
    assert (no.step, no.declined, no.seal) == (rk.RotationStep.REMOVE_FIRST, (identifier,), ())
    with pytest.raises(VaultRefused):
        rk.proven_recovery_keys(CHAIN, keys=[made.facts], records=records, signers=SIGNERS)


@pytest.mark.parametrize("kind", ["record", "two records", "unknown owner"])
def test_a_question_says_what_this_computer_verified_before(kind: str) -> None:
    owners: list = [BOB.with_keys]
    if kind == "unknown owner":
        made, owners = make(label="drawer"), []
        records = [listed(made, label="what the service says")]
    else:
        made, records, _problem, _label = broken(kind)
    identifier = made.facts.escrow_id
    known = {identifier: known_key(made)}
    (before,) = rotation(records, owners=owners, known=known).questions
    (never,) = rotation(records, owners=owners, known={"another": known[identifier]}).questions
    assert (before.known_label, never.known_label) == ("office safe", None)
    assert before.label is None


def test_only_keys_sealed_to_or_known_already_are_handed_back_to_be_remembered() -> None:
    good, drawer, forged = make(), make(label="drawer"), make(label="forged")
    records = [
        listed(good, grant_proof=proof_of(good)), listed(drawer), listed(forged, signature=b64(b"s" * 64))]
    assert rotation(records).verified == ()  # asked: nothing was sealed
    known = {drawer.facts.escrow_id: known_key(drawer, "drawer")}
    assert [k.escrow_id for k in rotation(records, known=known).verified] == [drawer.facts.escrow_id]
    assert rotation(records, known=known, answers={drawer.facts.escrow_id: False}).verified == ()
    two = records[:2]
    sealed = rotation(two, answers={drawer.facts.escrow_id: True})
    assert {k.escrow_id for k in sealed.verified} == {good.facts.escrow_id, drawer.facts.escrow_id}


def test_a_key_that_was_only_shown_is_asked_about_as_new_again() -> None:
    drawer = make(label="drawer")
    first = rotation([listed(drawer)])
    assert first.verified == () and first.questions[0].known_label is None


def test_a_new_key_is_shown_with_the_start_of_its_id() -> None:
    made = make()
    assert made.short_id == made.facts.escrow_id[:8] and len(made.short_id) == 8


@pytest.mark.parametrize("changes, once_removed", [
    ({"kem_public_key": "!"}, rk.RotationStep.ASK),  # keys that can't be read are never the ones noted
    ({"proof_public_key": b64(b"p" * 32)}, rk.RotationStep.ROTATE),
])
def test_the_key_just_used_is_removed_when_it_is_listed_with_other_keys(
    changes: dict, once_removed: rk.RotationStep,
) -> None:
    made = make()
    done = answer_challenge(find(made.printed, [listed(made)]), challenge_answer(made), pinned=PINNED)
    identifier = made.facts.escrow_id
    records = [listed(made, **changes)]
    for owners in ([], [BOB.with_keys]):
        plan = rotation(records, owners=owners, note=done.owed)
        assert (plan.step, plan.seal, plan.questions) == (rk.RotationStep.REMOVE_FIRST, (), ())
        assert plan.other_keys == (identifier,)
    after = rotation(records, note=done.owed, removed_ids=[identifier])
    assert (after.step, after.seal) == (once_removed, ())
    # Removing it changes nothing of the note: a new version is still owed.
    with pytest.raises(rk.RecoveryRefused):
        rk.require_no_rotation_owed(done.owed, CHAIN)


@pytest.mark.parametrize("proof", [{}, [], "", 0])
def test_only_a_missing_proof_reads_as_none(proof) -> None:
    made = make()
    with pytest.raises(VaultRefused):
        TWO.verify_grant_proof(listed(made, grant_proof=proof), CHAIN.head, made.facts, BOB.with_keys)
    assert not TWO.verify_grant_proof(listed(made), CHAIN.head, made.facts, BOB.with_keys)


def test_asking_for_proven_keys_still_refuses_a_bad_record() -> None:
    made = make()
    with pytest.raises(VaultRefused):
        proven(made, grant_proof=proof_of(made, signature=b64(b"s" * 64)))


def test_a_vault_that_cannot_be_rotated_here_is_named() -> None:
    refused("update_needed", rk.recovery_keys_at_rotation, forge(CHAIN, update_needed=True), records=[], known={},
            owners=[], signers=SIGNERS, may_remove=True, removed_ids=[], note=None)


# --- Whose proof counts -----------------------------------------------------


@pytest.mark.parametrize("signers", [
    Signers(members=(Member(BOB.with_keys, "owner"), Member(ALICE.with_keys, "member"))),
    Signers(members=(Member(BOB.with_keys, "owner"), Member(ALICE.with_keys, "viewer"))),
    Signers(members=(Member(BOB.with_keys, "owner"), Member(ALICE.with_keys, "admin", retired=True))),
    Signers(members=(Member(BOB.with_keys, "owner"), Member(ALICE.with_keys, "admin", compromised=True))),
    Signers(members=(Member(BOB.with_keys, "owner"), Member(ALICE.with_keys, "admin")),
            awaiting_approval=frozenset({ALICE.user_id})),
    Signers(members=(Member(BOB.with_keys, "owner"),), former=(Former(ALICE.with_keys),)),
], ids=["member", "viewer", "retired", "compromised", "awaiting approval", "left"])
def test_a_proof_of_somebody_who_could_not_have_granted_is_no_proof(signers: Signers) -> None:
    made = make()
    for proof in (proof_of(made, by=ALICE), proof_of(made, by=ALICE, signature=b64(b"s" * 64))):
        assert proven(made, signers, grant_proof=proof) == frozenset()
        plan = rotation([listed(made, grant_proof=proof)], signers=signers)
        assert [(q.escrow_id, q.problem) for q in plan.questions] == [(made.facts.escrow_id, None)]


def test_a_proof_of_a_current_admin_counts() -> None:
    made = make()
    assert proven(made, grant_proof=proof_of(made, by=ALICE)) == {made.facts.escrow_id}


def test_a_no_wins_over_a_proof_and_over_the_recovery() -> None:
    made = make()
    identifier = made.facts.escrow_id
    record = listed(made, grant_proof=proof_of(made))
    done = answer_challenge(find(made.printed, [listed(made)]), challenge_answer(made), pinned=PINNED)
    for note_ in (None, done.owed):
        plan = rotation([record], note=note_, answers={identifier: False})
        assert (plan.step, plan.seal, plan.declined) == (rk.RotationStep.REMOVE_FIRST, (), (identifier,))


@pytest.mark.parametrize("is_owner, step", [
    (True, rk.RotationStep.REMOVE_FIRST), (False, rk.RotationStep.ASK_OWNER),
])
def test_a_key_of_an_unknown_owner_is_asked_about_and_only_a_no_goes_on(is_owner, step) -> None:
    made = make(label="drawer")
    identifier = made.facts.escrow_id
    records = [listed(made, grant_proof=proof_of(made), created_at="2027-01-02T00:00:00Z")]
    for answers in ({}, {identifier: True}):
        plan = rotation(records, owners=[ALICE.with_keys], may_remove=is_owner, answers=answers)
        assert (plan.step, plan.seal, plan.left_out) == (rk.RotationStep.ASK, (), ())
        assert plain(plan.questions) == (rk.RecoveryKeyQuestion(identifier, None, None, "owner_unknown"),)
    no = rotation(records, owners=[], may_remove=is_owner, answers={identifier: False})
    assert (no.step, no.declined, no.left_out) == (step, (identifier,), ())
    assert rk.RecoveryRefused.texts["owner_unknown"].startswith("this computer can't check who made")


# --- The note ---------------------------------------------------------------

NOTE = rk.RotationOwed(VAULT_ID, CHAIN.head.version, STORED["escrow_id"], b"d" * 32, BOB.user_id)


@pytest.mark.parametrize("changes", [
    {"vault_id": ""}, {"vault_id": 1}, {"version": True}, {"version": 0}, {"escrow_id": ""},
    {"escrow_id": None}, {"keys_digest": "d" * 32}, {"keys_digest": b"d"},
])
def test_every_part_of_a_note_is_checked_wherever_it_is_read(changes: dict) -> None:
    damaged = dataclasses.replace(NOTE, **changes)
    refused_local = [
        lambda: rk.require_no_rotation_owed(damaged, CHAIN),
        lambda: rotation([], note=damaged),
    ]
    for call in refused_local:
        with pytest.raises(VaultRefused) as error:
            call()
        assert error.value.code == "local_state"


def test_a_note_about_an_earlier_version_no_longer_seals_to_its_key() -> None:
    made = make()
    done = answer_challenge(find(made.printed, [listed(made)]), challenge_answer(made), pinned=PINNED)
    old = dataclasses.replace(done.owed, version=CHAIN.head.version - 1)
    plan = rotation([listed(made)], note=old)
    assert plan.step is rk.RotationStep.ASK and plan.seal == ()
    assert rotation([listed(made)], owners=[], note=old).questions[0].problem == "owner_unknown"


def test_a_removal_owes_a_change_of_the_key_too() -> None:
    removal = removal_note(CHAIN.head.version)
    refused("rotate_first", rk.require_no_rotation_owed, removal, CHAIN)
    # A newer version may be another computer's, sealed to the removed key.
    older = dataclasses.replace(removal, version=CHAIN.head.version - 1)
    refused("rotate_first", rk.require_no_rotation_owed, older, CHAIN)


# --- Copies and removal dates -----------------------------------------------


@pytest.mark.parametrize("first", ["unsigned", "signed"])
def test_a_recovery_takes_the_copy_the_owner_signed(first: str) -> None:
    made = make(label="drawer")
    unsigned = listed(made, owner_identity_id=ALICE.identity_id, label="the service's words")
    records = [unsigned, listed(made)] if first == "unsigned" else [listed(made), unsigned]
    found = find(made.printed, records)
    assert (found.recovery.label, found.recovery.owner_verified) == ("drawer", True)


@pytest.mark.parametrize("said", [False, 0, "", [], True, 7])
def test_a_removal_date_that_is_no_text_is_neither_live_nor_removed(said) -> None:
    made = make()
    record = listed(made, revoked_at=said, grant_proof=proof_of(made))
    plan = rotation([record])
    assert plan.step is rk.RotationStep.ASK and plan.seal == ()
    assert [q.problem for q in plan.questions] == ["recovery_record_invalid"]
    assert proven(made, grant_proof=proof_of(made), revoked_at=said) == frozenset()
    refused("recovery_record_invalid", find, made.printed, [record])


def test_a_missing_removal_date_is_live() -> None:
    made = make()
    record = listed(made, grant_proof=proof_of(made))
    del record["revoked_at"]
    assert [key.escrow_id for key in rotation([record]).seal] == [made.facts.escrow_id]


def test_the_key_of_a_recovery_with_an_unreadable_removal_date_is_not_sealed_to() -> None:
    made = make()
    done = answer_challenge(find(made.printed, [listed(made)]), challenge_answer(made), pinned=PINNED)
    for said in (False, "x"):
        assert rotation([listed(made, revoked_at=said)], note=done.owed).seal == ()


def removal_note(version: int) -> rk.RemovalOwed:
    return rk.RemovalOwed(VAULT_ID, version, BOB.user_id, frozenset({"gone"}))


# --- What an opening owes ---------------------------------------------------

_MADE: dict[str, rk.MadeRecoveryKey] = {}


def made_key(name: str) -> rk.MadeRecoveryKey:
    """One key of the owner under *name*, the same at every use."""
    return _MADE.setdefault(name, make(label=name))


def ident(name: str) -> str:
    return made_key(name).facts.escrow_id


def digest_of(name: str) -> bytes:
    facts = made_key(name).facts
    return recovery_keys_digest(facts.public_key, facts.proof_public_key)


def owed(
    *names: str, chain=CHAIN, granted: tuple = (), registered_here=(), removed_ids=(), answers=None, known=None,
    records=None, **changes: Any,
) -> rk.OwedRecovery:
    listing = [
        listed(made_key(name), **({"grant_proof": proof_of(made_key(name))} if name in granted else {}))
        for name in names
    ] if records is None else records
    given: dict[str, Any] = {
        "me": BOB, "is_owner": True, "had_recovery_key": True, "records": listing,
        "registered_here": {ident(name): digest_of(name) for name in registered_here},
        "removed_ids": [ident(name) for name in removed_ids],
        "known": {ident(name): value for name, value in (known or {}).items()},
        "owners": [BOB.with_keys], "signers": SIGNERS, "note": None, "removal": None}
    given.update(changes)
    if answers:
        by_id = {ident(name): answer for name, answer in answers.items()}
        given["answers"] = answered(by_id, rk.owed_recovery_key(chain, **given).questions, listing)
    return rk.owed_recovery_key(chain, **given)


def grants(*names: str) -> rk.OwedRecovery:
    return rk.OwedRecovery(rk.Owed.GRANT, grant=tuple(sorted(ident(name) for name in names)))


def test_the_new_recovery_key_is_owed_until_it_is_there() -> None:
    assert owed().step is rk.Owed.REGISTER
    assert owed(had_recovery_key=None).step is rk.Owed.REGISTER
    # Another's key, by an identity pinned here but not mine, and a record nobody signed.
    other = listed(made_key("o"), owner_identity_id=ALICE.identity_id, signature=b64(b"s" * 64))
    others = {"owners": [BOB.with_keys, ALICE.with_keys]}
    assert owed(records=[other], **others).step is rk.Owed.REGISTER
    assert owed(records=[listed(made_key("o"), signature=b64(b"s" * 64))]).step is rk.Owed.REGISTER
    assert owed("n", granted=("n",)) == rk.OwedRecovery(rk.Owed.NOTHING)


def test_only_a_key_made_here_gets_the_vault_key_unasked() -> None:
    assert owed("n", registered_here=["n"]) == grants("n")
    asked = owed("m", "n", registered_here=["n"])
    assert asked.step is rk.Owed.ASK and asked.grant == ()
    assert [(q.escrow_id, q.label, q.problem) for q in asked.questions] == [(ident("m"), "m", None)]
    assert owed("m", "n", registered_here=["n"], answers={"m": True}) == grants("m", "n")
    no = owed("m", granted=("m",), answers={"m": False})
    assert no == rk.OwedRecovery(rk.Owed.REMOVE, declined=(ident("m"),))
    assert owed("m", answers={"m": 1}).step is rk.Owed.ASK


def test_a_key_removed_here_gets_nothing_and_is_no_way_back() -> None:
    assert owed("n", removed_ids=["n"], registered_here=["n"], answers={"n": True}).step is rk.Owed.REGISTER
    assert owed("n", granted=("n",), removed_ids=["n"]).step is rk.Owed.REGISTER
    assert owed("m", "n", granted=("m",), removed_ids=["n"]) == rk.OwedRecovery(rk.Owed.NOTHING)


def signed_by_alice(name: str) -> dict[str, Any]:
    """A record of an identity that is my earlier one in the tests below."""
    facts = forge(made_key(name).facts, owner_identity_id=ALICE.identity_id)
    signature = crypto.sign(ALICE.signing_seed, TWO._registration_message(facts))
    return listed(made_key(name), owner_identity_id=ALICE.identity_id, signature=b64(signature))


def test_an_earlier_identity_of_the_owner_is_the_owner() -> None:
    mine = {"records": [signed_by_alice("e")], "my_identity_ids": [ALICE.identity_id]}
    assert owed(owners=[BOB.with_keys, ALICE.with_keys], **mine).step is rk.Owed.ASK
    for changes in ({}, {"answers": {"e": True}}, {"registered_here": ["e"]}):
        unpinned = owed(owners=[BOB.with_keys], **mine, **changes)
        assert (unpinned.step, unpinned.grant) == (rk.Owed.ASK, ())
        assert [q.problem for q in unpinned.questions] == ["owner_unknown"]
    no = owed(owners=[BOB.with_keys], answers={"e": False}, **mine)
    assert no.step is rk.Owed.REMOVE


def test_a_good_key_listed_under_another_owner_id_is_found_at_the_opening() -> None:
    record = listed(made_key("g"), owner_identity_id=MALLORY.identity_id)
    plan = owed(records=[record])
    assert plan.step is rk.Owed.ASK and [q.problem for q in plan.questions] == [None]


def test_who_owes_nothing() -> None:
    nothing = rk.OwedRecovery(rk.Owed.NOTHING)
    assert owed(is_owner=False) == owed(had_recovery_key=False) == nothing
    assert owed(is_owner=1) == nothing
    assert owed(chain=format1_chain()) == nothing
    born = TWO.new_version(vault_id=VAULT_ID, scope=SCOPE, creator=BOB)
    assert owed(chain=chain_of([born.record], vault_id=VAULT_ID, scope=SCOPE, creator=BOB)) == nothing


@pytest.mark.parametrize("which", ["note", "removal"])
def test_nothing_is_granted_or_made_before_the_change_that_is_owed(which: str) -> None:
    value = NOTE if which == "note" else removal_note(CHAIN.head.version)
    refused("rotate_first", owed, "n", registered_here=["n"], **{which: value})
    refused("rotate_first", owed, **{which: value})
    older = {which: dataclasses.replace(value, version=1)}
    if which == "note":
        assert owed(**older).step is rk.Owed.REGISTER
    else:
        refused("rotate_first", owed, **older)


# --- The one check before a write -------------------------------------------


def may_write(chain=CHAIN, **changes: Any) -> None:
    given: dict[str, Any] = {"note": None, "removal": None, "exposed": False, "writes_with_key": True}
    given.update(changes)
    rk.require_may_write(chain, given.pop("signers", SIGNERS), **given)


@pytest.mark.parametrize("changes, code", [
    ({"chain": forge(CHAIN, update_needed=True)}, "update_needed"),
    ({"value_format": 1}, "format_step_back"),
    ({"value_format": 3}, "other_format"),
    ({"exposed": True}, "identity_exposed"),
    ({"exposed": None}, "identity_exposed"),
    ({"note": NOTE}, "rotate_first"),
    ({"removal": removal_note(1)}, "rotate_first"),
    ({"signers": Signers(members=(Member(ALICE.with_keys, "owner"),))}, "creator_left"),
    ({"signers": None}, "not_checked"),
])
def test_the_one_check_refuses_every_reason_not_to_write(changes: dict, code: str) -> None:
    may_write()
    may_write(value_format=2)
    with pytest.raises(VaultRefused) as error:
        may_write(**changes)
    assert error.value.code == code


@pytest.mark.parametrize("changes", [{"note": NOTE}, {"removal": removal_note(1)}])
def test_no_recovery_key_is_made_while_a_change_of_the_key_is_owed(changes: dict) -> None:
    refused("rotate_first", make, **changes)


# --- Small rules ------------------------------------------------------------


def test_a_proven_key_of_another_vault_is_not_counted() -> None:
    made = make()
    other = forge(made.facts, vault_id="another")
    assert proven(made, keys=[other], grant_proof=proof_of(made)) == frozenset()


def test_the_rotation_rule_is_for_the_second_format_only() -> None:
    refused("older_format", rk.recovery_keys_at_rotation, format1_chain(), records=[], known={}, owners=[],
            signers=SIGNERS, may_remove=True, removed_ids=[], note=None)


@pytest.mark.parametrize("made_at", [5, None, ["2027"]])
def test_a_date_that_is_no_text_is_not_shown(made_at) -> None:
    (question,) = rotation([listed(make(), created_at=made_at)]).questions
    assert question.created_at is None


def test_a_proof_is_read_only_from_the_record_of_its_key() -> None:
    made, other = make(), make()
    with pytest.raises(VaultRefused) as error:
        TWO.verify_grant_proof(listed(other, grant_proof=proof_of(made)), CHAIN.head, made.facts, BOB.with_keys)
    assert error.value.code == "grant_proof_invalid"


def test_only_a_recovery_says_what_has_to_be_rotated() -> None:
    refused("not_checked", rk.require_rotated_since, NOTE, CHAIN)


@pytest.mark.parametrize("identifier", [None, "", 7])
def test_a_revoked_record_is_skipped_whatever_its_id_says(identifier) -> None:
    good, gone = make(), make(label="drawer")
    records = [listed(good, grant_proof=proof_of(good)),
               listed(gone, escrow_id=identifier, revoked_at="2027-01-01T00:00:00Z")]
    plan = rotation(records)
    assert plan.step is rk.RotationStep.ROTATE and [key.escrow_id for key in plan.seal] == [good.facts.escrow_id]


def test_two_records_under_one_id_are_asked_about_without_a_pinned_owner() -> None:
    made = make()
    (question,) = rotation([listed(made), listed(made, label="other")], owners=[]).questions
    assert (question.escrow_id, question.problem) == (made.facts.escrow_id, "recovery_record_invalid")


def test_the_used_key_listed_twice_differently_is_not_sealed_to() -> None:
    made = make()
    done = answer_challenge(find(made.printed, [listed(made)]), challenge_answer(made), pinned=PINNED)
    records = [listed(made), listed(made, label="other")]
    plan = rotation(records, note=done.owed, answers={made.facts.escrow_id: True})
    assert (plan.step, plan.seal) == (rk.RotationStep.ASK, ())


@pytest.mark.parametrize("spell", [str.upper, "urn:uuid:{}".format, lambda value: value.replace("-", "")],
                         ids=["upper case", "urn", "without hyphens"])
def test_a_record_id_is_taken_in_its_plain_spelling_only(spell) -> None:
    made = make()
    records = [listed(made, escrow_id=spell(made.facts.escrow_id))]
    refused("recovery_record_invalid", rotation, records)


@pytest.mark.parametrize(
    "name", ["removed_ids", "registered_here", "note", "removal", "known", "owners", "signers", "records"])
def test_what_the_state_knows_cannot_be_forgotten_when_asking_what_is_owed(name: str) -> None:
    given: dict[str, Any] = {
        "me": BOB, "is_owner": True, "had_recovery_key": True, "records": [], "removed_ids": (),
        "registered_here": {}, "owners": [], "signers": SIGNERS, "known": {}, "note": None, "removal": None}
    del given[name]
    with pytest.raises(TypeError):
        rk.owed_recovery_key(CHAIN, **given)


def test_the_note_cannot_be_forgotten_at_a_change_of_the_key() -> None:
    with pytest.raises(TypeError):
        rk.recovery_keys_at_rotation(
            CHAIN, records=[], known={}, owners=[], signers=SIGNERS, may_remove=True, removed_ids=[])


# --- What was verified is kept with what it was -----------------------------


def swapped(made: rk.MadeRecoveryKey, label: str = "something else") -> tuple[rk.MadeRecoveryKey, dict[str, Any]]:
    """Another key, signed by the pinned owner, listed under the id of *made*."""
    other = make(label=label)
    facts = forge(other.facts, escrow_id=made.facts.escrow_id)
    signature = crypto.sign(BOB.signing_seed, TWO._registration_message(facts))
    return other, listed(other, escrow_id=made.facts.escrow_id, signature=b64(signature))


def test_another_record_under_a_known_id_is_never_sealed_unasked() -> None:
    made = make()
    _other, record = swapped(made)
    record["grant_proof"] = None
    known = {made.facts.escrow_id: known_key(made)}
    for answers in ({}, {made.facts.escrow_id: True}):
        plan = rotation([record], known=known, answers=answers)
        assert (plan.step, plan.seal, plan.verified) == (rk.RotationStep.ASK, (), ())
        (question,) = plan.questions
        assert (question.problem, question.known_label) == ("record_changed", "office safe")


def test_a_yes_to_one_record_is_not_a_yes_to_another() -> None:
    made = make(label="drawer")
    asked = rotation([listed(made)]).questions[0]
    _other, record = swapped(made)
    plan = rk.recovery_keys_at_rotation(
        CHAIN, records=[record], owners=[BOB.with_keys], signers=SIGNERS, may_remove=True, removed_ids=[],
        known={}, answers={asked: True}, note=None)
    assert (plan.step, plan.seal) == (rk.RotationStep.ASK, ())
    with pytest.raises(VaultRefused):  # an answer to no question
        rk.recovery_keys_at_rotation(
            CHAIN, records=[record], owners=[BOB.with_keys], signers=SIGNERS, may_remove=True, removed_ids=[],
            known={}, answers={made.facts.escrow_id: True}, note=None)


def test_a_key_made_here_is_granted_only_as_it_was_made() -> None:
    _other, record = swapped(made_key("n"))
    plan = owed(records=[record], registered_here=["n"])
    assert (plan.step, plan.grant) == (rk.Owed.ASK, ())
    assert [q.problem for q in plan.questions] == ["record_changed"]


def compromised_bob() -> Signers:
    return Signers(
        members=(Member(ALICE.with_keys, "owner"),), former=(Former(BOB.with_keys, compromised=True),))


def marked_bob() -> Signers:
    return Signers(
        members=(Member(BOB.with_keys, "owner"), Member(ALICE.with_keys, "admin")),
        compromised_fingerprints=frozenset({BOB.with_keys.fingerprint}))


@pytest.mark.parametrize("may_remove, after_no", [
    (True, rk.RotationStep.REMOVE_FIRST), (False, rk.RotationStep.ASK_OWNER),
], ids=["owner", "admin"])
def test_a_key_of_a_compromised_owner_identity_is_sealed_to_after_a_yes(may_remove, after_no) -> None:
    made = make(label="drawer")
    identifier = made.facts.escrow_id
    record = listed(made)
    for signers in (compromised_bob(), marked_bob()):
        given = {"signers": signers, "may_remove": may_remove}
        asked = rotation([record], **given)
        assert (asked.step, asked.seal, asked.verified) == (rk.RotationStep.ASK, (), ())
        assert [(q.problem, q.label) for q in asked.questions] == [("owner_compromised", "drawer")]
        yes = rotation([record], answers={identifier: True}, **given)
        assert yes.step is rk.RotationStep.ROTATE
        assert [key.escrow_id for key in yes.seal] == [key.escrow_id for key in yes.verified] == [identifier]
        no = rotation([record], answers={identifier: False}, **given)
        assert (no.step, no.seal, no.declined) == (after_no, (), (identifier,))


def test_a_key_sealed_to_before_the_report_is_asked_about_at_every_rotation() -> None:
    made = make(label="drawer")
    identifier = made.facts.escrow_id
    # Registered with an identity not yet reported; an admin's app sealed to it then.
    before = Signers(members=(Member(BOB.with_keys, "owner"), Member(ALICE.with_keys, "admin")))
    asked = rotation([listed(made)], signers=before)
    assert asked.step is rk.RotationStep.ASK
    record = listed(made, grant_proof=proof_of(made, by=ALICE))
    assert rotation([record], signers=before).step is rk.RotationStep.ROTATE
    # After the report that admin's proof is as sound as before and decides nothing.
    given = {"signers": marked_bob(), "known": {identifier: known_key(made, "drawer")}}
    for _ in range(2):
        after = rotation([record], **given)
        assert (after.step, after.seal) == (rk.RotationStep.ASK, ())
        assert [q.problem for q in after.questions] == ["owner_compromised"]
        yes = rotation([record], answers={identifier: True}, **given)
        assert yes.step is rk.RotationStep.ROTATE and len(yes.seal) == 1


def test_the_typed_or_used_key_of_a_reported_identity_is_kept_and_said() -> None:
    made = make(label="drawer")
    identifier = made.facts.escrow_id
    digest = known_key(made).keys_digest
    note = rk.RotationOwed(VAULT_ID, CHAIN.head.version, identifier, digest, BOB.user_id)
    record = listed(made, grant_proof=proof_of(made, by=ALICE))
    for given in ({"note": note}, {"typed": {identifier: digest}}):
        plan = rotation([record], signers=marked_bob(), **given)
        assert (plan.step, plan.reported_typed, plan.questions) == (rk.RotationStep.ROTATE, True, ())
        assert [key.escrow_id for key in plan.seal] == [identifier]
        assert not rotation([record], **given).reported_typed


def test_only_a_typed_or_used_key_with_other_keys_is_removed_without_a_question() -> None:
    made = make(label="drawer")
    identifier = made.facts.escrow_id
    other = known_key(make(label="another")).keys_digest
    note = rk.RotationOwed(VAULT_ID, CHAIN.head.version, identifier, other, BOB.user_id)
    for given in ({"note": note}, {"typed": {identifier: other}}):
        plan = rotation([listed(made)], **given)
        assert (plan.step, plan.other_keys, plan.questions) == (rk.RotationStep.REMOVE_FIRST, (identifier,), ())
        assert plan.seal == ()
    changed = rotation([listed(made)], known={identifier: known_key(make(label="another"))})
    assert changed.other_keys == () and [q.problem for q in changed.questions] == ["record_changed"]


def test_a_compromised_owners_record_that_does_not_verify_takes_only_a_no() -> None:
    made = make(label="drawer")
    identifier = made.facts.escrow_id
    for record in (listed(made, signature=b64(b"s" * 64)), listed(made, label="other")):
        for answers in ({}, {identifier: True}):
            plan = rotation([record], signers=marked_bob(), answers=answers)
            assert (plan.step, plan.seal) == (rk.RotationStep.ASK, ())
            assert [q.problem for q in plan.questions] == ["recovery_record_invalid"]
    changed = {identifier: known_key(make(label="another"))}
    plan = rotation([listed(made)], signers=marked_bob(), known=changed, answers={identifier: True})
    assert (plan.seal, [q.problem for q in plan.questions]) == ((), ["record_changed"])


def test_the_question_about_a_compromised_key_says_who_has_to_know() -> None:
    question = rk.RecoveryKeyQuestion("id", "drawer", None, "owner_compromised")
    assert rk.compromised_key_question(question) == (
        "This recovery key was registered with a vault identity that was reported as lost or stolen. "
        "Say yes only if you made it and still have the printed key; otherwise it has to be removed. "
        "You are asked every time until a new recovery key is made and this one is removed.")
    assert "only if Bob (user 2) made it and still has" in rk.compromised_key_question(question, "Bob (user 2)")


def test_an_opening_asks_about_a_compromised_key_until_it_has_the_vault_key() -> None:
    signers = Signers(
        members=(Member(BOB.with_keys, "owner"),),
        compromised_fingerprints=frozenset({BOB.with_keys.fingerprint}))
    for changes in ({}, {"registered_here": ["e"]}):
        plan = owed("e", signers=signers, **changes)
        assert (plan.step, plan.grant) == (rk.Owed.ASK, ())
        assert [q.problem for q in plan.questions] == ["owner_compromised"]
    assert owed("e", signers=signers, answers={"e": True}) == grants("e")
    assert owed("e", signers=signers, answers={"e": False}).step is rk.Owed.REMOVE
    changed = owed("e", signers=signers, known={"e": known_key(make(label="another"))}, answers={"e": True})
    assert (changed.grant, [q.problem for q in changed.questions]) == ((), ["record_changed"])


def test_a_recovery_says_that_the_owner_identity_was_compromised() -> None:
    made = make()
    signers = Signers(
        members=(Member(BOB.with_keys, "owner"),),
        compromised_fingerprints=frozenset({BOB.with_keys.fingerprint}))
    found = find(made.printed, [listed(made)], signers=signers)
    assert (found.problem, found.recovery.owner_verified) == ("owner_compromised", False)
    renamed = listed(made, owner_identity_id=MALLORY.identity_id)
    assert find(made.printed, [renamed], signers=signers).problem == "owner_compromised"
    assert find(made.printed, [listed(made)]).problem is None


def test_a_registration_begun_here_is_finished_in_any_vault() -> None:
    born = TWO.new_version(vault_id=VAULT_ID, scope=SCOPE, creator=BOB)
    chain = chain_of([born.record], vault_id=VAULT_ID, scope=SCOPE, creator=BOB)
    assert owed("n", "m", chain=chain, registered_here=["n"]) == grants("n")
    assert owed("n", had_recovery_key=False, registered_here=["n"]) == grants("n")
    assert owed("n", had_recovery_key=False) == rk.OwedRecovery(rk.Owed.NOTHING)


def test_a_question_at_an_opening_says_what_was_verified_before() -> None:
    before = rk.KnownRecoveryKey("office safe", "2027-01-01", digest_of("n"))
    (question,) = owed("n", known={"n": before}).questions
    assert (question.known_label, question.problem) == ("office safe", None)


def test_a_changed_owner_id_does_not_make_a_good_key_unknown() -> None:
    made = make()
    record = listed(made, grant_proof=proof_of(made), owner_identity_id=MALLORY.identity_id)
    plan = rotation([record], owners=[ALICE.with_keys, BOB.with_keys])
    assert plan.step is rk.RotationStep.ROTATE and [k.owner_identity_id for k in plan.seal] == [BOB.identity_id]
    found = find(made.printed, [record], owners=[BOB.with_keys])
    assert found.recovery.owner_verified


@pytest.mark.parametrize("may_remove, step", [
    (True, rk.RotationStep.ROTATE), (False, rk.RotationStep.OWNER_MUST_REMOVE),
])
def test_a_removed_key_that_is_listed_again_waits_for_who_can_remove_it(may_remove, step) -> None:
    made = make()
    plan = rotation([listed(made)], removed_ids=[made.facts.escrow_id], may_remove=may_remove)
    assert (plan.step, plan.left_out) == (step, (made.facts.escrow_id,))


def test_a_mistake_of_the_caller_is_not_read_as_a_wrong_proof() -> None:
    made = make()
    record = listed(made, grant_proof=proof_of(made))
    scope = f"user:{BOB.user_id}"
    born = TWO.new_version(vault_id=VAULT_ID, scope=scope, creator=BOB)
    personal = chain_of([born.record], vault_id=VAULT_ID, scope=scope, creator=BOB)
    with pytest.raises(VaultRefused) as error:
        rk.recovery_keys_at_rotation(
            personal, records=[record], owners=[BOB.with_keys], signers=SIGNERS, may_remove=True,
            removed_ids=[], known={}, note=None)
    assert error.value.code == "unverified"


def test_a_delete_or_removal_is_no_write_with_the_vault_key() -> None:
    for changes in ({"note": NOTE}, {"removal": removal_note(1)}):
        may_write(writes_with_key=False, **changes)
        refused("rotate_first", may_write, **changes)
    with pytest.raises(VaultRefused):
        may_write(writes_with_key=False, exposed=True)
    refused("not_checked", may_write, writes_with_key=False, value_format=2)
    refused("not_checked", may_write, writes_with_key=1)


def test_an_answer_outlives_an_unsigned_date_but_not_another_label() -> None:
    made = make(label="drawer")
    asked = rotation([listed(made, created_at="2027-01-01T00:00:00Z")]).questions[0]
    given: dict[str, Any] = {
        "owners": [BOB.with_keys], "signers": SIGNERS, "may_remove": True, "removed_ids": [], "known": {},
        "note": None, "answers": {asked: True}}
    later = rk.recovery_keys_at_rotation(CHAIN, records=[listed(made, created_at="2027-02-02T00:00:00Z")], **given)
    assert later.step is rk.RotationStep.ROTATE
    for changed in (dataclasses.replace(asked, label="x"), dataclasses.replace(asked, known_label="x"),
                    dataclasses.replace(asked, problem="grant_proof_invalid")):
        assert changed != asked
