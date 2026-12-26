"""Tests for making and using a vault's own recovery key in the second format."""

from __future__ import annotations

import base64
import dataclasses
import json
import pickle
from typing import Any

import pytest

from servonaut.services.vault import crypto, crypto_v2, hybrid_kem
from servonaut.services.vault import recovery_key_v2 as rk
from servonaut.services.vault.chain import VaultRefused
from servonaut.services.vault.identity_keys import OwnRecord
from servonaut.services.vault.rewrap_rule import Former, Member, Signers

from test_formats import (
    ALICE, BOB, ONE, SCOPE, TWO, V2, VAULT_ID, b64, chain_of, raw, forge, random_identity, upgraded_chain,
)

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
        "own_record": OwnRecord.PUBLISHED, "exposed": False, "signers": SIGNERS}
    given.update(changes)
    return rk.make_recovery_key(chain, **given)


def listed(made: rk.MadeRecoveryKey, **changes: Any) -> dict[str, Any]:
    """The record as the vault object lists it."""
    return {**made.registration, "owner_identity_id": BOB.identity_id, "revoked_at": None, **changes}


def find(text: str, records: list, **changes: Any) -> rk.FoundRecoveryKey:
    given: dict[str, Any] = {
        "chain": CHAIN, "records": records, "owners": [BOB.with_keys], "me": BOB, "is_owner": True,
        "own_record": OwnRecord.PUBLISHED, "exposed": False}
    given.update(changes)
    return rk.find_recovery_key(text, **given)


def challenge_answer(made: rk.MadeRecoveryKey, **changes: Any) -> dict[str, Any]:
    grant = {**made.grant, "version": CHAIN.head.version, "granter_identity_id": BOB.identity_id}
    answer = {"escrow_id": made.facts.escrow_id, "version": CHAIN.head.version, "escrow_grant": grant,
              "challenge": {"value": b64(b"c" * 40), "expires_at": "2027-01-01T00:00:00Z"}}
    answer.update(changes)
    return answer


PINNED = {BOB.identity_id: BOB.with_keys}


def test_a_key_is_made_registered_and_used_again() -> None:
    made = make()
    assert made.printed.startswith("SVTR2-") and made.printed not in repr(made)
    assert made.registration["format"] == 2 and "enc_public_key" not in made.registration
    assert made.grant["escrow_id"] == made.facts.escrow_id
    found = find(made.printed.lower(), [listed(made)])
    assert found.escrow_id == made.facts.escrow_id and str(found.secret) not in repr(found)
    done = rk.answer_challenge(found, challenge_answer(made), pinned=PINNED)
    assert done.vault_key == KEY and done.version == CHAIN.head.version
    assert set(done.body) == {"proof", "proof_signature", "grant"}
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
    done = rk.answer_challenge(found, answer, pinned=PINNED)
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
    assert not found.recovery.label_verified
    assert rk.answer_challenge(found, challenge_answer(made), pinned=PINNED).vault_key == KEY
    assert find(made.printed, [listed(made)]).recovery.label_verified


def test_a_record_with_another_proof_key_is_refused_without_the_owner_too() -> None:
    made = make()
    refused("recovery_record_invalid", find, made.printed,
            [listed(made, proof_public_key=b64(b"p" * 32))], owners=[])


def test_only_the_reduced_older_part_takes_no_recovery_key() -> None:
    refused("update_needed", make, forge(CHAIN, update_needed=True))


def test_no_shortcut_to_a_found_key_or_a_recovery() -> None:
    made = make()
    found = find(made.printed, [listed(made)])
    done = rk.answer_challenge(found, challenge_answer(made), pinned=PINNED)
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
])
def test_an_answer_that_is_not_the_expected_one(changes: dict, code: str) -> None:
    made = make()
    found = find(made.printed, [listed(made)])
    refused(code, rk.answer_challenge, found, challenge_answer(made, **changes), pinned=PINNED)


def test_a_grant_of_another_version_granter_key_or_vault_is_refused() -> None:
    made, other = make(), make()
    found = find(made.printed, [listed(made)])

    def answer(**grant: Any) -> dict[str, Any]:
        base = challenge_answer(made)
        base["escrow_grant"].update(grant)
        return base

    refused("recovery_not_current", rk.answer_challenge, found, answer(version=2), pinned=PINNED)
    refused("recovery_granter_unknown", rk.answer_challenge, found,
            answer(granter_identity_id=MALLORY.identity_id), pinned=PINNED)
    refused("recovery_granter_unknown", rk.answer_challenge, found, answer(), pinned={})
    for swapped in (
        {"sealed_private_key": other.grant["sealed_private_key"], "signature": other.grant["signature"]},
        {"signature": other.grant["signature"]},
        {"sealed_private_key": b64(b"x" * 1714)},
    ):
        refused("recovery_grant_invalid", rk.answer_challenge, found, answer(**swapped), pinned=PINNED)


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
    refused("recovery_grant_invalid", rk.answer_challenge, find(made.printed, [listed(made)]), answer,
            pinned=PINNED)


def test_nothing_else_is_written_before_the_rotation() -> None:
    made = make()
    done = rk.answer_challenge(find(made.printed, [listed(made)]), challenge_answer(made), pinned=PINNED)
    refused("rotate_first", rk.require_rotated_since, done, CHAIN)
    newer = forge(CHAIN, versions=(*CHAIN.versions, forge(CHAIN.head, version=4)))
    rk.require_rotated_since(done, newer)


def test_only_checked_values_are_used() -> None:
    made = make()
    refused("not_checked", rk.answer_challenge, {}, challenge_answer(made), pinned=PINNED)
    refused("not_checked", rk.FoundRecoveryKey, made.facts, CHAIN, BOB, b"s")
    refused("not_checked", make, {})


def test_only_what_contradicts_is_an_integrity_error() -> None:
    assert isinstance(rk.RecoveryRefused("recovery_grant_invalid"), crypto.IntegrityError)
    assert not isinstance(rk.RecoveryRefused("owner_only"), crypto.IntegrityError)


def test_every_code_has_a_sentence() -> None:
    assert all(rk.RecoveryRefused(code).args[0] for code in rk.RecoveryRefused.texts)
