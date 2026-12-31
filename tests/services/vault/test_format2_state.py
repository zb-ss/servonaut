"""What the state file holds for vault format 2."""
from __future__ import annotations

import dataclasses
import hashlib
import importlib.util
import json
import multiprocessing
import threading
from dataclasses import replace
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from servonaut.services.vault import crypto, crypto_v2, state_lock
from servonaut.services.vault.chain import (
    FIRST_SIGHT,
    KnownHead,
    OwnIdentity,
    TrustedIdentity,
    VaultRefused,
    VerifiedChain,
    VerifiedRecoveryKey,
    VerifiedVersion,
    checked,
)
from servonaut.services.vault.format2_state import SeenWrite
from servonaut.services.vault.local_state import VaultLocalState
from servonaut.services.vault.pins_blob import LocalAnchors, build_pins
from servonaut.services.vault.formats import recovery_keys_digest
from servonaut.services.vault.recovery_key_v2 import KnownRecoveryKey, RemovalOwed, RotationOwed
from servonaut.services.vault.rewrap_rule import Seen

VAULT = "3f0c8d2a-9b1e-4c6f-8d7a-5e4b3c2a1f00"
OTHER_VAULT = "11111111-1111-4111-8111-111111111111"
ITEM = "9d8c7b6a-5f4e-4d3c-ab2a-190817263544"
ESCROW = "5b1f0a44-4f2a-4c3b-9d8e-7a6b5c4d3e2f"  # leak-guard:allow, an invented id
AUTHOR = "0b6b1f3e-2c4d-4e5f-8a9b-0c1d2e3f4a5b"
_ROUNDS = 40


def h(name: str) -> bytes:
    return hashlib.sha256(name.encode()).digest()


ME, KEYS = h("my identity"), h("my keys")
SIGNING = h("my signing key")
# For the tables, which pass arguments by position.
KEYWORDS = {
    "learn_exposed": {"signing_key": SIGNING}, "mark_exposed": {"signing_key": SIGNING},
    "remember_compromised": {"signing_keys": []}, "is_identity_exposed": {"signing_key": SIGNING},
    "settle_rotation": {"me": OwnIdentity(AUTHOR, 7, bytes(32), bytes(32)), "records": None},
}


@pytest.fixture
def path(tmp_path: Path) -> Path:
    return tmp_path / "vault" / "state.json"


@pytest.fixture
def state(path: Path) -> VaultLocalState:
    return VaultLocalState(path)


def write(path: Path, **keys: Any) -> None:
    path.parent.mkdir(mode=0o700, exist_ok=True)
    path.write_text(json.dumps({"v": 1, **keys}), encoding="utf-8")
    path.chmod(0o600)


def document(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def refused(code: str, call, *args: Any, **kwargs: Any) -> VaultRefused:
    with pytest.raises(VaultRefused) as caught:
        call(*args, **kwargs)
    assert caught.value.code == code
    return caught.value


def head(version: int, fmt: int = 2, name: str = "") -> KnownHead:
    return KnownHead(version, h(name or f"record {version}"), fmt)


def chain_at(version: int, vault_id: str = VAULT, name: str = "r") -> VerifiedChain:
    """A chain with a head of this version, which only a test may make."""
    record = checked(VerifiedVersion, vault_id, "user:1", version, 2, None, h("c"), h("p"), h(name), AUTHOR)
    return checked(VerifiedChain, vault_id, "user:1", (record,))


def note(version: int = 3, escrow: str = ESCROW, vault_id: str = VAULT) -> RotationOwed:
    return RotationOwed(vault_id, version, escrow, h("digest"), 7)


def store(state: VaultLocalState, vault_id: str, new: KnownHead) -> None:
    """Store a head verified against what is stored now."""
    state.record_known_head(vault_id, new, known=state.known_head(vault_id))


# --- vault heads ------------------------------------------------------------


def test_nothing_stored_is_first_sight(state: VaultLocalState) -> None:
    assert state.known_head(VAULT) is FIRST_SIGHT


def test_a_first_format_head_goes_under_both_keys_and_a_later_one_freezes_the_old(state, path) -> None:
    store(state, VAULT, head(2, 1))
    old = {"version": 2, "record_hash": h("record 2").hex()}
    assert document(path)["vault_heads"] == {VAULT: old}
    assert document(path)["vault_heads_v2"] == {VAULT: {**old, "format": 1}}
    store(state, VAULT, head(3))
    store(state, VAULT, head(4))
    assert document(path)["vault_heads"] == {VAULT: old}
    assert state.known_head(VAULT) == head(4)


def test_a_vault_made_in_the_second_format_has_no_old_entry(state, path) -> None:
    store(state, VAULT, head(1))
    assert document(path)["vault_heads"] == {}


@pytest.mark.parametrize("new, code", [
    (head(2), "rolled_back"), (head(3, name="another"), "rolled_back"), (head(4, 1), "format_step_back"),
    (head(3, 1), "format_step_back"),
], ids=["older", "same version, another record", "older format", "same version, older format"])
def test_a_stored_head_never_goes_back(state, new: KnownHead, code: str) -> None:
    store(state, VAULT, head(3))
    refused(code, store, state, VAULT, new)
    assert state.known_head(VAULT) == head(3)


def test_the_head_to_check_against_is_the_highest_of_both_keys(state, path) -> None:
    entry = {"version": 5, "record_hash": h("record 5").hex()}
    write(path, vault_heads={VAULT: entry})
    assert state.known_head(VAULT) == head(5, 1)
    refused("rolled_back", store, state, VAULT, head(4))
    # An app without the second format moved the first entry on.
    write(path, vault_heads={VAULT: entry},
          vault_heads_v2={VAULT: {"version": 4, "record_hash": h("record 4").hex(), "format": 1}})
    assert state.known_head(VAULT) == head(5, 1)


@pytest.mark.parametrize("call", ["known_head", "record"])
def test_a_stored_format_of_a_newer_app_asks_for_an_update(state, path, call: str) -> None:
    write(path, vault_heads_v2={VAULT: {"version": 1, "record_hash": "0" * 64, "format": 3}})
    if call == "record":
        refused("update_app", state.record_known_head, VAULT, head(2), known=FIRST_SIGHT)
    else:
        refused("update_app", state.known_head, VAULT)


@pytest.mark.parametrize("new", [head(2), head(3, name="another"), head(4)])
def test_a_head_stored_since_the_check_is_no_contradiction(state, new: KnownHead) -> None:
    store(state, VAULT, head(1))
    known = state.known_head(VAULT)
    store(state, VAULT, head(3))
    error = refused("head_moved", state.record_known_head, VAULT, new, known=known)
    assert not isinstance(error, crypto.IntegrityError)
    assert state.known_head(VAULT) == head(3)
    # The very head that was stored meanwhile is fine.
    state.record_known_head(VAULT, head(3), known=known)
    refused("unverified", state.record_known_head, VAULT, head(4), known=None)


# --- keys -------------------------------------------------------------------


def pinned(state: VaultLocalState) -> VaultLocalState:
    state.update(lambda data: data["identity_pins"].update({f"7:{ME.hex()}": ME.hex()}))
    return state


def test_keys_are_pinned_at_first_sight_and_never_replaced(state) -> None:
    pinned(state)
    assert state.pinned_keys(7, ME) is None
    state.pin_keys(7, ME, KEYS)
    state.pin_keys(7, ME, KEYS)
    error = refused("keys_changed", state.pin_keys, 7, ME, h("other keys"))
    assert isinstance(error, crypto.IntegrityError)
    assert state.pinned_keys(7, ME) == KEYS
    state.pin_keys(7, ME, h("of a later suite"), suite="later")
    assert state.pinned_keys(7, ME) == KEYS and state.pinned_keys(7, ME, suite="later") == h("of a later suite")


def person(identity_id: str, user_id: int = 7, key: str = "my key"):
    return checked(TrustedIdentity, identity_id, user_id, h(key), h("encryption " + key))


def pin_of(state: VaultLocalState, identity: TrustedIdentity, name: str | None = None) -> None:
    value = identity.fingerprint.hex()
    state.update(lambda data: data["identity_pins"].update({name or str(identity.user_id): value}))


def test_a_pin_takes_the_first_id_it_is_seen_with(state) -> None:
    mine, again = person("first id"), person("second id")
    pin_of(state, mine)
    assert state.bound_identity_ids(7, mine.fingerprint) == frozenset()
    assert state.bind_identity_ids([mine, mine]) == frozenset()
    assert state.bound_identity_ids(7, mine.fingerprint) == {"first id"}
    assert state.bind_identity_ids([again]) == {"second id"}
    assert state.bind_identity_ids([again, mine]) == {"second id"}
    assert state.bound_identity_ids(7, mine.fingerprint) == {"first id"}
    assert state.bind_identity_ids([again, mine], approved=[again]) == frozenset()
    assert state.bound_identity_ids(7, mine.fingerprint) == {"first id", "second id"}


def test_two_new_ids_for_one_pin_are_both_asked_about_and_the_rest_is_bound(state) -> None:
    one, two, other = person("one"), person("two"), person("other", 8, "their key")
    pin_of(state, one)
    pin_of(state, other, f"8:{other.fingerprint.hex()}")
    assert state.bind_identity_ids([one, two, other]) == {"one", "two"}
    assert state.bound_identity_ids(7, one.fingerprint) == frozenset()
    assert state.bound_identity_ids(8, other.fingerprint) == {"other"}


@pytest.mark.parametrize("approved, waiting", [("one", "two"), ("two", "one")])
@pytest.mark.parametrize("order", [1, -1], ids=["as listed", "reversed"])
def test_an_approval_binds_only_the_id_it_names(state, approved: str, waiting: str, order: int) -> None:
    both = [person("one"), person("two")][::order]
    pin_of(state, both[0])
    assert state.bind_identity_ids(both) == {"one", "two"}
    assert state.bind_identity_ids(both, approved=[person(approved)]) == {waiting}
    for _ in range(2):
        assert state.bind_identity_ids(both) == {waiting}
    assert state.bind_identity_ids([person(waiting)]) == {waiting}
    assert state.bound_identity_ids(7, both[0].fingerprint) == {approved}
    assert state.bind_identity_ids(both, approved=[person(waiting)]) == frozenset()
    assert state.bound_identity_ids(7, both[0].fingerprint) == {"one", "two"}


@pytest.mark.parametrize("claim", [person("first id", 8, "their key"), person("first id", 8)],
                         ids=["other keys", "other user"])
def test_an_id_of_another_pin_is_a_question_and_a_yes_moves_it(state, claim) -> None:
    mine, new = person("first id"), person("new", 9, "a third key")
    for one in (mine, claim, new):
        pin_of(state, one)
    state.bind_identity_ids([mine])
    for read in ([new, claim], [claim, new]):
        assert state.bind_identity_ids(read) == {"first id"}
    assert state.bound_identity_ids(9, new.fingerprint) == {"new"}
    assert state.identity_id_holder("first id") == (7, mine.fingerprint)

    assert state.bind_identity_ids([claim], approved=[claim]) == frozenset()

    assert state.identity_id_holder("first id") == (8, claim.fingerprint)
    assert state.bound_identity_ids(7, mine.fingerprint) == frozenset()
    assert state.bind_identity_ids([mine]) == {"first id"}


def test_two_pins_claiming_one_id_in_one_read_both_wait(state) -> None:
    mine, theirs = person("one id"), person("one id", 8, "their key")
    for one in (mine, theirs):
        pin_of(state, one)
    assert state.bind_identity_ids([mine, theirs]) == {"one id"}
    assert state.identity_id_holder("one id") is None


def test_a_yes_is_for_the_pin_it_was_shown_for(state) -> None:
    mine, theirs = person("first id"), person("first id", 8, "their key")
    pin_of(state, mine)
    pin_of(state, theirs)
    state.bind_identity_ids([mine])
    moved = person("new id", 8, "their key")
    # Approved under another pin than the one that shows it now.
    assert state.bind_identity_ids([moved], approved=[person("first id", 7)]) == frozenset()
    assert state.bind_identity_ids([theirs], approved=[person("first id", 9, "a third key")]) == {"first id"}
    assert state.identity_id_holder("first id") == (7, mine.fingerprint)


def test_an_id_is_bound_only_beside_a_pin(state) -> None:
    refused("unverified", state.bind_identity_ids, [person("first id")])
    pin_of(state, person("first id", key="another key"))
    refused("unverified", state.bind_identity_ids, [person("first id")])
    refused("unverified", state.bind_identity_ids, [object()])


def test_a_marked_signing_key_stays_marked_under_new_keys(state) -> None:
    signing = h("the signing key")
    assert not state.is_identity_exposed(ME, signing_key=signing)
    assert state.learn_exposed(ME, told(ME), signing_key=signing)
    newer = h("same signing key, new encryption key")
    assert state.is_identity_exposed(newer, signing_key=signing) and not state.is_identity_exposed(newer, signing_key=SIGNING)
    assert state.learn_exposed(newer, told(newer, False), signing_key=signing)
    assert state.exposed_mark(newer) == newer.hex()
    assert not state.is_identity_exposed(h("reset"), signing_key=h("a new signing key"))
    state.remember_compromised([ME], signing_keys=[signing])
    assert state.compromised_signing_keys() == {signing} and state.compromised_identities() == {ME}


def test_keys_are_pinned_only_beside_a_pinned_identity(state) -> None:
    refused("unverified", state.pin_keys, 7, ME, KEYS)


def test_what_is_stored_can_be_handed_to_a_new_computer(state) -> None:
    pinned(state).pin_keys(7, ME, KEYS)
    store(state, VAULT, head(2, 1))
    store(state, VAULT, head(3))
    stored = state.load()
    anchors = LocalAnchors(stored["identity_pins"], stored["keys_pins"], stored["vault_heads"],
                           stored["vault_heads_v2"])
    assert build_pins(anchors, bundle_fingerprint=ME).plain


def test_own_keys_are_kept_for_their_identity_only(state, path) -> None:
    assert state.published_keys(ME) is None
    state.record_published_keys(ME, KEYS, read_back_at="2027-01-01T00:00:00Z")
    state.record_published_keys(ME, KEYS, read_back_at="2027-02-02T00:00:00Z")
    assert state.published_keys(ME) == KEYS
    assert document(path)["own_keys"][ME.hex()]["first_read_at"] == "2027-01-01T00:00:00Z"
    refused("own_keys_differ", state.record_published_keys, ME, h("other"), read_back_at="x")
    assert state.published_keys(h("after a reset")) is None
    state.record_published_keys(h("after a reset"), h("new keys"), read_back_at="x")
    assert state.published_keys(ME) == KEYS


def test_own_keys_of_another_suite_ask_for_an_update(state, path) -> None:
    write(path, own_keys={ME.hex(): {"suite": "later", "keys_fingerprint": KEYS.hex()}})
    refused("update_app", state.published_keys, ME)
    refused("update_app", state.record_published_keys, ME, KEYS, read_back_at="x")


# --- the exposed mark -------------------------------------------------------


def told(identity: bytes, said: Any = True) -> dict[str, Any]:
    return {"fingerprint": identity.hex(), "bundle_sent_v1": said}


def test_a_mark_once_learned_stays(state) -> None:
    assert not state.learn_exposed(ME, told(ME, False), signing_key=SIGNING) and state.exposed_mark(ME) is None
    assert state.learn_exposed(ME, told(ME), signing_key=SIGNING)
    assert state.learn_exposed(ME, told(ME, False), signing_key=SIGNING) and state.learn_exposed(ME, None, signing_key=SIGNING)
    assert state.exposed_mark(ME) == ME.hex() and state.is_identity_exposed(ME, signing_key=SIGNING)


def test_no_identity_takes_the_mark_of_another_away(state) -> None:
    newer = h("after a reset")
    state.mark_exposed(ME, signing_key=SIGNING)
    assert not state.learn_exposed(newer, told(newer, False), signing_key=h("a newer signing key")) and not state.is_identity_exposed(newer, signing_key=h("a newer signing key"))
    state.mark_exposed(newer, signing_key=h("a newer signing key"))
    # A slower process still holds the identity from before the reset.
    state.learn_exposed(ME, told(ME), signing_key=SIGNING)
    assert state.is_identity_exposed(newer, signing_key=h("a newer signing key")) and state.is_identity_exposed(ME, signing_key=SIGNING)


# --- items ------------------------------------------------------------------


def seen(revision: int = 2, content: str = "one", author: str | None = AUTHOR) -> Seen:
    return Seen(revision, h(content), author)


@pytest.mark.parametrize("author", [AUTHOR, None])
def test_what_was_seen_reads_back(state, author: str | None) -> None:
    assert state.items_seen(VAULT) == {}
    assert state.record_items_seen(VAULT, {ITEM: seen(author=author)}) == {}
    assert state.items_seen(VAULT) == {ITEM: seen(author=author)}
    assert state.items_seen(OTHER_VAULT) == {}


@pytest.mark.parametrize("new, why", [
    (seen(1), SeenWrite.OLDER),
    (seen(content="two"), SeenWrite.CONTRADICTS),
    (seen(author="someone else"), SeenWrite.CONTRADICTS),
])
def test_a_record_of_an_item_is_not_replaced_by_less(state, new: Seen, why: SeenWrite) -> None:
    state.record_items_seen(VAULT, {ITEM: seen()})
    assert state.record_items_seen(VAULT, {ITEM: new, "other": seen()}) == {ITEM: why}
    assert state.items_seen(VAULT) == {ITEM: seen(), "other": seen()}


def test_a_higher_revision_replaces_and_an_author_is_only_added(state) -> None:
    state.record_items_seen(VAULT, {ITEM: seen(author=None)})
    state.record_items_seen(VAULT, {ITEM: seen()})
    state.record_items_seen(VAULT, {ITEM: seen(author=None)})
    assert state.items_seen(VAULT) == {ITEM: seen()}
    state.record_items_seen(VAULT, {ITEM: seen(3, "three", None)})
    assert state.items_seen(VAULT) == {ITEM: seen(3, "three", None)}


def test_the_records_of_a_vault_can_be_dropped(state) -> None:
    state.record_items_seen(VAULT, {ITEM: seen()})
    state.record_items_seen(OTHER_VAULT, {ITEM: seen()})
    state.forget_items(VAULT)
    assert state.items_seen(VAULT) == {} and state.items_seen(OTHER_VAULT) == {ITEM: seen()}


# --- compromised, recovery keys ---------------------------------------------


def test_compromised_identities_only_ever_grow(state) -> None:
    state.remember_compromised([ME, ME], signing_keys=[])
    state.remember_compromised([h("another")], signing_keys=[])
    state.remember_compromised([], signing_keys=[])
    assert state.compromised_identities() == {ME, h("another")}


def test_recovery_keys_of_a_vault(state) -> None:
    assert state.had_recovery_key(VAULT) is None and state.removed_recovery_keys(VAULT) == frozenset()
    state.record_had_recovery_key(VAULT, True)
    assert state.had_recovery_key(VAULT) is True
    state.record_had_recovery_key(VAULT, False)
    assert state.had_recovery_key(VAULT) is False
    state.remember_removed_recovery_key(VAULT, ESCROW)
    state.remember_removed_recovery_key(VAULT, ESCROW)
    assert state.removed_recovery_keys(VAULT) == {ESCROW}
    assert state.removed_recovery_keys(OTHER_VAULT) == frozenset()


@pytest.mark.parametrize("ends", [
    lambda state: state.keep_removed_recovery_key(VAULT, ESCROW, day="2030-01-02"),
    lambda state: state.accept_gone_recovery_key(VAULT, ESCROW),
    lambda state: state.mark_removal_refused(VAULT, ESCROW, day="2030-01-02"),
    lambda state: state.note_removed_as(VAULT, ESCROW, None),
    lambda state: state.discard_vault(VAULT),
], ids=["kept", "accepted", "refused", "removed with keys that can't be read", "vault gone"])
@pytest.mark.parametrize("removed", [False, True])
def test_which_keys_a_removal_was_for_is_forgotten_when_that_removal_no_longer_counts(state, ends, removed) -> None:
    state.note_removed_as(VAULT, ESCROW, b"a" * 32)
    if removed:
        state.remember_removed_recovery_key(VAULT, ESCROW)
    state.note_removed_as(VAULT, "another-key", b"c" * 32)
    state.note_removed_as(VAULT, ESCROW, b"b" * 32)
    assert state.removed_as(VAULT)[ESCROW] == b"b" * 32

    ends(state)

    assert ESCROW not in state.removed_as(VAULT)
    state.note_removed_as(VAULT, ESCROW, None)  # nothing noted: nothing to end


def test_the_note_of_the_higher_version_is_kept(state) -> None:
    assert state.rotation_owed(VAULT, 7) is None
    state.owe_rotation(note(3))
    state.owe_rotation(note(2, "older"))
    assert state.rotation_owed(VAULT, 7) == note(3)
    state.owe_rotation(note(3, "tried again"))
    assert state.rotation_owed(VAULT, 7) == note(3, "tried again")
    state.owe_rotation(note(4))
    assert state.rotation_owed(VAULT, 7) == note(4)


def test_a_note_counts_for_its_account_only(state) -> None:
    state.owe_rotation(note(3))
    removal(state, 3)
    assert state.rotation_owed(VAULT, 8) is None and state.removal_rotation_owed(VAULT, 8) is None
    state.owe_rotation(replace(note(2), user_id=8))
    assert state.rotation_owed(VAULT, 7) == note(3)


ME_HERE = OwnIdentity("44444444-4444-4444-8444-444444444444", 7, bytes(32), bytes(32))  # leak-guard:allow, an invented id
GONE_ID = "55555555-5555-4555-8555-555555555555"  # leak-guard:allow, an invented id


def settle(state, chain, **changes: Any) -> None:
    state.settle_rotation(chain, **{"me": ME_HERE, "records": None, **changes})


def removal(state, version: int = 3, escrow: str = ESCROW, vault_id: str = VAULT) -> None:
    state.owe_removal_rotation(vault_id, escrow, version=version, user_id=7)


def removal_note(version: int = 3, *escrows: str) -> RemovalOwed:
    return RemovalOwed(VAULT, version, 7, frozenset(escrows or (ESCROW,)))


def test_only_a_verified_newer_version_settles_the_note(state) -> None:
    state.owe_rotation(note(3))
    for chain in (chain_at(2), chain_at(3), chain_at(9, OTHER_VAULT)):
        settle(state, chain)
        assert state.rotation_owed(VAULT, 7) == note(3)
    refused("unverified", settle, state, note(4))
    settle(state, chain_at(4))
    assert state.rotation_owed(VAULT, 7) is None


def test_a_recovery_key_made_here_is_noted_until_proven_or_removed(state) -> None:
    second = GONE_ID
    for name in (ESCROW, second, ESCROW):
        state.remember_registered_recovery_key(recovery_key(escrow_id=name))
    made = recovery_keys_digest(b"k", b"p")
    assert state.registered_recovery_keys(VAULT) == {ESCROW: made, second: made}
    assert state.registered_recovery_keys(OTHER_VAULT) == {}
    # Another key under the id does not take the place of the one made here.
    state.remember_registered_recovery_key(recovery_key(public_key=b"other"))
    assert state.registered_recovery_keys(VAULT)[ESCROW] == made
    state.forget_registered_recovery_key(VAULT, ESCROW)
    assert state.registered_recovery_keys(VAULT) == {second: made}
    state.remember_removed_recovery_key(VAULT, second)
    state.remember_registered_recovery_key(recovery_key(escrow_id=second))
    assert state.registered_recovery_keys(VAULT) == {}


def gone_at(state, version: int) -> None:
    settle(state, chain_at(version), records=[])


def test_the_note_of_a_removal_stays_for_a_version_made_elsewhere(state) -> None:
    removal(state)
    gone_at(state, 4)
    settle(state, chain_at(5))  # somebody else's
    wanted = replace(removal_note(), removed_at=4)
    assert state.removal_rotation_owed(VAULT, 7) == wanted
    ours, theirs = chain_at(5, name="ours"), chain_at(5, name="theirs")
    elsewhere = chain_at(5, OTHER_VAULT, "ours")
    for chain, made in ((theirs, ours.head), (ours, None), (ours, chain_at(3).head), (elsewhere, elsewhere.head)):
        settle(state, chain, made_here=made, sealed_ids=[])
        assert state.removal_rotation_owed(VAULT, 7) == wanted
    refused("unverified", settle, state, ours, made_here=5, sealed_ids=[])
    refused("unverified", settle, state, ours, made_here=ours.head)  # what it was sealed to is not said
    settle(state, ours, made_here=ours.head, sealed_ids=[GONE_ID])
    assert state.removal_rotation_owed(VAULT, 7) is None


def test_our_own_version_must_be_newer_than_the_removal(state) -> None:
    removal(state)
    gone_at(state, 4)
    for version in (3, 4):
        settle(state, chain_at(version), made_here=chain_at(version).head, sealed_ids=[])
        assert state.removal_rotation_owed(VAULT, 7) == replace(removal_note(), removed_at=4)


def test_a_version_sealed_to_the_removed_key_settles_nothing(state) -> None:
    removal(state)
    gone_at(state, 4)
    mine = replace(ME_HERE, identity_id=chain_at(5).head.creator_identity_id)
    for changes in ({}, {"me": mine, "records": []}):
        settle(state, chain_at(5), made_here=chain_at(5).head, sealed_ids=[ESCROW], **changes)
        assert state.removal_rotation_owed(VAULT, 7) is not None


def test_another_computers_version_from_before_the_removal_settles_nothing(state) -> None:
    removal(state, 5)
    mine = replace(ME_HERE, identity_id=chain_at(6).head.creator_identity_id)
    # The first read after the removal: version 6 is there already.
    settle(state, chain_at(6), me=mine, records=[])
    assert state.removal_rotation_owed(VAULT, 7) == replace(removal_note(5), removed_at=6)
    settle(state, chain_at(6), me=mine, records=[])
    assert state.removal_rotation_owed(VAULT, 7) is not None
    # Also a newer one under my name: what it was sealed to is not known here.
    settle(state, chain_at(7), me=mine, records=[])
    assert state.removal_rotation_owed(VAULT, 7) is not None
    made = chain_at(7)
    settle(state, made, me=mine, records=[], made_here=made.head, sealed_ids=[])
    assert state.removal_rotation_owed(VAULT, 7) is None


def test_only_a_version_made_here_settles_a_removal(state) -> None:
    removal(state)
    chain = chain_at(5)
    mine = replace(ME_HERE, identity_id=chain.head.creator_identity_id)
    live = {"escrow_id": ESCROW, "revoked_at": None}
    for changes in ({"me": mine}, {"me": mine, "records": [live]}):
        settle(state, chain, **changes)
        assert state.removal_rotation_owed(VAULT, 7) == removal_note()
    gone_at(state, 4)
    settle(state, chain_at(4), me=mine, records=[])  # not newer
    for changes in ({"records": []}, {"me": mine}, {"me": mine, "records": [live]}):
        settle(state, chain, **changes)
        assert state.removal_rotation_owed(VAULT, 7) is not None
    settle(state, chain, me=mine, records=[{**live, "revoked_at": "2027-01-01T00:00:00Z"}])
    assert state.removal_rotation_owed(VAULT, 7) is not None
    settle(state, chain, me=mine, made_here=chain.head, sealed_ids=[])
    assert state.removal_rotation_owed(VAULT, 7) is None


def test_one_more_removal_is_not_covered_by_what_was_seen_before(state) -> None:
    removal(state)
    gone_at(state, 4)
    removal(state, 4, GONE_ID)
    assert state.removal_rotation_owed(VAULT, 7).removed_at is None


def test_a_removal_the_service_refused_leaves_no_note(state) -> None:
    removal(state)
    removal(state, 3, GONE_ID)
    forget = state.forget_removal_rotation
    for status, code in (
        (200, "ok"), (500, "error"), (502, "vault_read_only"), (503, "error"), (503, "maintenance"),
        (404, "not_found"), (404, "forbidden"), (408, "timeout"), (None, "lost"),
    ):
        with pytest.raises(VaultRefused) as error:
            forget(VAULT, ESCROW, user_id=7, status=status, code=code)
        assert error.value.code == "unverified"
    forget(VAULT, GONE_ID, user_id=8, status=403, code="forbidden")
    forget(VAULT, GONE_ID, user_id=7, status=403, code="forbidden")
    assert state.removal_rotation_owed(VAULT, 7) == removal_note()  # the accepted one stays
    forget(VAULT, ESCROW, user_id=7, status=403, code="forbidden")
    assert state.removal_rotation_owed(VAULT, 7) is None


@pytest.mark.parametrize("status, code", [
    (400, "bad_request"), (401, "unauthorized"), (403, "device_not_active"), (409, "version_conflict"),
    (410, "gone"), (429, "rate_limited"), (503, "feature_disabled"), (503, "vault_read_only"),
])
def test_every_clear_no_drops_the_removal_note(state, status: int, code: str) -> None:
    removal(state)

    state.forget_removal_rotation(VAULT, ESCROW, user_id=7, status=status, code=code)

    assert state.removal_rotation_owed(VAULT, 7) is None


def test_the_confirmation_of_this_computer_is_owed_until_it_is_dropped(state, path) -> None:
    owed = state.device_confirmations_owed
    assert owed(7) == frozenset()
    state.owe_device_confirmation("first", user_id=7)
    state.owe_device_confirmation("second", user_id=7)
    state.owe_device_confirmation("third", user_id=8)
    assert (owed(7), owed(8)) == ({"first", "second"}, {"third"})
    state.forget_device_confirmation("third", user_id=7)  # another account's
    assert owed(8) == {"third"}
    for device, user in (("first", 7), ("second", 7), ("third", 8)):
        state.forget_device_confirmation(device, user_id=user)
    assert owed(7) == owed(8) == frozenset()


def test_one_account_takes_no_confirmation_from_another(state) -> None:
    state.owe_device_confirmation("same", user_id=7)
    state.owe_device_confirmation("same", user_id=8)
    assert state.device_confirmations_owed(7) == state.device_confirmations_owed(8) == {"same"}
    for number in range(40):
        state.owe_device_confirmation(f"more-{number}", user_id=8)
    assert len(state.device_confirmations_owed(8)) == 16 and state.device_confirmations_owed(7) == {"same"}


def test_the_note_of_a_removal_is_settled_by_a_newer_version(state) -> None:
    assert state.removal_rotation_owed(VAULT, 7) is None
    removal(state, 3)
    removal(state, 2)
    state.owe_rotation(note(4))
    gone_at(state, 3)
    assert state.removal_rotation_owed(VAULT, 7) == replace(removal_note(), removed_at=3)
    settle(state, chain_at(4), made_here=chain_at(4).head, sealed_ids=[])
    assert state.removal_rotation_owed(VAULT, 7) is None and state.rotation_owed(VAULT, 7) == note(4)


# --- discarded vaults -------------------------------------------------------


def recovery_key(vault_id: str = VAULT, escrow_id: str = ESCROW, label: str = "office safe", **changes: Any):
    given = {"vault_id": vault_id, "escrow_id": escrow_id, "format": 2, "label": label, "public_key": b"k",
             "proof_public_key": b"p", "owner_identity_id": "owner", "owner_verified": True, **changes}
    return checked(VerifiedRecoveryKey, **given)


def test_a_verified_recovery_key_is_remembered_by_label_until_it_is_removed(state) -> None:
    assert state.known_recovery_keys(VAULT) == {}
    state.remember_known_recovery_key(recovery_key(), day="2027-01-01")
    state.remember_known_recovery_key(recovery_key(), day="2027-02-02")
    assert state.known_recovery_keys(VAULT) == {ESCROW: KnownRecoveryKey("office safe", "2027-01-01", recovery_keys_digest(b"k", b"p"))}
    assert state.known_recovery_keys(OTHER_VAULT) == {}
    state.remember_removed_recovery_key(VAULT, ESCROW)
    state.remember_known_recovery_key(recovery_key(), day="2027-03-03")
    assert state.known_recovery_keys(VAULT) == {}


def test_a_label_nobody_verified_is_not_remembered(state) -> None:
    refused("unverified", state.remember_known_recovery_key, recovery_key(owner_verified=False), day="2027-01-01")
    refused("unverified", state.remember_known_recovery_key, {"label": "safe"}, day="2027-01-01")
    assert state.known_recovery_keys(VAULT) == {}


def fill(state: VaultLocalState, vault_id: str) -> None:
    """Everything but the head."""
    state.record_items_seen(vault_id, {ITEM: seen()})
    state.remember_removed_recovery_key(vault_id, ESCROW)
    state.record_had_recovery_key(vault_id, True)
    state.owe_rotation(note(vault_id=vault_id))
    state.remember_registered_recovery_key(recovery_key(vault_id, "made here"))
    removal(state, 2, vault_id=vault_id)
    state.remember_known_recovery_key(recovery_key(vault_id, "made here"), day="2027-01-01")


def test_a_discarded_vault_is_remembered_and_keeps_nothing_else(state, path) -> None:
    for vault_id in (VAULT, OTHER_VAULT):
        store(state, vault_id, head(2, 1))
        fill(state, vault_id)
    assert not state.was_discarded(VAULT)
    state.discard_vault(VAULT)
    fill(state, VAULT)  # a slower process
    for error in (refused("vault_removed", state.known_head, VAULT),
                  refused("vault_removed", state.record_known_head, VAULT, head(2, 1), known=FIRST_SIGHT)):
        assert isinstance(error, crypto.IntegrityError)
    assert state.was_discarded(VAULT) and not state.was_discarded(OTHER_VAULT)
    for key, value in document(path).items():
        if isinstance(value, dict) and value:
            assert VAULT not in value, key
    assert state.known_head(OTHER_VAULT) == head(2, 1) and state.rotation_owed(OTHER_VAULT, 7)


def test_damage_elsewhere_does_not_keep_a_vault_from_being_discarded(state, path) -> None:
    write(path, items_seen=[], vault_heads_v2={VAULT: "?"})
    state.discard_vault(VAULT)
    assert state.was_discarded(VAULT) and document(path)["vault_heads_v2"] == {}


# --- damage, and what a later version added ---------------------------------

PIN = f"7:{ME.hex()}"
GOOD_HEAD = {"version": 2, "record_hash": "0" * 64, "format": 2}
GOOD_SEEN = {"revision": 1, "ciphertext_sha256": "0" * 64, "author_identity_id": None}
GOOD_NOTE = {"version": 1, "escrow_id": ESCROW, "keys_digest": "0" * 64}
GOOD_REMOVAL = {"version": 1, "escrow_ids": [ESCROW]}
GOOD_KNOWN = {"label": "safe", "first_verified": "x", "keys_digest": "0" * 64}


def without(entry: dict, name: str) -> dict:
    return {key: value for key, value in entry.items() if key != name}


DAMAGE = [
    ("vault_heads_v2", value, ("known_head", VAULT)) for value in (
        [], {VAULT: []}, {VAULT: {**GOOD_HEAD, "version": "2"}}, {VAULT: {**GOOD_HEAD, "record_hash": "zz"}},
        {VAULT: without(GOOD_HEAD, "format")},
    )
] + [("vault_heads", {VAULT: {"version": 0, "record_hash": "0" * 64}}, ("known_head", VAULT))] + [
    ("keys_pins", value, ("pinned_keys", 7, ME))
    for value in ([], {PIN: []}, {PIN: {crypto_v2.SUITE: "A" * 64}}, {PIN: {crypto_v2.SUITE: None}})
] + [
    ("own_keys", value, ("published_keys", ME)) for value in (
        [], {ME.hex(): []}, {ME.hex(): {"suite": crypto_v2.SUITE, "keys_fingerprint": "0" * 63}})
] + [
    ("exposed", value, ("exposed_mark", ME)) for value in ({}, "0" * 64, [1], ["true"], ["A" * 64])
] + [
    ("items_seen", value, ("items_seen", VAULT)) for value in (
        [], {VAULT: []}, {VAULT: {ITEM: None}}, {VAULT: {ITEM: {**GOOD_SEEN, "revision": True}}},
        {VAULT: {ITEM: {**GOOD_SEEN, "ciphertext_sha256": 1}}},
        {VAULT: {ITEM: {**GOOD_SEEN, "author_identity_id": 1}}},
        {VAULT: {ITEM: without(GOOD_SEEN, "author_identity_id")}},
    )
] + [("compromised", value, ("compromised_identities",)) for value in ({}, [1], ["x"])] + [
    ("removed_recovery_keys", value, ("removed_recovery_keys", VAULT)) for value in ([], {VAULT: "a"}, {VAULT: [1]})
] + [("had_recovery_key", value, ("had_recovery_key", VAULT)) for value in ([], {VAULT: "yes"}, {VAULT: 1})] + [
    ("recovery_owed", value, ("rotation_owed", VAULT, 7)) for value in (
        [], {VAULT: []}, {VAULT: None}, {VAULT: {"7": None}}, {VAULT: {"7": []}},
        {VAULT: {"7": {**GOOD_NOTE, "version": 0}}}, {VAULT: {"7": {**GOOD_NOTE, "escrow_id": ""}}},
        {VAULT: {"7": without(GOOD_NOTE, "keys_digest")}},
    )
] + [
    ("device_confirmation_owed", value, ("device_confirmations_owed", 7)) for value in (
        [], "", 1, {"7": None}, {"7": "d"}, {"7": [1]})
] + [("registered_recovery_keys", value, ("registered_recovery_keys", VAULT)) for value in (
    [], {VAULT: "a"}, {VAULT: None}, {VAULT: {ESCROW: None}}, {VAULT: {ESCROW: {}}})
] + [("removal_owed", value, ("removal_rotation_owed", VAULT, 7)) for value in (
    [], {VAULT: []}, {VAULT: {"7": None}}, {VAULT: {"7": {**GOOD_REMOVAL, "version": 0}}},
    {VAULT: {"7": {**GOOD_REMOVAL, "escrow_ids": []}}}, {VAULT: {"7": {**GOOD_REMOVAL, "escrow_ids": [""]}}})
] + [
    ("known_recovery_keys", value, ("known_recovery_keys", VAULT)) for value in (
        [], {VAULT: []}, {VAULT: {ESCROW: None}}, {VAULT: {ESCROW: without(GOOD_KNOWN, "keys_digest")}},
        {VAULT: {ESCROW: {**GOOD_KNOWN, "label": 1}}})
] + [
    ("pin_names", value, ("known_name", 7)) for value in ([], {"7": None}, {"7": ""}, {"7": 1})
] + [
    ("removal_owed", {VAULT: {"7": {**GOOD_REMOVAL, "removed_at": value}}}, ("removal_rotation_owed", VAULT, 7))
    for value in (None, 0, "3")
] + [
    ("vault_heads_v2", {VAULT: None}, ("known_head", VAULT)),
    ("vault_heads", {VAULT: None}, ("known_head", VAULT)),
    ("own_keys", {ME.hex(): None}, ("published_keys", ME)),
    ("had_recovery_key", {VAULT: None}, ("had_recovery_key", VAULT)),
    ("identity_ids", {"id": None}, ("identity_id_holder", "id")),
    ("exposed_signing_keys", ["not hex"], ("is_identity_exposed", ME)),
] + [
    ("discarded_vaults", value, ("was_discarded", VAULT)) for value in ({}, [None])] + [
    ("identity_ids", value, ("bound_identity_ids", 7, ME)) for value in ([], {"id": 1})] + [
    ("compromised_signing_keys", value, ("compromised_signing_keys",)) for value in ({}, ["x"])] + [
    ("exposed_signing_keys", value, ("learn_exposed", ME, None)) for value in ({}, [1])]


@pytest.mark.parametrize("key, value, read", DAMAGE)
def test_a_damaged_key_is_local_damage_for_its_reader(state, path, key: str, value: Any, read: tuple) -> None:
    write(path, identity_pins={}, **{key: value})
    error = refused("local_state", getattr(state, read[0]), *read[1:], **KEYWORDS.get(read[0], {}))
    assert not isinstance(error, crypto.IntegrityError)
    # What the app does today is not affected.
    state.pin_identity(7, "fingerprint")
    state.record_vault_head("another-vault", 1, "hash")
    state.record_item_revision("an-item", 1)
    kept = document(path)[key]
    assert kept == value or (key == "vault_heads" and kept[VAULT] == value[VAULT])


@pytest.mark.parametrize("key, value, call", [
    ("items_seen", {VAULT: {ITEM: {}}}, ("record_items_seen", VAULT, {ITEM: seen()})),
    ("recovery_owed", {VAULT: {"7": {}}}, ("owe_rotation", note())),
    ("recovery_owed", {VAULT: {"7": {}}}, ("settle_rotation", chain_at(4))),
    ("exposed", "x", ("mark_exposed", ME)),
    ("compromised", "x", ("remember_compromised", [ME])),
    ("keys_pins", {PIN: {crypto_v2.SUITE: 1}}, ("pin_keys", 7, ME, KEYS)),
])
def test_a_writer_does_not_write_over_damage(state, path, key: str, value: Any, call: tuple) -> None:
    write(path, identity_pins={PIN: ME.hex()}, **{key: value})
    before = path.read_bytes()
    refused("local_state", getattr(state, call[0]), *call[1:], **KEYWORDS.get(call[0], {}))
    assert path.read_bytes() == before


def later(path: Path) -> None:
    """Records as a later version might write them, with a field this one does not know."""
    write(path, identity_pins={PIN: ME.hex()},
          vault_heads={VAULT: {"version": 1, "record_hash": "0" * 64, "note": "kept"}},
          vault_heads_v2={VAULT: {"version": 1, "record_hash": "0" * 64, "format": 1, "note": "kept"}},
          keys_pins={PIN: {"later": "kept"}},
          items_seen={VAULT: {ITEM: {**GOOD_SEEN, "note": "kept"}}},
          recovery_owed={VAULT: {"7": {**GOOD_NOTE, "note": "kept"}}},
          something_later=["kept"])


def test_fields_of_a_later_version_are_kept(state, path) -> None:
    later(path)
    store(state, VAULT, head(2, 1))
    state.pin_keys(7, ME, KEYS)
    state.record_items_seen(VAULT, {ITEM: seen()})
    state.owe_rotation(note(2))
    data = document(path)
    assert data["vault_heads"][VAULT]["note"] == data["vault_heads_v2"][VAULT]["note"] == "kept"
    assert data["keys_pins"][PIN]["later"] == "kept"
    assert data["items_seen"][VAULT][ITEM]["note"] == data["recovery_owed"][VAULT]["7"]["note"] == "kept"
    assert data["something_later"] == ["kept"]


# --- the released app ---------------------------------------------------------


def released_app() -> ModuleType:
    """The state store exactly as version 2.38.0 ships it."""
    source = Path(__file__).parents[2] / "fixtures" / "vault" / "state_store_2_38_0.py"
    spec = importlib.util.spec_from_file_location("state_store_2_38_0", source)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_released_app_keeps_every_new_key_and_sees_no_rollback(state, path) -> None:
    pinned(state).pin_keys(7, ME, KEYS)
    state.record_published_keys(ME, KEYS, read_back_at="2027-01-01T00:00:00Z")
    state.mark_exposed(ME, signing_key=SIGNING)
    state.remember_compromised([h("gone")], signing_keys=[h("gone signing")])
    state.learn_exposed(ME, told(ME), signing_key=h("my signing key"))
    pin_of(state, person("bound"))
    state.bind_identity_ids([person("bound")])
    store(state, VAULT, head(2, 1))
    store(state, VAULT, head(3))  # the upgrade
    store(state, OTHER_VAULT, head(1))  # made in the second format
    state.record_items_seen(VAULT, {ITEM: seen()})
    state.remember_removed_recovery_key(VAULT, ESCROW)
    state.record_had_recovery_key(VAULT, True)
    state.owe_rotation(note())
    state.remember_known_recovery_key(recovery_key(escrow_id="made here"), day="2027-01-01")
    state.remember_registered_recovery_key(recovery_key(escrow_id="made here"))
    removal(state)
    state.owe_device_confirmation("this computer", user_id=7)
    state.discard_vault("22222222-2222-4222-8222-222222222222")  # leak-guard:allow, an invented id
    new_keys = {
        "vault_heads_v2", "keys_pins", "own_keys", "exposed", "items_seen", "compromised", "discarded_vaults",
        "removed_recovery_keys", "had_recovery_key", "recovery_owed", "registered_recovery_keys", "removal_owed",
        "device_confirmation_owed", "known_recovery_keys", "identity_ids",
        "compromised_signing_keys", "exposed_signing_keys",
    }
    before = {key: document(path)[key] for key in new_keys}

    old = released_app().VaultLocalState(path)
    old.pin_identity(8, "a teammate")
    # It is shown the last version of the first format, which it has seen.
    old.record_vault_head(VAULT, 2, h("record 2").hex())
    old.record_vault_head("another-vault", 1, "hash")
    old.record_item_revision("an-item", 1)

    assert {key: document(path)[key] for key in new_keys} == before
    assert state.known_head(VAULT) == head(3)


# --- two processes ----------------------------------------------------------


def _write_many(path: str, writer: int, barrier) -> None:
    state = VaultLocalState(Path(path))
    for round_ in range(_ROUNDS):
        barrier.wait(30)
        state.record_items_seen(VAULT, {f"item-{writer}-{round_}": seen()})
        state.remember_compromised([h(f"{writer}-{round_}")], signing_keys=[])
        state.remember_removed_recovery_key(VAULT, f"key-{writer}-{round_}")
        state.mark_exposed(h(f"identity-{writer}-{round_}"), signing_key=SIGNING)
        state.record_known_head(f"vault-{writer}-{round_}", head(1), known=FIRST_SIGHT)
        state.owe_rotation(note(writer * 100 + round_))


def test_two_processes_writing_different_entries_lose_none(path: Path) -> None:
    write(path)
    context = multiprocessing.get_context("spawn")
    barrier = context.Barrier(2)
    processes = [context.Process(target=_write_many, args=(str(path), writer, barrier)) for writer in (1, 2)]
    for process in processes:
        process.start()
    for process in processes:
        process.join(90)
        if process.is_alive():
            process.kill()
        assert process.exitcode == 0
    state = VaultLocalState(path)
    assert len(state.items_seen(VAULT)) == len(state.compromised_identities()) == 2 * _ROUNDS
    assert len(state.removed_recovery_keys(VAULT)) == len(document(path)["exposed"]) == 2 * _ROUNDS
    assert len(document(path)["vault_heads_v2"]) == 2 * _ROUNDS
    assert state.rotation_owed(VAULT, 7).version == 200 + _ROUNDS - 1


def _verify_then_store(path: str, version: int, barrier) -> None:
    state = VaultLocalState(Path(path))
    known = state.known_head(VAULT)
    barrier.wait(30)  # both have verified
    if version == 3:
        state.record_known_head(VAULT, head(version), known=known)
    barrier.wait(30)  # the faster one has stored
    if version == 2:
        refused("head_moved", state.record_known_head, VAULT, head(version), known=known)


def test_the_slower_of_two_processes_sees_no_rollback(state, path: Path) -> None:
    store(state, VAULT, head(1))
    context = multiprocessing.get_context("spawn")
    barrier = context.Barrier(2)
    processes = [context.Process(target=_verify_then_store, args=(str(path), v, barrier)) for v in (2, 3)]
    for process in processes:
        process.start()
    for process in processes:
        process.join(90)
        if process.is_alive():
            process.kill()
        assert process.exitcode == 0
    assert state.known_head(VAULT) == head(3)


def test_a_write_that_gets_no_lock_says_so(state, path, monkeypatch) -> None:
    monkeypatch.setattr(state_lock, "LOCK_WAIT_SECONDS", 0.1)
    write(path)
    with state_lock.state_lock(path):
        caught: list[Exception] = []

        def attempt() -> None:
            try:
                state.discard_vault(VAULT)
            except state_lock.StateLockError as exc:
                caught.append(exc)

        thread = threading.Thread(target=attempt)
        thread.start()
        thread.join(30)
    assert len(caught) == 1


def test_the_public_parts_of_a_seen_item_are_kept(state) -> None:
    plain = seen()
    full = dataclasses.replace(plain, public_sha256=h("parts"))
    state.record_items_seen(VAULT, {ITEM: plain})
    state.record_items_seen(VAULT, {ITEM: full})
    state.record_items_seen(VAULT, {ITEM: plain})
    assert state.items_seen(VAULT) == {ITEM: full}
    results = state.record_items_seen(VAULT, {ITEM: dataclasses.replace(plain, public_sha256=h("others"))})
    assert results[ITEM] is SeenWrite.CONTRADICTS and state.items_seen(VAULT) == {ITEM: full}


@pytest.mark.parametrize("call, args", [
    ("is_identity_exposed", (ME,)), ("learn_exposed", (ME, None)), ("mark_exposed", (ME,)),
    ("remember_compromised", ([ME],)),
])
def test_a_mark_cannot_be_taken_without_the_signing_key(state, call: str, args: tuple) -> None:
    with pytest.raises(TypeError):
        getattr(state, call)(*args)


def test_a_digest_is_of_one_revision(state, path) -> None:
    with_digest = replace(seen(2), public_sha256=h("public"))
    state.record_items_seen(VAULT, {ITEM: with_digest})
    state.record_items_seen(VAULT, {ITEM: seen(3)})
    assert state.items_seen(VAULT)[ITEM].public_sha256 is None


def test_the_record_of_a_deleted_item_goes(state) -> None:
    state.record_items_seen(VAULT, {ITEM: seen(), "other": seen()})
    state.forget_item(VAULT, ITEM)
    assert set(state.items_seen(VAULT)) == {"other"}


def test_another_record_under_a_known_id_leaves_what_was_verified(state) -> None:
    state.remember_known_recovery_key(recovery_key(), day="2027-01-01")
    before = state.known_recovery_keys(VAULT)
    state.remember_known_recovery_key(recovery_key(label="other", public_key=b"other"), day="2027-02-02")
    assert state.known_recovery_keys(VAULT) == before


def test_the_first_name_of_a_teammate_stays(state) -> None:
    state.remember_names({7: "Bob"})
    state.remember_names({7: "Alice", 8: "Kim"})
    assert (state.known_name(7), state.known_name(8), state.known_name(9)) == ("Bob", "Kim", None)


def test_the_note_of_one_account_is_not_settled_for_another(state) -> None:
    removal(state)
    other = replace(ME_HERE, user_id=8, identity_id=chain_at(5).head.creator_identity_id)
    settle(state, chain_at(4), me=other, records=[])
    settle(state, chain_at(5), me=other, records=[], made_here=chain_at(5).head, sealed_ids=[])
    assert state.removal_rotation_owed(VAULT, 7) == removal_note()


def test_a_signature_wins_over_a_read_and_two_signatures_are_a_question(state) -> None:
    bob, mallory = person("shown"), person("shown", 8, "their key")
    pin_of(state, bob)
    pin_of(state, mallory)
    assert state.bind_identity_ids([mallory]) == frozenset()
    assert not state.identity_id_proven(mallory)
    assert state.bind_identity_ids([], proven=[bob]) == frozenset()
    assert state.identity_id_holder("shown")[0] == 7 and state.identity_id_proven(bob)
    assert state.bind_identity_ids([mallory]) == {"shown"}
    assert state.bind_identity_ids([mallory], proven=[mallory]) == {"shown"}
    assert state.identity_id_holder("shown")[0] == 7
    # A yes moves it; the other pin, which signed too, is asked about in turn.
    assert state.bind_identity_ids([mallory], approved=[mallory]) == frozenset()
    assert state.bind_identity_ids([bob], proven=[bob]) == {"shown"}
