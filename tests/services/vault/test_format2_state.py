"""What the state file holds for vault format 2."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import multiprocessing
import threading
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from servonaut.services.vault import crypto, crypto_v2, state_lock
from servonaut.services.vault.chain import (
    FIRST_SIGHT,
    KnownHead,
    VaultRefused,
    VerifiedChain,
    VerifiedVersion,
    checked,
)
from servonaut.services.vault.format2_state import SeenWrite
from servonaut.services.vault.local_state import VaultLocalState
from servonaut.services.vault.pins_blob import LocalAnchors, build_pins
from servonaut.services.vault.recovery_key_v2 import RemovalOwed, RotationOwed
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
    return RotationOwed(vault_id, version, escrow, h("digest"))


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
    assert not state.learn_exposed(ME, told(ME, False)) and state.exposed_mark(ME) is None
    assert state.learn_exposed(ME, told(ME))
    assert state.learn_exposed(ME, told(ME, False)) and state.learn_exposed(ME, None)
    assert state.exposed_mark(ME) == ME.hex() and state.is_identity_exposed(ME)


def test_no_identity_takes_the_mark_of_another_away(state) -> None:
    newer = h("after a reset")
    state.mark_exposed(ME)
    assert not state.learn_exposed(newer, told(newer, False)) and not state.is_identity_exposed(newer)
    state.mark_exposed(newer)
    # A slower process still holds the identity from before the reset.
    state.learn_exposed(ME, told(ME))
    assert state.is_identity_exposed(newer) and state.is_identity_exposed(ME)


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
    state.remember_compromised([ME, ME])
    state.remember_compromised([h("another")])
    state.remember_compromised([])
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


def test_the_note_of_the_higher_version_is_kept(state) -> None:
    assert state.rotation_owed(VAULT) is None
    state.owe_rotation(note(3))
    state.owe_rotation(note(2, "older"))
    assert state.rotation_owed(VAULT) == note(3)
    state.owe_rotation(note(3, "tried again"))
    assert state.rotation_owed(VAULT) == note(3, "tried again")
    state.owe_rotation(note(4))
    assert state.rotation_owed(VAULT) == note(4)


def test_only_a_verified_newer_version_settles_the_note(state) -> None:
    state.owe_rotation(note(3))
    for chain in (chain_at(2), chain_at(3), chain_at(9, OTHER_VAULT)):
        state.settle_rotation(chain)
        assert state.rotation_owed(VAULT) == note(3)
    refused("unverified", state.settle_rotation, note(4))
    state.settle_rotation(chain_at(4))
    assert state.rotation_owed(VAULT) is None


def test_a_recovery_key_made_here_is_noted_until_proven_or_removed(state) -> None:
    for name in (ESCROW, "second", ESCROW):
        state.remember_registered_recovery_key(VAULT, name)
    assert state.registered_recovery_keys(VAULT) == {ESCROW, "second"}
    assert state.registered_recovery_keys(OTHER_VAULT) == frozenset()
    state.forget_registered_recovery_key(VAULT, ESCROW)
    assert state.registered_recovery_keys(VAULT) == {"second"}
    state.remember_removed_recovery_key(VAULT, "second")
    state.remember_registered_recovery_key(VAULT, "second")
    assert state.registered_recovery_keys(VAULT) == frozenset()


def test_the_note_of_a_removal_stays_for_a_version_made_elsewhere(state) -> None:
    state.owe_removal_rotation(RemovalOwed(VAULT, 3))
    state.settle_rotation(chain_at(4))  # somebody else's
    assert state.removal_rotation_owed(VAULT) == RemovalOwed(VAULT, 3)
    ours = chain_at(5)
    # Another record under our number, and our version before the chain has it.
    for chain, made in ((chain_at(5, name="theirs"), ours.head), (chain_at(4), ours.head),
                        (chain_at(5, OTHER_VAULT), chain_at(3, OTHER_VAULT).head)):
        state.settle_rotation(chain, made_here=made)
        assert state.removal_rotation_owed(VAULT) == RemovalOwed(VAULT, 3)
    refused("unverified", state.settle_rotation, ours, made_here=5)
    state.settle_rotation(ours, made_here=ours.head)
    assert state.removal_rotation_owed(VAULT) is None


def test_our_own_version_must_be_newer_than_the_removal(state) -> None:
    state.owe_removal_rotation(RemovalOwed(VAULT, 3))
    state.settle_rotation(chain_at(3), made_here=chain_at(3).head)
    assert state.removal_rotation_owed(VAULT) == RemovalOwed(VAULT, 3)


def test_the_confirmation_of_this_computer_is_owed_until_it_is_dropped(state, path) -> None:
    assert state.device_confirmation_owed() is None
    state.owe_device_confirmation("first")
    state.owe_device_confirmation("second")
    state.forget_device_confirmation("first")
    assert state.device_confirmation_owed() == "second"
    state.forget_device_confirmation("second")
    assert state.device_confirmation_owed() is None and "device_confirmation_owed" not in document(path)


def test_the_note_of_a_removal_is_settled_by_a_newer_version(state) -> None:
    assert state.removal_rotation_owed(VAULT) is None
    state.owe_removal_rotation(RemovalOwed(VAULT, 3))
    state.owe_removal_rotation(RemovalOwed(VAULT, 2))
    state.owe_rotation(note(4))
    state.settle_rotation(chain_at(3))
    assert state.removal_rotation_owed(VAULT) == RemovalOwed(VAULT, 3)
    state.settle_rotation(chain_at(4), made_here=chain_at(4).head)
    assert state.removal_rotation_owed(VAULT) is None and state.rotation_owed(VAULT) == note(4)


# --- discarded vaults -------------------------------------------------------


def fill(state: VaultLocalState, vault_id: str) -> None:
    """Everything but the head."""
    state.record_items_seen(vault_id, {ITEM: seen()})
    state.remember_removed_recovery_key(vault_id, ESCROW)
    state.record_had_recovery_key(vault_id, True)
    state.owe_rotation(note(vault_id=vault_id))
    state.remember_registered_recovery_key(vault_id, "made here")
    state.owe_removal_rotation(RemovalOwed(vault_id, 2))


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
    assert state.known_head(OTHER_VAULT) == head(2, 1) and state.rotation_owed(OTHER_VAULT)


def test_damage_elsewhere_does_not_keep_a_vault_from_being_discarded(state, path) -> None:
    write(path, items_seen=[], vault_heads_v2={VAULT: "?"})
    state.discard_vault(VAULT)
    assert state.was_discarded(VAULT) and document(path)["vault_heads_v2"] == {}


# --- damage, and what a later version added ---------------------------------

PIN = f"7:{ME.hex()}"
GOOD_HEAD = {"version": 2, "record_hash": "0" * 64, "format": 2}
GOOD_SEEN = {"revision": 1, "ciphertext_sha256": "0" * 64, "author_identity_id": None}
GOOD_NOTE = {"version": 1, "escrow_id": ESCROW, "keys_digest": "0" * 64}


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
    ("recovery_owed", value, ("rotation_owed", VAULT)) for value in (
        [], {VAULT: []}, {VAULT: {**GOOD_NOTE, "version": 0}}, {VAULT: {**GOOD_NOTE, "escrow_id": ""}},
        {VAULT: without(GOOD_NOTE, "keys_digest")},
    )
] + [
    ("device_confirmation_owed", value, ("device_confirmation_owed",)) for value in ([], "", 1)
] + [("registered_recovery_keys", value, ("registered_recovery_keys", VAULT)) for value in (
    [], {VAULT: "a"})] + [("removal_owed", value, ("removal_rotation_owed", VAULT)) for value in (
    [], {VAULT: []}, {VAULT: {"version": 0}})] + [
    ("discarded_vaults", value, ("was_discarded", VAULT)) for value in ({}, [None])]


@pytest.mark.parametrize("key, value, read", DAMAGE)
def test_a_damaged_key_is_local_damage_for_its_reader(state, path, key: str, value: Any, read: tuple) -> None:
    write(path, identity_pins={}, **{key: value})
    error = refused("local_state", getattr(state, read[0]), *read[1:])
    assert not isinstance(error, crypto.IntegrityError)
    # What the app does today is not affected.
    state.pin_identity(7, "fingerprint")
    state.record_vault_head("another-vault", 1, "hash")
    state.record_item_revision("an-item", 1)
    kept = document(path)[key]
    assert kept == value or (key == "vault_heads" and kept[VAULT] == value[VAULT])


@pytest.mark.parametrize("key, value, call", [
    ("items_seen", {VAULT: {ITEM: {}}}, ("record_items_seen", VAULT, {ITEM: seen()})),
    ("recovery_owed", {VAULT: {}}, ("owe_rotation", note())),
    ("recovery_owed", {VAULT: {}}, ("settle_rotation", chain_at(4))),
    ("exposed", "x", ("mark_exposed", ME)),
    ("compromised", "x", ("remember_compromised", [ME])),
    ("keys_pins", {PIN: {crypto_v2.SUITE: 1}}, ("pin_keys", 7, ME, KEYS)),
])
def test_a_writer_does_not_write_over_damage(state, path, key: str, value: Any, call: tuple) -> None:
    write(path, identity_pins={PIN: ME.hex()}, **{key: value})
    before = path.read_bytes()
    refused("local_state", getattr(state, call[0]), *call[1:])
    assert path.read_bytes() == before


def later(path: Path) -> None:
    """Records as a later version might write them, with a field this one does not know."""
    write(path, identity_pins={PIN: ME.hex()},
          vault_heads={VAULT: {"version": 1, "record_hash": "0" * 64, "note": "kept"}},
          vault_heads_v2={VAULT: {"version": 1, "record_hash": "0" * 64, "format": 1, "note": "kept"}},
          keys_pins={PIN: {"later": "kept"}},
          items_seen={VAULT: {ITEM: {**GOOD_SEEN, "note": "kept"}}},
          recovery_owed={VAULT: {**GOOD_NOTE, "note": "kept"}},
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
    assert data["items_seen"][VAULT][ITEM]["note"] == data["recovery_owed"][VAULT]["note"] == "kept"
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
    state.mark_exposed(ME)
    state.remember_compromised([h("gone")])
    store(state, VAULT, head(2, 1))
    store(state, VAULT, head(3))  # the upgrade
    store(state, OTHER_VAULT, head(1))  # made in the second format
    state.record_items_seen(VAULT, {ITEM: seen()})
    state.remember_removed_recovery_key(VAULT, ESCROW)
    state.record_had_recovery_key(VAULT, True)
    state.owe_rotation(note())
    state.remember_registered_recovery_key(VAULT, "made here")
    state.owe_removal_rotation(RemovalOwed(VAULT, 3))
    state.owe_device_confirmation("this computer")
    state.discard_vault("22222222-2222-4222-8222-222222222222")  # leak-guard:allow, an invented id
    new_keys = {
        "vault_heads_v2", "keys_pins", "own_keys", "exposed", "items_seen", "compromised", "discarded_vaults",
        "removed_recovery_keys", "had_recovery_key", "recovery_owed", "registered_recovery_keys", "removal_owed",
        "device_confirmation_owed",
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
        state.remember_compromised([h(f"{writer}-{round_}")])
        state.remember_removed_recovery_key(VAULT, f"key-{writer}-{round_}")
        state.mark_exposed(h(f"identity-{writer}-{round_}"))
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
    assert state.rotation_owed(VAULT).version == 200 + _ROUNDS - 1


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
