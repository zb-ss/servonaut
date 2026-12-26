"""Tests for the review before a vault upgrade and what is owed after it."""

from __future__ import annotations

import dataclasses
import pickle
from typing import Any

import pytest

from servonaut.services.vault import format_upgrade as upgrade
from servonaut.services.vault import hybrid_kem
from servonaut.services.vault.chain import VerifiedRecoveryKey, checked
from servonaut.services.vault.identity_keys import OwnRecord, PeerKeys, PeerState

from test_formats import ALICE, BOB, ONE, SCOPE, TWO, VAULT_ID, chain_of, forge, random_identity, upgraded_chain

CAROL, DAVE = random_identity(31), random_identity(32)


def format1_chain():
    new = ONE.new_version(vault_id=VAULT_ID, scope=SCOPE, creator=BOB)
    return chain_of([new.record], vault_id=VAULT_ID, scope=SCOPE, creator=BOB)


CHAIN = format1_chain()


def person(me, role="admin", state=PeerState.PINNED, has_access=True, **fields) -> upgrade.Person:
    identity = me.public if state is PeerState.NO_KEYS else me.with_keys
    return upgrade.Person(me.user_id, role, has_access, PeerKeys(identity, state), **fields)


def caller(role="owner", record=OwnRecord.PUBLISHED, exposed=False, me=BOB) -> upgrade.Caller:
    return upgrade.Caller(me, role, record, exposed)


def review(**changes: Any) -> upgrade.UpgradeReview:
    given: dict[str, Any] = {
        "caller": caller(), "people": [person(ALICE)], "item_types": ["ssh_key"],
        "listed_recovery_keys": [], "service_hint": {"enabled": True},
    }
    given.update(changes)
    return upgrade.review_upgrade(CHAIN, **given)


def refused(code: str, call, *args: Any, **kwargs: Any) -> None:
    with pytest.raises(upgrade.StepRefused) as error:
        call(*args, **kwargs)
    assert error.value.code == code


def key_of(escrow_id: str, layout: int = 1, owner=BOB, vault_id: str = VAULT_ID) -> VerifiedRecoveryKey:
    return checked(VerifiedRecoveryKey, vault_id, escrow_id, layout, "safe", b"k", None, owner.identity_id)


def test_a_plain_upgrade() -> None:
    result = review()
    assert [entry.user_id for entry in result.recipients] == sorted([ALICE.user_id, BOB.user_id])
    assert all(entry.identity.has_keys for entry in result.recipients)
    assert result.blockers == () and result.warnings == () and not result.makes_recovery_key
    assert (result.version, result.record_hash) == (CHAIN.head.version, CHAIN.head.record_hash)


def test_everybody_who_is_left_out_is_named() -> None:
    result = review(people=[
        person(ALICE, "member", PeerState.NO_KEYS),
        upgrade.Person(CAROL.user_id, "admin", True, problem="keys_invalid"),
        person(DAVE, awaiting_approval=True),
        upgrade.Person(40, "admin", False, grantable=False),
        upgrade.Person(41, "admin", False),  # no identity yet
        upgrade.Person(42, "viewer", False, problem="keys_invalid"),
    ])
    assert [entry.user_id for entry in result.recipients] == [BOB.user_id]
    assert result.without_keys == (ALICE.user_id,)
    assert result.unusable_keys == ((CAROL.user_id, "keys_invalid"),)
    assert result.awaiting_approval == (DAVE.user_id,) and result.not_grantable == (40,)
    assert result.warnings == (
        "members_without_keys", "members_keys_unusable", "members_awaiting_approval",
        "members_not_grantable", "sole_holder",
    )


@pytest.mark.parametrize("people", [
    [], [person(ALICE, "member")], [person(ALICE, "admin", PeerState.NO_KEYS)],
    [person(ALICE, awaiting_approval=True)],
])
def test_no_second_owner_or_admin_is_warned_about(people: list) -> None:
    assert "sole_holder" in review(people=people).warnings


def test_the_service_may_say_that_the_caller_is_alone() -> None:
    result = review(service_hint={"enabled": True, "sole_holder_after_upgrade": True})
    assert result.warnings == ("sole_holder", "service_differs")


@pytest.mark.parametrize(("types", "secrets", "emergency"), [
    (["secret", "secret", "ssh_key"], 2, 0), (["break_glass"], 0, 1),
])
def test_secrets_and_emergency_keys_are_warned_about(types: list, secrets: int, emergency: int) -> None:
    result = review(item_types=types)
    assert (result.named_secrets, result.emergency_keys) == (secrets, emergency)
    assert result.warnings == ("holds_secrets_or_emergency_keys",)


def test_own_and_other_outdated_devices() -> None:
    result = review(own_devices_outdated=["d1"], service_hint={
        "enabled": True, "own_devices_outdated": ["d2"], "members_with_outdated_devices": [ALICE.user_id]})
    assert result.own_devices_outdated == ("d1", "d2")
    assert result.members_with_outdated_devices == (ALICE.user_id,)
    assert "own_devices_outdated" in result.warnings and "members_devices_outdated" in result.warnings


@pytest.mark.parametrize("hint", [
    {"members_without_keys": [ALICE.user_id]}, {"members_without_keys": [999]},
    {"format1_escrow_ids": ["e9"]}, {"format1_escrow_ids": []}, {"named_secrets": 1},
    {"break_glass_keys": 3}, {"own_devices_outdated": ["d9"]},
])
def test_a_service_that_says_otherwise_is_named_and_takes_nobody_out(hint: dict) -> None:
    result = review(listed_recovery_keys=["e1"], service_hint={"enabled": True, **hint})
    assert "service_differs" in result.warnings
    assert [entry.user_id for entry in result.recipients] == sorted([ALICE.user_id, BOB.user_id])
    assert "e1" in [entry.escrow_id for entry in result.removed_recovery_keys]


def test_unknown_values_of_the_service_are_no_difference() -> None:
    hint = dict.fromkeys((
        "members_without_keys", "format1_escrow_ids", "members_with_outdated_devices",
        "own_devices_outdated", "named_secrets", "break_glass_keys", "sole_holder_after_upgrade"))
    assert review(service_hint={**hint, "enabled": True}).warnings == ()


def test_the_recovery_keys_that_go_are_named() -> None:
    result = review(
        listed_recovery_keys=["e2", "e1"],
        verified_recovery_keys=[key_of("e1"), key_of("e2", vault_id="another"), key_of("e2", layout=2)],
        service_hint={"enabled": True, "format1_escrow_ids": ["e1", "e3"]},
    )
    assert [(entry.escrow_id, entry.label) for entry in result.removed_recovery_keys] == [
        ("e1", "safe"), ("e2", None), ("e3", None)]
    assert result.makes_recovery_key and "recovery_keys_removed" in result.warnings


@pytest.mark.parametrize(("changes", "code"), [
    ({"service_hint": None}, "upgrades_unavailable"),
    ({"service_hint": {}}, "upgrades_unavailable"),
    ({"service_hint": {"enabled": "yes"}}, "upgrades_unavailable"),
    ({"caller": caller("member")}, "cannot_upgrade"),
    ({"caller": caller(record=OwnRecord.NOT_PUBLISHED)}, "own_keys_missing"),
    ({"caller": caller(record=OwnRecord.DAMAGED)}, "own_keys_missing"),
    ({"caller": caller(exposed=True)}, "identity_exposed"),
    ({"caller": caller(exposed=None)}, "identity_exposed"),
    ({"caller": caller("admin"), "listed_recovery_keys": ["e1"]}, "recovery_key_owner_only"),
])
def test_what_stops_an_upgrade(changes: dict, code: str) -> None:
    result = review(**changes)
    assert code in result.blockers
    refused("review_blocked", upgrade.agree, result)


def test_an_admin_upgrades_a_vault_without_a_recovery_key() -> None:
    result = review(caller=caller("admin"))
    assert result.blockers == () and not result.makes_recovery_key


def test_without_the_library_the_upgrade_is_stopped(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(hybrid_kem, "is_usable", lambda: False)
    assert review().blockers == ("kem_unavailable",)


def test_only_the_owner_makes_the_new_recovery_key() -> None:
    assert not review(caller=caller("admin"), listed_recovery_keys=["e1"]).makes_recovery_key


def test_an_upgraded_vault_is_not_upgraded_again() -> None:
    result = upgrade.review_upgrade(
        upgraded_chain(), caller=caller(), people=[], item_types=[], listed_recovery_keys=[],
        service_hint={"enabled": True})
    assert result.blockers == ("already_upgraded",)


def test_only_checked_values_go_into_a_review() -> None:
    refused("not_checked", upgrade.review_upgrade, {}, caller=caller(), people=[], item_types=[],
            listed_recovery_keys=[])
    refused("not_checked", review, people=[{"user_id": 1}])
    refused("not_checked", review, people=[person(ALICE), person(ALICE)])
    foreign = upgrade.Person(CAROL.user_id, "admin", True, PeerKeys(ALICE.with_keys, PeerState.PINNED))
    refused("not_checked", review, people=[foreign])
    plain = upgrade.Person(ALICE.user_id, "admin", True, PeerKeys(ALICE.public, PeerState.PINNED))
    refused("not_checked", review, people=[plain])
    refused("not_checked", upgrade.UpgradeReview, *[None] * 17)
    refused("not_checked", upgrade.agree, {})


def test_a_yes_belongs_to_one_review() -> None:
    consent = upgrade.agree(review())
    upgrade.agreed_upgrade(consent, review())
    changes: list[dict[str, Any]] = [
        {"people": [person(ALICE), person(CAROL)]},
        {"people": [person(CAROL)]},
        {"people": [upgrade.Person(ALICE.user_id, "admin", True, PeerKeys(
            forge(CAROL.with_keys, user_id=ALICE.user_id), PeerState.PINNED))]},
        {"listed_recovery_keys": ["e1"]},
        {"item_types": ["secret"]},
        {"own_devices_outdated": ["d1"]},
    ]
    for change in changes:
        refused("review_changed", upgrade.agreed_upgrade, consent, review(**change))
    refused("review_blocked", upgrade.agreed_upgrade, consent, review(service_hint=None))
    refused("not_checked", upgrade.agreed_upgrade, review(), review())


def test_a_new_version_needs_a_new_yes() -> None:
    consent = upgrade.agree(review())
    changed = upgrade.UpgradeReview(**{
        **{f.name: getattr(review(), f.name) for f in dataclasses.fields(upgrade.UpgradeReview)},
        "record_hash": b"x" * 32, "token": upgrade._CHECKED})
    refused("review_changed", upgrade.agreed_upgrade, consent, changed)


def test_nothing_older_for_a_vault_that_moved_on() -> None:
    upgrade.require_no_step_back(1, 1)
    upgrade.require_no_step_back(2, 2)
    refused("format_step_back", upgrade.require_no_step_back, 2, 1)
    refused("other_format", upgrade.require_no_step_back, 1, 2)
    for value in (None, "2", True, 2.0):
        refused("other_format", upgrade.require_no_step_back, 2, value)
        refused("other_format", upgrade.require_no_step_back, value, 2)


def owed(chain=None, **changes: Any) -> upgrade.Owed:
    given: dict[str, Any] = {
        "me": BOB, "is_owner": True, "had_recovery_key": True, "verified_recovery_keys": []}
    given.update(changes)
    return upgrade.owed_recovery_key(chain or upgraded_chain(), **given)


def test_the_new_recovery_key_is_owed_until_it_is_there() -> None:
    new = key_of("n", layout=2)
    assert owed() is upgrade.Owed.REGISTER
    assert owed(had_recovery_key=None) is upgrade.Owed.REGISTER
    for other in (key_of("o"), key_of("n", layout=2, owner=ALICE), key_of("n", layout=2, vault_id="x")):
        assert owed(verified_recovery_keys=[other]) is upgrade.Owed.REGISTER
    assert owed(verified_recovery_keys=[new]) is upgrade.Owed.GRANT  # not known: repeat it
    assert owed(verified_recovery_keys=[new], granted=[]) is upgrade.Owed.GRANT
    assert owed(verified_recovery_keys=[new], granted=["n"]) is upgrade.Owed.NOTHING


def test_who_owes_nothing() -> None:
    assert owed(is_owner=False) is upgrade.Owed.NOTHING
    assert owed(had_recovery_key=False) is upgrade.Owed.NOTHING
    assert owed(format1_chain()) is upgrade.Owed.NOTHING
    born = TWO.new_version(vault_id=VAULT_ID, scope=SCOPE, creator=BOB)
    assert owed(chain_of([born.record], vault_id=VAULT_ID, scope=SCOPE, creator=BOB)) is upgrade.Owed.NOTHING


def test_no_shortcut_to_a_review_or_a_yes() -> None:
    result = review()
    for value in (result, upgrade.agree(result)):
        refused("not_checked", dataclasses.replace, value)
        with pytest.raises(TypeError):
            pickle.dumps(value)
    refused("not_checked", upgrade.Consent, result)


def test_the_older_part_of_an_upgraded_vault_is_not_upgraded() -> None:
    result = upgrade.review_upgrade(
        forge(CHAIN, update_needed=True), caller=caller(), people=[], item_types=[],
        listed_recovery_keys=[], service_hint={"enabled": True})
    assert result.blockers == ("already_upgraded",)


def test_every_key_of_the_owner_needs_its_grant() -> None:
    keys = [key_of("n", layout=2), key_of("m", layout=2)]
    assert owed(verified_recovery_keys=keys, granted=["n"]) is upgrade.Owed.GRANT
    assert owed(verified_recovery_keys=keys, granted=["n", "m"]) is upgrade.Owed.NOTHING
    earlier = key_of("e", layout=2, owner=CAROL)
    assert owed(verified_recovery_keys=[earlier], granted=["e"]) is upgrade.Owed.REGISTER
    mine = {"verified_recovery_keys": [earlier], "my_identity_ids": [CAROL.identity_id]}
    assert owed(granted=["e"], **mine) is upgrade.Owed.NOTHING
    assert owed(granted=[], **mine) is upgrade.Owed.GRANT


def test_nobody_who_has_access_drops_out_unnamed() -> None:
    for lost in (upgrade.Person(41, "admin", True), upgrade.Person(42, "viewer", True)):
        refused("access_unaccounted", review, people=[person(ALICE), lost])
    refused("not_checked", review, people=[upgrade.Person(41, "admin", None)])
    assert review(people=[person(ALICE), person(BOB, "owner")]).blockers == ()


def test_first_access_and_first_sight_are_said() -> None:
    result = review(people=[
        person(ALICE, has_access=False), person(CAROL, state=PeerState.FIRST_SIGHT)])
    flags = {entry.user_id: (entry.first_access, entry.first_sight) for entry in result.recipients}
    assert flags == {ALICE.user_id: (True, False), CAROL.user_id: (False, True), BOB.user_id: (False, False)}
    assert result.warnings == ("members_get_first_access", "members_keys_first_seen")


def test_the_service_can_only_raise_the_secrets_warning() -> None:
    more = review(item_types=[], service_hint={"enabled": True, "named_secrets": 3, "break_glass_keys": 1})
    assert (more.named_secrets, more.emergency_keys) == (3, 1)
    assert {"holds_secrets_or_emergency_keys", "service_differs"} <= set(more.warnings)
    fewer = review(item_types=["secret"], service_hint={"enabled": True, "named_secrets": 0})
    assert fewer.named_secrets == 1 and "holds_secrets_or_emergency_keys" in fewer.warnings
    assert review(item_types=[], service_hint={"enabled": True, "named_secrets": True}).named_secrets == 0


def test_everybody_without_keys_is_what_the_service_is_compared_with() -> None:
    people = [person(ALICE, "member", PeerState.NO_KEYS, awaiting_approval=True),
              person(CAROL), upgrade.Person(41, "admin", False)]
    hint = {"enabled": True, "members_without_keys": [ALICE.user_id, 41]}
    assert "service_differs" not in review(people=people, service_hint=hint).warnings


def test_the_caller_is_no_second_recipient() -> None:
    result = review(people=[person(BOB, "owner"), person(ALICE)])
    assert [entry.user_id for entry in result.recipients] == sorted([ALICE.user_id, BOB.user_id])


@pytest.mark.parametrize("exposed", [True, None])
def test_an_exposed_caller_is_no_recipient(exposed) -> None:
    result = review(caller=caller(exposed=exposed))
    assert [entry.user_id for entry in result.recipients] == [ALICE.user_id]


def personal(owner):
    scope = f"user:{owner.user_id}"
    new = ONE.new_version(vault_id=VAULT_ID, scope=scope, creator=owner)
    return chain_of([new.record], vault_id=VAULT_ID, scope=scope, creator=owner)


def test_a_personal_vault_is_its_owners_and_has_one_holder() -> None:
    given: dict[str, Any] = {
        "people": [], "item_types": [], "listed_recovery_keys": [], "service_hint": {"enabled": True}}
    result = upgrade.review_upgrade(personal(BOB), caller=caller(), **given)
    assert result.blockers == () and result.warnings == ()
    refused("not_checked", upgrade.review_upgrade, personal(ALICE), caller=caller(), **given)


def test_a_bool_is_no_user_number() -> None:
    hint = {"enabled": True, "members_without_keys": [True], "members_with_outdated_devices": [True]}
    result = review(service_hint=hint)
    assert result.members_with_outdated_devices == () and "service_differs" not in result.warnings


def test_the_request_holds_what_was_agreed() -> None:
    result = review(listed_recovery_keys=["e1"])
    send = upgrade.agreed_upgrade(upgrade.agree(result), review(listed_recovery_keys=["e1"]))
    assert (send.vault_id, send.version, send.record_hash) == (result.vault_id, result.version, result.record_hash)
    assert send.recipients == result.recipients and send.removed_recovery_keys == ("e1",)
