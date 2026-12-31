"""What a caller learns as data beside the sentences: kinds, codes and facts."""
from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from servonaut.services.format2_switch import Format2Switch
from servonaut.services.vault import (
    app_update, key_change_items, left_out, recovery_key_admin, recovery_reminder, removed_keys, start_over, upgrade,
)
from servonaut.services.vault.chain import VaultRefused
from servonaut.services.vault.command_service import VaultCommandService
from servonaut.services.vault.display import member_status_label
from servonaut.services.vault.errors import VaultUserError, refusal_code
from servonaut.services.vault.key_change_questions import (
    KeyChangeQuestion, LeftOut, about_items, about_recovery_key, about_returned_key,
)
from servonaut.services.vault.recovery_key_v2 import RecoveryKeyQuestion
from servonaut.services.vault.removed_keys import ReturnedKey, note_listed, returned_keys
from servonaut.services.vault.rewrap_rule import Question
from servonaut.services.vault.team_vault_client import VaultChangedMeanwhileError

from test_formats import ALICE, BOB
from test_key_change_refusals import switched_on
from test_newer_grants import VAULT
from test_newer_rotation import Owner
from test_recovery_setup import Maker
from test_recovery_use import Loser, says_yes
from test_removed_keys import GONE, KEPT, VAULT_ID, Client, listing, refusal, vaults  # noqa: F401 - fixture
from test_rotation_items import MEMBER, OWNER, ITEM_ID, _item, _Service
from test_rotation_items import VAULT_ID as ITEMS_VAULT

ON = Format2Switch(True, usable=lambda: True)
OFF = Format2Switch(False)
UNUSABLE = Format2Switch(True, usable=lambda: False)


def asked_of(author: Any, **changes: Any) -> Question:
    fields = dict(
        vault_id=VAULT, ciphertext_sha256=b"c" * 32, item_id=ITEM_ID, revision=1, item_type="ssh_key", author_identity_id=author.identity_id,
        author_user_id=author.user_id, author_fingerprint=b"f" * 32, author_seen_before=True,
        identity_here_differs=False, author_compromised=None, wrapper_compromised=False)
    fields.update(changes)
    return Question(**fields)


def change(monkeypatch: pytest.MonkeyPatch, roster: list, *, me: Any = ALICE) -> Any:
    """One judging with the reading of items taken out: only the questions are made."""
    made = object.__new__(key_change_items._Change)
    made.client = SimpleNamespace(_switch=ON, _state=SimpleNamespace(pinned_keys=lambda *_: None))
    made.vault, made.vault_id, made.wrappers = {"scope": "team:1", "roster": roster}, VAULT, {}
    made.signers = SimpleNamespace(me=me, former=())
    for name, fake in (("refuse_as_before", None), ("item_name", "db"), ("person_name", "somebody"),
                       ("reasons", ())):
        monkeypatch.setattr(made, name, lambda *_args, said=fake: said)
    return made


async def shown(monkeypatch: pytest.MonkeyPatch, roster: list, *questions: Question) -> list[KeyChangeQuestion]:
    asked: list[KeyChangeQuestion] = []
    await change(monkeypatch, roster).questions(
        [({"ciphertext": "", "wrapper_identity_id": "w"}, question) for question in questions],
        lambda question: asked.append(question) or True)
    return asked


@pytest.mark.parametrize("kind, build", [
    ("items", lambda: about_items((), reported=False)),
    ("reported_items", lambda: about_items((), reported=True)),
    ("recovery_key", lambda: about_recovery_key(RecoveryKeyQuestion(KEPT, None, "owner_unknown"))),
    ("recovery_key", lambda: about_recovery_key(
        RecoveryKeyQuestion(KEPT, None, "owner_unknown"), type_to_keep=True)),
    ("returned_key", lambda: about_returned_key(ReturnedKey(("a",), "Keep it?", "back", KEPT, "", "", "", True))),
    ("left_out", lambda: left_out.question(VAULT, [], [], str, nobody_else=False)),
], ids=["items", "reported", "recovery", "typed", "returned", "left-out"])
def test_every_question_says_its_kind(kind: str, build: Any) -> None:
    question = build()

    assert question.kind == kind
    assert question == replace(question, kind="")  # an answer stands for the same thing whatever it is called


@pytest.mark.asyncio
async def test_the_question_about_a_vault_that_has_no_item_says_its_kind(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    owner = Loser(tmp_path)
    await owner.lose()

    async def nothing(*_args: Any) -> list:
        return []

    monkeypatch.setattr(owner.rotation, "_all_item_metadata", nothing)
    asked: list[Any] = []

    await owner.recover(ask=says_yes(asked))

    assert asked[0].kind == "item_opens"


@pytest.mark.asyncio
@pytest.mark.parametrize("sets, follows", [
    ((False,), [False]), ((True,), [False]), ((False, True), [True, False]),
], ids=["ordinary", "reported", "both"])
async def test_an_item_question_says_whether_a_reported_set_follows(
    monkeypatch: pytest.MonkeyPatch, sets: tuple[bool, ...], follows: list[bool],
) -> None:
    asked = await shown(monkeypatch, [], *(asked_of(BOB, author_compromised=reported or None) for reported in sets))

    assert [question.more_follow for question in asked] == follows


@pytest.mark.asyncio
@pytest.mark.parametrize("author, roster, standing", [
    (ALICE, [], "own"),
    (replace(ALICE, identity_id=BOB.identity_id), [], "own_earlier"),
    (BOB, [{"user_id": BOB.user_id, "role": "viewer"}], "viewer"),
    (BOB, [{"user_id": BOB.user_id, "role": "admin"}], "member"),
    (BOB, [], "not_member"),
], ids=["own", "own-earlier", "viewer", "member", "gone"])
async def test_an_item_question_says_where_its_author_stands(
    monkeypatch: pytest.MonkeyPatch, author: Any, roster: list, standing: str,
) -> None:
    (question,) = await shown(monkeypatch, roster, asked_of(author))

    assert [entry.standing for entry in question.items] == [standing]


async def came_back(vaults: Any, vault: dict) -> list[ReturnedKey]:
    note_listed(vaults._state, listing(KEPT), vault_format=1)
    note_listed(vaults._state, listing(), vault_format=1)
    asked: list[ReturnedKey] = []
    await returned_keys(vaults, vault, lambda question: asked.append(question) or False)
    return asked


@pytest.mark.asyncio
@pytest.mark.parametrize("role, owner", [("owner", True), ("admin", False)])
async def test_a_returned_key_question_carries_its_id_label_and_kind(vaults: Any, role: str, owner: bool) -> None:
    (question,) = await came_back(vaults, listing(KEPT, my_role=role))

    assert (question.kind, question.escrow_id, question.label, question.owner) == ("back", KEPT, "safe", owner)
    assert (question.confirmed_on, question.kept_on) == ("", "")
    assert question.prompt and '"safe" (id 33333333)' in question.lines[0]


@pytest.mark.asyncio
async def test_a_refused_removal_is_its_own_kind(vaults: Any) -> None:
    vaults._state.mark_removal_refused(VAULT_ID, KEPT, day="2026-01-02")
    asked: list[ReturnedKey] = []
    note_listed(vaults._state, listing(KEPT), vault_format=1)

    await returned_keys(vaults, listing(KEPT), lambda question: asked.append(question) or False)

    assert [question.kind for question in asked] == ["removal_refused"]


def test_the_other_returned_questions_carry_their_days() -> None:
    row = {"escrow_id": KEPT, "label": "safe"}

    listed = removed_keys.removed_question(row, confirmed_on="2026-01-02", owner=True)
    kept = removed_keys.kept_and_back_question(
        row, confirmed_on="2026-01-02", kept_on="2026-01-03", refused=False, owner=False)

    assert (listed.kind, listed.confirmed_on, listed.kept_on) == ("removed_listed", "2026-01-02", "")
    assert (kept.kind, kept.confirmed_on, kept.kept_on, kept.owner) == (
        "kept_and_back", "2026-01-02", "2026-01-03", False)


@pytest.mark.asyncio
async def test_a_key_change_of_the_newer_format_hands_on_the_returned_key(tmp_path: Path) -> None:
    owner = Owner(tmp_path, (BOB, "granted", True))
    key = owner.recovery_key()
    owner.state.note_listed_recovery_keys(VAULT, [key], vault_format=2)
    owner.state.note_listed_recovery_keys(VAULT, [], vault_format=2)

    with pytest.raises(VaultUserError):
        await owner.rotate(ask=owner.answering(False))

    (question,) = owner.asked
    assert (question.kind, question.returned.kind, question.returned.escrow_id) == ("returned_key", "back", key)


def leaving(user_id: int, name: str) -> left_out.Unkeyed:
    return left_out.Unkeyed({"user_id": user_id, "name": name}, "waits_for_approval", "it waits", True)


def test_who_is_left_out_is_data_beside_the_lines() -> None:
    question = left_out.question(
        VAULT, ["  user 3 \"new\""], [leaving(2, "bob")], lambda entry: f"user {entry['user_id']}",
        nobody_else=True, unnamed=left_out.unnamed_line(2), unnamed_count=2)

    assert question.left_out == (
        LeftOut("user 2", True, "waits_for_approval"), LeftOut('user 3 "new"', False, "no_keys"))
    assert (question.alone, question.unnamed) == (True, 2)


@pytest.mark.asyncio
async def test_a_member_without_keys_is_named_as_data_in_a_key_change(tmp_path: Path) -> None:
    owner = Owner(tmp_path, (BOB, "awaiting_update", False))

    await owner.rotate(ask=owner.answering(True))

    (question,) = owner.asked
    assert [(one.holds, one.reason) for one in question.left_out] == [(False, "no_keys")]
    assert f"person {BOB.user_id}" in question.left_out[0].name


@pytest.mark.parametrize("note, code, day", [
    (lambda state: None, "listed", None),
    (lambda state: state.remember_removed_recovery_key(VAULT_ID, KEPT), "removed_listed", None),
    (lambda state: state.mark_removal_refused(VAULT_ID, KEPT, day="2026-01-02"), "removal_refused", "2026-01-02"),
    (lambda state: state.keep_removed_recovery_key(VAULT_ID, KEPT, day="2026-01-03"),
     "kept_after_removal", "2026-01-03"),
    (lambda state: [state.note_listed_recovery_keys(VAULT_ID, listed, vault_format=1) for listed in ([KEPT], [])],
     "back", None),
], ids=["listed", "removed", "refused", "kept", "back"])
@pytest.mark.asyncio
async def test_a_listed_recovery_key_has_its_state_as_a_code(
    vaults: Any, note: Any, code: str, day: str | None,
) -> None:
    note(vaults._state)

    answer = await recovery_key_admin.list_keys(Client(vaults._state, listing(KEPT)), VAULT_ID)

    (key,) = answer["recovery_keys"]
    assert (key["state_code"], key["day"]) == (code, day)
    assert key["state"] and answer["may_remove"] is True


@pytest.mark.asyncio
async def test_a_kept_key_that_vanished_and_an_unreadable_one_have_codes_too(vaults: Any) -> None:
    state = vaults._state
    state.keep_removed_recovery_key(VAULT_ID, KEPT, day="2026-01-03")
    for listed in ([KEPT], []):
        state.note_listed_recovery_keys(VAULT_ID, listed, vault_format=1)
    listed_now = listing(KEPT, GONE, my_role="admin")
    listed_now["escrow"][1]["revoked_at"] = 7

    answer = await recovery_key_admin.list_keys(Client(state, listed_now), VAULT_ID)

    codes = {key["escrow_id"]: (key["state_code"], key["day"]) for key in answer["recovery_keys"]}
    assert codes[KEPT] == ("kept_and_back", "2026-01-03") and answer["may_remove"] is False
    assert codes[GONE][0] == "removed_listed"  # this computer's note counts before what the list cannot say

    unnoted = listing("55555555-5555-4555-8555-555555555555")
    unnoted["escrow"][0]["revoked_at"] = 7
    (key,) = (await recovery_key_admin.list_keys(Client(state, unnoted), VAULT_ID))["recovery_keys"]
    assert key["state_code"] == "unreadable"


@pytest.mark.asyncio
async def test_an_owed_recovery_key_is_reminded_of_as_a_code(tmp_path: Path) -> None:
    maker = Maker(tmp_path)
    maker.state.record_had_recovery_key(VAULT, True)

    assert await recovery_reminder.notes(maker.client) == [{"vault_id": VAULT, "code": "owed", "key": ""}]
    (line,) = await maker.reminders()
    assert "--not-wanted" in line


@pytest.mark.asyncio
async def test_a_key_listed_although_unwanted_is_reminded_of_with_its_id(tmp_path: Path) -> None:
    maker = Maker(tmp_path)
    maker.state.mark_recovery_key_unwanted(VAULT, True)
    key = maker.recovery_key()

    assert await recovery_reminder.notes(maker.client) == [
        {"vault_id": VAULT, "code": "listed_unwanted", "key": key}]


@pytest.mark.asyncio
async def test_no_reminder_is_read_without_an_identity() -> None:
    service = object.__new__(VaultCommandService)
    service.store = SimpleNamespace(identity=None)

    assert await service.recovery_key_notes() == []


@pytest.mark.parametrize("switch, identity, asked", [
    (ON, object(), True), (OFF, object(), False), (ON, None, False),
], ids=["on", "off", "no-identity"])
def test_the_app_can_tell_whether_the_identity_was_handed_on(
    monkeypatch: pytest.MonkeyPatch, switch: Format2Switch, identity: Any, asked: bool,
) -> None:
    calls: list[Any] = []
    monkeypatch.setattr(
        "servonaut.services.vault.newer_grants.is_exposed", lambda client, held: calls.append(held) or True)
    service = object.__new__(VaultCommandService)
    service.store = SimpleNamespace(identity=identity)
    service.vaults = SimpleNamespace(_switch=switch)

    assert service.identity_exposed() is asked
    assert calls == ([identity] if asked else [])


async def reviewed(tmp_path: Path, item_type: str = "secret") -> upgrade.Overview:
    service = switched_on(_Service([_item(MEMBER, item_type=item_type)]), tmp_path)
    service.vault.update(format_upgrade={"enabled": True}, permissions={"rotate": True})

    async def devices() -> list:
        return []

    async def me(_path: str) -> dict:
        return {"identity": OWNER.wire}

    service.get = me
    return await upgrade.review(service.rotation, ITEMS_VAULT, devices=devices)


@pytest.mark.asyncio
async def test_a_review_says_the_role_of_each_person_and_roles_do_not_change_its_code(tmp_path: Path) -> None:
    overview = await reviewed(tmp_path)

    assert sorted(overview.roles.values()) == ["admin", "member", "owner"]
    assert replace(overview, roles={}).agreed_by(overview.code())  # a code is salted: compared by agreeing


@pytest.mark.asyncio
@pytest.mark.parametrize("item_type, holds", [("secret", False), ("ssh_key", True), ("break_glass", True)])
async def test_a_review_knows_whether_the_vault_holds_an_ssh_key(tmp_path: Path, item_type: str, holds: bool) -> None:
    assert (await reviewed(tmp_path, item_type)).holds_ssh_keys is holds


@pytest.mark.parametrize("kinds, emergency, holds", [
    ([], 0, False), (["memory_key", "config_sync_key"], 0, False), (["a_kind_not_known"], 0, True), ([], 1, True),
], ids=["empty", "sync-keys", "unknown", "counted-by-the-service"])
def test_where_it_cannot_be_told_an_ssh_key_is_assumed(kinds: list[str], emergency: int, holds: bool) -> None:
    assert upgrade._may_hold_ssh_keys(kinds, SimpleNamespace(emergency_keys=emergency)) is holds


@pytest.mark.asyncio
async def test_a_vault_that_changed_meanwhile_is_a_kind_of_its_own(monkeypatch: pytest.MonkeyPatch) -> None:
    async def moved(*_args: Any, **_kwargs: Any) -> Any:
        raise VaultChangedMeanwhileError()

    monkeypatch.setattr(upgrade, "_read_once", moved)

    with pytest.raises(upgrade.ChangedMeanwhile, match="somebody else changed the vault meanwhile"):
        await upgrade._read(None, VAULT)


def reduced(**changes: Any) -> dict[str, Any]:
    return {"vault_id": VAULT, "kind": "team", "my_grant": {"update_required": True}, **changes}


def test_a_reduced_row_is_the_services_fault_for_an_app_that_reads_the_format() -> None:
    assert app_update.asks_wrongly(reduced(), ON)
    assert start_over.vault_state(reduced(), ON, faults=True) == "service_fault"
    assert start_over.vault_state(reduced(format=2), ON, faults=True) == "service_fault"


@pytest.mark.parametrize("vault, switch", [
    (reduced(), OFF), (reduced(), UNUSABLE), (reduced(format=3), ON),
    ({"my_grant": {"update_required": False}}, ON), ({"my_grant": None}, ON),
], ids=["switched-off", "unusable", "a-later-format", "not-asked", "no-grant"])
def test_nothing_else_is_the_services_fault(vault: dict, switch: Format2Switch) -> None:
    assert not app_update.asks_wrongly(vault, switch)
    assert start_over.vault_state(vault, switch, faults=True) != "service_fault"


def test_the_fault_word_is_only_for_a_caller_that_asks_for_it() -> None:
    assert start_over.vault_state(reduced(), ON) == "open"


def test_a_member_waiting_for_an_update_has_words() -> None:
    assert member_status_label("awaiting_update") == "Waiting for update"


def test_the_code_of_a_refusal_is_found_through_wrappers() -> None:
    try:
        try:
            raise VaultRefused("rolled_back")
        except VaultRefused as cause:
            raise VaultUserError("wrapped") from cause
    except VaultUserError as outer:
        twice = RuntimeError("again")
        twice.__cause__ = outer

    assert refusal_code(twice) == "rolled_back"
    assert refusal_code(VaultRefused("keys_changed")) == "keys_changed"
    assert refusal_code(VaultUserError("no refusal")) is None
    assert refusal_code(refusal(403)) is None
