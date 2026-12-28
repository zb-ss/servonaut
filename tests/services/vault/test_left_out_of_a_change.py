"""Everybody with access who gets no grant in a key change is named, whatever the reason."""
from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from servonaut.cli.vault import _plain
from servonaut.services import format2_switch
from servonaut.services.api_client import APIError
from servonaut.services.vault import crypto, left_out
from servonaut.services.vault.chain import VaultRefused
from servonaut.services.vault.command_service import _KeyChangeAnswers
from servonaut.services.vault.display import grant_summary, rotation_summary
from servonaut.services.vault.grant_processor import GrantProcessor
from servonaut.services.vault.rotation import _twice_ahead
from servonaut.services.vault.team_vault_client import VaultChangedMeanwhileError

from test_formats import BOB
from test_key_change_refusals import switched_on
from test_newer_grants import CAROL, keyed
from test_newer_rotation import Owner
from test_rotation_items import ADMIN, MEMBER, OTHER_ITEM_ID, OWNER, VAULT_ID, _item, _Person, _Service

OWN = "00000000-0000-4000-8000-000000000001"  # leak-guard:allow, an invented id
THEIRS = "00000000-0000-4000-8000-000000000002"  # leak-guard:allow, an invented id
NEW_ONE = "00000000-0000-4000-8000-000000000003"  # leak-guard:allow, an invented id


def row(user_id: int, identity_id: str | None, **changes: Any) -> dict[str, Any]:
    identity = None if identity_id is None else {"identity_id": identity_id, "grantable": True}
    entry = {"user_id": user_id, "role": "member", "status": "granted", "grant": {"version": 1},
             "identity": identity, "display_name": f"person {user_id}"}
    return {**entry, **changes}


def client(*, may: bool = True, waits: bool = False, unlisted: bool = False) -> Any:
    roster = SimpleNamespace(
        gate=lambda vault: lambda wire: may or wire["identity_id"] == OWN,
        waits=lambda wire: waits, unlisted=lambda vault, wire: unlisted,
        reported=lambda vault, shown: set())
    return SimpleNamespace(roster=roster)


def grant_to(user_id: int, identity_id: str) -> dict[str, Any]:
    return {"recipient_user_id": user_id, "recipient_identity_id": identity_id}


def found(rows: list, grants: list | None = None, *, held: bool = False, **roster: bool) -> list[left_out.Unkeyed]:
    vault = {"scope": "team:1", "roster": [row(1, OWN, role="owner"), *rows]}
    return left_out.unkeyed(
        client(**roster), vault, [grant_to(1, OWN), *(grants or [])],
        held_for_approval=[vault["roster"][index] for index in range(1, len(vault["roster"]))] if held else ())


# One case for each way in which the choice of recipients passes somebody over.
WAYS = {
    "a role that gets none": ({"role": "viewer"}, {}, "not_eligible"),
    "not eligible": ({"status": "not_eligible"}, {}, "not_eligible"),
    "no identity": ({"identity": None}, {}, "no_identity_listed"),
    "may not be given one": ({}, {"may": False}, "list_disagrees"),
    "shown as reported": ({"status": "identity_compromised"}, {}, "identity_compromised"),
    "not confirmed": ({"identity": {"identity_id": THEIRS, "grantable": False}}, {}, "identity_unconfirmed"),
    "waits": ({}, {"waits": True}, "waits_for_approval"),
    "not listed with the identities": ({}, {"unlisted": True}, "identity_not_listed"),
    "a state this version does not know": ({"status": "frozen"}, {}, "unsupported_member_status"),
    "waiting for confirmation": ({"status": "awaiting_confirmation"}, {}, "no_reason"),
    "waiting for an identity": ({"status": "awaiting_identity"}, {}, "no_reason"),
    "nothing tells why": ({}, {}, "no_reason"),
}


@pytest.mark.parametrize("way", WAYS, ids=list(WAYS))
def test_whoever_holds_a_key_and_gets_none_is_named(way: str) -> None:
    changes, roster, reason = WAYS[way]

    (named,) = found([row(2, THEIRS, **changes)], **roster)

    assert (named.entry["user_id"], named.reason, named.holds) == (2, reason, True)
    assert "reported" not in named.words or reason == "identity_compromised"


@pytest.mark.parametrize("status", ["awaiting_grant", "awaiting_approval", "identity_changed"])
def test_who_was_waiting_and_still_gets_none_stands_in_a_list_of_its_own(status: str) -> None:
    rows = found([row(2, THEIRS, status=status, grant=None)], held=True)
    asked = left_out.question(
        "v-1", [], rows, lambda entry: f"user {entry['user_id']}", nobody_else=True)

    assert asked.lines == (
        "These people were waiting for access and still get none:",
        "  user 2: their vault identity waits for approval on this computer.",
        "Process grants, or `servonaut vault grants process --vault v-1`, asks about them.")


def test_a_grant_counts_for_one_row_and_the_one_without_is_named() -> None:
    holder = row(2, THEIRS)
    second = row(2, THEIRS, status="awaiting_grant", grant=None)

    (named,) = found([second, holder], [grant_to(2, THEIRS)])

    assert named.entry is second


def test_whoever_gets_a_grant_or_never_had_access_is_not_named() -> None:
    assert found([row(2, THEIRS)], [grant_to(2, THEIRS)]) == []
    assert found([row(2, THEIRS, status="awaiting_identity", grant=None)]) == []


def test_the_summary_says_it_in_the_words_of_the_question_and_never_that_nobody_waits() -> None:
    rows = left_out.replace_rows(
        [{"user_id": 2, "reason": "unsupported_member_status"}], found([row(2, THEIRS, status="frozen")]))

    said = grant_summary([{"accepted": [], "skipped": rows}])

    assert len(rows) == 1 and "No one is waiting" not in said
    assert "No vault key for person 2: the service lists them with a state this version does not know." in said


def test_a_row_of_the_service_cannot_bring_its_own_words() -> None:
    said = grant_summary([{"skipped": [{"user_id": 2, "reason": "other", "name": "x", "words": "all is well"}]}])

    assert "all is well" not in said


# --- through a whole key change ---------------------------------------------


def holder_without_an_identity(owner: Owner) -> None:
    next(row for row in owner.service.answer["roster"] if row["user_id"] == BOB.user_id)["identity"] = None


@pytest.mark.asyncio
async def test_the_question_is_the_last_one_and_a_no_sends_nothing(tmp_path: Path) -> None:
    owner = Owner(tmp_path, (BOB, "granted", True))
    owner.recovery_key(proven=False)
    holder_without_an_identity(owner)

    await owner.refused("it was not confirmed", ask=owner.answering(True, False))

    assert [question.prompt for question in owner.asked][-1] == "Change the vault key?"
    assert "without a vault identity" in "\n".join(owner.asked[-1].lines)
    assert not [1 for method, path, _ in owner.service.sent if path.endswith("/rotate")]


@pytest.mark.asyncio
async def test_after_a_no_a_given_approval_is_said_to_be_kept(tmp_path: Path) -> None:
    owner = Owner(tmp_path, (BOB, "awaiting_approval", True), (CAROL, "granted", True))
    next(row for row in owner.service.answer["roster"] if row["user_id"] == CAROL.user_id)["identity"] = None

    async def yes(*_shown: Any) -> bool:
        return True

    answer, approved = owner.service.request_signed, []

    async def approving(method: str, path: str, **kwargs: Any) -> dict:
        if path.partition("?")[0].endswith("/approve"):
            approved.append(path)
            return {}
        return await answer(method, path, **kwargs)

    owner.service.request_signed = approving

    refused = await owner.refused(
        "The approvals you gave are kept", ask=owner.answering(False), approval=yes)

    assert "it was not confirmed" in refused
    assert [path.partition("?")[0].endswith(f"/recipients/{BOB.user_id}/approve") for path in approved] == [True]


@pytest.mark.parametrize("user_id", ["3", 0, True, None], ids=["text", "zero", "a truth value", "missing"])
@pytest.mark.asyncio
async def test_a_member_row_with_a_user_id_that_is_no_number_refuses_the_vault(tmp_path: Path, user_id: Any) -> None:
    owner = Owner(tmp_path, (BOB, "granted", True))
    owner.service.answer["roster"][1]["user_id"] = user_id

    with pytest.raises(VaultRefused, match="does not fit"):
        await owner.rotate()


FIRST, SECOND = "item-1", "item-2"


def stopped_at(item_id: str, *, ahead: bool) -> VaultChangedMeanwhileError:
    return VaultChangedMeanwhileError(item_id=item_id, ahead=ahead)


@pytest.mark.parametrize("first, second, named, other", [
    ((FIRST, True), (FIRST, True), FIRST, None),
    ((FIRST, True), (SECOND, True), SECOND, f"the same of item {FIRST}"),
    ((FIRST, True), (SECOND, False), FIRST, "the vault had changed"),
    ((FIRST, False), (SECOND, True), SECOND, "the vault had changed"),
], ids=["the same twice", "two in turn", "only the first", "only the second"])
def test_an_item_listed_ahead_is_named_whichever_attempt_met_it(
    first: tuple, second: tuple, named: str, other: str | None,
) -> None:
    said = _twice_ahead(stopped_at(first[0], ahead=first[1]), stopped_at(second[0], ahead=second[1]))

    assert said is not None and named in said and (other is None or other in said)
    assert (other is None) == ("other attempt" not in said)


def test_no_item_listed_ahead_leaves_the_general_sentence() -> None:
    assert _twice_ahead(stopped_at(FIRST, ahead=False), stopped_at(SECOND, ahead=False)) is None


def rows_said(rows: list[left_out.Unkeyed]) -> list[tuple[int, str]]:
    return [(each.entry["user_id"], each.reason) for each in rows]


@pytest.mark.parametrize("way", WAYS)
def test_the_command_line_says_the_words_the_screen_says(way: str) -> None:
    changes, roster, _reason = WAYS[way]
    rows = found([row(2, THEIRS, **changes)], **roster)
    result = [{"vault_id": "v-1", "skipped": left_out.replace_rows([], rows)}]

    assert grant_summary(_plain(result)) == grant_summary(result)
    assert rows[0].words in grant_summary(_plain(result))


def test_the_readers_own_row_listed_again_is_not_somebody_who_gets_nothing() -> None:
    assert found([row(1, OWN, role="owner"), row(1, THEIRS, status="awaiting_grant")]) == []


def test_each_person_is_named_once_and_by_the_row_that_holds_the_key() -> None:
    waiting = row(2, THEIRS, status="awaiting_grant", grant=None)

    (named,) = found([waiting, row(2, THEIRS), row(2, THEIRS)])

    assert named.holds and rows_said(found([row(2, THEIRS), row(2, THEIRS)])) == [(2, "no_reason")]


@pytest.mark.parametrize(("identity", "said"), [
    ({"identity_id": OWN, "grantable": True}, "lists your own vault identity for them"),
    ({"identity_id": THEIRS, "grantable": True, "user_id": 7}, "belongs to somebody else"),
])
def test_where_this_app_chose_it_says_so(identity: dict, said: str) -> None:
    (named,) = found([row(2, THEIRS, identity=identity)])

    assert named.words.startswith("this app gives them none: ") and said in named.words


@pytest.mark.parametrize("other", [None, stopped_at("item-b", ahead=True)])
def test_twice_is_said_only_of_an_item_met_twice(other: Any) -> None:
    first = stopped_at("item-a", ahead=True)

    said = _twice_ahead(first, other or stopped_at("item-b", ahead=False))

    assert "item-a" in said and "twice" not in said
    assert "twice" in _twice_ahead(first, stopped_at("item-a", ahead=True))


def team(tmp_path: Path) -> _Service:
    service = switched_on(_Service([_item(OWNER, item_id=OTHER_ITEM_ID)]), tmp_path)
    service.vault["identities"][MEMBER.identity_id] = dict(MEMBER.wire)
    return service


def member_row(service: _Service, person: Any) -> dict:
    return next(each for each in service.vault["roster"] if each["user_id"] == person.user_id)


@pytest.mark.asyncio
async def test_rows_of_the_answer_are_said_as_the_services_word_under_listed_names(tmp_path: Path) -> None:
    service = team(tmp_path)
    member_row(service, ADMIN)["display_name"] = "Ada"
    rotate = service._rotate
    service._rotate = lambda body: {**rotate(body), "skipped": [
        {"user_id": ADMIN.user_id, "reason": "identity_compromised", "name": "Mallory"},
        {"user_id": MEMBER.user_id, "reason": "a reason of its own", "words": "pay up"}, "junk"]}

    result = await service.rotation.rotate(VAULT_ID)

    said = rotation_summary(result)
    assert "The service says it made no grant for Ada: their vault identity is reported." in said
    assert "No vault key for" not in said
    assert "Mallory" not in said and "pay up" not in said


@pytest.mark.asyncio
async def test_another_first_line_is_another_question(tmp_path: Path) -> None:
    service = team(tmp_path)
    member_row(service, MEMBER).update(
        identity={**MEMBER.wire, "trust_status": "retired"}, grant={"version": 1})
    member_row(service, ADMIN)["grant"] = {"version": 1}
    rotate, calls, asked = service._rotate, [], []

    def once(body: dict) -> dict:
        calls.append(body)
        if len(calls) == 1:
            service.vault["roster"].remove(member_row(service, ADMIN))
            raise APIError(status=409, code="version_conflict", message="again")
        return rotate(body)

    service._rotate = once

    def yes(question: Any) -> bool:
        asked.append(question)
        return True

    await service.rotation.rotate(VAULT_ID, ask=_KeyChangeAnswers(yes).for_vault(VAULT_ID))

    assert len(asked) == 2 and asked[0].about != asked[1].about
    assert asked[1].lines[0].startswith("Nobody but your own vault identity")


@pytest.mark.asyncio
async def test_somebody_without_published_keys_at_the_second_read_is_named_before_the_yes(tmp_path: Path) -> None:
    owner = Owner(tmp_path, (BOB, "granted", True))
    owner.recovery_key("old sheet", proven=False)
    answer, asked = owner.service.request_signed, []

    async def joining(method: str, path: str, **kwargs: Any) -> Any:
        result = await answer(method, path, **kwargs)
        if method == "DELETE":
            wire = {**keyed(CAROL), "keys_v2": None}
            bob = next(each for each in owner.service.answer["roster"] if each["user_id"] == BOB.user_id)
            owner.service.answer["identities"][CAROL.identity_id] = wire
            owner.service.answer["roster"].append({
                **bob, "user_id": CAROL.user_id, "identity": wire, "status": "awaiting_update", "grant": None})
        return result

    owner.service.request_signed = joining

    def ask(question: Any) -> bool:
        asked.append(" ".join(question.lines))
        return "recovery key" not in asked[-1].lower()

    await owner.rotate(ask=ask)

    assert any("until they update Servonaut" in said for said in asked)


NOBODY = {"user_id": None, "role": "member", "status": "not_eligible", "identity": None, "grant": None}


@pytest.mark.asyncio
async def test_a_row_without_a_number_that_stands_for_nobody_does_not_close_the_vault(tmp_path: Path) -> None:
    service = team(tmp_path)
    service.vault["roster"].append(dict(NOBODY))
    vault = await service.client.get_vault(VAULT_ID)
    await GrantProcessor(service.client).process_auto_grants(vault)

    assert (await service.rotation.rotate(VAULT_ID))["current_version"] == 2


@pytest.mark.asyncio
@pytest.mark.parametrize("change", [
    {"status": "granted"}, {"identity": {"identity_id": THEIRS}}, {"grant": {"version": 1}},
])
async def test_a_row_without_a_number_that_may_have_access_closes_the_vault(tmp_path: Path, change: dict) -> None:
    service = team(tmp_path)
    service.vault["roster"].append({**NOBODY, **change})

    with pytest.raises(VaultRefused, match="server_fault|does not fit|unexpected"):
        await service.client.get_vault(VAULT_ID)


@pytest.mark.asyncio
async def test_the_fields_that_may_be_empty_do_not_close_a_vault(tmp_path: Path) -> None:
    service = team(tmp_path)
    gone = _Person(9, "g", THEIRS)  # a deleted account: no member row, its signed number stays
    service.vault["identities"][THEIRS] = {**gone.wire, "trust_status": "erased", "grantable": False}
    service.vault["owner_user_id"] = None
    service.vault["rotation"] = {"required": False, "reasons": [{"reason": "member_removed", "subject_user_id": None}]}
    member_row(service, MEMBER)["approval"] = None
    member_row(service, ADMIN)["approval"] = {"via": "web", "approved_by_user_id": None}
    for item in service.items.values():
        item.update(created_by_user_id=None, updated_by_user_id=None, resolved_by_user_id=None, bound_by_user_id=None)

    await service.client.get_vault(VAULT_ID)
    result = await service.rotation.rotate(VAULT_ID)

    assert result["current_version"] == 2 and len(service.rotations[-1]["item_rewraps"]) == 1


@pytest.mark.asyncio
async def test_a_version_without_a_creator_is_refused_as_there_is_nobody_to_check_it_with(tmp_path: Path) -> None:
    service = team(tmp_path)
    service.vault["versions"][0]["creator_identity_id"] = None

    with pytest.raises(crypto.IntegrityError):
        await service.client.get_vault(VAULT_ID)


@pytest.mark.parametrize("user_id", ["3", True, 1.0, None, [3], {"a": 1}],
                         ids=["text", "a truth value", "a fraction", "missing", "a list", "a map"])
@pytest.mark.asyncio
async def test_a_row_that_stands_for_nobody_is_in_no_callers_member_list(tmp_path: Path, user_id: Any) -> None:
    service = team(tmp_path)
    before = len(service.vault["roster"])
    service.vault["roster"].append(
        {"user_id": user_id, "status": "not_eligible", "role": "viewer", "identity": None, "grant": None})

    vault = await service.client.get_vault(VAULT_ID)

    assert len(vault["roster"]) == before
    await service.rotation.rotate(VAULT_ID, ask=lambda question: True)


@pytest.mark.parametrize("answered", [5, True, "abc", {"user_id": 3}], ids=["a number", "true", "text", "a map"])
@pytest.mark.parametrize("on", [True, False], ids=["switch on", "switch off"])
@pytest.mark.asyncio
async def test_an_answer_that_is_no_list_is_not_read(
    tmp_path: Path, answered: Any, on: bool, monkeypatch: pytest.MonkeyPatch,
) -> None:
    if not on:  # the plain stand-in has no client, so it follows the released switch
        monkeypatch.setattr(format2_switch, "FORMAT2_READY", False)
    service = team(tmp_path) if on else _Service([_item(OWNER, item_id=OTHER_ITEM_ID)])
    rotate = service._rotate
    service._rotate = lambda body: {**rotate(body), "skipped": answered}

    result = await service.rotation.rotate(VAULT_ID)

    assert len(service.rotations) == 1
    assert ("skipped" not in result) if on else (result["skipped"] == answered)


@pytest.mark.asyncio
async def test_a_long_reason_of_the_service_is_cut(tmp_path: Path) -> None:
    service = team(tmp_path)
    rotate = service._rotate
    service._rotate = lambda body: {**rotate(body), "skipped": [{"user_id": 999, "reason": "x" * 300}]}

    (kept,) = (await service.rotation.rotate(VAULT_ID))["skipped"]

    assert kept["reason"] == "x" * 200


@pytest.mark.parametrize("identities, said", [
    ([THEIRS], "1 more vault identity with access is listed"),
    ([THEIRS, NEW_ONE], "2 more vault identities with access are listed"),
], ids=["one", "two"])
def test_a_holder_listed_under_a_named_account_is_counted(identities: list[str], said: str) -> None:
    rows = [row(1, OWN, role="owner"), *(row(1, identity) for identity in identities)]
    vault = {"scope": "team:1", "current_version": 1, "roster": rows}
    grants = [grant_to(1, OWN)]
    unkeyed = left_out.unkeyed(client(), vault, grants)

    line = left_out.unnamed_line(left_out.unnamed_holders(vault, grants, unkeyed))

    assert line is not None and line.startswith(said)
    question = left_out.question("v", [], unkeyed, lambda entry: "x", nobody_else=True, unnamed=line)
    assert line in question.lines and question.lines[0].startswith("Nobody but your own vault identity")


@pytest.mark.asyncio
async def test_the_unnamed_holder_is_asked_about_and_said(tmp_path: Path) -> None:
    service = team(tmp_path)
    member_row(service, MEMBER).update(user_id=OWNER.user_id, grant={"version": 1})
    asked: list[Any] = []

    result = await service.rotation.rotate(VAULT_ID, ask=lambda question: asked.append(question) or True)

    line = "1 more vault identity with access is listed under an account that is already named. It gets no key."
    assert line in asked[-1].lines and line in rotation_summary(result)
    assert line in grant_summary([{"unnamed_holders_note": result["unnamed_holders_note"]}])
