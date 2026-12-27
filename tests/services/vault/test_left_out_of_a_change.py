"""Everybody with access who gets no grant in a key change is named, whatever the reason."""
from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from servonaut.services.vault import left_out
from servonaut.services.vault.chain import VaultRefused
from servonaut.services.vault.display import grant_summary
from servonaut.services.vault.rotation import _twice_ahead
from servonaut.services.vault.team_vault_client import VaultChangedMeanwhileError

from test_formats import BOB
from test_newer_grants import CAROL
from test_newer_rotation import Owner

OWN = "00000000-0000-4000-8000-000000000001"  # leak-guard:allow, an invented id
THEIRS = "00000000-0000-4000-8000-000000000002"  # leak-guard:allow, an invented id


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
    asked = left_out.question([], rows, lambda entry: f"user {entry['user_id']}", nobody_else=True)

    assert asked.lines == (
        "These people were waiting for access and still get none:",
        "  user 2: their vault identity waits for approval on this computer.")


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
