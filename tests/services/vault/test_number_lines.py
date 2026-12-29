"""The lines that show safety numbers, wherever a question or a list is worded."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from tests.format2_position import only_on
from tests.services.vault.test_recovery_giver import facts
from tests.services.vault.test_recovery_read import BOB, VAULT, changed_by, giver_questions, lost, says_yes
from tests.services.vault.test_safety_numbers import F, ID, K, SHORT, USER, V1, V2, _client, _record, _wire
from servonaut.services.format2_switch import Format2Switch
from servonaut.services.vault import crypto, safety_numbers
from servonaut.services.vault.display import member_approval_lines
from servonaut.services.vault.identity_approval import ShownNumber
from servonaut.services.vault.identity_review import outcome_entry
from servonaut.services.vault.key_change_items import _Change
from servonaut.services.vault.key_change_questions import ItemQuestion, about_giver, about_items
from servonaut.services.vault.team_vault_client import VaultIdentityApprovalNeeded
from servonaut.services.vault.upgrade import Overview

ENTRY = {"user_id": USER, "display_name": "Kim", "role": "member"}
NUMBERS = safety_numbers.covering(F, K)
OLDER = f"Older Servonaut apps show: {V1}"


def test_a_question_shows_both_numbers_and_says_which_to_compare():
    lines = member_approval_lines(ENTRY, ShownNumber(NUMBERS), False)

    assert lines[-4:-1] == [f"Safety number: {V2}", OLDER, safety_numbers.COMPARE_FIRST]


def test_a_question_put_again_says_why():
    first = member_approval_lines(ENTRY, ShownNumber(NUMBERS), False)

    again = member_approval_lines(ENTRY, ShownNumber(NUMBERS, again=True), False)

    assert "changed while you were answering" in again[0] and again[1:] == first


def test_a_number_alone_is_worded_as_before():
    assert member_approval_lines(ENTRY, ShownNumber(safety_numbers.plain(F)), False) == member_approval_lines(
        ENTRY, V1, False)


def test_the_giver_of_a_recovered_key_is_shown_with_both_numbers():
    lines = about_giver(facts(safety_number=V2, older_number=V1), "Vault", others_can_help=False).lines

    at = lines.index(f"Safety number: {V2}")
    assert lines[at + 1:at + 3] == (OLDER, safety_numbers.COMPARE_FIRST)


def _item(number: str | None) -> ItemQuestion:
    question = SimpleNamespace(
        item_type="note", author_fingerprint=F, author_seen_before=True, identity_here_differs=False,
        author_compromised=False)
    return ItemQuestion(question, "name", "Kim", author_number=number)


@pytest.mark.parametrize("number, said", [
    (V2, f"safety number {V2},"), (None, f"safety number {V1},"), ("", "no safety number to compare,"),
])
def test_the_author_of_an_item_is_named_with_the_number_of_the_rule(number, said):
    assert said in "\n".join(about_items((_item(number),), reported=False, more_follow=False).lines)


@pytest.mark.parametrize("pinned, expected", [(K, V2), (None, V1)])
def test_the_number_of_an_author_who_is_no_longer_listed(pinned, expected):
    client = _client(pinned=pinned)
    question = SimpleNamespace(author_identity_id=ID, author_fingerprint=F, author_user_id=USER)

    assert _Change.author_number(SimpleNamespace(client=client, vault={}), question) == expected


@only_on("the roster form of the newer format")
def test_the_number_of_a_listed_author_covers_their_keys():
    client = _client()
    question = SimpleNamespace(author_identity_id=ID, author_fingerprint=F, author_user_id=USER)
    vault = {"identities": {ID: _wire(_record())}, "roster": [{"identity": {"identity_id": ID, "keys_v2": SHORT}}]}

    assert _Change.author_number(SimpleNamespace(client=client, vault=vault), question) == V2


def test_the_author_number_is_left_alone_with_the_format_off():
    client = SimpleNamespace(_switch=Format2Switch(False))

    assert _Change.author_number(SimpleNamespace(client=client, vault={}), None) is None


def test_upgrade_rows_carry_the_older_number():
    identity = SimpleNamespace(fingerprint=F, keys_fingerprint=K)
    overview = SimpleNamespace(
        names={}, marks={}, review=SimpleNamespace(recipients=[SimpleNamespace(user_id=USER, identity=identity)]))

    [row] = Overview.recipients(overview)

    assert (row["safety_number"], row["safety_number_older"]) == (V2, V1)


@pytest.mark.parametrize("numbers, added", [
    (None, {}), (NUMBERS, {"safety_number_older": V1, "keys_fingerprint": K.hex()}),
])
def test_a_reviewed_identity_carries_the_new_keys_only_with_the_format_on(numbers, added):
    pending = SimpleNamespace(
        user_id=USER, identity_id=ID, safety_number=V2, retired=False, blocks_vault=False, numbers=numbers)

    entry = outcome_entry(pending)

    assert {key: entry[key] for key in ("safety_number_older", "keys_fingerprint") if key in entry} == added


@pytest.mark.asyncio
async def test_what_is_known_of_a_giver_has_both_numbers(tmp_path):
    owner = await lost(tmp_path)
    changed_by(owner, BOB)
    with pytest.raises(VaultIdentityApprovalNeeded):
        await owner.client.get_vault(VAULT)
    asked: list = []

    await owner.recover(ask=says_yes(asked))

    [question] = giver_questions(asked)
    assert question.giver.safety_number == safety_numbers.covering(
        BOB.fingerprint, question.giver.keys_fingerprint).number
    assert question.giver.older_number == crypto.safety_number(BOB.fingerprint)
