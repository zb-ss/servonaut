"""What only the service says about an identity is said as that, where a person decides on it."""
from __future__ import annotations

import pytest

from servonaut.services.vault import listed_identity
from servonaut.services.vault.display import grant_summary
from servonaut.services.vault.team_vault_client import (
    VaultChangedMeanwhileError,
    VaultRotationBlockedError,
    VaultUserError,
)
from test_key_change_refusals import switched_on
from test_named_commands import commands, departed, removal_reason, stopped
from test_rotation_items import ITEM_ID, MEMBER, OTHER_ITEM_ID, OWNER, VAULT_ID, _item, _Service

AHEAD = f"item {ITEM_ID} is listed with a newer vault key than the vault itself, twice"


def member_entry(service) -> dict:
    return next(entry for entry in service.vault["roster"] if entry["user_id"] == MEMBER.user_id)


def team(tmp_path, *items) -> _Service:
    service = switched_on(_Service(list(items) or [_item(MEMBER)]), tmp_path)
    service.vault["identities"][MEMBER.identity_id] = dict(MEMBER.wire)
    return service


def second_row(service, **changed) -> None:
    other = {**member_entry(service)["identity"], "identity_id": "another identity", **changed}
    service.vault["roster"].append({**member_entry(service), "identity": other})


@pytest.mark.asyncio
async def test_an_item_listed_ahead_of_its_vault_is_named_at_the_second_look(tmp_path) -> None:
    service = team(tmp_path, {**_item(MEMBER), "key_version": 7})

    with pytest.raises(VaultChangedMeanwhileError) as refused:
        await service.rotation.rotate(VAULT_ID)

    assert AHEAD in str(refused.value) and "Report a bug" in str(refused.value)
    assert "vault delete" not in str(refused.value) and service.rotations == []

    with pytest.raises(VaultUserError) as kept:
        await commands(service)._unverified_record(VAULT_ID, ITEM_ID)

    assert AHEAD in str(kept.value) and "vault delete" not in str(kept.value)


@pytest.mark.asyncio
async def test_an_item_that_was_ahead_only_once_is_not_named(tmp_path) -> None:
    service = team(tmp_path, {**_item(MEMBER), "key_version": 7})
    once = service.client.get_vault

    async def then_honest(vault_id: str):
        if service.reads_of_the_vault:
            service.items = {ITEM_ID: _item(MEMBER)}
        service.reads_of_the_vault += 1
        return await once(vault_id)

    service.reads_of_the_vault = 0
    service.client.get_vault = then_honest

    assert (await service.rotation.rotate(VAULT_ID))["current_version"] == 2


@pytest.mark.parametrize("change, code, words", [
    (lambda row, service: row["identity"].update(trust_status="compromised"), "reported",
     "the service lists it as reported lost or stolen"),
    (lambda row, service: row["identity"].update(trust_status="retired"), "retired",
     "the service lists it as retired"),
    (lambda row, service: row["identity"].update(trust_status="erased"), "erased",
     "the service lists it as erased"),
    (lambda row, service: second_row(service, trust_status="compromised"), "twice",
     f"the service lists user {MEMBER.user_id} twice"),
    (lambda row, service: service.vault["roster"].remove(row), "absent",
     "the service no longer lists the person who saved it"),
    (lambda row, service: row.update(role="viewer"), "role",
     f"the service does not list user {MEMBER.user_id} as somebody who may write"),
], ids=["reported", "retired", "erased", "twice", "absent", "role"])
def test_only_what_is_true_of_the_identity_is_said_of_it(tmp_path, change, code, words) -> None:
    service = team(tmp_path)
    row = member_entry(service)
    row["identity"] = dict(row["identity"])
    service.vault["identities"] = {MEMBER.identity_id: dict(MEMBER.wire)}
    change(row, service)

    found = listed_identity.about(service.client, service.vault, MEMBER.identity_id, MEMBER.user_id, what="it")

    assert (found.code, found.words) == (code, words)


@pytest.mark.asyncio
async def test_a_second_row_is_not_said_as_a_report_on_the_writer(tmp_path) -> None:
    service = team(tmp_path)
    second_row(service, trust_status="compromised")

    why = await removal_reason(service)

    assert why == f"the service lists user {MEMBER.user_id} twice"


@pytest.mark.asyncio
async def test_the_question_says_why_as_the_service_s_word(tmp_path) -> None:
    service, _gone = departed(tmp_path, ITEM_ID)
    asked: list = []

    await stopped(service, ask=lambda question: asked.append(question) or False)

    text = "\n".join(asked[0].lines)
    assert "The service no longer lists the person who saved it." in text
    assert "may no longer write" not in text


@pytest.mark.asyncio
async def test_an_own_item_says_that_it_is_one_s_own(tmp_path) -> None:
    service = switched_on(_Service([_item(OWNER)]), tmp_path)
    service.vault["identities"][OWNER.identity_id] = {**OWNER.wire, "trust_status": "compromised"}

    why = await removal_reason(service)

    assert why.startswith("it was saved with your own vault identity, and the service lists your vault identity")
    assert "`servonaut vault status`" in why


@pytest.mark.parametrize("state", ["compromised", "retired", "erased", "listed twice"])
@pytest.mark.asyncio
async def test_who_has_access_and_gets_no_key_is_named_before_the_yes(tmp_path, state) -> None:
    service = team(tmp_path, _item(OWNER, item_id=OTHER_ITEM_ID))
    member_entry(service)["status"] = "granted"
    if state == "listed twice":
        second_row(service, trust_status="retired")
    else:
        member_entry(service)["identity"] = {**member_entry(service)["identity"], "trust_status": state}
    asked: list = []
    words = {"compromised": "as reported lost or stolen", "listed twice": "twice"}.get(state, f"as {state}")

    with pytest.raises(VaultRotationBlockedError, match="was not confirmed"):
        await service.rotation.rotate(VAULT_ID, ask=lambda question: asked.append(question) or False)

    [question] = asked
    assert "These people have access now and get no key of the new version:" in question.lines
    assert any(words in line and f"user {MEMBER.user_id}" in line for line in question.lines)
    assert service.rotations == []


@pytest.mark.asyncio
async def test_without_a_person_the_change_goes_through_and_the_note_gives_the_true_reason(tmp_path) -> None:
    service = team(tmp_path, _item(OWNER, item_id=OTHER_ITEM_ID))
    member_entry(service)["status"] = "granted"
    member_entry(service)["identity"] = {**member_entry(service)["identity"], "trust_status": "retired"}

    result = await service.rotation.rotate(VAULT_ID)

    assert [row["reason"] for row in result["skipped"]] == ["identity_retired"]
    said = grant_summary([{**result, "name": "Example"}])
    assert "retired" in said and "reported" not in said


@pytest.mark.parametrize("state", ["compromised", "retired", "erased"])
@pytest.mark.asyncio
async def test_a_report_that_appears_between_the_two_reads_is_not_blamed_on_the_item(tmp_path, state) -> None:
    from servonaut.services.vault.key_change_items import _differed

    service = team(tmp_path)
    before = await service.client.get_vault(VAULT_ID)
    after = {**before, "identities": {
        **before["identities"], MEMBER.identity_id: {**MEMBER.wire, "trust_status": state}}}

    differed = _differed(service.client, before, after, _item(MEMBER))

    assert "what is listed about that vault identity" in differed
