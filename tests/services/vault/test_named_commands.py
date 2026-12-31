"""Every command a refusal of a key change names is accepted against the state that caused it."""
from __future__ import annotations

import ast
import re
from pathlib import Path
from types import SimpleNamespace

import pytest

from servonaut.services.vault import (
    command_service,
    key_change_items,
    newer_items,
    recovery_line,
    recovery_reminder,
    recovery_setup,
    rotation2,
    upgrade,
)
from servonaut.services.vault.command_service import VaultCommandService
from servonaut.services.vault.key_change_questions import KeyChangeQuestion
from servonaut.services.vault.team_vault_client import VaultRotationBlockedError, VaultUserError
from test_key_change_refusals import report, switched_on
from test_rotation_items import ITEM_ID, MEMBER, OTHER_ITEM_ID, OWNER, VAULT_ID, _b64, _item, _Person, _Service

DELETE = f"`servonaut vault delete {ITEM_ID} --vault {VAULT_ID} --unverified`"


def commands(service) -> VaultCommandService:
    command = VaultCommandService.__new__(VaultCommandService)
    command.vaults, command.items, command.rotation = service.client, service.item_service, service.rotation
    return command


async def stopped(service, **how) -> str:
    with pytest.raises(VaultRotationBlockedError) as refused:
        await service.rotation.rotate(VAULT_ID, **how)
    return str(refused.value)


def departed(tmp_path, *item_ids) -> tuple:
    """Items of somebody who left and was never seen here: a person is asked about them."""
    gone = _Person(9, "g", "99999999-9999-4999-8999-999999999990")  # leak-guard:allow, an invented id
    service = switched_on(_Service([_item(gone, item_id=item_id) for item_id in item_ids]), tmp_path)
    service.vault["identities"][gone.identity_id] = gone.wire
    return service, gone


async def removal_reason(service, item_id: str = ITEM_ID) -> str:
    return (await commands(service).unverified_item(VAULT_ID, item_id))["why"]


@pytest.mark.asyncio
async def test_after_a_no_the_named_removal_is_accepted_and_so_is_the_rotation(tmp_path) -> None:
    service, _gone = departed(tmp_path, ITEM_ID)

    said = await stopped(service, ask=lambda _question: False)

    assert f"To leave it out, delete it with {DELETE}" in said
    assert "no longer lists the person who saved it" in await removal_reason(service)
    await commands(service)._unverified_record(VAULT_ID, ITEM_ID)


@pytest.mark.asyncio
async def test_after_a_no_about_several_each_is_named(tmp_path) -> None:
    service, _gone = departed(tmp_path, ITEM_ID, OTHER_ITEM_ID)

    said = await stopped(service, ask=lambda _question: False)

    assert DELETE in said and f"delete {OTHER_ITEM_ID} --vault" in said
    for item_id in (ITEM_ID, OTHER_ITEM_ID):
        await removal_reason(service, item_id)


@pytest.mark.asyncio
async def test_other_content_under_an_accepted_revision_can_be_removed(tmp_path) -> None:
    service = switched_on(_Service([_item(MEMBER)]), tmp_path)
    vault = await service.client.get_vault(VAULT_ID)
    newer_items.record(service.client, vault, [service.items[ITEM_ID]])  # accepted here
    service.items[ITEM_ID] = _item(MEMBER)  # other content under the same revision, properly signed

    said = await stopped(service)

    assert DELETE in said
    assert "differs from what this computer accepted" in await removal_reason(service)


@pytest.mark.asyncio
async def test_a_reported_writers_item_that_is_asked_about_can_be_removed(tmp_path) -> None:
    service = switched_on(_Service([_item(MEMBER)]), tmp_path)
    report(service, MEMBER)

    assert "lists the vault identity it was saved with as reported lost or stolen" in await removal_reason(service)


@pytest.mark.asyncio
async def test_an_item_that_only_waits_for_an_approval_stays(tmp_path) -> None:
    service = switched_on(_Service([_item(MEMBER)]), tmp_path)
    service.client._pins.observe(_Person(3, "g", OTHER_ITEM_ID).wire)
    wire = {**MEMBER.wire, "grantable": False}
    service.vault["identities"][MEMBER.identity_id] = wire
    service.vault["roster"][2].update(identity=wire)

    with pytest.raises(VaultUserError, match="Not removed"):
        await commands(service)._unverified_record(VAULT_ID, ITEM_ID)


@pytest.mark.asyncio
async def test_an_item_the_change_would_take_stays(tmp_path) -> None:
    service = switched_on(_Service([_item(OWNER)]), tmp_path)

    with pytest.raises(VaultUserError, match="can be verified"):
        await commands(service)._unverified_record(VAULT_ID, ITEM_ID)


def test_every_command_these_sentences_name_is_walked_somewhere() -> None:
    """A new command in one of these files needs a case that runs it."""
    walked = {
        "delete",  # above
        "rotate",  # the upgrade journeys, test_rotation_items and test_recovery_setup
        "upgrade",  # the upgrade journeys, also with --dry-run
        "grants process",  # the approval journeys
        "escrow setup",  # test_recovery_setup
        "escrow remove",  # test_recovery_setup
        "status",  # reads only, works in every state
    }
    named = set()
    for module in (key_change_items, rotation2, upgrade, recovery_setup, recovery_reminder, recovery_line):
        for node in ast.walk(ast.parse(Path(module.__file__).read_text(encoding="utf-8"))):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                named.update(re.findall(r"`servonaut vault (grants process|escrow [a-z]+|[a-z-]+)", node.value))
    assert named == walked


def counter(asked: list, *answers: bool):
    """The counter of one grants run, answering *answers* in turn."""
    left = list(answers)

    def answer(question) -> bool:
        asked.append(question)
        return left.pop(0)

    return command_service._ApprovalCounter(None, answer)


@pytest.mark.asyncio
async def test_the_same_question_about_one_vault_is_asked_once(tmp_path) -> None:
    service, _gone = departed(tmp_path, ITEM_ID)
    asked: list = []
    approvals = counter(asked, False)

    for _try in range(2):  # a change is tried again after an approval
        with pytest.raises(VaultRotationBlockedError, match="was not confirmed"):
            await service.rotation.rotate(VAULT_ID, **approvals.rotating(VAULT_ID))

    assert len(asked) == 1 and service.rotations == []
    assert asked[0].lines[0].startswith("These items are kept only if you say so")  # one vault: nothing to tell apart
    assert command_service._ApprovalCounter(None).rotating(VAULT_ID) == {"unattended": True}


@pytest.mark.asyncio
async def test_another_item_of_the_same_name_is_asked_about_again(tmp_path) -> None:
    service, gone = departed(tmp_path, ITEM_ID)
    asked: list = []
    approvals = counter(asked, False, False)

    for item_id in (ITEM_ID, OTHER_ITEM_ID):
        service.items = {item_id: _item(gone, item_id=item_id)}
        with pytest.raises(VaultRotationBlockedError, match="was not confirmed"):
            await service.rotation.rotate(VAULT_ID, **approvals.rotating(VAULT_ID))

    assert len(asked) == 2 and asked[0].lines == asked[1].lines


@pytest.mark.parametrize("about", [("no access yet", "3"), ("items", "an item")], ids=["people", "items"])
@pytest.mark.asyncio
async def test_an_answer_about_one_vault_never_counts_for_another(about) -> None:
    asked: list = []
    approvals = counter(asked, True, False)
    approvals.key_change.name_the_vault = True
    approvals.key_change.seen({"vault_id": VAULT_ID, "name": "Team", "team_name": "Example team"})
    question = KeyChangeQuestion(("The same words.",), "Change the vault key?", about=about)
    first = approvals.rotating(VAULT_ID)["ask"]
    second = approvals.rotating(OTHER_ITEM_ID)["ask"]

    assert [await first(question), await second(question)] == [True, False]
    assert [await first(question), await second(question)] == [True, False]

    assert len(asked) == 2
    assert asked[0].lines == (f"In Example team's vault (id {VAULT_ID}):", "The same words.")
    assert OTHER_ITEM_ID in asked[1].lines[0]


@pytest.mark.asyncio
async def test_a_question_that_says_nothing_about_its_subject_is_asked_every_time() -> None:
    asked: list = []
    ask = counter(asked, True, False).rotating(VAULT_ID)["ask"]
    question = KeyChangeQuestion(("A key that was listed again.",), "Keep it?")

    assert [await ask(question), await ask(question)] == [True, False]


@pytest.mark.asyncio
async def test_two_vaults_with_an_item_of_the_same_name_are_both_asked(tmp_path) -> None:
    """One yes and one no: only the first vault is changed."""
    second_vault = "22222222-3333-4222-8222-222222222222"  # leak-guard:allow, an invented id
    gone = _Person(9, "g", "99999999-9999-4999-8999-999999999990")  # leak-guard:allow, an invented id
    services = []
    for number, vault_id in enumerate((VAULT_ID, second_vault)):
        service = switched_on(
            _Service([_item(gone, scope_vault=vault_id)], vault_id=vault_id), tmp_path / str(number))
        service.vault["identities"][gone.identity_id] = gone.wire
        services.append(service)
    asked: list = []
    approvals = counter(asked, True, False)
    approvals.key_change.name_the_vault = True

    await services[0].rotation.rotate(VAULT_ID, **approvals.rotating(VAULT_ID))
    with pytest.raises(VaultRotationBlockedError, match="not confirmed"):
        await services[1].rotation.rotate(second_vault, **approvals.rotating(second_vault))

    assert len(asked) == 2 and asked[0].lines[1:] == asked[1].lines[1:]
    assert [len(service.rotations) for service in services] == [1, 0]
