"""A yes to a member's new identity counts afterwards, wherever it was given."""

from __future__ import annotations

from dataclasses import replace
from types import SimpleNamespace
from typing import Any

import pytest

from servonaut.services.api_client import APIError
from servonaut.services.vault.command_service import VaultCommandService
from servonaut.services.vault.grant_processor import GrantProcessor
from servonaut.services.vault.identity_approval import approve_if_accepted
from servonaut.services.vault.identity_review import IdentityReview
from servonaut.services.vault.team_vault_client import VaultRotationBlockedError, VaultStateError

from test_key_change_refusals import switched_on
from test_rotation_items import ADMIN, MEMBER, OTHER_ITEM_ID, OWNER, VAULT_ID, _item, _Person, _Service

NEW = _Person(MEMBER.user_id, "n", "99999999-9999-4999-8999-999999999993")  # leak-guard:allow, an invented id
HINT = f"Process grants, or `servonaut vault grants process --vault {VAULT_ID}`, asks about them."


def row_of(service: _Service, person: _Person) -> dict:
    return next(row for row in service.vault["roster"] if row["user_id"] == person.user_id)


class Team:
    """A team vault whose member has set up a new identity; the earlier one stays listed."""

    def __init__(self, service: _Service, earlier: str) -> None:
        self.service, self.earlier = service, earlier
        self.shown: list[int] = []
        self.asked: list[tuple[str, ...]] = []
        self.approval_fails: str | None = None
        answer = service.request_signed

        async def approving(method: str, path: str, **kwargs: Any) -> Any:
            if not path.endswith("/approve"):
                return await answer(method, path, **kwargs)
            if self.approval_fails == "refused":
                raise APIError(status=403, code="forbidden", message="no")
            await answer(method, path, **kwargs)
            # As the service does: the approval is recorded and the member waits for a grant.
            row_of(service, MEMBER).update(status="awaiting_grant", approval={"approver_identity_id": OWNER.identity_id})
            if self.approval_fails == "lost":
                raise ConnectionError("gone")
            return {}

        service.request_signed = approving

    async def changes(self) -> None:
        await self.service.client.get_vault(VAULT_ID)
        row_of(self.service, MEMBER).update(identity=dict(NEW.wire), status="identity_changed")
        self.service.vault["identities"][NEW.identity_id] = dict(NEW.wire)
        if self.earlier == "retired":
            self.service.vault["identities"][MEMBER.identity_id] = {
                **MEMBER.wire, "trust_status": "retired", "grantable": False}

    def yes(self, entry: Any, _number: str, _changed: bool) -> bool:
        self.shown.append(entry["user_id"])
        return True

    async def change_key(self, *, answer: bool = True) -> dict:
        def ask(question: Any) -> bool:
            self.asked.append(question.lines)
            return answer

        return await self.service.rotation.rotate(VAULT_ID, approval=self.yes, ask=ask)

    def keyed(self) -> list[int]:
        return [grant["recipient_user_id"] for grant in self.service.rotations[-1]["grants"]]

    async def waits(self) -> bool:
        await self.service.client.get_vault(VAULT_ID)
        return self.service.client.roster.waits(NEW.wire)


def team(tmp_path: Any, earlier: str = "in use") -> Team:
    service = switched_on(_Service([_item(OWNER, item_id=OTHER_ITEM_ID)]), tmp_path)
    service.vault["identities"][MEMBER.identity_id] = dict(MEMBER.wire)
    row_of(service, MEMBER).update(identity=dict(MEMBER.wire), grant={"version": 1})
    return Team(service, earlier)


def with_a_last_question(made: Team) -> None:
    """The admin is listed as reported, so the key change has something to ask about at the end."""
    row = row_of(made.service, ADMIN)
    row["identity"] = {**row["identity"], "trust_status": "compromised"}
    row["grant"] = {"version": 1}


@pytest.mark.asyncio
@pytest.mark.parametrize("earlier", ["in use", "retired"])
async def test_an_approval_before_a_no_lasts_to_the_next_key_change(tmp_path, earlier: str) -> None:
    made = team(tmp_path, earlier)
    await made.changes()
    with_a_last_question(made)

    with pytest.raises(VaultRotationBlockedError, match="The approvals you gave are kept"):
        await made.change_key(answer=False)

    assert not await made.waits()
    await made.change_key()
    assert made.keyed() == [OWNER.user_id, MEMBER.user_id] and made.shown == [MEMBER.user_id]


@pytest.mark.asyncio
async def test_a_second_attempt_does_not_ask_about_the_identity_again(tmp_path) -> None:
    made = team(tmp_path)
    await made.changes()
    rotate, calls = made.service._rotate, []

    def changed_once(body: dict) -> dict:
        calls.append(body)
        if len(calls) == 1:
            raise APIError(status=409, code="version_conflict", message="again")
        return rotate(body)

    made.service._rotate = changed_once

    await made.change_key()

    assert made.shown == [MEMBER.user_id] and made.keyed()[-1] == MEMBER.user_id and len(calls) == 2


@pytest.mark.asyncio
@pytest.mark.parametrize("how", ["refused", "lost"])
async def test_an_approval_the_service_did_not_answer_leaves_the_identity_unapproved(tmp_path, how: str) -> None:
    made = team(tmp_path)
    await made.changes()
    made.approval_fails = how

    with pytest.raises((APIError, ConnectionError)):
        await made.change_key()

    assert await made.waits()
    made.approval_fails = None
    await made.change_key()
    # The key change passes over who waits, so it says where the person is asked.
    assert "their vault identity waits for approval on this computer" in "\n".join(made.asked[-1])
    assert HINT in made.asked[-1] and MEMBER.user_id not in made.keyed()


@pytest.mark.asyncio
@pytest.mark.parametrize("how", [None, "refused"])
async def test_a_yes_in_a_grant_run_keeps_the_id_only_after_the_request(tmp_path, how) -> None:
    made = team(tmp_path)
    await made.changes()
    row_of(made.service, MEMBER)["grant"] = None
    made.approval_fails = how
    vault = await made.service.client.get_vault(VAULT_ID)

    try:
        await GrantProcessor(made.service.client).process_auto_grants(vault, approval=made.yes)
    except APIError:
        assert how == "refused"

    assert made.shown == [MEMBER.user_id]
    assert await made.waits() is (how is not None)


def command(made: Team, *, may_grant: bool = False) -> Any:
    """The command facade over the fake: a grant run with its review of identities."""
    client = made.service.client

    async def vaults() -> list[dict]:
        return [{"vault_id": VAULT_ID}]

    client.list_vaults = vaults
    if may_grant:
        made.service.vault["permissions"] = {"grant": True}
    return SimpleNamespace(
        store=SimpleNamespace(identity=OWNER), vaults=client, rotation=made.service.rotation,
        items=made.service.item_service, grants=GrantProcessor(client), identity_review=IdentityReview(client),
        config=SimpleNamespace(vault=SimpleNamespace(auto_grant=True)))


@pytest.mark.asyncio
@pytest.mark.parametrize("earlier", ["in use", "retired"])
@pytest.mark.parametrize("grant", ["listed", "none"])
async def test_a_yes_in_the_review_of_a_grant_run_is_the_same_act(tmp_path, earlier: str, grant: str) -> None:
    made = team(tmp_path, earlier)
    await made.changes()
    if grant == "none":
        row_of(made.service, MEMBER)["grant"] = None
    facade = command(made)

    await VaultCommandService.process_grants(facade, vault_id=VAULT_ID, approval=made.yes)
    assert not await made.waits()
    await VaultCommandService.process_grants(facade, vault_id=VAULT_ID, approval=made.yes)

    assert made.shown == [MEMBER.user_id]
    await made.change_key()
    assert MEMBER.user_id in made.keyed()


@pytest.mark.asyncio
@pytest.mark.parametrize("status", ["awaiting_approval", "identity_changed"])
async def test_no_safety_number_is_shown_twice_when_the_service_still_lists_the_change(tmp_path, status) -> None:
    made = team(tmp_path)
    await made.changes()
    rotate, calls = made.service._rotate, []

    def changed_once(body: dict) -> dict:
        calls.append(body)
        if len(calls) == 1:
            row_of(made.service, MEMBER).update(status="identity_changed", approval=None)
            raise APIError(status=409, code="version_conflict", message="again")
        return rotate(body)

    made.service._rotate = changed_once
    row_of(made.service, MEMBER)["status"] = status

    await made.change_key()

    assert made.shown == [MEMBER.user_id] and len(calls) == 2
    assert sum(1 for path in made.service.posts if path.endswith("/approve")) == 1
    assert MEMBER.user_id in made.keyed()


@pytest.mark.asyncio
async def test_a_no_to_a_safety_number_stands_for_the_whole_call(tmp_path) -> None:
    made = team(tmp_path)
    await made.changes()
    rotate, calls, shown = made.service._rotate, [], []

    def changed_once(body: dict) -> dict:
        calls.append(body)
        if len(calls) == 1:
            raise APIError(status=409, code="version_conflict", message="again")
        return rotate(body)

    made.service._rotate = changed_once

    await made.service.rotation.rotate(
        VAULT_ID, approval=lambda entry, number, changed: shown.append(number) or False,
        ask=lambda question: True)

    assert len(shown) == 1 and len(calls) == 2


@pytest.mark.asyncio
@pytest.mark.parametrize("said", ["yes", 1, None])
async def test_only_true_is_a_yes(tmp_path, said: Any) -> None:
    made = team(tmp_path)
    await made.changes()
    sent: list[bool] = []

    async def send(_shown: Any) -> None:
        sent.append(True)

    accepted = await approve_if_accepted(
        made.service.client, await made.service.client.get_vault(VAULT_ID), NEW.wire,
        lambda _number, _changed: said, changed=True, send=send)

    assert not accepted and not sent


@pytest.mark.asyncio
async def test_a_yes_is_not_taken_for_an_identity_now_shown_under_another_account(tmp_path: Any) -> None:
    made = team(tmp_path)
    await made.changes()
    client = made.service.client
    vault = await client.get_vault(VAULT_ID)
    (pending,) = client.pending_identities(vault)

    with pytest.raises(VaultStateError, match="not waiting for approval"):
        client.approve_identity(vault, replace(pending, user_id=ADMIN.user_id))

    assert [item.identity_id for item in client.pending_identities(vault)] == [NEW.identity_id]
