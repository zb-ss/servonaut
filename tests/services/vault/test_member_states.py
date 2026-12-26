"""Only the member states this version knows can lead to vault access."""
from __future__ import annotations

from unittest.mock import AsyncMock

import pytest

from servonaut.services.vault.display import grant_summary, rotation_summary, vault_key_rotated_first
from servonaut.services.vault.grant_processor import UNKNOWN_STATUS_REASON, GrantProcessor

from test_rotation_items import NEWCOMER, VAULT_ID, _item, _Service

_STRANGE = "suspended_[red]"


def _with_newcomer(service: _Service, status: object) -> None:
    service.vault["identities"][NEWCOMER.identity_id] = NEWCOMER.wire
    service.vault["roster"].append(
        {"user_id": NEWCOMER.user_id, "role": "member", "status": status, "identity": NEWCOMER.wire})


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [_STRANGE, "", None])
async def test_a_member_in_an_unknown_state_gets_no_grant_and_is_reported(status) -> None:
    service = _Service([])
    _with_newcomer(service, status)
    client = service.client
    client._signed = AsyncMock(wraps=client._signed)
    asked: list[object] = []

    run = await GrantProcessor(client).process_auto_grants(
        service.vault, approval=lambda *args: asked.append(args) or True)

    assert asked == [] and service.posts == []
    assert [(row["user_id"], row["reason"]) for row in run["skipped"]] == [(NEWCOMER.user_id, UNKNOWN_STATUS_REASON)]
    summary = grant_summary([run])
    assert "1 member was skipped" in summary and "update Servonaut" in summary
    assert "suspended" not in summary and "No one is waiting" not in summary


@pytest.mark.asyncio
@pytest.mark.parametrize("status", ["awaiting_identity", "not_eligible", "awaiting_confirmation", "identity_compromised"])
async def test_a_known_state_without_access_is_passed_over_without_a_report(status) -> None:
    service = _Service([])
    _with_newcomer(service, status)

    run = await GrantProcessor(service.client).process_auto_grants(service.vault, approval=lambda *_: True)

    assert run["skipped"] == [] and service.posts == []


@pytest.mark.parametrize("status,asks", [
    ("granted", True), ("awaiting_grant", True), ("awaiting_approval", True), ("identity_changed", True),
    ("awaiting_identity", False), ("not_eligible", False), (_STRANGE, False), ("", False),
])
def test_the_grant_flow_only_asks_about_states_that_may_get_access(status, asks) -> None:
    entry = {"status": status, "identity": {"grantable": True}}

    assert GrantProcessor.prompts_for(entry) is asks


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [_STRANGE, "", "not_eligible"])
async def test_a_rotation_does_not_seal_the_new_key_to_a_member_in_another_state(status) -> None:
    service = _Service([_item(NEWCOMER)])
    _with_newcomer(service, status)
    asked: list[object] = []

    await service.rotation.rotate(VAULT_ID, approval=lambda *args: asked.append(args) or True)

    sealed_to = {grant["recipient_user_id"] for grant in service.rotations[0]["grants"]}
    assert NEWCOMER.user_id not in sealed_to and sealed_to
    assert asked == []


@pytest.mark.asyncio
@pytest.mark.parametrize("status,said", [(_STRANGE, True), ("not_eligible", False)])
async def test_a_rotation_says_whom_it_left_out_for_an_unknown_state(status, said) -> None:
    service = _Service([_item(NEWCOMER)])
    _with_newcomer(service, status)

    result = await service.rotation.rotate(VAULT_ID)

    summary = rotation_summary(result)
    assert ("1 member was skipped" in summary and "update Servonaut" in summary) is said
    assert "suspended" not in summary
    first = vault_key_rotated_first({"vault_key_rotated": True, "members_skipped": result.get("skipped")})
    assert ("1 member was skipped" in first) is said
