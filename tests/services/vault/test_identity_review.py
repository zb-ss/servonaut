"""Identity approval during Process grants: the review step, the run flow and its read-side companions."""
from __future__ import annotations

import logging
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from servonaut.services.vault.errors import VaultUserError
from servonaut.services.format2_switch import release_switch
from servonaut.services.vault.safety_numbers import json_fields
from servonaut.services.vault import background, crypto
from servonaut.services.vault.command_service import (
    VaultCommandService, _ApprovalCounter, _process_vault_grants,
)
from servonaut.services.vault.display import IdentityApprovalRequest, grant_summary
from servonaut.services.vault.grant_processor import GrantProcessor
from servonaut.services.vault.identity_review import IdentityReview, RunAnswers
from servonaut.services.vault.team_vault_client import (
    VaultIdentityApprovalNeeded,
    VaultRotationBlockedError,
)

from test_command_service import _config
from test_team_vault_client import (
    _ADMIN_NEW_ID,
    _ADMIN_OLD_ID,
    _OWNER_ID,
    _closed_vault,
    _owner_vault_with_reset_member,
    _pending,
)


def _closed():
    return _closed_vault(version_creators=(_OWNER_ID, _ADMIN_NEW_ID))


def _service(client, vaults, *, auto_grant=False, rotation=None):
    """A command service double around a real client; ``vaults`` are returned by fetch in order."""
    pending = list(vaults)
    client.fetch_vault = AsyncMock(side_effect=lambda _vault_id: pending.pop(0))
    client.list_vaults = AsyncMock(return_value=[{"vault_id": vault["vault_id"]} for vault in vaults])
    return SimpleNamespace(
        store=SimpleNamespace(identity=object()), vaults=client,
        rotation=rotation or SimpleNamespace(rotate=AsyncMock(return_value={})),
        grants=GrantProcessor(client), identity_review=IdentityReview(client),
        config=SimpleNamespace(vault=SimpleNamespace(auto_grant=auto_grant)),
    )


async def _run_responses(service, vaults, approval):
    """Process several responses in one run, as a vault listed twice by the service would be."""
    counter = _ApprovalCounter(approval)
    return [await _process_vault_grants(service, vault, counter, counter, {}) for vault in vaults]


# --- review -------------------------------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_review_pins_only_for_an_answer_of_exactly_true() -> None:
    scenario = _closed()
    review = IdentityReview(scenario.client)
    blocker = _pending(scenario, _ADMIN_NEW_ID)

    for answer in ("yes", 1, None, False):
        outcome = await review.review(scenario.vault, [blocker], lambda *_a, value=answer: value)
        assert outcome["approved"] == []
        assert [entry["identity_id"] for entry in outcome["pending"]] == [_ADMIN_NEW_ID]
        assert not scenario.pins.is_pinned(scenario.identities[_ADMIN_NEW_ID])

    async def approve(*_args):
        return True

    outcome = await review.review(scenario.vault, [blocker], approve)
    assert [entry["identity_id"] for entry in outcome["approved"]] == [_ADMIN_NEW_ID]
    assert scenario.pins.is_pinned(scenario.identities[_ADMIN_NEW_ID])


@pytest.mark.asyncio
async def test_review_without_a_callback_asks_nothing_and_pins_nothing() -> None:
    scenario = _closed()

    outcome = await IdentityReview(scenario.client).review(
        scenario.vault, scenario.client.pending_identities(scenario.vault), None,
    )

    assert outcome["approved"] == []
    assert outcome["pending"][0]["blocks_vault"] is True
    assert outcome["pending"][0]["safety_number"]
    assert not scenario.pins.is_pinned(scenario.identities[_ADMIN_NEW_ID])


@pytest.mark.asyncio
async def test_review_asks_once_per_identity() -> None:
    scenario = _closed()
    asked: list = []
    review = IdentityReview(scenario.client)
    blockers = scenario.client.pending_identities(scenario.vault)
    seen = RunAnswers()

    for _round in range(2):
        await review.review(scenario.vault, blockers, lambda *args: asked.append(args) or False, seen)

    assert len(asked) == 1
    request, safety_number, changed = asked[0]
    assert isinstance(request, IdentityApprovalRequest)
    assert (request.retired, request.blocks_vault, changed) == (False, True, True)
    assert safety_number == blockers[0].safety_number


def test_request_carries_the_roster_name_and_falls_back_to_the_user_id() -> None:
    scenario = _closed()
    pending = _pending(scenario, _ADMIN_NEW_ID)

    named = IdentityReview(scenario.client).request_for(scenario.vault, pending)
    assert named["display_name"] == "Admin" and named["role"] == "admin"

    scenario.vault["roster"] = [row for row in scenario.vault["roster"] if row["user_id"] != 3]
    bare = IdentityReview(scenario.client).request_for(scenario.vault, pending)
    assert dict(bare) == {"user_id": 3}
    assert type(scenario.vault["roster"][0]) is dict and not isinstance(scenario.vault["roster"][0], IdentityApprovalRequest)


@pytest.mark.asyncio
async def test_an_earlier_identity_is_approved_without_touching_the_current_pin() -> None:
    scenario = _closed_vault(extra_identities=(_ADMIN_OLD_ID,), admin_pin="new")
    old = scenario.identities[_ADMIN_OLD_ID]
    pending = _pending(scenario, _ADMIN_OLD_ID)
    assert pending.retired is True
    before = dict(scenario.pin_data)

    outcome = await IdentityReview(scenario.client).review(scenario.vault, [pending], lambda *_a: True)

    assert outcome["approved"][0]["retired"] is True
    assert scenario.pins.is_pinned(old)
    assert scenario.pin_data["3"] == before["3"]


def test_the_counter_refuses_to_ask_the_grant_flow_about_an_identity_already_offered() -> None:
    calls: list = []
    counter = _ApprovalCounter(lambda *args: calls.append(args) or True)
    entry = {"user_id": 3, "status": "identity_changed", "identity": {"identity_id": "x"}}
    counter.vault_id = "v"
    counter.answers.record("v", 3, "x", "123", False)

    import asyncio
    assert asyncio.run(counter(entry, "123", True)) is False
    assert calls == []
    # The same id with another safety number is another question.
    assert asyncio.run(counter(entry, "999", True)) is True
    assert len(calls) == 1


@pytest.mark.asyncio
async def test_a_member_waiting_for_approval_is_asked_once_and_granted_in_the_same_run() -> None:
    client, vault, member, _former = _owner_vault_with_reset_member("awaiting_approval")
    vault.update({"my_role": "owner", "permissions": {"grant": True}, "kind": "team"})
    service = _service(client, [vault], auto_grant=True)
    asked: list = []

    runs = await VaultCommandService.process_grants(
        service, approval=lambda entry, *_a: asked.append(entry["user_id"]) or True,
    )

    assert asked == [3]
    assert runs[0]["pending_confirmation"] == []
    paths = [call.args[1] for call in client._signed.await_args_list]
    assert paths[-1] == f"/api/v1/vaults/{vault['vault_id']}/grants"


# --- process_grants -----------------------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_a_member_approves_the_blocking_identity_and_the_vault_opens_in_the_same_run() -> None:
    scenario = _closed()
    scenario.vault["my_role"] = "member"
    service = _service(scenario.client, [scenario.vault])
    asked: list = []

    runs = await VaultCommandService.process_grants(
        service, approval=lambda request, sas, changed: asked.append((request.blocks_vault, sas)) or True,
    )

    assert len(asked) == 1
    assert runs[0]["vault_blocked"] is False
    assert [entry["identity_id"] for entry in runs[0]["identity_approvals"]["approved"]] == [_ADMIN_NEW_ID]
    assert runs[0]["identity_approvals"]["pending"] == []
    assert scenario.client.access_blockers(scenario.vault) == []
    assert scenario.state.saved


@pytest.mark.asyncio
async def test_declining_reports_the_vault_blocked_and_still_processes_the_other_vault() -> None:
    scenario = _closed()
    other = _closed_vault(version_creators=(_OWNER_ID,)).vault
    other["my_role"] = "member"
    service = _service(scenario.client, [scenario.vault, other])

    runs = await _run_responses(service, [scenario.vault, other], lambda *_a: False)

    assert [run["vault_blocked"] for run in runs] == [True, False]
    assert runs[0]["identity_approvals"]["pending"][0]["identity_id"] == _ADMIN_NEW_ID
    assert runs[0]["identity_approvals"]["approved"] == []
    # Both responses carry the same vault id (it is signed into the chain). The closed one has two
    # versions and records nothing; the head on record is the open one's single version.
    assert scenario.state.data["vault_heads"][other["vault_id"]]["version"] == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("interactive", [False, True])
async def test_no_callback_and_the_no_prompt_callback_never_pin(interactive: bool) -> None:
    scenario = _closed()
    service = _service(scenario.client, [scenario.vault])
    admin_pins = {key: value for key, value in scenario.pin_data.items() if key.split(":")[0] == "3"}

    runs = await VaultCommandService.process_grants(service, interactive=interactive)

    assert runs[0]["vault_blocked"] is True
    assert {key: value for key, value in scenario.pin_data.items() if key.split(":")[0] == "3"} == admin_pins
    assert not scenario.pins.is_pinned(scenario.identities[_ADMIN_NEW_ID])
    # A closed vault processed no grants, so its summary says nothing about who has access.
    assert runs[0]["grants_processed"] is False
    assert "have access" not in grant_summary(runs)


@pytest.mark.asyncio
async def test_result_keys_from_a_service_response_are_overwritten() -> None:
    scenario = _owner_vault_with_reset_member("granted")
    client, vault = scenario[0], scenario[1]
    vault.update({"my_role": "owner", "permissions": {"grant": True}, "kind": "team"})
    service = _service(client, [vault], auto_grant=True)
    forged = {"identity_approvals": {"approved": ["forged"], "pending": []}, "vault_blocked": "yes", "accepted": []}
    service.grants = SimpleNamespace(process_auto_grants=AsyncMock(return_value=forged))

    runs = await VaultCommandService.process_grants(service, approval=lambda *_a: False)

    assert runs[0]["vault_blocked"] is False
    assert runs[0]["identity_approvals"] == {"approved": [], "pending": []}


@pytest.mark.asyncio
async def test_with_automatic_grants_off_the_blocking_identity_is_offered_before_the_rotation_and_no_grants_are_sent() -> None:
    scenario = _closed_vault(extra_identities=(_ADMIN_OLD_ID,), admin_pin="new")
    vault = scenario.vault
    vault.update({"my_role": "admin", "permissions": {"grant": True}, "rotation": {"required": True}})
    scenario.client._signed = AsyncMock(return_value={})
    pinned_at_rotation: list[bool] = []

    async def rotate(_vault_id: str) -> dict:
        pinned_at_rotation.append(scenario.pins.is_pinned(scenario.identities[_ADMIN_OLD_ID]))
        return {}

    service = _service(scenario.client, [vault], auto_grant=False, rotation=SimpleNamespace(rotate=rotate))

    runs = await VaultCommandService.process_grants(service, approval=lambda *_a: True)

    assert pinned_at_rotation == [True]
    scenario.client._signed.assert_not_awaited()
    assert runs[0]["identity_approvals"]["approved"][0]["retired"] is True


@pytest.mark.asyncio
async def test_a_blocked_rotation_is_retried_once_an_identity_was_approved_in_the_run() -> None:
    scenario = _closed_vault(extra_identities=(_ADMIN_OLD_ID,), admin_pin="new")
    vault = scenario.vault
    vault.update({"my_role": "admin", "permissions": {"grant": True}, "rotation": {"required": True}})
    attempts: list[int] = []

    async def rotate(_vault_id: str) -> dict:
        attempts.append(len(attempts) + 1)
        if len(attempts) == 1:
            raise VaultRotationBlockedError("Key rotation did not run: example")
        return {}

    service = _service(scenario.client, [vault], rotation=SimpleNamespace(rotate=rotate))
    runs = await VaultCommandService.process_grants(service, approval=lambda *_a: True)

    assert attempts == [1, 2]  # refused, then retried because an identity was approved
    assert "rotation_blocked" not in runs[0]

    attempts.clear()
    service = _service(scenario.client, [vault], rotation=SimpleNamespace(rotate=rotate))
    declined = await VaultCommandService.process_grants(service, approval=lambda *_a: False)
    assert attempts == [1]  # nothing approved: no retry
    assert "Key rotation did not run" in declined[0]["rotation_blocked"]


@pytest.mark.asyncio
@pytest.mark.parametrize("status", ["granted", "awaiting_approval", "identity_changed"])
async def test_a_changed_member_identity_is_asked_about_exactly_once_with_automatic_grants_on(status: str) -> None:
    client, vault, _member, _former = _owner_vault_with_reset_member(status)
    vault.update({"my_role": "owner", "permissions": {"grant": True}, "kind": "team"})
    service = _service(client, [vault], auto_grant=True)
    asked: list = []

    await VaultCommandService.process_grants(service, approval=lambda entry, *_a: asked.append(entry["user_id"]) or False)

    assert asked == [3]


@pytest.mark.asyncio
async def test_a_vault_that_does_not_verify_is_reported_and_left_alone() -> None:
    scenario = _closed()
    scenario.vault["versions"][0]["signature"] = scenario.vault["versions"][1]["signature"]
    scenario.client._signed = AsyncMock()
    service = _service(scenario.client, [scenario.vault])
    asked: list = []

    [run] = await VaultCommandService.process_grants(service, approval=lambda *a: asked.append(a) or True)

    assert run["vault_failed"]["kind"] == "IntegrityError"
    assert (run["grants_processed"], run["accepted"], asked) == (False, [], [])
    scenario.client._signed.assert_not_awaited()
    said = grant_summary([run])
    assert "was not processed: the data could not be verified on this computer; if this stays so, contact" in said
    assert "Run this again" not in said

    scenario.client.fetch_vault = AsyncMock(return_value=scenario.vault)
    with pytest.raises(crypto.IntegrityError, match="signature is invalid"):
        await VaultCommandService.process_grants(
            service, vault_id=scenario.vault["vault_id"], approval=lambda *_a: True,
        )


# --- read-side companions -----------------------------------------------------------------------------------

def _command_service(client):
    service = VaultCommandService(SimpleNamespace(), SimpleNamespace(user_id=4), _config())
    service.vaults = client
    service.pins = client._pins
    return service


@pytest.mark.asyncio
async def test_verify_member_works_on_a_closed_vault_and_lists_earlier_identities() -> None:
    scenario = _closed_vault(version_creators=(_OWNER_ID, _ADMIN_NEW_ID, _ADMIN_OLD_ID), admin_pin="former")
    service = _command_service(scenario.client)
    service.vaults.fetch_vault = AsyncMock(return_value=scenario.vault)
    service.vaults.list_vaults = AsyncMock(return_value=[{"vault_id": scenario.vault["vault_id"]}])

    result = await service.verify_member(member="3")

    assert result["approved_here"] is False
    assert [row["identity_id"] for row in result["earlier_identities"]] == [_ADMIN_OLD_ID]
    assert result["earlier_identities"][0]["approved_here"] is True
    assert result["earlier_identities"][0]["safety_number"]


@pytest.mark.asyncio
async def test_verify_member_never_reads_out_the_number_of_an_earlier_identity_it_does_not_trust() -> None:
    scenario = _closed_vault(version_creators=(_OWNER_ID, _ADMIN_NEW_ID), extra_identities=(_ADMIN_OLD_ID,), admin_pin="new")
    service = _command_service(scenario.client)
    service.vaults.fetch_vault = AsyncMock(return_value=scenario.vault)
    service.vaults.list_vaults = AsyncMock(return_value=[{"vault_id": scenario.vault["vault_id"]}])

    result = await service.verify_member(member="3")

    assert result["earlier_identities"] == [
        {"identity_id": _ADMIN_OLD_ID, "safety_number": None, "approved_here": False,
         **(json_fields(None) if release_switch().ready else {})}
    ]
    # A selector that only matches earlier identities: no number at the top level either.
    scenario.vault["roster"] = [row for row in scenario.vault["roster"] if row["user_id"] != 3]
    only_earlier = await service.verify_member(member="3")
    assert only_earlier["safety_number"] is None and only_earlier["approved_here"] is False
    by_id = {row["identity_id"]: row for row in only_earlier["earlier_identities"]}
    assert by_id[_ADMIN_OLD_ID]["safety_number"] is None


def test_the_prompt_names_the_own_account_and_says_the_signed_history_becomes_trusted() -> None:
    from servonaut.services.vault.display import member_approval_lines

    own = IdentityApprovalRequest(user_id=4, retired=True, is_own_account=True, display_name="Someone Else")
    text = "\n".join(member_approval_lines(own, "12345", True))
    assert "An earlier vault identity of your own account was never approved on this computer." in text
    assert "Someone Else" not in text
    assert "Approving it also trusts vault versions and grants made with it." in text
    assert "you may not be able to show this number yourself" in text and "themselves" not in text
    assert "Approve it only if you created this identity on one of your own computers." in text

    other = IdentityApprovalRequest(user_id=3, retired=True, display_name="Admin")
    assert "of Admin was never approved" in "\n".join(member_approval_lines(other, "12345", True))


def test_the_request_marks_the_local_users_own_identity() -> None:
    scenario = _closed_vault(extra_identities=(_ADMIN_OLD_ID,), admin_pin="new")
    review = IdentityReview(scenario.client)
    pending = _pending(scenario, _ADMIN_OLD_ID)
    assert review.request_for(scenario.vault, pending).is_own_account is False
    scenario.client._identity_store.identity.user_id = 3
    assert review.request_for(scenario.vault, pending).is_own_account is True


def test_the_request_says_whether_the_service_lists_a_report() -> None:
    scenario = _closed_vault(extra_identities=(_ADMIN_OLD_ID,), admin_pin="new")
    review = IdentityReview(scenario.client)
    pending = _pending(scenario, _ADMIN_OLD_ID)
    assert review.request_for(scenario.vault, pending).reported is False
    scenario.vault["identities"][_ADMIN_OLD_ID]["compromised_at"] = "2026-01-01T00:00:00+00:00"
    assert review.request_for(scenario.vault, pending).reported is True


@pytest.mark.asyncio
async def test_secret_lookup_skips_a_closed_vault_and_raises_the_approval_error_when_nothing_is_found() -> None:
    scenario = _closed()
    other = _closed_vault(version_creators=(_OWNER_ID,)).vault
    service = _command_service(scenario.client)
    service.vaults.list_vaults = AsyncMock(return_value=[{"vault_id": scenario.vault["vault_id"]}] * 2)
    fetched = [scenario.vault, other]
    service.vaults.fetch_vault = AsyncMock(side_effect=lambda _id: fetched.pop(0))
    item_id = "44444444-4444-4444-8444-444444444444"
    service.items = SimpleNamespace(
        list_items=AsyncMock(return_value={"data": [{"type": "secret", "item_id": item_id}], "meta": {}}),
        get_item=AsyncMock(return_value={}),
        read_item=lambda _vault, _item: {"name": "deploy_token", "value": "x"},
    )

    assert (await service._secret_reference("deploy_token"))["item_id"] == item_id

    fetched[:] = [scenario.vault]
    service.vaults.list_vaults = AsyncMock(return_value=[{"vault_id": scenario.vault["vault_id"]}])
    with pytest.raises(VaultIdentityApprovalNeeded):
        await service._secret_reference("another_token")


@pytest.mark.asyncio
async def test_a_hint_for_a_closed_vault_logs_once_and_does_not_raise(caplog) -> None:
    scenario = _closed()
    service = _command_service(scenario.client)
    scenario.client.fetch_vault = AsyncMock(return_value=scenario.vault)
    background._LOGGED_BLOCKED_VAULTS.clear()
    event = {"type": "vault.rotated", "data": {"vault_id": scenario.vault["vault_id"]}}

    with caplog.at_level(logging.WARNING):
        await service.handle_event(event)
        await service.handle_event(event)

    records = [r for r in caplog.records if "cannot be opened" in r.getMessage()]
    assert len(records) == 1


# --- grant processor helper ---------------------------------------------------------------------------------

def test_prompts_for_follows_the_grant_flow_rules() -> None:
    grantable = {"grantable": True}
    assert GrantProcessor.prompts_for({"status": "granted", "identity": grantable}) is True
    assert GrantProcessor.prompts_for({"status": "awaiting_identity", "identity": grantable}) is False
    assert GrantProcessor.prompts_for({"status": "granted", "identity": {"grantable": False}}) is False
    assert GrantProcessor.prompts_for(None) is False


def _second_response_with_other_keys(vault, member_id):
    import copy

    from test_team_vault_client import _identity

    other = _identity(b"x" * 32, b"y" * 32, member_id, 3, grantable=True)
    second = copy.deepcopy(vault)
    second["identities"][member_id] = other
    for row in second["roster"]:
        if row["user_id"] == 3:
            row["identity"] = other
    return second, other


@pytest.mark.asyncio
async def test_an_answer_is_not_reused_for_another_identity_that_reuses_the_id() -> None:
    client, vault, member, _former = _owner_vault_with_reset_member("identity_changed")
    vault.update({"my_role": "owner", "permissions": {"grant": True}, "kind": "team"})
    member_id = member["identity_id"]
    second, other = _second_response_with_other_keys(vault, member_id)
    service = _service(client, [vault, second], auto_grant=True)
    shown: list[str] = []

    def approve_first_only(_entry, sas, _changed):
        shown.append(sas)
        return len(shown) == 1

    await _run_responses(service, [vault, second], approve_first_only)

    assert len(set(shown)) == 2 and len(shown) == 2  # the second number was shown, not silently approved
    assert not client._pins.is_pinned(other)
    for call in client._signed.await_args_list:
        body = call.args[2] if len(call.args) > 2 else {}
        assert other["fingerprint"] not in str(body)


@pytest.mark.asyncio
async def test_a_review_approval_covers_only_the_safety_number_that_was_shown() -> None:
    # The same vault listed twice can carry other keys under the approved identity id.
    answers = RunAnswers()
    answers.record("v", 3, "x", "123", True)
    calls: list = []
    counter = _ApprovalCounter(lambda *args: calls.append(args) or False)
    counter.answers, counter.vault_id = answers, "v"
    entry = {"user_id": 3, "status": "identity_changed", "identity": {"identity_id": "x"}}

    assert await counter(entry, "456", True) is False
    assert [call[1] for call in calls] == ["456"]


@pytest.mark.asyncio
async def test_a_review_approval_does_not_answer_the_member_access_question() -> None:
    answers = RunAnswers()
    answers.record("v", 3, "x", "123", True)
    calls: list = []
    counter = _ApprovalCounter(lambda *args: calls.append(args) or True)
    counter.answers, counter.vault_id = answers, "v"
    entry = {"user_id": 3, "status": "awaiting_approval", "identity": {"identity_id": "x"}}

    assert await counter(entry, "123", False) is True
    assert len(calls) == 1
    entry["status"] = "identity_changed"
    assert await counter(entry, "123", True) is True
    assert len(calls) == 1  # covered by the review of this same vault
    counter.vault_id = "other-vault"
    assert await counter(entry, "123", True) is True
    assert len(calls) == 2  # another vault asks again


@pytest.mark.asyncio
async def test_an_approval_for_one_user_is_not_reused_for_another_user_with_the_same_id_and_number() -> None:
    answers = RunAnswers()
    answers.record("v", 3, "x", "123", True)
    answers.record("v", 3, "y", "555", False)
    calls: list = []
    counter = _ApprovalCounter(lambda *args: calls.append(args) or False)
    counter.answers, counter.vault_id = answers, "v"

    entry = {"user_id": 3, "status": "identity_changed", "identity": {"identity_id": "x"}}
    assert await counter(entry, "123", True) is True and calls == []
    other = {"user_id": 5, "status": "identity_changed", "identity": {"identity_id": "x"}}
    assert await counter(other, "123", True) is False
    assert len(calls) == 1  # user 5 was asked
    declined_for_5 = {"user_id": 5, "status": "identity_changed", "identity": {"identity_id": "y"}}
    assert await counter(declined_for_5, "555", True) is False and len(calls) == 2
    for bad_user in (None, "3", True):
        calls.clear()
        await counter({**entry, "user_id": bad_user}, "123", True)
        assert len(calls) == 1


@pytest.mark.asyncio
async def test_one_key_pair_self_signed_for_two_users_does_not_carry_an_approval_across_users() -> None:
    import copy

    from test_team_vault_client import _identity

    client, vault, member, _former = _owner_vault_with_reset_member("identity_changed")
    member_id = member["identity_id"]
    admin_id = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"  # leak-guard:allow — neutral placeholder id
    admin = _identity(b"p" * 32, b"q" * 32, admin_id, 5, grantable=True)
    client._pins.observe(admin)
    first = copy.deepcopy(vault)
    first["my_role"] = "member"
    first["identities"][admin_id] = admin
    first["roster"].append({"user_id": 5, "role": "admin", "status": "granted", "identity": admin, "display_name": "Admin"})
    as_admin = _identity(b"e" * 32, b"f" * 32, member_id, 5, grantable=True)
    second = copy.deepcopy(vault)
    second.update({"my_role": "owner", "permissions": {"grant": True}})
    second["identities"][member_id] = as_admin
    second["roster"] = [second["roster"][0], {
        "user_id": 5, "role": "admin", "status": "identity_changed", "identity": as_admin, "display_name": "Admin",
    }]
    service = _service(client, [first, second], auto_grant=True)
    asked: list = []
    before = dict(client._pins._load())

    def approve_user_3_only(entry, _sas, _changed):
        asked.append(entry["user_id"])
        return entry["user_id"] == 3

    await _run_responses(service, [first, second], approve_user_3_only)

    assert 5 in asked  # the second row was a question of its own
    pins = client._pins._load()
    assert pins["5"] == before["5"] and not client._pins.is_pinned(as_admin)
    for call in client._signed.await_args_list:
        assert "recipients/5" not in call.args[1]
        assert "5" not in [str(g.get("recipient_user_id")) for g in (call.args[2] or {}).get("grants", [])] if len(call.args) > 2 else True


@pytest.mark.asyncio
async def test_a_vault_id_listed_twice_is_fetched_and_processed_once() -> None:
    scenario = _closed()
    service = _service(scenario.client, [scenario.vault])
    service.vaults.list_vaults = AsyncMock(return_value=[{"vault_id": scenario.vault["vault_id"]}] * 2)

    runs = await VaultCommandService.process_grants(service, approval=lambda *_a: False)

    assert len(runs) == 1
    service.vaults.fetch_vault.assert_awaited_once()


def test_an_earlier_identity_of_the_own_account_ends_with_the_leave_it_unapproved_line() -> None:
    from servonaut.services.vault.display import member_approval_lines

    own = IdentityApprovalRequest(user_id=4, retired=True, is_own_account=True)
    assert member_approval_lines(own, "1", True)[-1] == (
        "If you cannot compare it with the number on the computer that created it, leave it unapproved."
    )
    current = IdentityApprovalRequest(user_id=4, is_own_account=True)
    assert "leave it unapproved" not in " ".join(member_approval_lines(current, "1", True))


@pytest.mark.asyncio
async def test_an_identity_approved_in_the_review_is_not_asked_again_by_the_grant_flow_and_is_granted() -> None:
    scenario = _closed()
    vault = scenario.vault
    vault.update({"my_role": "admin", "permissions": {"grant": True}})
    for row in vault["roster"]:
        if row["user_id"] == 3:
            row["status"] = "identity_changed"
    scenario.client._signed = AsyncMock(return_value={"accepted": [], "skipped": []})
    service = _service(scenario.client, [vault], auto_grant=True)
    asked: list = []

    runs = await VaultCommandService.process_grants(
        service, approval=lambda entry, *_a: asked.append(type(entry).__name__) or True,
    )

    assert asked == ["IdentityApprovalRequest"]  # one prompt, from the review
    assert runs[0]["pending_confirmation"] == []
    paths = [call.args[1] for call in scenario.client._signed.await_args_list]
    assert paths[-1].endswith("/grants") and any(path.endswith("/recipients/3/approve") for path in paths)


@pytest.mark.asyncio
async def test_a_declined_member_access_question_is_asked_again_in_another_vault() -> None:
    counter = _ApprovalCounter(lambda *_a: False)
    counter.vault_id = "a"
    calls: list = []
    counter._selected = lambda *args: calls.append(args) or False
    entry = {"user_id": 3, "status": "awaiting_approval", "identity": {"identity_id": "x"}}

    await counter(entry, "123", False)
    counter.vault_id = "b"
    await counter(entry, "123", False)
    assert len(calls) == 2
    # An identity question that was declined is not asked again.
    changed = {**entry, "status": "identity_changed"}
    await counter(changed, "123", True)
    await counter(changed, "123", True)
    assert len(calls) == 3


@pytest.mark.asyncio
async def test_verify_member_names_a_teammate_who_is_in_two_vaults_but_not_two_different_people() -> None:
    scenario = _closed_vault(version_creators=(_OWNER_ID,), admin_pin="new")
    service = _command_service(scenario.client)
    fetched = [scenario.vault, scenario.vault]
    service.vaults.fetch_vault = AsyncMock(side_effect=lambda _id: fetched.pop(0))
    service.vaults.list_vaults = AsyncMock(return_value=[{"vault_id": "a"}, {"vault_id": "b"}])

    result = await service.verify_member(member="3")
    assert result["user_id"] == 3

    # The same user number with another identity in the second vault is not the same person's number.
    import copy

    other_scenario = _closed_vault(version_creators=(_OWNER_ID,), admin_pin="new", extra_identities=(_ADMIN_OLD_ID,))
    second = copy.deepcopy(other_scenario.vault)
    for row in second["roster"]:
        if row["user_id"] == 3:
            row["identity"] = other_scenario.identities[_ADMIN_OLD_ID]
    service = _command_service(other_scenario.client)
    fetched = [other_scenario.vault, second]
    service.vaults.fetch_vault = AsyncMock(side_effect=lambda _id: fetched.pop(0))
    service.vaults.list_vaults = AsyncMock(return_value=[{"vault_id": "a"}, {"vault_id": "b"}])
    with pytest.raises(VaultUserError, match="more than one member matches"):
        await service.verify_member(member="3")


@pytest.mark.asyncio
async def test_a_current_identity_held_only_as_a_history_key_is_not_approved_here() -> None:
    scenario = _closed_vault(version_creators=(_OWNER_ID,), admin_pin="new", extra_identities=(_ADMIN_OLD_ID,))
    # The computer's current pin for user 3 is the old identity; the roster shows the new one, held only as history.
    new = scenario.identities[_ADMIN_NEW_ID]
    scenario.pin_data["3"] = scenario.identities[_ADMIN_OLD_ID]["fingerprint"]
    assert scenario.pins.is_pinned(new)  # history key from the earlier approval
    service = _command_service(scenario.client)
    service.vaults.fetch_vault = AsyncMock(return_value=scenario.vault)
    service.vaults.list_vaults = AsyncMock(return_value=[{"vault_id": scenario.vault["vault_id"]}])

    assert (await service.verify_member(member="3"))["approved_here"] is False


@pytest.mark.asyncio
@pytest.mark.parametrize("event_type", ["vault.rotation_required", "vault.recipient_pending"])
async def test_a_relay_hint_logs_a_vault_closed_by_its_grant_signer(caplog, event_type) -> None:
    scenario = _closed_vault(granter=_ADMIN_NEW_ID, admin_pin="former")
    service = _command_service(scenario.client)
    service.config.vault.auto_grant = True
    scenario.client.fetch_vault = AsyncMock(return_value=scenario.vault)
    service.identity = None
    service.process_grants = AsyncMock(return_value=[{"vault_blocked": True, "vault": {"vault_id": scenario.vault["vault_id"]}}])
    background._LOGGED_BLOCKED_VAULTS.clear()

    with caplog.at_level(logging.WARNING):
        await service.handle_event({"type": event_type, "data": {"vault_id": scenario.vault["vault_id"]}})

    assert f"Vault {scenario.vault['vault_id']} cannot be opened" in caplog.text
