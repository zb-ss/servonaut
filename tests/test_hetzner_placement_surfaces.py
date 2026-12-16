"""Local entry points bind placement group writes to the reviewed project and state."""

from __future__ import annotations

import asyncio
import hashlib
import json
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from servonaut.cli import hetzner as cli_hetzner
from servonaut.cli import hetzner_placement_groups as cli_groups
from servonaut.cli import hetzner_reviews
from servonaut.cli.hetzner_reviews import claim_review, issue_review
from servonaut.config import manager
from servonaut.mcp.guards import GuardLevel
from servonaut.mcp import hetzner_placement_groups as mcp_groups
from servonaut.mcp.tool_schemas import TOOL_SCHEMAS
from servonaut.services.hetzner_service import HetznerCreateDeclined, HetznerError, HetznerPlacementCreateIncomplete
from tests.test_hetzner_cli import _make_parser, _run_cli
from tests.test_hetzner_tools import SAMPLE_HETZNER_INSTANCE, _make_tools

_MEMBERSHIP = ("hetzner", "placement-groups", "add-server", "7", "web-1", "--account", "staging")
_GROUP = {"id": 7, "name": "web-spread", "type": "spread", "server_ids": []}
_NORMALIZED = {"group_id": 7, "server_id": 41}
_RECEIPT = {
    "status": "pending", "operation": "add_server", "arguments": _NORMALIZED,
    "group_id": 7, "action_id": 103, "verification": "fixture-receipt-signature",
}
_LAUNCH_MARKER = "ab" * 16
_RENAMED_LAUNCH = {
    "status": "success", "name": "web-1", "observed_name": "renamed-web",
    "server_id": 41, "group_id": 7, "action_id": 103, "marker": _LAUNCH_MARKER,
}


def _placement_service() -> MagicMock:
    service = MagicMock()
    service.get_placement_group_server = AsyncMock(return_value={"id": 41, "name": "web-1", "status": "off"})
    service.list_placement_groups = AsyncMock(return_value=[_GROUP])
    service.get_placement_group = AsyncMock(return_value={**_GROUP, "members": []})
    service.prepare_placement_group_action = AsyncMock(return_value={
        "operation": "add_server", "arguments": _NORMALIZED, "group": _GROUP,
        "server": {"id": 41, "name": "web-1", "status": "off"},
        "target": "placement-group/7/server/41", "verification": "fixture-review-signature",
    })
    service.placement_group_review_fingerprint.side_effect = lambda review: hashlib.sha256(
        json.dumps(review, sort_keys=True).encode(),
    ).hexdigest()
    service.apply_placement_group_action = AsyncMock(return_value=_RECEIPT)
    service.get_placement_group_action_status = AsyncMock(return_value={**_RECEIPT, "status": "success"})
    return service


@pytest.fixture
def cli_service(monkeypatch, tmp_path):
    service = _placement_service()
    monkeypatch.setattr(manager, "CONFIG_DIR", tmp_path / "config")
    monkeypatch.setattr(cli_groups, "_placement_project", lambda account: ("staging", service))
    monkeypatch.setattr(cli_hetzner, "_stdin_is_terminal", lambda: False)
    return service


def _cli_preview() -> str:
    status, out, error = _run_cli(_make_parser(), list(_MEMBERSHIP))
    assert status == cli_hetzner._EXIT_DECLINED
    assert not out
    preview, _ = json.JSONDecoder().raw_decode(error)
    assert preview["target"] == "staging/placement-group/7/server/41"
    return preview["confirmation"]


@pytest.mark.parametrize(('setting', 'duration'), [(None, 300), ('1.5', 1.5), ('nan', 300), ('-1', 300)])
def test_cli_review_expires_at_the_configured_duration(cli_service, monkeypatch, setting, duration):
    variable = 'SERVONAUT_MUTATION_CONFIRM_TTL_SECONDS'
    if setting is None:
        monkeypatch.delenv(variable, raising=False)
    else:
        monkeypatch.setenv(variable, setting)
    now = 1000.0
    monkeypatch.setattr(hetzner_reviews, 'time', lambda: now)
    still_valid = _cli_preview()
    expires = _cli_preview()
    now += duration - 0.25
    assert claim_review(still_valid)
    now += 0.25
    assert claim_review(expires) is None


@pytest.mark.asyncio
async def test_mcp_placement_confirmation_uses_the_configured_duration(monkeypatch):
    monkeypatch.setenv('SERVONAUT_MUTATION_CONFIRM_TTL_SECONDS', '2')
    now = 1000.0
    monkeypatch.setattr(mcp_groups, 'time', SimpleNamespace(monotonic=lambda: now))
    service = _placement_service()
    tools = _make_tools(hetzner_service=service)
    staged = json.loads(await tools.hetzner_add_server_to_placement_group(7, 'web-1'))
    now += 2
    expired = await tools.hetzner_add_server_to_placement_group(7, 'web-1', confirm=staged['confirm'])
    assert 'expired' in expired
    service.apply_placement_group_action.assert_not_awaited()


def test_cli_review_is_consumed_and_receipt_status_is_read_only(cli_service, tmp_path):
    confirmation = _cli_preview()
    cli_service.apply_placement_group_action.assert_not_awaited()
    apply = [*_MEMBERSHIP, "--confirm", confirmation, "--json"]
    status, out, _ = _run_cli(_make_parser(), apply)
    assert status == cli_hetzner._EXIT_SUCCESS
    receipt = json.loads(out)
    assert receipt["account"] == "staging"
    cli_service.apply_placement_group_action.assert_awaited_once_with(
        "add_server", expected=cli_service.prepare_placement_group_action.return_value, **_NORMALIZED,
    )
    status, _, message = _run_cli(_make_parser(), apply)
    assert status == cli_hetzner._EXIT_DECLINED
    assert "already used" in message

    receipt_path = tmp_path / "receipt.json"
    receipt_path.write_text(json.dumps(receipt), encoding="utf-8")
    read = ["hetzner", "placement-groups", "status", "--receipt", str(receipt_path)]
    wrong_status, _, message = _run_cli(_make_parser(), [*read, "--account", "elsewhere"])
    assert wrong_status == cli_hetzner._EXIT_VALIDATION
    assert "must match" in message
    cli_service.get_placement_group_action_status.assert_not_awaited()
    status, out, _ = _run_cli(_make_parser(), read)
    assert status == cli_hetzner._EXIT_SUCCESS
    assert json.loads(out)["status"] == "success"
    cli_service.get_placement_group_action_status.assert_awaited_once_with(receipt)
    cli_service.apply_placement_group_action.assert_awaited_once()


def test_cli_launch_status_uses_the_original_name_in_the_selected_project(cli_service, monkeypatch):
    cli_service.get_grouped_server_create_status = AsyncMock(return_value=_RENAMED_LAUNCH)
    selected = MagicMock(return_value=("staging", cli_service))
    monkeypatch.setattr(cli_groups, "_placement_project", selected)
    read = ["hetzner", "placement-groups", "launch-status", "web-1", "--account", "staging", "--json"]
    status, out, _ = _run_cli(_make_parser(), read)
    assert status == cli_hetzner._EXIT_SUCCESS
    receipt = json.loads(out)
    assert (receipt["server_name"], receipt["observed_name"], receipt["server_id"]) == ("web-1", "renamed-web", 41)
    assert receipt["target"] == "staging/server/web-1/placement-group/7"
    selected.assert_called_once_with("staging")
    cli_service.get_grouped_server_create_status.assert_awaited_once_with("web-1")
    cli_service.create_server.assert_not_called()
    cli_service.apply_placement_group_action.assert_not_awaited()


@pytest.mark.parametrize("change", ["state", "credential"])
def test_cli_refuses_a_stale_group_review(cli_service, change):
    confirmation = _cli_preview()
    if change == "state":
        current = cli_service.prepare_placement_group_action.return_value
        cli_service.prepare_placement_group_action.return_value = {
            **current, "group": {**_GROUP, "server_ids": [48]},
        }
    else:
        # A token or endpoint change alters the project-keyed service fingerprint.
        cli_service.placement_group_review_fingerprint.side_effect = lambda review: "different-fingerprint"
    status, out, error = _run_cli(_make_parser(), [*_MEMBERSHIP, "--confirm", confirmation])
    assert status == cli_hetzner._EXIT_DECLINED
    assert not out
    assert json.JSONDecoder().raw_decode(error)[0]["confirmation"] != confirmation
    cli_service.apply_placement_group_action.assert_not_awaited()


def test_parallel_cli_claims_consume_one_durable_review(cli_service):
    review = issue_review("staging/placement-group/7", "fingerprint")
    with ThreadPoolExecutor(2) as executor:
        claimed = list(executor.map(claim_review, (review, review)))
    assert claimed.count("fingerprint") == claimed.count(None) == 1


@pytest.mark.asyncio
async def test_local_mcp_only_allows_placement_reads_in_readonly_mode():
    service = _placement_service()
    tools = _make_tools(guard_level=GuardLevel.READONLY, hetzner_service=service)
    assert json.loads(await tools.hetzner_list_placement_groups())[0]["id"] == 7
    assert json.loads(await tools.hetzner_get_placement_group(7))["members"] == []
    receipt = {**_RECEIPT, "account": "hetzner"}
    checked = await tools.hetzner_get_placement_group_action_status(receipt)
    assert json.loads(checked)["status"] == "success"
    assert (await tools.hetzner_add_server_to_placement_group(7, "web-1")).startswith("Blocked:")
    service.prepare_placement_group_action.assert_not_awaited()
    service.apply_placement_group_action.assert_not_awaited()


@pytest.mark.asyncio
async def test_readonly_mcp_launch_status_accepts_a_marker_without_a_receipt():
    service = _placement_service()
    service.get_grouped_server_create_status = AsyncMock(return_value={
        **_RENAMED_LAUNCH, "status": "unknown", "server_id": None, "action_id": None,
        "observed_server_id": _RENAMED_LAUNCH["server_id"],
    })
    tools = _make_tools(guard_level=GuardLevel.READONLY, hetzner_service=service)
    checked = await tools.hetzner_get_grouped_server_create_status("web-1", marker=_LAUNCH_MARKER)
    receipt = json.loads(checked)
    assert (receipt["account"], receipt["server_name"], receipt["observed_name"]) == ("hetzner", "web-1", "renamed-web")
    assert receipt["status"] == "unknown"
    assert receipt["observed_server_id"] == 41 and receipt["server_id"] is None
    assert receipt["marker"] == _LAUNCH_MARKER
    service.get_grouped_server_create_status.assert_awaited_once_with(name="web-1", marker=_LAUNCH_MARKER)
    service.create_server.assert_not_called()
    service.apply_placement_group_action.assert_not_awaited()
    assert all(_LAUNCH_MARKER not in str(row) for row in tools._audit.log.call_args_list)


@pytest.mark.asyncio
async def test_concurrent_mcp_confirms_submit_a_single_placement_write():
    service = _placement_service()
    tools = _make_tools(hetzner_service=service)
    checked = await tools.hetzner_add_server_to_placement_group(7, "41")
    preview = json.loads(checked)
    assert preview["status"] == "confirmation_required"
    assert preview["target"] == "hetzner/placement-group/7/server/41"
    service.get_placement_group_server.assert_awaited_once_with(41)

    async def submit(*args, **kwargs):
        await asyncio.sleep(0)
        return _RECEIPT

    service.apply_placement_group_action.side_effect = submit
    replies = await asyncio.gather(*[
        tools.hetzner_add_server_to_placement_group(7, "41", confirm=preview["confirm"])
        for _ in range(2)
    ])
    assert len([reply for reply in replies if "already used" in reply]) == 1
    assert [json.loads(reply)["status"] for reply in replies if reply.startswith("{")] == ["pending"]
    service.apply_placement_group_action.assert_awaited_once_with(
        "add_server", expected=service.prepare_placement_group_action.return_value, **_NORMALIZED,
    )
    assert all(preview["confirm"] not in str(row) for row in tools._audit.log.call_args_list)


@pytest.mark.asyncio
async def test_mcp_registrations_cannot_rebind_an_existing_confirmation():
    old = _placement_service()
    replacement = _placement_service()
    tools = _make_tools(hetzner_service=old)
    staged = json.loads(await tools.hetzner_add_server_to_placement_group(7, "web-1"))
    tools._hetzner_service = replacement
    rejected = await tools.hetzner_add_server_to_placement_group(7, "web-1", confirm=staged["confirm"])
    assert "project" in rejected and "changed" in rejected
    tools._hetzner_service = old
    replay = await tools.hetzner_add_server_to_placement_group(7, "web-1", confirm=staged["confirm"])
    assert "already used" in replay
    old.apply_placement_group_action.assert_not_awaited()
    replacement.apply_placement_group_action.assert_not_awaited()


def _reviewed_server_creation(service, *, fail_after_acceptance=False):
    permitted = []
    summary = {
        "name": "web-1", "server_type": "cx23", "image": "debian-12", "location": "fsn1",
        "ssh_keys": ["deploy"], "ssh_key_ids": [29],
        "placement_group": {"id": 7, "name": "web-spread"},
        "monthly_price_gross": "4.20", "currency": "EUR",
        "marker": _LAUNCH_MARKER,
    }

    async def create(*, confirm, placement_group_id, **kwargs):
        if not confirm(summary):
            raise HetznerCreateDeclined("Declined")
        permitted.append(placement_group_id)
        if fail_after_acceptance:
            raise HetznerPlacementCreateIncomplete(placement_group_id, 555, 319, marker=_LAUNCH_MARKER, name="web-1")
        return SAMPLE_HETZNER_INSTANCE

    service.create_server = AsyncMock(side_effect=create)
    return summary, permitted


def test_cli_grouped_server_create_requires_current_review_even_with_yes(cli_service):
    summary, permitted = _reviewed_server_creation(cli_service)
    summary["_recovery_fingerprint"] = "reviewed-dispositions"
    args = ["hetzner", "create", "web-1", "--yes", "--placement-group", "7", "--json", "--account", "staging"]
    rc, stdout, stderr = _run_cli(_make_parser(), args)
    assert rc == cli_hetzner._EXIT_DECLINED and not stdout
    preview, _ = json.JSONDecoder().raw_decode(stderr)
    assert preview["target"] == "staging/server/web-1/placement-group/7"
    assert preview["marker"] == _LAUNCH_MARKER
    assert preview["ssh_key_ids"] == [29]
    assert (preview["monthly_price_gross"], preview["currency"]) == ("4.20", "EUR")
    assert "_recovery_fingerprint" not in preview
    assert permitted == []

    summary["_recovery_fingerprint"] = "new-disposition-set"
    rc, stdout, stderr = _run_cli(_make_parser(), [*args, "--confirm", preview["confirmation"]])
    assert rc == cli_hetzner._EXIT_DECLINED and not stdout
    current, _ = json.JSONDecoder().raw_decode(stderr)
    assert current["placement_group"]["name"] == preview["placement_group"]["name"]
    assert permitted == []
    summary["placement_group"]["name"] = "web-updated"
    rc, stdout, stderr = _run_cli(_make_parser(), [*args, "--confirm", current["confirmation"]])
    assert rc == cli_hetzner._EXIT_DECLINED and not stdout
    current, _ = json.JSONDecoder().raw_decode(stderr)
    assert current["placement_group"]["name"] == "web-updated"
    assert permitted == []
    approved = [*args, "--confirm", current["confirmation"]]
    rc, stdout, _ = _run_cli(_make_parser(), approved)
    assert rc == cli_hetzner._EXIT_SUCCESS and json.loads(stdout)["name"] == SAMPLE_HETZNER_INSTANCE["name"]
    assert permitted == [7]
    assert _run_cli(_make_parser(), approved)[0] == cli_hetzner._EXIT_DECLINED
    assert permitted == [7]


def test_cli_grouped_server_create_returns_partial_receipt(cli_service):
    _, permitted = _reviewed_server_creation(cli_service, fail_after_acceptance=True)
    args = ["hetzner", "create", "web-1", "--placement-group", "7", "--json", "--account", "staging"]
    rc, _, stderr = _run_cli(_make_parser(), args)
    assert rc == cli_hetzner._EXIT_DECLINED
    preview, _ = json.JSONDecoder().raw_decode(stderr)
    rc, stdout, _ = _run_cli(_make_parser(), [*args, "--confirm", preview["confirmation"]])
    assert rc == cli_hetzner._EXIT_GENERIC_ERROR
    result = json.loads(stdout)
    assert (result["status"], result["account"], result["group_id"], result["server_id"]) == (
        "partial", "staging", 7, 555,
    )
    assert result["server_name"] == "web-1"
    assert result["marker"] == _LAUNCH_MARKER
    assert "launch-status" in result["next_step"]
    assert "server inventory" in result["next_step"]
    assert permitted == [7]


def test_cli_ungrouped_create_reports_the_original_launch_if_fenced(monkeypatch):
    service = _placement_service()
    fenced = HetznerError("Run servonaut hetzner placement-groups launch-status web-1 --account staging.")
    service.create_server = AsyncMock(side_effect=fenced)
    monkeypatch.setattr(cli_hetzner, "_build_service", lambda account: service)
    args = ["hetzner", "create", "web-1", "--yes", "--json", "--account", "staging"]
    status, out, error = _run_cli(_make_parser(), args)
    assert status == cli_hetzner._EXIT_GENERIC_ERROR
    assert not out and "launch-status web-1 --account staging" in error
    assert "placement_group_id" not in service.create_server.await_args.kwargs


@pytest.mark.asyncio
async def test_mcp_grouped_server_create_requires_exact_single_use_review():
    service = _placement_service()
    summary, permitted = _reviewed_server_creation(service)
    summary["_recovery_fingerprint"] = "reviewed-dispositions"
    tools = _make_tools(hetzner_service=service)
    preview = json.loads(await tools.hetzner_create_server("web-1", placement_group_id=7))
    assert preview["target"] == "hetzner/server/web-1/placement-group/7"
    assert preview["marker"] == _LAUNCH_MARKER
    assert preview["ssh_key_ids"] == [29]
    assert (preview["monthly_price_gross"], preview["currency"]) == ("4.20", "EUR")
    assert "_recovery_fingerprint" not in preview
    assert permitted == []
    refused = await tools.hetzner_create_server("web-1", placement_group_id=9, confirm=preview["confirm"])
    assert "changed" in refused
    replay = await tools.hetzner_create_server("web-1", placement_group_id=7, confirm=preview["confirm"])
    assert "already used" in replay
    assert permitted == []
    removed_group = json.loads(await tools.hetzner_create_server("web-1", placement_group_id=7))
    rejected = await tools.hetzner_create_server("web-1", confirm=removed_group["confirm"])
    assert rejected.startswith("Error:") and permitted == []
    stale = json.loads(await tools.hetzner_create_server("web-1", placement_group_id=7))
    summary["_recovery_fingerprint"] = "new-disposition-set"
    rejected = await tools.hetzner_create_server("web-1", placement_group_id=7, confirm=stale["confirm"])
    assert "changed" in rejected and permitted == []
    current = json.loads(await tools.hetzner_create_server("web-1", placement_group_id=7))
    approved = await tools.hetzner_create_server("web-1", placement_group_id=7, confirm=current["confirm"])
    assert "Created" in approved
    assert permitted == [7]
    schema = TOOL_SCHEMAS["hetzner_create_server"]["schema"]
    assert schema["properties"]["placement_group_id"]["minimum"] == 1
    assert "placement_group_id" not in schema["required"]
