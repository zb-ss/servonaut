"""The block volume CLI and local MCP protect the exact reviewed submission."""
from __future__ import annotations

import asyncio
import json
from copy import deepcopy
from unittest.mock import AsyncMock

import pytest

from servonaut.cli import hetzner as cli_hetzner
from servonaut.mcp.guards import GuardLevel
from servonaut.mcp.server import _dispatch_tool
from servonaut.mcp.tool_schemas import chat_tool_names, mcp_tool_list
from servonaut.services.ai_tool_bridge import _LOCAL_TOOL_HANDLERS
from servonaut.services.relay_listener import probe_tool_allowed
from tests._account_fixtures import audit_rows, build_registry, make_tools
from tests.test_hetzner_cli import _make_parser, _run_cli

_MARKER = "1678a34ccc894ef1889dd62f9cfbb598"
_VOLUME = {
    "id": 12, "name": "data", "size": 20, "location": "fsn1", "status": "available",
    "assignee": None, "attachment_known": True, "delete_protected": False,
    "linux_device": "/dev/disk/by-id/example-volume",
}
_PRICING = {
    "allocated_gb": 30, "additional_gb": 10, "location": "fsn1", "currency": "EUR",
    "monthly_price_per_gb_gross": "0.05", "estimated_monthly_total_gross": "1.50",
    "estimated_monthly_increase_gross": "0.50",
}
_READ_NAMES = {
    "hetzner_list_volumes", "hetzner_get_volume",
    "hetzner_list_pending_volume_actions", "hetzner_get_volume_action_status",
}
_WRITES = [
    ("create", {"name": "data", "size": 30, "location": "fsn1"}, "hetzner_create_volume",
     ["create", "data", "--size", "30", "--location", "fsn1"]),
    ("attach", {"volume_id": 12, "server_id": 15}, "hetzner_attach_volume", ["attach", "12", "15"]),
    ("detach", {"volume_id": 12}, "hetzner_detach_volume", ["detach", "12"]),
    ("grow", {"volume_id": 12, "size": 30}, "hetzner_grow_volume", ["grow", "12", "--size", "30"]),
    ("rename", {"volume_id": 12, "name": "renamed"}, "hetzner_rename_volume", ["rename", "12", "renamed"]),
    ("protect", {"volume_id": 12, "delete": False}, "hetzner_set_volume_protection",
     ["protect", "12", "--no-delete-protected"]),
    ("delete", {"volume_id": 12}, "hetzner_delete_volume", ["delete", "12"]),
]


def _preview(operation: str, arguments: dict) -> dict:
    state = {"operation": operation, "arguments": arguments, "marker": _MARKER,
             "target": arguments["name"] if operation == "create" else str(arguments["volume_id"]),
             "volume": None if operation == "create" else deepcopy(_VOLUME)}
    if operation in {"grow", "create"}:
        state["pricing"] = deepcopy(_PRICING)
    return state


@pytest.fixture
def projects(monkeypatch):
    registry, services = build_registry(monkeypatch, hetzner={"hetzner": [], "staging": []})
    monkeypatch.setattr(cli_hetzner, "_headless_registry", lambda: registry)
    primary = services[("hetzner", "hetzner")]
    extra = services[("hetzner", "staging")]

    async def prepare(operation, *, marker=None, **arguments):
        assert marker is None or marker == _MARKER
        return _preview(operation, arguments)

    async def submit(operation, *, expected, **arguments):
        assert expected == _preview(operation, arguments)
        return {
            "operation": operation, "target": expected["target"], "status": "pending",
            "marker": _MARKER, "volume_id": 12, "action_id": 42,
        }

    for service in (primary, extra):
        service.prepare_volume_action = AsyncMock(side_effect=prepare)
        service.apply_volume_action = AsyncMock(side_effect=submit)
        service.returns.update(
            list_volumes=[deepcopy(_VOLUME)], get_volume=deepcopy(_VOLUME),
            list_pending_volume_actions=[{"operation": "grow", "target": "12", "marker": _MARKER}],
            get_volume_action_status={"operation": "grow", "target": "12", "status": "success", "marker": _MARKER},
        )
    return registry, primary, extra


def cli(*arguments: str, account: str = "staging") -> tuple[int, str, str]:
    return _run_cli(_make_parser(), ["hetzner", "volumes", *arguments, "--account", account, "--json"])


def mcp(tools, tool: str, /, **arguments) -> str:
    return asyncio.run(_dispatch_tool(tools, tool, arguments))[0].text


@pytest.mark.parametrize(("operation", "arguments", "tool", "command"), _WRITES)
def test_cli_previews_and_confirms_each_operation(projects, operation, arguments, tool, command):
    _, primary, extra = projects
    code, output, error = cli(*command, "--preview")
    assert code == 0, error
    preview = json.loads(output)
    assert preview["account"] == "staging"
    assert preview["confirmation_target"] == (
        "staging/volume/name/data" if operation == "create" else "staging/volume/12"
    )
    extra.apply_volume_action.assert_not_awaited()

    code, output, error = cli(*command, "--confirm", preview["confirm"])
    assert code == 0, error
    assert json.loads(output)["marker"] == preview["marker"]
    assert json.loads(output)["status"] == "pending"
    extra.prepare_volume_action.assert_awaited_with(operation, marker=_MARKER, **arguments)
    extra.apply_volume_action.assert_awaited_once_with(operation, expected=_preview(operation, arguments), **arguments)
    primary.prepare_volume_action.assert_not_awaited()
    primary.apply_volume_action.assert_not_awaited()


@pytest.mark.parametrize(("operation", "arguments", "tool", "command"), _WRITES)
def test_mcp_dangerous_guard_and_confirm_each_operation(projects, operation, arguments, tool, command):
    registry, primary, extra = projects
    for guard in (GuardLevel.READONLY, GuardLevel.STANDARD):
        guarded = make_tools(registry, guard_level=guard)
        assert mcp(guarded, tool, **arguments, account="staging").startswith("Blocked:")
    extra.prepare_volume_action.assert_not_awaited()

    tools = make_tools(registry)
    inputs = {**arguments, "account": "staging"}
    preview = json.loads(mcp(tools, tool, **inputs))
    assert preview["status"] == "confirmation_required"
    assert preview["account"] == "staging"
    if operation in {"create", "grow"}:
        assert preview["pricing"] == _PRICING
        assert "allocated volume storage" in preview["billing"]
    if operation == "grow":
        assert "guest filesystem separately" in preview["effect"]
    extra.apply_volume_action.assert_not_awaited()
    receipt = json.loads(mcp(tools, tool, **inputs, confirm=preview["confirm"]))
    assert receipt["status"] == "pending"
    assert receipt["marker"] == preview["marker"]
    assert "already used" in mcp(tools, tool, **inputs, confirm=preview["confirm"])
    extra.apply_volume_action.assert_awaited_once_with(operation, expected=_preview(operation, arguments), **arguments)
    primary.apply_volume_action.assert_not_awaited()
    assert preview["confirm"] not in repr(audit_rows(tools))
    assert _MARKER not in repr(audit_rows(tools))


def test_cli_nonterminal_requires_exact_confirmation_in_same_project(projects):
    _, primary, extra = projects
    command = ("grow", "12", "--size", "30")
    code, output, error = cli(*command)
    assert (code, output) == (3, "")
    assert "No change submitted" in error
    assert "1.50" in error and "0.50" in error
    assert "guest filesystem separately" in error
    _, output, _ = cli(*command, "--preview")
    token = json.loads(output)["confirm"]
    code, _, error = cli(*command, "--confirm", token, account="hetzner")
    assert code == 3 and "does not match this project and volume" in error
    primary.prepare_volume_action.assert_not_awaited()
    extra.apply_volume_action.assert_not_awaited()
    primary.apply_volume_action.assert_not_awaited()


def test_cli_refuses_a_different_review(projects):
    _, _, service = projects
    _, output, _ = cli("grow", "12", "--size", "30", "--preview")
    token = json.loads(output)["confirm"]
    code, _, error = cli("grow", "12", "--size", "40", "--confirm", token)
    assert code == 3 and "does not match this review" in error
    service.apply_volume_action.assert_not_awaited()


@pytest.mark.parametrize("changed", [{"account": "hetzner"}, {"server_id": 16}])
def test_mcp_refuses_wrong_project_and_changed_attachment(projects, changed):
    registry, primary, extra = projects
    tools = make_tools(registry)
    arguments = {"volume_id": 12, "server_id": 15, "account": "staging"}
    token = json.loads(mcp(tools, "hetzner_attach_volume", **arguments))["confirm"]
    assert "project or action changed" in mcp(
        tools, "hetzner_attach_volume", **{**arguments, **changed}, confirm=token,
    )
    assert "already used" in mcp(tools, "hetzner_attach_volume", **arguments, confirm=token)
    primary.apply_volume_action.assert_not_awaited()
    extra.apply_volume_action.assert_not_awaited()


def test_mcp_holds_immutable_review_separate_from_live_provider_state(projects):
    registry, _, extra = projects
    tools = make_tools(registry)
    arguments = {"volume_id": 12, "size": 30}
    state = _preview("grow", arguments)
    extra.prepare_volume_action = AsyncMock(return_value=state)
    preview = json.loads(mcp(tools, "hetzner_grow_volume", **arguments, account="staging"))
    state["pricing"]["estimated_monthly_total_gross"] = "2.50"
    result = mcp(tools, "hetzner_grow_volume", **arguments, account="staging", confirm=preview["confirm"])
    assert json.loads(result)["status"] == "pending"
    extra.apply_volume_action.assert_awaited_once_with("grow", expected=_preview("grow", arguments), **arguments)


@pytest.mark.parametrize(("tool", "arguments", "message"), [
    ("hetzner_attach_volume", {"volume_id": 12, "server_id": 15}, "The volume already has an assignee."),
    ("hetzner_grow_volume", {"volume_id": 12, "size": 10}, "The volume size cannot shrink."),
    ("hetzner_delete_volume", {"volume_id": 12}, "The volume is protected against deletion."),
])
def test_mcp_preflight_refusals_issue_no_confirmation_or_submission(projects, tool, arguments, message):
    registry, _, extra = projects
    extra.prepare_volume_action = AsyncMock(side_effect=ValueError(message))
    tools = make_tools(registry)
    assert mcp(tools, tool, **arguments, account="staging") == f"Error: {message}"
    extra.apply_volume_action.assert_not_awaited()


def test_readonly_reads_and_recovers_after_restart(projects):
    registry, primary, extra = projects
    tools = make_tools(registry, guard_level=GuardLevel.READONLY)
    listing = json.loads(mcp(tools, "hetzner_list_volumes", account="staging"))
    assert listing == {"account": "staging", "volumes": [_VOLUME]}
    volume = json.loads(mcp(tools, "hetzner_get_volume", volume_id=12, account="staging"))
    assert volume["volume"] == _VOLUME
    pending = json.loads(mcp(tools, "hetzner_list_pending_volume_actions", account="staging"))
    action = pending["actions"][0]
    code, output, error = cli("status", action["operation"], action["target"], "--marker", action["marker"])
    assert code == 0, error
    recovered = mcp(tools, "hetzner_get_volume_action_status", **action, account="staging")
    assert json.loads(output) == json.loads(recovered)
    assert json.loads(recovered)["status"] == "success"
    assert not primary.calls
    extra.apply_volume_action.assert_not_awaited()


def test_unknown_status_includes_recovery_details(projects):
    _, _, extra = projects
    extra.returns["get_volume_action_status"].update(
        status="unknown", accepted=None, volume=None, volume_id=None, observed_volume=_VOLUME,
    )
    code, output, error = cli("status", "grow", "12")
    assert code == 1, error
    receipt = json.loads(output)
    assert receipt["account"] == "staging"
    assert receipt["status"] == "unknown"
    assert receipt["volume_id"] is None and receipt["volume"] is None
    assert receipt["observed_volume"]["id"] == 12
    assert "operation, target, and marker" in receipt["next_step"]
    assert "Hetzner Console" in receipt["next_step"]
    extra.apply_volume_action.assert_not_awaited()


def test_cli_marks_conflicting_attachment_fields_as_unknown(projects):
    _, _, extra = projects
    extra.returns["get_volume"].update(
        assignee={"type": "server", "id": 42}, attachment_known=False,
    )
    code, output, error = _run_cli(
        _make_parser(), ["hetzner", "volumes", "show", "12", "--account", "staging"],
    )
    assert code == 0, error
    assert "attachment unknown" in output
    assert "server 42" not in output


def test_volume_tools_are_advertised_only_by_local_mcp_with_hetzner():
    names = _READ_NAMES | {tool for _, _, tool, _ in _WRITES}
    assert names <= {tool.name for tool in mcp_tool_list()}
    assert names.isdisjoint({tool.name for tool in mcp_tool_list(have_hetzner=False)})
    assert names.isdisjoint(chat_tool_names())
    assert names.isdisjoint(_LOCAL_TOOL_HANDLERS)
    assert not any(probe_tool_allowed(name) for name in names)
