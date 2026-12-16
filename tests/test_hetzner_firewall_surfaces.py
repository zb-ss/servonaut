"""The CLI and local MCP authorize only the exact reviewed firewall change."""
from __future__ import annotations

import asyncio
import hashlib
import json
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock

import pytest

from servonaut.cli import hetzner as cli_hetzner, hetzner_firewall_reviews
from servonaut.config import manager
from servonaut.config.schema import DEFAULT_MUTATION_CONFIRM_TTL_SECONDS
from servonaut.mcp.guards import GuardLevel
from servonaut.mcp.server import _dispatch_tool
from servonaut.mcp.tool_schemas import chat_tool_names, mcp_tool_list
from servonaut.mcp.tools import ServonautTools
from servonaut.services.accounts import AccountRegistry
from servonaut.services.ai_tool_bridge import _LOCAL_TOOL_HANDLERS
from servonaut.services.relay_listener import probe_tool_allowed
from tests._account_fixtures import FakeProvider, audit_rows, build_registry, make_tools
from tests.test_hetzner_cli import _make_parser, _run_cli

_IN = {"direction": "in", "protocol": "tcp", "port": "443",
       "source_ips": ["192.0.2.0/24"], "destination_ips": []}
_OUT = {"direction": "out", "protocol": "tcp", "port": "443",
        "source_ips": [], "destination_ips": ["198.51.100.0/24"]}
_SERVER = {"type": "server", "server_id": 42}
_SELECTOR = {"type": "label_selector", "selector": "role=frontend"}
_FIREWALL = {
    "id": 15, "name": "edge", "rules": [_IN, _OUT],
    "assignments": [_SERVER, _SELECTOR], "effective_server_ids": [42, 43], "no_inbound_rules": False,
}
_ACTIONS = [
    {"id": 200, "command": "set_firewall_rules", "status": "success"},
    {"id": 201, "command": "set_firewall_rules", "status": "running"},
]
_WRITE_CASES = [
    ("create", {"name": "edge-new", "rules": []}, "hetzner_create_firewall",
     ("create", "edge-new", "--rules-file", "RULES")),
    ("set_rules", {"firewall_id": 15, "rules": []}, "hetzner_set_firewall_rules",
     ("set-rules", "15", "--rules-file", "RULES")),
    ("apply", {"firewall_id": 15, "resource": _SERVER}, "hetzner_apply_firewall",
     ("apply", "15", "--server-id", "42")),
    ("remove", {"firewall_id": 15, "resource": _SELECTOR}, "hetzner_remove_firewall",
     ("remove", "15", "--label-selector", "role=frontend")),
    ("delete", {"firewall_id": 15}, "hetzner_delete_firewall", ("delete", "15")),
]
_READ_NAMES = {"hetzner_list_firewalls", "hetzner_get_firewall", "hetzner_get_firewall_action_status"}
Projects = tuple[AccountRegistry, FakeProvider, FakeProvider]


def _review(operation: str, arguments: dict[str, Any], current: dict[str, Any]) -> dict[str, Any]:
    before = None if operation == "create" else deepcopy(current)
    after = None if operation == "delete" else deepcopy(current)
    if after is not None and "rules" in arguments:
        after["rules"] = arguments["rules"]
    no_inbound = bool(after is not None and not any(rule["direction"] == "in" for rule in after["rules"]))
    if after is not None:
        after["no_inbound_rules"] = no_inbound
    if operation == "create":
        target = f"firewall/create/{arguments['name']}"
    else:
        target = f"firewall/{arguments['firewall_id']}/{operation}"
    return {
        "operation": operation, "arguments": deepcopy(arguments), "target": target,
        "before": before, "after": after, "verification": "test-verification",
        "changes": {"added": [], "removed": (before["rules"] if before else []) if operation == "set_rules" else []},
        "affected_servers": [
            {"id": server_id, "name": f"web-{server_id}"} for server_id in current["effective_server_ids"]
        ],
        "no_inbound_rules": no_inbound,
    }


def _bind_service(service: FakeProvider) -> None:
    current = deepcopy(_FIREWALL)

    def fingerprint(value: dict[str, Any]) -> str:
        return hashlib.sha256(json.dumps([service.label, value], sort_keys=True).encode()).hexdigest()

    async def prepare(operation: str, **arguments: Any) -> dict[str, Any]:
        return _review(operation, arguments, current)

    async def submit(operation: str, *, expected: dict[str, Any], **arguments: Any) -> dict[str, Any]:
        if expected != _review(operation, arguments, current):
            raise ValueError("The rules, assignments or affected servers changed. Request a fresh preview.")
        return {"operation": operation, "arguments": arguments, "firewall_id": 15,
                "actions": _ACTIONS, "status": "pending", "verification": "test-receipt"}

    service.prepare_firewall_action = AsyncMock(side_effect=prepare)
    service.apply_firewall_action = AsyncMock(side_effect=submit)
    service.firewall_review_fingerprint = fingerprint
    service.returns.update(list_firewalls=[current], get_firewall=current)


@pytest.fixture
def projects(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Projects:
    monkeypatch.setattr(manager, "CONFIG_DIR", tmp_path / "config")
    registry, services = build_registry(monkeypatch, hetzner={"hetzner": [], "staging": []})
    monkeypatch.setattr(cli_hetzner, "_headless_registry", lambda: registry)
    primary = services[("hetzner", "hetzner")]
    extra = services[("hetzner", "staging")]
    for service in (primary, extra):
        _bind_service(service)
    return registry, primary, extra


def cli(*arguments: str, account: str | None = "staging") -> tuple[int, str, str]:
    args = ["hetzner", "firewalls", *arguments, "--json"]
    if account is not None:
        args += ["--account", account]
    return _run_cli(_make_parser(), args)


def mcp(tools: ServonautTools, tool: str, /, **arguments: Any) -> str:
    return asyncio.run(_dispatch_tool(tools, tool, arguments))[0].text


@pytest.mark.parametrize(("operation", "arguments", "tool", "command"), _WRITE_CASES)
def test_cli_separate_invocations_bind_each_operation(
    projects: Projects, tmp_path: Path, operation: str, arguments: dict[str, Any], tool: str, command: tuple[str, ...],
) -> None:
    _, primary, extra = projects
    rule_file = tmp_path / "rules.json"
    rule_file.write_text("[]", encoding="utf-8")
    command = tuple(str(rule_file) if argument == "RULES" else argument for argument in command)
    code, output, error = cli(*command, "--preview")
    assert code == 0, error
    preview = json.loads(output)
    assert preview["confirmation_target"].startswith("staging/firewall/")
    if operation == "set_rules":
        assert preview["before"]["rules"] == [_IN, _OUT] and preview["after"]["rules"] == []
        assert preview["changes"]["removed"] == [_IN, _OUT]
        assert preview["affected_servers"] == [{"id": 42, "name": "web-42"}, {"id": 43, "name": "web-43"}]
        assert "no new inbound connections" in preview["warning"]
    extra.apply_firewall_action.assert_not_awaited()
    confirm = preview["confirm"]
    code, output, error = cli(*command, "--confirm", confirm)
    assert code == 0, error
    receipt = json.loads(output)
    assert receipt["account"] == "staging" and receipt["actions"] == _ACTIONS
    assert cli(*command, "--confirm", confirm)[0] == 3
    extra.apply_firewall_action.assert_awaited_once_with(
        operation, expected=_review(operation, arguments, _FIREWALL), **arguments,
    )
    primary.apply_firewall_action.assert_not_awaited()


@pytest.mark.parametrize(("operation", "arguments", "tool", "command"), _WRITE_CASES)
def test_mcp_guard_preview_and_one_shot_confirm(
    projects: Projects, operation: str, arguments: dict[str, Any], tool: str, command: tuple[str, ...],
) -> None:
    registry, primary, extra = projects
    args = {**arguments, "account": "staging"}
    for guard in (GuardLevel.READONLY, GuardLevel.STANDARD):
        assert mcp(make_tools(registry, guard_level=guard), tool, **args).startswith("Blocked:")
    extra.prepare_firewall_action.assert_not_awaited()
    tools = make_tools(registry)
    preview = json.loads(mcp(tools, tool, **args))
    assert preview["status"] == "confirmation_required"
    assert preview["confirmation_target"].startswith("staging/firewall/")
    extra.apply_firewall_action.assert_not_awaited()
    confirmed = json.loads(mcp(tools, tool, **args, confirm=preview["confirm"]))
    assert confirmed["actions"] == _ACTIONS
    assert "already used" in mcp(tools, tool, **args, confirm=preview["confirm"])
    extra.apply_firewall_action.assert_awaited_once_with(
        operation, expected=_review(operation, arguments, _FIREWALL), **arguments,
    )
    primary.apply_firewall_action.assert_not_awaited()
    audit = repr(audit_rows(tools))
    assert preview["confirm"] not in audit and "role=frontend" not in audit
    assert "test-verification" not in audit


def test_cli_preview_in_wrong_project_and_with_edited_rule_file(projects: Projects, tmp_path: Path) -> None:
    _, primary, extra = projects
    rules = tmp_path / "rules.json"
    rules.write_text("[]", encoding="utf-8")
    command = ("set-rules", "15", "--rules-file", str(rules))
    _, output, _ = cli(*command, "--preview")
    confirm = json.loads(output)["confirm"]
    assert cli(*command, "--confirm", confirm, account="hetzner")[0] == 3
    _, output, _ = cli(*command, "--preview")
    confirm = json.loads(output)["confirm"]
    rules.write_text(json.dumps([_IN, _OUT]), encoding="utf-8")
    code, _, error = cli(*command, "--confirm", confirm)
    assert code == 3 and "fresh preview" in error
    primary.apply_firewall_action.assert_not_awaited()
    extra.apply_firewall_action.assert_not_awaited()


def test_cli_declining_or_providing_invalid_json_sends_no_write(projects: Projects, tmp_path: Path) -> None:
    _, _, extra = projects
    rules = tmp_path / "rules.json"
    rules.write_text("[]", encoding="utf-8")
    command = ("set-rules", "15", "--rules-file", str(rules))
    code, output, error = cli(*command)
    assert (code, output) == (3, "")
    assert "No change submitted" in error and "no new inbound connections" in error
    extra.prepare_firewall_action.assert_awaited_once()
    rules.write_text("[", encoding="utf-8")
    assert cli(*command, "--preview")[0] == 4
    extra.prepare_firewall_action.assert_awaited_once()
    extra.apply_firewall_action.assert_not_awaited()


def test_cli_refuses_plan_when_the_effective_membership_changes(projects: Projects, tmp_path: Path) -> None:
    _, _, extra = projects
    rules = tmp_path / "rules.json"
    rules.write_text("[]", encoding="utf-8")
    command = ("set-rules", "15", "--rules-file", str(rules))
    _, output, _ = cli(*command, "--preview")
    extra.returns["get_firewall"]["effective_server_ids"].append(44)
    code, _, error = cli(*command, "--confirm", json.loads(output)["confirm"])
    assert code == 3 and "fresh preview" in error
    extra.apply_firewall_action.assert_not_awaited()


def test_mcp_rejects_project_and_typed_assignment_changes(projects: Projects) -> None:
    registry, primary, extra = projects
    tools = make_tools(registry)
    args = {"firewall_id": 15, "resource": _SERVER, "account": "staging"}
    for changed in ({"account": "hetzner"}, {"resource": _SELECTOR}):
        token = json.loads(mcp(tools, "hetzner_apply_firewall", **args))["confirm"]
        text = mcp(tools, "hetzner_apply_firewall", **{**args, **changed}, confirm=token)
        assert "project or action changed" in text
        assert "already used" in mcp(tools, "hetzner_apply_firewall", **args, confirm=token)
    primary.apply_firewall_action.assert_not_awaited()
    extra.apply_firewall_action.assert_not_awaited()


def test_mcp_preserves_the_old_review_when_live_state_changes(projects: Projects) -> None:
    registry, _, extra = projects
    tools = make_tools(registry)
    args = {"firewall_id": 15, "rules": [], "account": "staging"}
    token = json.loads(mcp(tools, "hetzner_set_firewall_rules", **args))["confirm"]
    extra.returns["get_firewall"]["rules"].clear()
    text = mcp(tools, "hetzner_set_firewall_rules", **args, confirm=token)
    assert "affected servers changed" in text
    assert extra.apply_firewall_action.call_args.kwargs["expected"]["before"]["rules"] == [_IN, _OUT]


@pytest.mark.parametrize(("status", "expected_exit"), [("success", 0), ("partial", 1)])
def test_cli_and_readonly_mcp_reconcile_every_action_from_the_receipt(
    projects: Projects, tmp_path: Path, status: str, expected_exit: int,
) -> None:
    registry, primary, extra = projects
    tools = make_tools(registry, guard_level=GuardLevel.READONLY)
    assert json.loads(mcp(tools, "hetzner_list_firewalls", account="staging"))["firewalls"] == [_FIREWALL]
    detail = json.loads(mcp(tools, "hetzner_get_firewall", account="staging", firewall_id=15))
    assert detail["firewall"]["assignments"] == [_SERVER, _SELECTOR]
    receipt = {
        "operation": "set_rules", "arguments": {"firewall_id": 15, "rules": []},
        "firewall_id": 15, "actions": _ACTIONS, "status": "pending", "verification": "test-receipt",
        "account": "staging",
    }
    action_statuses = ("success", "error" if status == "partial" else "success")
    result = {
        **receipt, "status": status,
        "actions": [{**action, "status": state} for action, state in zip(_ACTIONS, action_statuses)],
    }
    extra.returns["get_firewall_action_status"] = result
    path = tmp_path / "receipt.json"
    path.write_text(json.dumps(receipt), encoding="utf-8")
    code, output, error = cli("status", "--receipt", str(path), account=None)
    assert code == expected_exit, error
    cli_result = json.loads(output)
    assert cli_result == json.loads(mcp(tools, "hetzner_get_firewall_action_status", receipt=receipt))
    if status == "partial":
        assert "Save the complete receipt" in cli_result.pop("next_step")
    assert cli_result == result
    assert cli("status", "--receipt", str(path), account="hetzner")[0] == 4
    assert "must match" in mcp(tools, "hetzner_get_firewall_action_status", receipt=receipt, account="hetzner")
    assert not primary.calls
    assert [item for item in extra.calls if item[0] == "get_firewall_action_status"] == [
        ("get_firewall_action_status", (receipt,), {}),
        ("get_firewall_action_status", (), {"receipt": receipt}),
    ]
    extra.apply_firewall_action.assert_not_awaited()


def test_recovery_uses_exact_firewall_id_in_selected_project(projects: Projects) -> None:
    registry, primary, extra = projects
    tools = make_tools(registry, guard_level=GuardLevel.READONLY)
    receipt = {
        "operation": "delete", "status": "unknown", "terminal": True,
        "observed": None, "actions": [], "firewall_id": 15, "verification": "test-receipt",
    }
    extra.returns["get_firewall_delete_status"] = receipt
    code, output, error = cli("status", "--firewall-id", "15")
    assert code == 1, error
    recovered = json.loads(output)
    assert recovered == json.loads(mcp(tools, "hetzner_get_firewall_action_status", firewall_id=15, account="staging"))
    assert recovered["status"] == "unknown" and recovered["terminal"] is True
    assert "exactly one" in mcp(tools, "hetzner_get_firewall_action_status")
    assert "exactly one" in mcp(tools, "hetzner_get_firewall_action_status", receipt=recovered, firewall_id=15)
    assert not primary.calls
    assert [call for call in extra.calls if call[0] == "get_firewall_delete_status"] == [
        ("get_firewall_delete_status", (15,), {}),
        ("get_firewall_delete_status", (), {"firewall_id": 15}),
    ]
    extra.apply_firewall_action.assert_not_awaited()


def test_cli_review_store_expires_and_handles_concurrent_claims(
    projects: Projects, monkeypatch: pytest.MonkeyPatch,
) -> None:
    now = 100.0
    monkeypatch.setattr(hetzner_firewall_reviews, "time", lambda: now)
    issue = hetzner_firewall_reviews.issue_firewall_review
    claim = hetzner_firewall_reviews.claim_firewall_review
    old = issue("staging/firewall/15/delete", "test-fingerprint")
    now += DEFAULT_MUTATION_CONFIRM_TTL_SECONDS
    assert claim(old) is None
    active = issue("staging/firewall/15/delete", "test-fingerprint")
    with ThreadPoolExecutor(2) as pool:
        fingerprints = list(pool.map(claim, [active, active]))
    assert fingerprints.count("test-fingerprint") == 1 and fingerprints.count(None) == 1


def test_firewall_tools_are_local_only_and_require_hetzner() -> None:
    names = _READ_NAMES | {tool for _, _, tool, _ in _WRITE_CASES}
    tools = {tool.name: tool for tool in mcp_tool_list()}
    assert names <= tools.keys()
    assert names.isdisjoint({tool.name for tool in mcp_tool_list(have_hetzner=False)})
    assert names.isdisjoint(chat_tool_names())
    assert names.isdisjoint(_LOCAL_TOOL_HANDLERS)
    assert not any(probe_tool_allowed(name) for name in names)
