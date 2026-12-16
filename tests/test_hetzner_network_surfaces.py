"""Local CLI and MCP entry points for project-scoped network actions."""

from __future__ import annotations

import asyncio
import copy
import hashlib
import json
import sqlite3
from contextlib import closing
from unittest.mock import AsyncMock

import pytest

from servonaut.cli import hetzner as cli_hetzner
from servonaut.cli import hetzner_network_reviews as reviews
from servonaut.config import manager as config_manager
from servonaut.config.schema import DEFAULT_MUTATION_CONFIRM_TTL_SECONDS
from servonaut.mcp.guards import GuardLevel
from servonaut.mcp.tool_schemas import chat_tool_names, mcp_tool_list
from servonaut.services.ai_tool_bridge import _LOCAL_TOOL_HANDLERS
from servonaut.services.relay_listener import probe_tool_allowed
from tests._account_fixtures import audit_rows, build_registry, make_tools
from tests.test_hetzner_cli import _make_parser, _run_cli


_VERIFICATION = "verification-fixture"


@pytest.fixture
def projects(monkeypatch):
    registry, services = build_registry(monkeypatch, hetzner={"hetzner": [], "staging": []})
    monkeypatch.setattr(cli_hetzner, "_headless_registry", lambda: registry)
    primary = services[("hetzner", "hetzner")]
    extra = services[("hetzner", "staging")]
    for service, member_id in ((primary, 60), (extra, 90)):
        network = {
            "id": 41, "name": "private-net", "ip_range": "10.90.0.0/16",
            "subnets": [{"type": "server", "ip_range": "10.90.0.0/24", "network_zone": "eu-central"}],
            "routes": [], "members": [{"id": member_id, "type": "server", "ip": "10.90.0.4"}],
        }
        service.returns.update(list_networks=[network], get_network=network)
        service.returns["get_network_server"] = {"id": member_id, "name": "web-1", "network_zone": "eu-central"}
    return registry, primary, extra


def cli(*args):
    return _run_cli(_make_parser(), ["hetzner", "networks", *args])


def _preview(service, operation, **arguments):
    return {
        "target": "network/41", "operation": operation,
        "arguments": arguments, "network": copy.deepcopy(service.returns["get_network"]),
    }


def _stub_writes(service):
    async def prepare(operation, **arguments):
        return _preview(service, operation, **arguments)

    async def apply(operation, *, expected, **arguments):
        if expected != _preview(service, operation, **arguments):
            raise ValueError("The network changed. Request a fresh preview.")
        return {
            "operation": operation, "network_id": 41, "action_id": 124,
            "status": "pending", "arguments": arguments, "verification": _VERIFICATION,
        }

    service.prepare_network_action = AsyncMock(side_effect=prepare)
    service.apply_network_action = AsyncMock(side_effect=apply)
    service.network_review_fingerprint = lambda preview: hashlib.sha256(
        json.dumps(preview, sort_keys=True).encode(),
    ).hexdigest()


def test_cli_inventory_uses_the_selected_project(projects):
    _, primary, extra = projects
    rc, out, err = cli("list", "--account", "STAGING", "--json")
    assert (rc, err) == (0, "")
    assert json.loads(out)[0]["account"] == "staging"
    rc, out, err = cli("show", "41", "--account", "staging")
    assert (rc, err) == (0, "")
    detail = json.loads(out)
    assert detail["subnets"][0]["type"] == "server"
    assert detail["members"][0] == {"id": 90, "type": "server", "ip": "10.90.0.4"}
    assert extra.calls == [("list_networks", (), {}), ("get_network", (41,), {})]
    assert not primary.calls


def test_cli_delete_refuses_a_stale_member_review(projects):
    _, primary, extra = projects
    _stub_writes(extra)
    command = ("delete", "41", "--account", "staging", "--json")
    rc, out, err = cli(*command)
    assert (rc, out) == (cli_hetzner._EXIT_DECLINED, "")
    first = json.JSONDecoder().raw_decode(err)[0]
    assert first["network"]["members"][0]["id"] == 90
    assert first["confirmation"].startswith("staging/network/41@")
    extra.returns["get_network"]["members"].append({"id": 91, "type": "server", "ip": "10.90.0.5"})

    rc, out, err = cli(*command, "--confirm", first["confirmation"])
    assert (rc, out) == (cli_hetzner._EXIT_DECLINED, "")
    fresh = json.JSONDecoder().raw_decode(err)[0]
    assert [member["id"] for member in fresh["network"]["members"]] == [90, 91]
    extra.apply_network_action.assert_not_awaited()

    rc, out, err = cli(*command, "--confirm", fresh["confirmation"])
    assert rc == 0, err
    assert (json.loads(out)["status"], json.loads(out)["verification"]) == ("pending", _VERIFICATION)
    extra.apply_network_action.assert_awaited_once()
    assert not primary.calls


def test_cli_confirmation_is_spent_even_when_a_write_result_is_unknown(projects):
    _, primary, extra = projects
    _stub_writes(extra)
    extra.apply_network_action = AsyncMock(return_value={"status": "unknown", "verification": _VERIFICATION})
    command = ("delete", "41", "--account", "staging", "--json")
    rc, _, err = cli(*command)
    assert rc == cli_hetzner._EXIT_DECLINED
    confirmation = json.JSONDecoder().raw_decode(err)[0]["confirmation"]

    rc, out, err = cli(*command, "--confirm", confirmation)
    assert rc == cli_hetzner._EXIT_GENERIC_ERROR, err
    assert json.loads(out)["status"] == "unknown"

    rc, out, err = cli(*command, "--confirm", confirmation)
    assert (rc, out) == (cli_hetzner._EXIT_DECLINED, "")
    assert "already used" in err
    extra.apply_network_action.assert_awaited_once()
    assert not primary.calls


def test_review_store_prunes_only_expired_challenges(tmp_path, monkeypatch):
    now = 1000.0
    lifetime = DEFAULT_MUTATION_CONFIRM_TTL_SECONDS
    monkeypatch.setattr(reviews, "time", lambda: now)
    monkeypatch.setattr(config_manager, "CONFIG_DIR", tmp_path)
    expired = reviews.issue_network_review("staging/network/41", "first-review")
    now += lifetime - 1
    outstanding = reviews.issue_network_review("staging/network/41", "first-review")
    now += 1
    latest = reviews.issue_network_review("staging/network/41", "updated-review")

    with closing(sqlite3.connect(tmp_path / "hetzner-network-reviews.sqlite3")) as db:
        assert db.execute("SELECT COUNT(*) FROM reviews").fetchone() == (2,)
    assert reviews.claim_network_review(expired) is None
    assert reviews.claim_network_review(outstanding) == "first-review"
    assert reviews.claim_network_review(latest) == "updated-review"


@pytest.mark.parametrize(("address_option", "ip", "ip_range"), [
    ((), None, None),
    (("--ip", "10.90.0.62"), "10.90.0.62", None),
    (("--subnet", "10.90.0.0/24"), None, "10.90.0.0/24"),
])
def test_cli_attach_resolves_the_name_and_preserves_address_selection(projects, address_option, ip, ip_range):
    _, primary, extra = projects
    _stub_writes(extra)
    command = ("attach", "41", "web-1", "--account", "staging", *address_option)
    rc, out, err = cli(*command)
    assert rc == cli_hetzner._EXIT_DECLINED
    preview = json.JSONDecoder().raw_decode(err)[0]
    expect = {"network_id": 41, "server_id": 90, "ip": ip, "ip_range": ip_range}
    assert preview["arguments"] == expect

    rc, out, err = cli(*command, "--confirm", preview["confirmation"])
    assert rc == 0, err
    assert json.loads(out)["arguments"] == expect
    assert extra.called("get_network_server") == [("web-1",), ("web-1",)]
    assert not primary.calls


def test_cli_rejects_a_subnet_and_explicit_ip_before_loading_the_project(projects):
    _, primary, extra = projects
    with pytest.raises(SystemExit) as exc:
        cli("attach", "41", "web-1", "--ip", "10.90.0.62", "--subnet", "10.90.0.0/24")
    assert exc.value.code == 2
    assert not primary.calls and not extra.calls


def test_cli_status_uses_receipt_project_and_never_calls_apply(projects, tmp_path):
    _, primary, extra = projects
    receipt = {"operation": "delete", "network_id": 41, "action_id": None,
               "status": "unknown", "arguments": {"network_id": 41}, "verification": _VERIFICATION}
    extra.returns["get_network_action_status"] = receipt
    file = tmp_path / "network-receipt.json"
    file.write_text(json.dumps({**receipt, "account": "staging"}), encoding="utf-8")

    rc, out, err = cli("status", "--receipt", str(file), "--account", "hetzner")
    assert (rc, out) == (cli_hetzner._EXIT_VALIDATION, "")
    assert "must match" in err
    assert not extra.calls

    unsigned = {**receipt, "account": "staging"}
    del unsigned["verification"]
    file.write_text(json.dumps(unsigned), encoding="utf-8")
    rc, out, err = cli("status", "--receipt", str(file))
    assert (rc, out) == (cli_hetzner._EXIT_VALIDATION, "")
    assert "verification field" in err
    assert not primary.calls and not extra.calls

    file.write_text(json.dumps({**receipt, "account": "staging"}), encoding="utf-8")
    rc, out, err = cli("status", "--receipt", str(file))
    assert (rc, err) == (cli_hetzner._EXIT_GENERIC_ERROR, "")
    assert json.loads(out)["status"] == "unknown"
    assert extra.calls == [("get_network_action_status", ({**receipt, "account": "staging"},), {})]
    assert not primary.calls


@pytest.mark.parametrize("level", [GuardLevel.READONLY, GuardLevel.STANDARD])
def test_mcp_requires_dangerous_guard_before_contacting_the_provider(projects, level):
    registry, primary, extra = projects
    tools = make_tools(registry, guard_level=level)
    blocked = asyncio.run(tools.hetzner_attach_network(41, "web-1", account="staging"))
    assert blocked.startswith("Blocked:")
    assert not primary.calls and not extra.calls
    read = asyncio.run(tools.hetzner_get_network(41, account="staging"))
    assert json.loads(read)["members"][0]["id"] == 90


@pytest.mark.parametrize(("method", "changed"), [
    ("hetzner_attach_network", {"account": "hetzner"}),
    ("hetzner_attach_network", {"ip": "10.90.0.62"}),
    ("hetzner_attach_network", {"ip_range": "10.90.0.0/24"}),
    ("hetzner_detach_network", {}),
])
def test_mcp_confirmation_binds_project_operation_and_arguments(projects, method, changed):
    registry, primary, extra = projects
    _stub_writes(extra)
    tools = make_tools(registry, guard_level=GuardLevel.DANGEROUS)
    arguments = {"network_id": 41, "server": "web-1", "account": "staging"}
    preview = json.loads(asyncio.run(tools.hetzner_attach_network(**arguments)))
    assert preview["status"] == "confirmation_required"
    assert preview["target"] == "staging/network/41"
    attempt = getattr(tools, method)(**{**arguments, **changed}, confirm=preview["confirm"])
    assert "changed" in asyncio.run(attempt)
    replay = asyncio.run(tools.hetzner_attach_network(**arguments, confirm=preview["confirm"]))
    assert "already used" in replay
    extra.apply_network_action.assert_not_awaited()
    assert not primary.calls
    assert preview["confirm"] not in repr(audit_rows(tools))


def test_mcp_attach_previews_subnet_selection_and_rejects_an_explicit_ip(projects):
    registry, primary, extra = projects
    _stub_writes(extra)
    tools = make_tools(registry, guard_level=GuardLevel.DANGEROUS)
    options = {"network_id": 41, "server": "web-1", "ip_range": "10.90.0.0/24", "account": "staging"}
    refused = asyncio.run(tools.hetzner_attach_network(**options, ip="10.90.0.62"))
    assert "either a private IP address or a subnet" in refused
    assert not primary.calls and not extra.calls
    extra.prepare_network_action.assert_not_awaited()

    preview = json.loads(asyncio.run(tools.hetzner_attach_network(**options)))
    assert (preview["arguments"]["ip"], preview["arguments"]["ip_range"]) == (None, options["ip_range"])
    result = json.loads(asyncio.run(tools.hetzner_attach_network(**options, confirm=preview["confirm"])))
    assert result["arguments"]["server_id"] == 90
    assert result["arguments"]["ip_range"] == options["ip_range"]


def test_mcp_rejects_confirmation_when_the_project_service_changes(projects, monkeypatch):
    registry, _, extra = projects
    _stub_writes(extra)
    tools = make_tools(registry, guard_level=GuardLevel.DANGEROUS)
    arguments = {"network_id": 41, "account": "staging"}
    preview = json.loads(asyncio.run(tools.hetzner_delete_network(**arguments)))
    replacement, services = build_registry(monkeypatch, hetzner={"hetzner": [], "staging": []})
    tools.bind_accounts(replacement)

    result = asyncio.run(tools.hetzner_delete_network(**arguments, confirm=preview["confirm"]))

    assert "changed" in result
    extra.apply_network_action.assert_not_awaited()
    assert not services[("hetzner", "staging")].calls


def test_mcp_confirmation_rechecks_original_members_and_can_submit_only_once(projects):
    registry, _, extra = projects
    _stub_writes(extra)
    tools = make_tools(registry, guard_level=GuardLevel.DANGEROUS)
    arguments = {"network_id": 41, "account": "staging"}
    first = json.loads(asyncio.run(tools.hetzner_delete_network(**arguments)))
    extra.returns["get_network"]["members"].clear()
    stale = asyncio.run(tools.hetzner_delete_network(**arguments, confirm=first["confirm"]))
    assert "changed" in stale
    assert extra.apply_network_action.call_args.kwargs["expected"]["network"]["members"]

    second = json.loads(asyncio.run(tools.hetzner_delete_network(**arguments)))
    assert second["network"]["members"] == []
    receipt = json.loads(asyncio.run(tools.hetzner_delete_network(**arguments, confirm=second["confirm"])))
    assert (receipt["account"], receipt["status"], receipt["verification"]) == (
        "staging", "pending", _VERIFICATION,
    )
    replay = asyncio.run(tools.hetzner_delete_network(**arguments, confirm=second["confirm"]))
    assert "already used" in replay
    assert extra.apply_network_action.await_count == 2


def test_mcp_network_status_is_readonly_and_cannot_switch_projects(projects):
    registry, primary, extra = projects
    tools = make_tools(registry, guard_level=GuardLevel.READONLY)
    receipt = {
        "operation": "attach", "network_id": 41, "action_id": 7, "account": "staging",
        "status": "pending", "arguments": {"network_id": 41, "server_id": 90, "ip": None},
        "verification": _VERIFICATION,
    }
    extra.returns["get_network_action_status"] = {**receipt, "status": "success"}
    switched = asyncio.run(tools.hetzner_get_network_action_status(receipt, account="hetzner"))
    assert "must match" in switched
    assert not primary.calls and not extra.calls
    unsigned = {key: value for key, value in receipt.items() if key != "verification"}
    refused = asyncio.run(tools.hetzner_get_network_action_status(unsigned))
    assert "verification field" in refused
    assert not primary.calls and not extra.calls
    checked = asyncio.run(tools.hetzner_get_network_action_status(receipt))
    assert json.loads(checked)["status"] == "success"
    assert json.loads(checked)["verification"] == _VERIFICATION
    assert extra.calls == [("get_network_action_status", (), {"receipt": receipt})]


def test_tools_are_local_only_with_explicit_readonly_hints():
    tools = {tool.name: tool for tool in mcp_tool_list()}
    reads = {"hetzner_list_networks", "hetzner_get_network", "hetzner_get_network_action_status"}
    writes = {
        "hetzner_create_network", "hetzner_delete_network", "hetzner_add_network_subnet",
        "hetzner_remove_network_subnet", "hetzner_add_network_route", "hetzner_remove_network_route",
        "hetzner_attach_network", "hetzner_detach_network",
    }
    assert all(tools[name].annotations.readOnlyHint is True for name in reads)
    assert all(tools[name].annotations.readOnlyHint is False for name in writes)
    names = reads | writes
    assert names.isdisjoint({tool.name for tool in mcp_tool_list(have_hetzner=False)})
    assert names.isdisjoint(chat_tool_names())
    assert names.isdisjoint(_LOCAL_TOOL_HANDLERS)
    assert not any(probe_tool_allowed(name) for name in names)
