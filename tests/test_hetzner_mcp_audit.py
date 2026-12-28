"""Local Hetzner review audit events carry safe inputs and exact outcomes."""

import json
from unittest.mock import AsyncMock

import pytest

from servonaut.mcp.guards import GuardLevel
from tests._account_fixtures import audit_rows, build_registry, make_tools


@pytest.fixture
def project(monkeypatch):
    registry, services = build_registry(monkeypatch, hetzner={"hetzner": [], "staging": []})
    return registry, services["hetzner", "staging"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("kind", "operation", "arguments", "target", "preview", "receipt"), [
        ("dns", "set_records", {"zone": "private.example", "name": "private-owner", "record_type": "TXT",
                                "records": [{"value": "private-rdata"}]},
         {"zone_id": 12, "zone_name": "private.example", "record_type": "TXT"},
         {"zone": {"id": 12}}, {"zone_id": 12}),
        ("storage_box", "subaccount_edit", {"box_id": 12, "subaccount_id": 21, "name": "private-name",
                                           "description": "private-description"},
         {"box_id": 12, "subaccount_id": 21}, {}, {"box_id": 12}),
    ],
)
async def test_review_and_apply_are_distinct_and_only_log_safe_subjects(
    project, kind, operation, arguments, target, preview, receipt,
):
    registry, service = project
    prepare = AsyncMock(return_value={**preview, "operation": operation, "target": "private-subject",
                                      "arguments": arguments})
    apply = AsyncMock(return_value={**receipt, "operation": operation, "status": "success",
                                    "target": "private-subject", "record_type": arguments.get("record_type")})
    setattr(service, f"prepare_{kind}_action", prepare)
    setattr(service, f"apply_{kind}_action", apply)
    tools = make_tools(registry)
    call = getattr(tools, f"hetzner_apply_{kind}_action")
    audit_tool = f"hetzner_apply_{kind}_action"
    response = json.loads(await call(operation, arguments, "STAGING"))
    fields = {"account": "staging", "operation": operation, **target}
    assert audit_rows(tools) == [(audit_tool, fields, False, "confirmation_required")]
    apply.assert_not_awaited()

    token = response["confirm"]
    assert json.loads(await call(operation, arguments, "staging", token))["status"] == "success"
    assert audit_rows(tools)[-1] == (audit_tool, fields, True, "")
    assert (await call(operation, arguments, "staging", token)).startswith("Error:")
    assert audit_rows(tools)[-1][2:] == (False, "confirm_denied")
    assert "private-" not in repr(tools._audit.mock_calls)
    assert token not in repr(tools._audit.mock_calls)
    apply.assert_awaited_once()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("operation", "arguments"), [
        ("delete_zone", {"zone": "Example.NET."}),
        ("create_zone", {"name": "Example.NET."}),
    ],
)
async def test_dns_audit_identifies_named_zones_on_refusal(project, operation, arguments):
    registry, service = project
    service.prepare_dns_action = AsyncMock(side_effect=ValueError("DNS refused"))
    tools = make_tools(registry)
    await tools.hetzner_apply_dns_action(operation, arguments, "staging")
    assert audit_rows(tools)[-1] == (
        "hetzner_apply_dns_action",
        {"account": "staging", "operation": operation, "zone_name": "example.net"},
        False, "validation",
    )
    tools._guard.check_tool = lambda _: (False, "guard refused")
    await tools.hetzner_apply_dns_action(operation, arguments, "staging")
    assert audit_rows(tools)[-1][1]["zone_name"] == "example.net"
    service.prepare_dns_action.assert_awaited_once()


@pytest.mark.asyncio
async def test_load_balancer_create_audit_binds_price_subject_and_result(project):
    registry, service = project
    args = {"name": "web-edge", "load_balancer_type": "lb11", "location": "hel1"}
    marker = "a" * 32
    service.prepare_load_balancer_action = AsyncMock(
        return_value={"operation": "create", "target": args["name"], "arguments": args, "marker": marker},
    )
    service.apply_load_balancer_action = AsyncMock(
        return_value={"status": "success", "load_balancer_id": 12, "action_id": 77, "marker": marker},
    )
    tools = make_tools(registry)
    preview = json.loads(await tools.hetzner_create_load_balancer(account="staging", **args))
    fields = {"account": "staging", **args, "marker": marker}
    assert audit_rows(tools)[-1][1:] == (fields, False, "confirmation_required")
    await tools.hetzner_create_load_balancer(account="staging", confirm=preview["confirm"], **args)
    assert audit_rows(tools)[-1][1:] == ({**fields, "load_balancer_id": 12, "action_id": 77}, True, "")
    assert preview["confirm"] not in repr(tools._audit.mock_calls)


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["dns", "storage_box"])
async def test_audit_distinguishes_validation_account_and_provider_error(project, kind):
    registry, service = project
    prepare = AsyncMock(side_effect=RuntimeError("private-provider-detail"))
    setattr(service, f"prepare_{kind}_action", prepare)
    tools = make_tools(registry)
    call = getattr(tools, f"hetzner_apply_{kind}_action")
    operation, arguments = (("delete_zone", {"zone": 12}) if kind == "dns" else ("delete", {"box_id": 12}))
    assert (await call(operation, [], "staging")).startswith("Error:")
    assert audit_rows(tools)[-1][2:] == (False, "validation")
    assert (await call(operation, arguments, "private-account-input")).startswith("Error:")
    assert audit_rows(tools)[-1][2:] == (False, "validation: unknown account")
    prepare.assert_not_awaited()
    assert (await call(operation, arguments, "staging")).startswith("Error:")
    assert audit_rows(tools)[-1][2:] == (False, f"{kind}_action_error: RuntimeError")
    assert "private-" not in repr(tools._audit.mock_calls)


@pytest.mark.asyncio
@pytest.mark.parametrize(("method", "arguments"), [
    ("hetzner_get_firewall_action_status", {"receipt": {"data": "private-receipt"}, "firewall_id": 42}),
    ("hetzner_preview_disposable_cleanup", {"account": "   "}),
])
async def test_early_validation_is_audited_without_provider_calls(project, method, arguments):
    registry, service = project
    tools = make_tools(registry)
    lookup = "get_firewall_action_status" if "firewall" in method else "preview_disposable_cleanup"
    provider_call = AsyncMock()
    setattr(service, lookup, provider_call)
    assert (await getattr(tools, method)(**arguments)).startswith("Error:")
    assert len(audit_rows(tools)) == 1
    assert audit_rows(tools)[-1][2:] == (False, "validation")
    assert "private-receipt" not in repr(tools._audit.mock_calls)
    provider_call.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize(("method", "arguments"), [
    ("hetzner_delete_network", {"network_id": 12}),
    ("hetzner_delete_image", {"image_id": 12}),
    ("hetzner_grow_volume", {"volume_id": 12, "size": 30}),
    ("hetzner_delete_firewall", {"firewall_id": 12}),
    ("hetzner_release_floating_ip", {"floating_ip_id": 12}),
    ("hetzner_delete_load_balancer", {"load_balancer_id": 12}),
    ("hetzner_delete_placement_group", {"group_id": 12}),
])
async def test_unknown_confirmation_is_audited_as_denied(project, method, arguments):
    registry, _ = project
    tools = make_tools(registry)
    assert (await getattr(tools, method)(**arguments, account="STAGING", confirm="private-token")).startswith("Error:")
    assert audit_rows(tools)[-1][2:] == (False, "confirm_denied")
    assert audit_rows(tools)[-1][1]["account"] == "staging"
    assert "private-token" not in repr(tools._audit.mock_calls)


@pytest.mark.asyncio
@pytest.mark.parametrize(("method", "arguments", "expected"), [
    ("hetzner_create_volume", {"name": "data", "size": 30, "location": "fsn1"},
     {"name": "data", "size": 30, "location": "fsn1"}),
    ("hetzner_grow_volume", {"volume_id": 12, "size": 30}, {"volume_id": 12, "size": 30}),
    ("hetzner_set_volume_protection", {"volume_id": 12, "delete": False}, {"volume_id": 12, "delete": False}),
])
async def test_volume_capture_reviewed_mutation_arguments(project, method, arguments, expected):
    registry, service = project
    service.prepare_volume_action = AsyncMock(return_value={"arguments": arguments, "target": "test",
                                                            "marker": "private-marker", "operation": "grow"})
    tools = make_tools(registry)
    await getattr(tools, method)(**arguments, account="staging")
    fields = audit_rows(tools)[-1][1]
    assert {key: fields[key] for key in expected} == expected
    assert "private-marker" not in repr(tools._audit.mock_calls)


@pytest.mark.asyncio
async def test_grouped_server_provider_failure_audits_safe_name_type_and_project(project):
    registry, service = project
    service.create_server = AsyncMock(side_effect=RuntimeError("private-provider-detail"))
    tools = make_tools(registry)
    result = await tools.hetzner_create_server("web-1", "cx23", account="STAGING", placement_group_id=12,
                                              ssh_keys=["private-key-selector"])
    assert result.startswith("Error:")
    assert audit_rows(tools)[-1] == (
        "hetzner_create_server", {"account": "staging", "group_id": 12, "name": "web-1", "server_type": "cx23"},
        False, "hetzner_grouped_create_error: RuntimeError",
    )
    assert "private-" not in repr(tools._audit.mock_calls)


@pytest.mark.asyncio
async def test_grouped_server_guard_refusal_audits_safe_name_and_type(project):
    registry, service = project
    service.create_server = AsyncMock()
    tools = make_tools(registry, guard_level=GuardLevel.READONLY)
    tools._guard.check_tool = lambda tool: (False, "guard refused")
    result = await tools.hetzner_create_server(
        "web-1", "cx23", placement_group_id=12, account="STAGING",
        confirm="fixture-confirmation", ssh_keys=["fixture-key"],
    )

    assert result.startswith("Blocked:")
    assert audit_rows(tools) == [(
        "hetzner_create_server",
        {"account": "staging", "group_id": 12, "name": "web-1", "server_type": "cx23"},
        False,
        "guard refused",
    )]
    assert "fixture-" not in repr(tools._audit.mock_calls)
    service.create_server.assert_not_awaited()


@pytest.mark.asyncio
async def test_guard_precedes_early_validation(project):
    registry, _ = project
    tools = make_tools(registry, guard_level=GuardLevel.READONLY)
    tools._guard.check_tool = lambda tool: (False, "guard refused")
    assert (await tools.hetzner_get_firewall_action_status()).startswith("Blocked:")
    assert (await tools.hetzner_preview_disposable_cleanup("   ")).startswith("Blocked:")
    assert [row[2:] for row in audit_rows(tools)] == [(False, "guard refused")] * 2
