"""CLI and local MCP confirmations for project-scoped Hetzner image actions."""
from __future__ import annotations

import asyncio
import json
from unittest.mock import AsyncMock

import pytest

from servonaut.cli import hetzner as cli_hetzner
from servonaut.mcp.guards import GuardLevel
from servonaut.mcp.tool_schemas import chat_tool_names, mcp_tool_list
from servonaut.services.ai_tool_bridge import _LOCAL_TOOL_HANDLERS
from servonaut.services.hetzner_image_actions import prepare_image_action
from servonaut.services.relay_listener import probe_tool_allowed
from tests._account_fixtures import audit_rows, build_registry, make_tools
from tests.test_hetzner_cli import _make_parser, _run_cli


_RECOVERY_MARKER = "0c6ec3ea11b94b898535a69d5ff4f00d"


@pytest.fixture
def projects(monkeypatch):
    registry, services = build_registry(monkeypatch, hetzner={"hetzner": [], "staging": []})
    monkeypatch.setattr(cli_hetzner, "_headless_registry", lambda: registry)
    primary = services[("hetzner", "hetzner")]
    extra = services[("hetzner", "staging")]
    for service in (primary, extra):
        service.returns.update(
            get_snapshot_source={"name": "web-1", "id": "11"},
            get_server_image={
                "id": 41, "description": "Before upgrade", "type": "snapshot",
                "status": "available", "image_size": 1.5,
                "architecture": "x86", "delete_protected": False,
            },
            get_snapshot_price={"currency": "EUR", "monthly_price_per_gb_gross": "0.05"},
            prepare_image_recovery=_RECOVERY_MARKER,
            create_snapshot={"status": "unknown", "marker": _RECOVERY_MARKER},
            get_snapshot_status={"status": "success", "image_id": 42, "action_id": 124},
            wait_for_snapshot={"status": "success", "image_id": 42, "action_id": 124},
            update_server_image={"status": "success", "image_id": 41},
            set_server_image_protection={"status": "success", "image_id": 41},
            delete_server_image={"status": "success", "image_id": 41},
            convert_backup_to_snapshot={"status": "success", "image_id": 41},
            clone_from_snapshot={"status": "pending", "server_id": 91, "image_id": 41},
            get_clone_status={"status": "success", "server_id": 91, "image_id": 41},
            prepare_server_rebuild={
                "server": {"id": 11, "name": "web-1", "volume_ids": [31]},
                "image": {"id": 41, "type": "snapshot", "status": "available"},
                "marker": _RECOVERY_MARKER,
            },
            rebuild_from_image={"status": "pending", "server_id": 11, "image_id": 41, "action_id": 701},
            get_rebuild_status={"status": "success", "server_id": 11, "image_id": 41, "action_id": 701},
        )
        service.image_clone_defaults = lambda: ("cx23", "fsn1")
    primary.get_clone_ssh_keys = AsyncMock(side_effect=_fake_clone_keys("primary-key", 71))
    extra.get_clone_ssh_keys = AsyncMock(side_effect=_fake_clone_keys("staging-key", 72))
    return registry, primary, extra


def _fake_clone_keys(default_name, default_id):
    async def resolve(requested):
        names = [default_name] if requested is None else requested
        return [{"name": name, "id": default_id if name == default_name else 22} for name in names]

    return resolve


def cli(*args):
    return _run_cli(_make_parser(), ["hetzner", "images", *args])


def test_cli_rebuild_requires_durable_review_and_both_project_qualified_ids(projects):
    _, primary, extra = projects
    args = ["rebuild", "11", "41", "--account", "staging", "--json"]
    target = "staging/server/11/rebuild/staging/image/41"
    rc, out, err = cli(*args, "--confirm", target)
    assert (rc, out) == (cli_hetzner._EXIT_VALIDATION, "")
    assert "requires --marker" in err
    assert not extra.calls
    rc, out, err = cli(*args)
    assert (rc, out) == (cli_hetzner._EXIT_DECLINED, "")
    assert target in err and _RECOVERY_MARKER in err and "primary disk" in err
    assert not extra.called("rebuild_from_image")
    rc, out, _ = cli(*args, "--confirm", target, "--marker", _RECOVERY_MARKER)
    assert (rc, json.loads(out)["action_id"]) == (0, 701)
    assert ("rebuild_from_image", (11, 41), {"marker": _RECOVERY_MARKER}) in extra.calls
    rc, out, _ = cli("rebuild-status", "11", "--account", "staging", "--marker", _RECOVERY_MARKER, "--json")
    assert (rc, json.loads(out)["status"]) == (0, "success")
    assert extra.called("get_rebuild_status") == [(11,)]
    assert not primary.calls


@pytest.mark.asyncio
async def test_rebuild_mcp_is_local_only_and_consumes_confirmation_for_the_exact_target(projects):
    registry, primary, extra = projects
    tool = "hetzner_rebuild_server"
    read = "hetzner_get_rebuild_status"
    assert {tool, read}.isdisjoint(chat_tool_names())
    assert {tool, read}.isdisjoint(_LOCAL_TOOL_HANDLERS)
    assert not probe_tool_allowed(tool) and not probe_tool_allowed(read)
    standard = make_tools(registry, guard_level=GuardLevel.STANDARD)
    assert (await getattr(standard, tool)(11, 41, account="staging")).startswith("Blocked:")
    assert not extra.calls
    tools = make_tools(registry, guard_level=GuardLevel.DANGEROUS)
    preview = json.loads(await getattr(tools, tool)(11, 41, account="staging"))
    assert preview["target"] == "staging/server/11/rebuild/staging/image/41"
    wrong = await getattr(tools, tool)(12, 41, account="staging", confirm=preview["confirm"])
    assert "changed" in wrong
    replay = await getattr(tools, tool)(11, 41, account="staging", confirm=preview["confirm"])
    assert "already used" in replay
    assert not extra.called("rebuild_from_image")
    preview = json.loads(await getattr(tools, tool)(11, 41, account="staging"))
    result = json.loads(await getattr(tools, tool)(11, 41, account="staging", confirm=preview["confirm"]))
    assert result["action_id"] == 701
    assert extra.called("rebuild_from_image") == [(11, 41)]
    status = json.loads(await getattr(standard, read)(11, marker=_RECOVERY_MARKER, account="staging"))
    assert status["status"] == "success"
    assert not primary.calls


@pytest.mark.parametrize("confirmation", [[], ["--confirm", "hetzner/server/11"]])
def test_cli_requires_right_project_to_confirm(projects, confirmation):
    _, primary, extra = projects
    rc, out, err = cli(
        "create", "11", "--description", "After upgrade", "--account", "staging",
        "--json", *confirmation,
    )
    assert (rc, out) == (cli_hetzner._EXIT_DECLINED, "")
    assert "staging/server/11" in err and "monthly_price_per_gb_gross" in err
    assert f'"marker": "{_RECOVERY_MARKER}"' in err
    assert ("prepare_image_recovery", ("create",), {"server_id": 11, "marker": None}) in extra.calls
    assert not primary.calls
    assert not extra.called("create_snapshot")


def test_cli_unknown_snapshot_prints_receipt_and_read_only_check(projects):
    _, primary, extra = projects
    rc, out, err = cli(
        "create", "11", "--description", "After upgrade", "--account", "STAGING",
        "--confirm", "staging/server/11", "--label", "kind=release", "--json",
    )
    assert rc == cli_hetzner._EXIT_GENERIC_ERROR
    receipt = json.loads(out)
    assert (receipt["status"], receipt["marker"], receipt["account"]) == (
        "unknown", _RECOVERY_MARKER, "staging",
    )
    assert json.loads(err)["marker"] == receipt["marker"]
    assert "before attempting any new submission" in receipt["next_step"]
    assert "check activity in the original Hetzner project" in receipt["next_step"]
    assert ("create_snapshot", (11, "After upgrade"), {
        "labels": {"kind": "release"}, "marker": _RECOVERY_MARKER,
    }) in extra.calls

    rc, out, _ = cli(
        "snapshot-status", "11", "--marker", receipt["marker"], "--account", "staging", "--json",
    )
    assert (rc, json.loads(out)["status"]) == (0, "success")
    assert extra.called("create_snapshot") == [(11, "After upgrade")]
    assert extra.called("get_snapshot_status") == [(11,)]
    assert not primary.calls


def test_cli_observed_image_does_not_print_as_the_acknowledged_result(projects):
    _, primary, extra = projects
    extra.returns["get_snapshot_status"] = {
        "status": "unknown", "accepted": None, "image_id": None, "action_id": None,
        "observed_image_id": 842931, "marker": _RECOVERY_MARKER,
    }

    rc, out, _ = cli("snapshot-status", "11", "--account", "staging")

    assert rc == cli_hetzner._EXIT_GENERIC_ERROR
    assert "Observed image ID: 842931" in out.splitlines()
    assert "Provider acceptance: Unknown" in out.splitlines()
    assert "Image id: 842931" not in out.splitlines()
    assert not primary.calls
    assert not extra.called("create_snapshot")


@pytest.mark.parametrize(("argv", "method", "target", "options"), [
    (["snapshot-status", "11"], "get_snapshot_status", 11,
     {"action_id": None, "image_id": None, "marker": None}),
    (["snapshot-status", "11", "--wait"], "wait_for_snapshot", 11,
     {"action_id": None, "image_id": None, "marker": None}),
    (["clone-status", "web-2"], "get_clone_status", "web-2",
     {"action_id": None, "image_id": None, "marker": None, "server_id": None}),
    (["clone-status", "web-2", "--image-id", "41"], "get_clone_status", "web-2",
     {"action_id": None, "image_id": 41, "marker": None, "server_id": None}),
])
def test_cli_recovers_with_project_and_target_when_receipt_is_lost(projects, argv, method, target, options):
    _, primary, extra = projects
    rc, out, err = cli(*argv, "--account", "staging", "--json")
    assert rc == cli_hetzner._EXIT_SUCCESS, err
    assert json.loads(out)["account"] == "staging"
    assert extra.calls == [(method, (target,), options)]
    assert not primary.calls


def test_cli_wait_uses_existing_snapshot_receipt_only(projects):
    _, primary, extra = projects
    extra.returns["wait_for_snapshot"] = {
        "status": "pending", "image_id": 42, "action_id": 124, "error": "Wait expired.",
    }
    rc, out, _ = cli(
        "snapshot-status", "11", "--action-id", "124", "--image-id", "42",
        "--account", "staging", "--wait", "--json",
    )
    receipt = json.loads(out)
    assert (rc, receipt["status"], receipt["error"]) == (0, "pending", "Wait expired.")
    assert extra.calls == [("wait_for_snapshot", (11,), {
        "action_id": 124, "image_id": 42, "marker": None,
    })]
    assert not primary.calls


def test_revalidating_confirmation_keeps_the_same_recovery_marker(projects):
    _, _, service = projects
    arguments = {"server_id": 11, "description": "After upgrade"}
    first = asyncio.run(prepare_image_action(service, "staging", "create", arguments))
    confirmed = asyncio.run(prepare_image_action(
        service, "staging", "create", arguments, marker=first.preview["marker"],
    ))

    assert confirmed.preview["marker"] == first.preview["marker"] == _RECOVERY_MARKER
    assert ("prepare_image_recovery", ("create",), {
        "server_id": 11, "marker": _RECOVERY_MARKER,
    }) in service.calls
    asyncio.run(confirmed.submit())
    assert ("create_snapshot", (11, "After upgrade"), {
        "labels": None, "marker": _RECOVERY_MARKER,
    }) in service.calls


@pytest.mark.parametrize(("argv", "method", "kwargs"), [
    (["update", "41", "--description", "Updated", "--clear-labels"],
     "update_server_image", {"description": "Updated", "labels": {}}),
    (["protect", "41", "--no-delete-protected"], "set_server_image_protection", {"delete": False}),
    (["delete", "41"], "delete_server_image", {}),
    (["convert", "41"], "convert_backup_to_snapshot", {}),
])
def test_cli_confirms_exact_image_and_arguments(projects, argv, method, kwargs):
    _, primary, extra = projects
    if argv[0] == "convert":
        extra.returns["get_server_image"]["type"] = "backup"
    rc, out, err = cli(*argv, "--account", "staging", "--confirm", "staging/image/41", "--json")
    assert rc == cli_hetzner._EXIT_SUCCESS, err
    assert json.loads(out)["account"] == "staging"
    assert (method, (), {"image_id": 41, **kwargs}) in extra.calls
    assert not primary.calls


@pytest.mark.parametrize(("size", "estimate"), [(1.5, "0.075"), (None, None)])
def test_mcp_backup_conversion_estimates_storage_using_provider_size(projects, size, estimate):
    registry, _, extra = projects
    extra.returns["get_server_image"].update(type="backup", image_size=size)
    tools = make_tools(registry, guard_level=GuardLevel.DANGEROUS)
    preview = json.loads(asyncio.run(tools.hetzner_convert_backup(41, account="staging")))
    assert preview["price"]["monthly_price_per_gb_gross"] == "0.05"
    assert preview["estimated_monthly_price_gross"] == estimate
    assert not extra.called("convert_backup_to_snapshot")


def test_cli_clone_confirm_includes_name_and_unknown_price(projects):
    _, primary, extra = projects
    rc, out, err = cli(
        "clone", "41", "web-2", "--ssh-key", "laptop", "--account", "staging",
        "--confirm", "staging/image/41/clone/web-2", "--json",
    )
    assert rc == cli_hetzner._EXIT_SUCCESS, err
    assert json.loads(out)["status"] == "pending"
    assert '"price": "Unknown"' in err
    assert json.loads(err)["marker"] == _RECOVERY_MARKER
    assert "Compute only (gross): hourly price unknown" in err
    assert "Primary IPv4 (billed separately, gross): hourly price unknown" in err
    assert ("clone_from_snapshot", (41, "web-2"), {
        "server_type": "cx23", "location": "fsn1", "ssh_keys": [22],
        "allow_no_ssh_keys": False, "marker": _RECOVERY_MARKER,
    }) in extra.calls
    assert not primary.calls


def test_cli_can_explicitly_launch_without_the_project_default_key(projects):
    _, primary, extra = projects
    rc, _, err = cli(
        "clone", "41", "web-2", "--no-ssh-keys", "--account", "staging",
        "--confirm", "staging/image/41/clone/web-2",
    )
    assert rc == cli_hetzner._EXIT_SUCCESS, err
    assert '"ssh_keys": []' in err and '"ssh_key_ids": []' in err
    extra.get_clone_ssh_keys.assert_awaited_once_with([])
    assert ("clone_from_snapshot", (41, "web-2"), {
        "server_type": "cx23", "location": "fsn1", "ssh_keys": [], "allow_no_ssh_keys": True,
        "marker": _RECOVERY_MARKER,
    }) in extra.calls
    assert not primary.calls


def test_mcp_clone_binds_project_default_key_ids_to_preview(projects):
    registry, primary, extra = projects
    tools = make_tools(registry, guard_level=GuardLevel.DANGEROUS)
    for account, service, name, key_id in (
        ("hetzner", primary, "primary-key", 71), ("staging", extra, "staging-key", 72),
    ):
        arguments = {"image_id": 41, "name": "web-2", "account": account}
        preview = json.loads(asyncio.run(tools.hetzner_clone_snapshot(**arguments)))
        assert preview["ssh_keys"] == [name]
        assert preview["ssh_key_ids"] == [key_id]
        assert preview["marker"] == _RECOVERY_MARKER
        assert ("prepare_image_recovery", ("clone",), {
            "image_id": 41, "name": "web-2", "marker": None,
        }) in service.calls
        assert not service.called("clone_from_snapshot")
        result = asyncio.run(tools.hetzner_clone_snapshot(**arguments, confirm=preview["confirm"]))
        assert json.loads(result)["status"] == "pending"
        service.get_clone_ssh_keys.assert_awaited_once_with(None)
        assert ("clone_from_snapshot", (41, "web-2"), {
            "server_type": "cx23", "location": "fsn1", "ssh_keys": [key_id],
            "allow_no_ssh_keys": False, "marker": preview["marker"],
        }) in service.calls


def test_mcp_clone_preview_splits_compute_and_public_ipv4(projects):
    registry, primary, extra = projects
    extra.returns["get_server_image"]["type"] = "backup"
    extra.returns["get_clone_price"] = {
        "currency": "EUR", "hourly_price_gross": "0.02", "monthly_price_gross": "9",
        "primary_ipv4_hourly_price_gross": None, "primary_ipv4_monthly_price_gross": "1.2",
    }
    tools = make_tools(registry, guard_level=GuardLevel.DANGEROUS)
    output = asyncio.run(tools.hetzner_clone_snapshot(41, "web-2", account="staging"))
    preview = json.loads(output)
    assert preview["operation"] == "Launch server from backup"
    assert preview["pricing_summary"] == [
        "Compute only (gross): 0.02 EUR/hour, 9 EUR/month",
        "Primary IPv4 (billed separately, gross): hourly price unknown, 1.2 EUR/month",
    ]
    assert not extra.called("clone_from_snapshot")
    assert not primary.calls


def test_cli_refuses_to_stage_an_edit_to_an_unavailable_image(projects):
    _, primary, extra = projects
    extra.returns["get_server_image"]["status"] = "creating"
    rc, out, err = cli("update", "41", "--description", "Pending", "--account", "staging")
    assert (rc, out) == (cli_hetzner._EXIT_VALIDATION, "")
    assert "The image must be available" in err
    assert not extra.called("update_server_image")
    assert not primary.calls


@pytest.mark.parametrize("guard", [GuardLevel.READONLY, GuardLevel.STANDARD])
def test_mcp_dangerous_floor_and_readonly_reconciliation(projects, guard):
    registry, primary, extra = projects
    tools = make_tools(registry, guard_level=guard)
    denied = asyncio.run(tools.hetzner_create_snapshot(11, "After upgrade", account="staging"))
    assert denied.startswith("Blocked:")
    assert not extra.calls
    status = asyncio.run(tools.hetzner_get_snapshot_status(11, image_id=42, account="staging"))
    assert json.loads(status)["account"] == "staging"
    assert ("get_snapshot_status", (), {
        "server_id": 11, "action_id": None, "image_id": 42, "marker": None,
    }) in extra.calls
    assert not primary.calls


def test_mcp_confirmation_consumes_token_without_replaying_unknown_write(projects):
    registry, primary, extra = projects
    tools = make_tools(registry, guard_level=GuardLevel.DANGEROUS)
    arguments = {"server_id": 11, "description": "After upgrade", "account": "staging"}
    preview = json.loads(asyncio.run(tools.hetzner_create_snapshot(**arguments)))
    assert (preview["status"], preview["target"]) == ("confirmation_required", "staging/server/11")
    assert not extra.called("create_snapshot")
    token = preview["confirm"]
    receipt = json.loads(asyncio.run(tools.hetzner_create_snapshot(**arguments, confirm=token)))
    assert (receipt["status"], receipt["marker"]) == ("unknown", preview["marker"])
    assert "already used" in asyncio.run(tools.hetzner_create_snapshot(**arguments, confirm=token))
    assert extra.called("create_snapshot") == [(11, "After upgrade")]
    assert not primary.calls
    assert token not in repr(audit_rows(tools))
    assert "After upgrade" not in repr(audit_rows(tools))


def test_mcp_readonly_status_recovers_both_targets_without_a_preview_or_receipt(projects):
    registry, primary, extra = projects
    tools = make_tools(registry, guard_level=GuardLevel.READONLY)
    snapshot = json.loads(asyncio.run(tools.hetzner_get_snapshot_status(11, account="staging")))
    clone = json.loads(asyncio.run(tools.hetzner_get_clone_status("web-2", account="staging")))
    assert (snapshot["account"], snapshot["image_id"]) == ("staging", 42)
    assert (clone["account"], clone["server_id"]) == ("staging", 91)
    assert extra.calls == [
        ("get_snapshot_status", (), {
            "server_id": 11, "action_id": None, "image_id": None, "marker": None,
        }),
        ("get_clone_status", (), {
            "name": "web-2", "action_id": None, "server_id": None, "image_id": None, "marker": None,
        }),
    ]
    assert not primary.calls


@pytest.mark.parametrize("changed", [{"account": "hetzner"}, {"description": "Different data"}])
def test_mcp_confirmation_binds_project_and_arguments(projects, changed):
    registry, primary, extra = projects
    tools = make_tools(registry, guard_level=GuardLevel.DANGEROUS)
    arguments = {"image_id": 41, "description": "Updated", "account": "staging"}
    token = json.loads(asyncio.run(tools.hetzner_update_image(**arguments)))["confirm"]
    result = asyncio.run(tools.hetzner_update_image(**{**arguments, **changed}, confirm=token))
    assert "project or action changed" in result
    assert not any(service.called("update_server_image") for service in (primary, extra))


def test_mcp_confirmation_refuses_an_account_rebound_to_a_new_service(projects, monkeypatch):
    registry, _, previous = projects
    tools = make_tools(registry, guard_level=GuardLevel.DANGEROUS)
    arguments = {"image_id": 41, "description": "Updated", "account": "staging"}
    token = json.loads(asyncio.run(tools.hetzner_update_image(**arguments)))["confirm"]
    replacement, services = build_registry(monkeypatch, hetzner={"hetzner": [], "staging": []})
    tools.bind_accounts(replacement)
    result = asyncio.run(tools.hetzner_update_image(**arguments, confirm=token))
    assert "project or action changed" in result
    assert not previous.called("update_server_image")
    assert not services[("hetzner", "staging")].called("update_server_image")


def test_protected_delete_rejected_before_confirmation(projects):
    registry, primary, extra = projects
    extra.returns["get_server_image"]["delete_protected"] = True
    tools = make_tools(registry, guard_level=GuardLevel.DANGEROUS)
    error = asyncio.run(tools.hetzner_delete_image(41, account="staging"))
    assert "protected against deletion" in error
    assert not extra.called("delete_server_image")
    assert not primary.calls


def test_action_tools_are_local_only():
    names = {
        "hetzner_create_snapshot", "hetzner_update_image", "hetzner_set_image_protection",
        "hetzner_delete_image", "hetzner_convert_backup", "hetzner_clone_snapshot",
        "hetzner_get_snapshot_status", "hetzner_get_clone_status",
        "hetzner_get_image_action_status",
    }
    assert names <= {tool.name for tool in mcp_tool_list()}
    assert names.isdisjoint(chat_tool_names())
    assert names.isdisjoint(_LOCAL_TOOL_HANDLERS)
    assert not any(probe_tool_allowed(name) for name in names)


def test_exact_target_snapshot_confirmation_builds_a_fresh_review(projects):
    _, primary, service = projects
    create = ("create", "11", "--account", "staging", "--json", "--description")
    assert cli(*create, "First description")[0] == cli_hetzner._EXIT_DECLINED
    service.returns["get_snapshot_price"] = {"currency": "EUR", "monthly_price_per_gb_gross": "0.08"}
    declined, _, review = cli(*create, "Updated description", "--confirm", "staging/server/12")
    assert declined == cli_hetzner._EXIT_DECLINED
    assert "Updated description" in review and "0.08" in review
    assert not service.called("create_snapshot")

    status, _, review = cli(*create, "Updated description", "--confirm", "staging/server/11")
    assert status == cli_hetzner._EXIT_GENERIC_ERROR  # The synthetic submit is indeterminate.
    assert "Updated description" in review and "0.08" in review
    assert service.called("create_snapshot") == [(11, "Updated description")]
    assert not primary.calls
