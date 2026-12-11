"""Project, review and provider-status boundaries of the firewall workspace."""

from __future__ import annotations

import asyncio
import json
from copy import deepcopy
from unittest.mock import AsyncMock

import pytest
from textual.widgets import Button, DataTable, Input, Select, Static, TextArea

from servonaut.screens._hetzner_firewall_dialogs import HetznerFirewallConfirmation, HetznerFirewallForm
from servonaut.screens.hetzner_firewalls import HetznerFirewallsScreen, _FirewallChoices
from servonaut.screens.hetzner_manager import HetznerManagerScreen
from servonaut.services.redaction_service import RedactionService
from tests._async_bounds import wait_until
from tests.test_cloud_screens_multi_account import _config, _registry
from tests.test_workspace_cloud_managers import _CloudApp


_RULE = {
    "direction": "in", "protocol": "tcp", "port": "443",
    "source_ips": ["192.0.2.0/24"], "destination_ips": [], "description": "private-purpose",
}


def _firewall(identifier: int = 4500001, *, assigned: bool = True, name: str = "private-edge") -> dict:
    return {
        "id": identifier, "name": name, "rules": [dict(_RULE)], "no_inbound_rules": False,
        "assignments": [
            {"type": "server", "server_id": 4300001, "effective_server_ids": [4300001]},
            {"type": "label_selector", "selector": "role=edge", "effective_server_ids": [4300001, 4300002]},
        ] if assigned else [],
        "effective_server_ids": [4300001, 4300002] if assigned else [],
        "effective_servers": [{"id": 4300001, "name": "private-web"}, {"id": 4300002, "name": "private-lb"}] if assigned else [],
    }


def _service(service, *firewalls: dict) -> None:
    by_id = {firewall["id"]: firewall for firewall in firewalls}
    service.list_firewalls = AsyncMock(return_value=list(firewalls))
    service.get_firewall = AsyncMock(side_effect=by_id.__getitem__)
    service.list_firewall_servers = AsyncMock(return_value=[{"id": 4300001, "name": "private-web"}])

    async def prepare(operation: str, **arguments) -> dict:
        before = deepcopy(by_id.get(arguments.get("firewall_id")))
        after = deepcopy(before) if before else _firewall(assigned=False, name=arguments["name"])
        removed, added = [], []
        if "rules" in arguments:
            removed, added = after["rules"], arguments["rules"]
            after["rules"] = arguments["rules"]
            after["no_inbound_rules"] = not any(rule["direction"] == "in" for rule in after["rules"])
        if operation == "delete":
            after, removed = None, before["rules"]
        return {
            "operation": operation, "arguments": arguments, "target": "target",
            "before": before, "after": after, "changes": {"removed": removed, "added": added},
            "affected_servers": before["effective_servers"] if before else [], "verification": "proof",
        }

    async def apply(operation: str, *, expected: dict, **arguments) -> dict:
        return {"operation": operation, "arguments": arguments, "firewall_id": arguments.get("firewall_id"),
                "status": "success", "actions": [], "observed": expected["after"], "verification": "receipt"}

    service.prepare_firewall_action = AsyncMock(side_effect=prepare)
    service.apply_firewall_action = AsyncMock(side_effect=apply)
    service.get_firewall_action_status = AsyncMock()


def _app(screen_type=HetznerFirewallsScreen):
    config = _config(ovh_extra=False)
    accounts = _registry(config)
    app = _CloudApp(screen_type)
    app.config_manager.get.return_value = config
    app.accounts = accounts.registry
    primary, staging = accounts.hetzner["hetzner"], accounts.hetzner["staging"]
    app.hetzner_service = primary
    return app, primary, staging


async def _screen(app, kind):
    await wait_until(lambda: isinstance(app.screen, kind) and app.screen.is_mounted)
    return app.screen


async def _open(app, screen, operation: str):
    button = screen.query_one("#btn_hetzner_firewalls_manage", Button)
    await wait_until(lambda: not button.disabled)
    button.press()
    choices = await _screen(app, _FirewallChoices)
    choices.query_one(f"#btn_hetzner_firewall_{operation}", Button).press()
    return await _screen(app, HetznerFirewallForm)


async def _confirm(app, word: str) -> None:
    dialog = await _screen(app, HetznerFirewallConfirmation)
    dialog.query_one("#confirm_input", Input).value = word
    button = dialog.query_one("#btn_confirm", Button)
    await wait_until(lambda: not button.disabled)
    button.press()


@pytest.mark.asyncio
async def test_manager_route_inventory_and_empty_at_narrow_size() -> None:
    app, primary, staging = _app(HetznerManagerScreen)
    _service(primary, _firewall())
    _service(staging)
    async with app.run_test(size=(100, 30)) as pilot:
        manager = await _screen(app, HetznerManagerScreen)
        await wait_until(lambda: manager.query_one(DataTable).row_count > 0)
        await pilot.press("f")
        screen = await _screen(app, HetznerFirewallsScreen)
        await wait_until(lambda: screen.query_one(DataTable).row_count == 1)
        screen.action_inspect()
        detail = screen.query_one("#hetzner_firewalls_detail", Static)
        await wait_until(lambda: "Label selector role=edge" in str(detail.content))
        assert "Direct server ID 4300001" in str(detail.content)
        assert "private-lb" in str(detail.content) and "192.0.2.0/24" in str(detail.content)
        screen.query_one("#hetzner_firewalls_project_select", Select).value = "staging"
        status = screen.query_one("#hetzner_firewalls_status", Static)
        await wait_until(lambda: "No firewalls in this project." in str(status.content))
        assert "private-edge" not in str(detail.content)
        staging.get_firewall.assert_not_awaited()


@pytest.mark.asyncio
async def test_stale_project_inventory_cannot_replace_current_http_result() -> None:
    app, primary, staging = _app()
    _service(primary, _firewall(name="late-primary"))
    _service(staging, _firewall(4500002, name="current-staging"))
    started, release, finished = asyncio.Event(), asyncio.Event(), asyncio.Event()

    async def delayed() -> list[dict]:
        started.set()
        try:
            await release.wait()
        except asyncio.CancelledError:
            await release.wait()
        finished.set()
        return [_firewall(name="late-primary")]

    primary.list_firewalls.side_effect = delayed
    async with app.run_test(size=(100, 30)):
        await asyncio.wait_for(started.wait(), timeout=5)
        screen = await _screen(app, HetznerFirewallsScreen)
        assert "Loading firewalls" in str(screen.query_one("#hetzner_firewalls_status", Static).content)
        assert screen.query_one("#btn_hetzner_firewalls_create", Button).disabled
        screen.query_one("#hetzner_firewalls_project_select", Select).value = "staging"
        try:
            await wait_until(lambda: screen._selected() == 4500002)
        finally:
            release.set()
        await asyncio.wait_for(finished.wait(), timeout=5)
        assert screen._selected() == 4500002
        primary.get_firewall.assert_not_awaited()


@pytest.mark.asyncio
async def test_rule_review_requires_fresh_approval_after_provider_drift() -> None:
    app, primary, staging = _app()
    _service(primary, _firewall())
    firewall = _firewall()
    _service(staging, firewall)
    async with app.run_test(size=(100, 30)):
        screen = await _screen(app, HetznerFirewallsScreen)
        screen.query_one("#hetzner_firewalls_project_select", Select).value = "staging"
        await wait_until(lambda: staging.list_firewalls.await_count == 1 and screen._account == "staging")
        form = await _open(app, screen, "set_rules")
        editor = form.query_one(TextArea)
        assert json.loads(editor.text) == [_RULE]
        editor.load_text("invalid")
        form.query_one("#btn_hetzner_firewall_review", Button).press()
        await wait_until(lambda: "valid JSON array" in str(form.query_one("#hetzner_firewall_form_status", Static).content))
        staging.prepare_firewall_action.assert_not_awaited()
        editor.load_text("[]")
        form.query_one("#btn_hetzner_firewall_review", Button).press()
        review = await _screen(app, HetznerFirewallConfirmation)
        text = str(review.query_one("#modal_description", Static).content)
        assert all(value in text for value in ("staging", "Before", "After", "192.0.2.0/24", "allow no new inbound", "other assigned".capitalize(), "Affected servers · 2"))
        firewall["rules"] = [{**_RULE, "source_ips": ["198.51.100.0/24"]}]
        await _confirm(app, "replace")
        await wait_until(lambda: isinstance(app.screen, HetznerFirewallConfirmation) and app.screen is not review)
        fresh = await _screen(app, HetznerFirewallConfirmation)
        assert "review again" in fresh._title
        assert "198.51.100.0/24" in str(fresh.query_one("#modal_description", Static).content)
        staging.apply_firewall_action.assert_not_awaited()
        await _confirm(app, "replace")
        await wait_until(lambda: staging.apply_firewall_action.await_count == 1)
        call = staging.apply_firewall_action.await_args
        assert call.args == ("set_rules",) and call.kwargs["rules"] == []
        assert call.kwargs["expected"]["before"]["rules"][0]["source_ips"] == ["198.51.100.0/24"]
        primary.apply_firewall_action.assert_not_awaited()


@pytest.mark.asyncio
async def test_demo_masks_editor_and_review_and_restores_exact_draft() -> None:
    app, service, _ = _app()
    _service(service, _firewall())
    async with app.run_test(size=(100, 30)) as pilot:
        screen = await _screen(app, HetznerFirewallsScreen)
        form = await _open(app, screen, "set_rules")
        editor = form.query_one(TextArea)
        draft = json.dumps([{**_RULE, "description": "private-draft"}])
        editor.load_text(draft)
        app.demo_mode = True
        app.redaction_service = RedactionService()
        form.refresh_after_demo_toggle()
        assert editor.read_only and "private-draft" not in editor.text and "192.0.2.0/24" not in editor.text
        app.demo_mode = False
        form.refresh_after_demo_toggle()
        assert not editor.read_only and editor.text == draft
        form.query_one("#btn_hetzner_firewall_review", Button).press()
        review = await _screen(app, HetznerFirewallConfirmation)
        app.demo_mode = True
        review.refresh_after_demo_toggle()
        text = str(review.query_one("#modal_description", Static).content)
        for value in ("private-purpose", "private-draft", "192.0.2.0/24", "role=edge", "private-edge", "4300001"):
            assert value not in text
        await pilot.press("escape")
        await wait_until(lambda: app.screen is screen and not screen._working)
        service.apply_firewall_action.assert_not_awaited()


@pytest.mark.asyncio
async def test_partial_receipt_survives_navigation_and_status_keeps_all_action_ids() -> None:
    app, service, _ = _app(HetznerManagerScreen)
    firewall = _firewall()
    _service(service, firewall, _firewall(4500002, assigned=False))
    receipt = {
        "operation": "remove", "arguments": {"firewall_id": 4500001}, "firewall_id": 4500001,
        "status": "partial", "observed": firewall, "verification": "receipt",
        "acknowledged": True, "complete_actions": False, "actions": [
            {"id": 88001, "command": "remove_firewall", "status": "success"},
            {"id": 88002, "command": "remove_firewall", "status": "error"},
        ],
    }
    service.apply_firewall_action.side_effect = None
    service.apply_firewall_action.return_value = receipt
    service.get_firewall_action_status.return_value = receipt
    async with app.run_test(size=(100, 30)):
        manager = await _screen(app, HetznerManagerScreen)
        manager.action_firewalls()
        screen = await _screen(app, HetznerFirewallsScreen)
        form = await _open(app, screen, "remove")
        form.query_one("#hetzner_firewall_assignment", Select).value = 1
        form.query_one("#btn_hetzner_firewall_review", Button).press()
        await _confirm(app, "remove")
        detail = screen.query_one("#hetzner_firewalls_detail", Static)
        await wait_until(lambda: "Partially applied" in str(detail.content))
        assert "88001" in str(detail.content) and "88002" in str(detail.content)
        assert service.apply_firewall_action.await_args.kwargs["resource"] == {"type": "label_selector", "selector": "role=edge"}
        screen.action_back()
        await _screen(app, HetznerManagerScreen)
        manager.action_firewalls()
        screen = await _screen(app, HetznerFirewallsScreen)
        pending = screen.query_one("#btn_hetzner_firewalls_pending", Button)
        await wait_until(lambda: screen.query_one(DataTable).row_count == 2 and not pending.disabled)
        assert screen.query_one("#btn_hetzner_firewalls_manage", Button).disabled
        screen.query_one(DataTable).move_cursor(row=1)
        await wait_until(lambda: not screen.query_one("#btn_hetzner_firewalls_manage", Button).disabled)
        pending.press()
        modal = await _screen(app, _FirewallChoices)
        modal.query_one("#btn_hetzner_firewall_check_status", Button).press()
        await wait_until(lambda: service.get_firewall_action_status.await_count == 1)
        service.get_firewall_action_status.assert_awaited_once_with(receipt)
        assert service.apply_firewall_action.await_count == 1


@pytest.mark.asyncio
async def test_exact_id_recovery_without_in_memory_receipt_shows_current_state_separately() -> None:
    app, service, _ = _app()
    firewall = _firewall(assigned=False)
    _service(service, firewall)
    receipt = {
        "operation": "delete", "firewall_id": firewall["id"], "status": "unknown", "actions": [],
        "acknowledged": False, "complete_actions": False, "verification": "fixture-proof",
    }
    service.get_firewall_delete_status = AsyncMock(side_effect=[
        {**receipt, "observed": firewall, "terminal": False},
        {**receipt, "observed": None, "terminal": True, "resolution": "provider_state"},
    ])
    async with app.run_test(size=(100, 30)):
        screen = await _screen(app, HetznerFirewallsScreen)
        pending = screen.query_one("#btn_hetzner_firewalls_pending", Button)
        detail = screen.query_one("#hetzner_firewalls_detail", Static)
        for expected in ("Last observed firewall", "The firewall is absent in the original project"):
            await wait_until(lambda: not pending.disabled)
            pending.press()
            modal = await _screen(app, _FirewallChoices)
            button = modal.query_one("#btn_hetzner_firewall_recover_delete", Button)
            assert button.disabled
            modal.query_one("#hetzner_firewall_recovery_id", Input).value = str(firewall["id"])
            await wait_until(lambda: not button.disabled)
            button.press()
            await wait_until(lambda: expected in str(detail.content))
            assert "Outcome unknown" in str(detail.content)
        assert service.get_firewall_delete_status.await_count == 2
        service.get_firewall_delete_status.assert_awaited_with(firewall["id"])
        service.apply_firewall_action.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("first_status", ["success", "error"])
async def test_terminal_partial_receipt_allows_fresh_review_with_previous_action_effects(first_status: str) -> None:
    app, service, _ = _app()
    firewall = _firewall()
    _service(service, firewall)
    service.apply_firewall_action.side_effect = None
    service.apply_firewall_action.return_value = {
        "operation": "set_rules", "arguments": {"firewall_id": 4500001, "rules": []}, "firewall_id": 4500001,
        "status": "partial", "observed": deepcopy(firewall), "verification": "receipt",
        "acknowledged": True, "complete_actions": True, "terminal": True,
        "actions": [
            {"id": 88001, "command": "set_firewall_rules", "status": first_status, "server_ids": [4300001]},
            {"id": 88002, "command": "apply_firewall", "status": "error", "server_ids": [4300002]},
        ],
    }
    async with app.run_test(size=(100, 30)) as pilot:
        screen = await _screen(app, HetznerFirewallsScreen)
        form = await _open(app, screen, "set_rules")
        form.query_one(TextArea).load_text("[]")
        form.query_one("#btn_hetzner_firewall_review", Button).press()
        await _confirm(app, "replace")
        pending = screen.query_one("#btn_hetzner_firewalls_pending", Button)
        await wait_until(lambda: not pending.disabled)
        firewall["rules"] = [{**_RULE, "port": "8443"}]
        form = await _open(app, screen, "set_rules")
        assert json.loads(form.query_one(TextArea).text)[0]["port"] == "8443"
        form.query_one(TextArea).load_text("[]")
        form.query_one("#btn_hetzner_firewall_review", Button).press()
        modal = await _screen(app, HetznerFirewallConfirmation)
        text = str(modal.query_one("#modal_description", Static).content)
        action_order = ("88002", "88001") if first_status == "success" else ("88001", "88002")
        assert text.index(action_order[0]) < text.index(action_order[1]) < text.index("Before")
        assert "4300002" in text and "4300001" in text and "port 8443" in text
        await pilot.press("escape")
        await wait_until(lambda: not pending.disabled)
        assert service.apply_firewall_action.await_count == 1
