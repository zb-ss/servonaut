"""Native volume workspace tests for project, review and receipt boundaries."""

from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock

import pytest
from textual.widgets import Button, DataTable, Input, Select, Static

from servonaut.screens.hetzner_manager import HetznerManagerScreen
from servonaut.screens.hetzner_volume_dialogs import (
    HetznerVolumeActions, HetznerVolumeConfirmation, HetznerVolumeForm, HetznerVolumePending,
)
from servonaut.screens.hetzner_volumes import HetznerVolumesScreen
from servonaut.services.redaction_service import RedactionService
from tests._async_bounds import wait_until
from tests.test_cloud_screens_multi_account import _config, _registry
from tests.test_workspace_cloud_managers import _CloudApp


def _volume(identifier: int = 8100001, **overrides) -> dict:
    return {
        "id": identifier, "name": "private-volume", "size": 20, "location": "fsn1", "status": "available",
        "assignee": None, "attachment_known": True, "delete_protected": False, "linux_device": "/dev/volume-test",
        **overrides,
    }


def _service(service, *volumes: dict) -> None:
    indexed = {volume["id"]: volume for volume in volumes}
    service.list_volumes = AsyncMock(return_value=list(volumes))
    service.list_pending_volume_actions = AsyncMock(return_value=[])
    service.get_volume = AsyncMock(side_effect=indexed.__getitem__)
    service.get_volume_server = AsyncMock(return_value={"id": 801, "name": "private-server", "location": "fsn1"})
    service.list_locations = AsyncMock(return_value=[{"id": 1, "name": "fsn1"}])

    async def prepare(operation: str, **arguments) -> dict:
        return {
            "operation": operation, "target": arguments["name"] if operation == "create" else str(arguments["volume_id"]),
            "arguments": arguments, "volume": indexed.get(arguments.get("volume_id")), "marker": "b" * 32,
            "pricing": {"currency": "USD", "estimated_monthly_total_gross": "5.00", "estimated_monthly_increase_gross": "3.00"},
        }

    async def apply(operation: str, *, expected: dict, **arguments) -> dict:
        return {**expected, "status": "success", "action_id": 9001, "volume_id": arguments.get("volume_id")}

    service.prepare_volume_action = AsyncMock(side_effect=prepare)
    service.apply_volume_action = AsyncMock(side_effect=apply)
    service.get_volume_action_status = AsyncMock()


def _app(screen_type=HetznerVolumesScreen):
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


async def _manage(app, screen, action: str) -> None:
    button = screen.query_one("#btn_hetzner_volumes_manage", Button)
    await wait_until(lambda: not button.disabled)
    button.press()
    modal = await _screen(app, HetznerVolumeActions)
    action_button = modal.query_one(f"#btn_hetzner_volume_{action}", Button)
    assert not action_button.disabled
    action_button.press()


async def _confirm(app, verb: str) -> None:
    modal = await _screen(app, HetznerVolumeConfirmation)
    assert modal._confirm_text == verb
    modal.query_one("#confirm_input", Input).value = verb
    button = modal.query_one("#btn_confirm", Button)
    await wait_until(lambda: not button.disabled)
    button.press()


@pytest.mark.asyncio
async def test_manager_volumes_route_at_narrow_size_and_explicit_empty_project() -> None:
    app, primary, staging = _app(HetznerManagerScreen)
    _service(primary, _volume())
    _service(staging)
    async with app.run_test(size=(100, 30)) as pilot:
        manager = await _screen(app, HetznerManagerScreen)
        await wait_until(lambda: manager.query_one("#hetzner_mgr_table", DataTable).row_count > 0)
        await pilot.press("v")
        screen = await _screen(app, HetznerVolumesScreen)
        table = screen.query_one("#hetzner_volumes_table", DataTable)
        await wait_until(lambda: table.row_count == 1)
        screen.action_inspect()
        detail = screen.query_one("#hetzner_volumes_detail", Static)
        await wait_until(lambda: "Billed allocation" in str(detail.content))
        assert "private-volume" in str(detail.content)
        screen.query_one("#hetzner_volumes_project_select", Select).value = "staging"
        status = screen.query_one("#hetzner_volumes_status", Static)
        await wait_until(lambda: "No volumes in this project." in str(status.content))
        assert table.row_count == 0 and "private-volume" not in str(detail.content)
        assert screen.query_one("#btn_hetzner_volumes_manage", Button).disabled
        staging.get_volume.assert_not_awaited()


@pytest.mark.asyncio
async def test_stale_project_load_does_not_replace_current_inventory() -> None:
    app, primary, staging = _app()
    _service(primary, _volume(name="late-primary"))
    _service(staging, _volume(8200001, name="current-staging"))
    started, release, finished = asyncio.Event(), asyncio.Event(), asyncio.Event()

    async def delayed_inventory():
        started.set()
        try:
            await release.wait()
        except asyncio.CancelledError:
            await release.wait()
        finally:
            finished.set()
        return [_volume(name="late-primary")]

    primary.list_volumes.side_effect = delayed_inventory
    async with app.run_test(size=(100, 30)):
        await asyncio.wait_for(started.wait(), timeout=5)
        screen = await _screen(app, HetznerVolumesScreen)
        assert screen.query_one("#hetzner_volumes_busy").is_active
        screen.query_one("#hetzner_volumes_project_select", Select).value = "staging"
        await wait_until(lambda: screen._selected_id() == 8200001)
        release.set()
        await asyncio.wait_for(finished.wait(), timeout=5)
        assert screen._selected_id() == 8200001
        staging.list_volumes.side_effect = ValueError("private-provider-target")
        screen.action_refresh()
        status = screen.query_one("#hetzner_volumes_status", Static)
        await wait_until(lambda: "Could not load volumes" in str(status.content))
        assert "private-provider-target" in str(status.content)
        app.demo_mode = True
        app.redaction_service = RedactionService()
        screen.refresh_after_demo_toggle()
        assert "private-provider-target" not in str(status.content)


@pytest.mark.asyncio
async def test_grow_reviews_allocation_cost_and_guest_filesystem_after_locally_refusing_shrink() -> None:
    app, _, staging = _app()
    _service(app.hetzner_service)
    _service(staging, _volume(8200001, location="hel1"))
    async with app.run_test(size=(100, 30)):
        screen = await _screen(app, HetznerVolumesScreen)
        screen.query_one("#hetzner_volumes_project_select", Select).value = "staging"
        await wait_until(lambda: screen._selected_id() == 8200001)
        await _manage(app, screen, "grow")
        form = await _screen(app, HetznerVolumeForm)
        size = form.query_one("#hetzner_volume_size", Input)
        size.value = "19"
        form.query_one("#btn_hetzner_volume_review", Button).press()
        error = form.query_one("#hetzner_volume_form_error", Static)
        await wait_until(lambda: "Volumes cannot shrink" in str(error.content))
        await wait_until(lambda: error.region.height > 0 and form.find_widget(error).clip.contains_region(error.region))
        staging.prepare_volume_action.assert_not_awaited()
        size.value = "50"
        app.demo_mode = True
        app.redaction_service = RedactionService()
        form.refresh_after_demo_toggle()
        assert size.password and size.value == "50"
        form.query_one("#btn_hetzner_volume_review", Button).press()
        modal = await _screen(app, HetznerVolumeConfirmation)
        description = modal.query_one("#modal_description", Static)
        assert "20 GB → 50 GB" in str(description.content)
        assert "hel1" in str(description.content) and "3.00 USD" in str(description.content) and "5.00 USD" in str(description.content)
        assert "private-volume" not in str(description.content) and "b" * 32 not in str(description.content)
        assert any("filesystem separately inside the guest" in item for item in modal._consequences)
        await _confirm(app, "grow")
        await wait_until(lambda: staging.apply_volume_action.await_count == 1)
        call = staging.apply_volume_action.await_args
        assert call.args == ("grow",) and call.kwargs["volume_id"] == 8200001 and call.kwargs["size"] == 50
        assert call.kwargs["expected"]["marker"] == "b" * 32
        app.hetzner_service.apply_volume_action.assert_not_awaited()


@pytest.mark.asyncio
async def test_attachment_prechecks_region_and_offers_explicit_filesystem_preservation() -> None:
    app, service, _ = _app()
    _service(service, _volume())
    prepare = service.prepare_volume_action.side_effect
    async with app.run_test(size=(160, 50)):
        screen = await _screen(app, HetznerVolumesScreen)
        await _manage(app, screen, "attach")
        form = await _screen(app, HetznerVolumeForm)
        field = form.query_one("#hetzner_volume_server", Input)
        field.value = "private-server"
        app.demo_mode = True
        app.redaction_service = RedactionService()
        form.refresh_after_demo_toggle()
        assert field.password and field.value == "private-server"
        service.prepare_volume_action.side_effect = ValueError("The volume and server must be in the same Hetzner location.")
        form.query_one("#btn_hetzner_volume_review", Button).press()
        status = screen.query_one("#hetzner_volumes_status", Static)
        await wait_until(lambda: "Could not complete" in str(status.content))
        service.apply_volume_action.assert_not_awaited()
        service.get_volume_server.assert_awaited_once_with("private-server")
        service.prepare_volume_action.assert_awaited_once_with("attach", volume_id=8100001, server_id=801)
        service.prepare_volume_action.side_effect = prepare
        await _manage(app, screen, "attach")
        form = await _screen(app, HetznerVolumeForm)
        form.query_one("#hetzner_volume_server", Input).value = "private-server"
        form.query_one("#btn_hetzner_volume_review", Button).press()
        modal = await _screen(app, HetznerVolumeConfirmation)
        assert "The existing volume filesystem is preserved." in modal._consequences
        await _confirm(app, "attach")
        await wait_until(lambda: service.apply_volume_action.await_count == 1)
        applied = service.apply_volume_action.await_args
        assert applied.args == ("attach",) and applied.kwargs["expected"]["arguments"] == {"volume_id": 8100001, "server_id": 801}


@pytest.mark.asyncio
async def test_create_from_empty_inventory_reviews_location_quote_and_does_not_format() -> None:
    app, service, _ = _app()
    _service(service)
    async with app.run_test(size=(100, 30)):
        screen = await _screen(app, HetznerVolumesScreen)
        new = screen.query_one("#btn_hetzner_volumes_create", Button)
        await wait_until(lambda: not new.disabled)
        new.press()
        form = await _screen(app, HetznerVolumeForm)
        form.query_one("#hetzner_volume_name", Input).value = "new-volume"
        form.query_one("#hetzner_volume_size", Input).value = "50"
        form.query_one("#hetzner_volume_location", Select).value = "fsn1"
        form.query_one("#btn_hetzner_volume_review", Button).press()
        modal = await _screen(app, HetznerVolumeConfirmation)
        description = str(modal.query_one("#modal_description", Static).content)
        assert "Location fsn1" in description and "50 GB" in description and "5.00 USD" in description
        service.apply_volume_action.assert_not_awaited()
        await _confirm(app, "create")
        await wait_until(lambda: service.apply_volume_action.await_count == 1)
        review = service.apply_volume_action.await_args.kwargs["expected"]
        assert review["arguments"] == {"name": "new-volume", "size": 50, "location": "fsn1"}


@pytest.mark.asyncio
async def test_pending_volume_only_blocks_that_target_and_status_reads_bound_marker() -> None:
    app, service, _ = _app()
    _service(service, _volume(), _volume(8100002, delete_protected=True))
    marker = "a" * 32
    receipt = {"operation": "grow", "target": "8100001", "marker": marker, "status": "pending", "volume_id": 8100001}
    service.list_pending_volume_actions.return_value = [receipt]
    service.get_volume_action_status.return_value = {**receipt, "status": "success"}
    async with app.run_test(size=(100, 30)):
        screen = await _screen(app, HetznerVolumesScreen)
        pending = screen.query_one("#btn_hetzner_volumes_pending", Button)
        await wait_until(lambda: not pending.disabled)
        assert screen.query_one("#btn_hetzner_volumes_manage", Button).disabled
        screen.query_one("#hetzner_volumes_table", DataTable).move_cursor(row=1)
        manage = screen.query_one("#btn_hetzner_volumes_manage", Button)
        await wait_until(lambda: not manage.disabled)
        manage.press()
        actions = await _screen(app, HetznerVolumeActions)
        assert actions.query_one("#btn_hetzner_volume_delete", Button).disabled
        assert not actions.query_one("#btn_hetzner_volume_unprotect", Button).disabled
        actions.action_back()
        await wait_until(lambda: app.screen is screen and not pending.disabled)
        pending.press()
        modal = await _screen(app, HetznerVolumePending)
        modal.query_one("#btn_hetzner_volume_pending_0", Button).press()
        await wait_until(lambda: service.get_volume_action_status.await_count == 1)
        service.get_volume_action_status.assert_awaited_once_with("grow", "8100001", marker=marker)
        service.apply_volume_action.assert_not_awaited()


@pytest.mark.asyncio
async def test_failed_create_keeps_name_fenced_but_allows_reviewed_orphan_cleanup() -> None:
    app, service, _ = _app()
    _service(service, _volume())
    receipt = {
        "operation": "create", "target": "private-volume", "marker": "c" * 32,
        "status": "unknown", "volume_id": 8100001, "accepted": True,
    }
    service.list_pending_volume_actions.return_value = [receipt]
    async with app.run_test(size=(100, 30)):
        screen = await _screen(app, HetznerVolumesScreen)
        pending = screen.query_one("#btn_hetzner_volumes_pending", Button)
        await wait_until(lambda: not pending.disabled)
        assert screen.query_one("#btn_hetzner_volumes_manage", Button).disabled

        service.list_pending_volume_actions.return_value = [{
            **receipt, "status": "failed", "action_status": "error", "requires_reconciliation": True,
        }]
        screen.action_refresh()
        await wait_until(lambda: not pending.disabled)
        assert screen._blocked(screen._project(), "create", receipt["target"])
        await _manage(app, screen, "delete")
        service.apply_volume_action.assert_not_awaited()
        await _confirm(app, "delete")
        await wait_until(lambda: service.apply_volume_action.await_count == 1)
        call = service.apply_volume_action.await_args
        assert call.args == ("delete",) and call.kwargs["volume_id"] == 8100001
