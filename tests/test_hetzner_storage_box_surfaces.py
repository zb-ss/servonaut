"""Storage Box surface privacy, selection and local tool policy."""
from __future__ import annotations

import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest
from textual import events
from textual.widgets import Button, DataTable, Input, Select, Static

from servonaut.mcp.tool_schemas import TOOL_SCHEMAS, chat_tool_names
from servonaut.screens._hetzner_storage_box_dialogs import BoxActionForm, BoxChoiceDialog, BoxPasswordDialog, BoxReviewDialog
from servonaut.screens.hetzner_storage_boxes import HetznerStorageBoxesScreen
from servonaut.services.ai_tool_bridge import _LOCAL_TOOL_HANDLERS
from servonaut.services.relay_listener import probe_tool_allowed
from tests._async_bounds import wait_for_screen_ready, wait_until
from tests.test_hetzner_images_screen import _EXTRA, _Host
from tests.test_workspace_reflow import _painted

_FIXTURE_SECRET = "TemporaryFixture2026!"


class _BoxHost(_Host):
    def on_mount(self, event: events.Mount) -> None:
        event.prevent_default()
        self.push_screen(HetznerStorageBoxesScreen())


def _service(service: SimpleNamespace, identity: int, label: str) -> dict:
    box = {
        "id": identity, "name": label, "status": "active", "used_bytes": 200, "capacity_bytes": 10**12,
        "data_bytes": 100, "snapshot_bytes": 100, "access_settings": {}, "snapshot_plan": None,
        "location": "fsn1", "type": "bx11", "username": "backup-user", "server": "box.example.net",
        "type_id": 11, "delete_protected": False,
    }
    service.storage_box_review_scope = AsyncMock(return_value=f"project-{identity}")
    service.list_storage_boxes = AsyncMock(return_value=[box])
    service.get_storage_box = AsyncMock(return_value=box)
    service.list_storage_box_snapshots = AsyncMock(return_value=[])
    service.list_storage_box_subaccounts = AsyncMock(return_value=[])
    service.prepare_storage_box_action = AsyncMock(return_value={
        "operation": "password_reset", "target": str(identity), "box": box, "snapshot": None,
        "subaccount": None, "pricing": None, "impact": None, "arguments": {"box_id": identity},
        "marker": "example-marker", "requires_password": True,
    })
    service.apply_storage_box_action = AsyncMock(return_value={"status": "success", "box_id": identity})
    return box


async def _press(screen, target: str) -> None:
    button = screen.query_one(target, Button)
    await wait_until(lambda: not button.disabled)
    button.press()


@pytest.mark.asyncio
async def test_switching_project_during_masked_entry_drops_password_and_approval() -> None:
    app = _BoxHost()
    _service(app.primary, 401, "primary-box")
    _service(app.extra, 402, "secondary-box")
    app.copy_to_clipboard = Mock()
    async with app.run_test(size=(90, 26)) as pilot:
        screen = await wait_for_screen_ready(app, HetznerStorageBoxesScreen, required=("#storage_boxes_project_select",))
        await _press(screen, "#btn_boxes_inspect")
        await _press(screen, "#btn_boxes_actions")
        choice = await wait_for_screen_ready(app, BoxChoiceDialog, required=("#box_choice_select",))
        choice.query_one("#box_choice_select", Select).value = "password_reset"
        await _press(choice, "#btn_box_continue")
        dialog = await wait_for_screen_ready(app, BoxReviewDialog, required=("#box_review_phrase",))
        assert _FIXTURE_SECRET not in dialog.query_one("#box_review_content", Static).render().plain
        dialog.query_one("#box_review_phrase", Input).value = "apply"
        await _press(dialog, "#btn_box_confirm")
        secret = await wait_for_screen_ready(app, BoxPasswordDialog, required=("#box_secret_input",))
        field = secret.query_one("#box_secret_input", Input)
        field.focus()
        field.value = _FIXTURE_SECRET
        await pilot.press("ctrl+a", "ctrl+c")
        app.copy_to_clipboard.assert_not_called()
        assert field.password and _FIXTURE_SECRET not in field.render_line(0).text
        screen.query_one("#storage_boxes_project_select", Select).value = _EXTRA
        await wait_until(lambda: screen._account == _EXTRA)
        await _press(secret, "#btn_box_secret_submit")
        await wait_until(lambda: not screen._busy)
        assert field.value == ""
    app.primary.apply_storage_box_action.assert_not_awaited()
    app.extra.apply_storage_box_action.assert_not_awaited()


def test_local_box_tool_metadata_contains_no_secret_entry_operands_or_chat_access() -> None:
    tools = {key for key in TOOL_SCHEMAS if "storage_box" in key and key.startswith("hetzner_")}
    assert len(tools) == 8
    assert tools.isdisjoint(chat_tool_names()) and tools.isdisjoint(_LOCAL_TOOL_HANDLERS)
    assert all(not probe_tool_allowed(name) for name in tools)
    schema = {name: TOOL_SCHEMAS[name] for name in tools}
    assert "password" not in json.dumps(schema).lower()


@pytest.mark.asyncio
async def test_snapshot_schedule_review_surfaces_times_and_retention_on_a_narrow_screen() -> None:
    app = _BoxHost()
    box = _service(app.primary, 401, "primary-box")
    _service(app.extra, 402, "secondary-box")
    args = {"box_id": 401, "schedule": {"max_snapshots": 3, "hour": 2, "minute": 5, "day_of_week": None, "day_of_month": None}}
    service = app.primary
    preview = {
        "operation": "snapshot_schedule", "target": "401", "box": box, "snapshot": None, "subaccount": None,
        "pricing": None, "impact": {"previous_schedule": None, "retention": "Older automatic snapshots are removed."},
        "arguments": args, "marker": "example-reference", "requires_password": False,
    }
    service.prepare_storage_box_action.return_value = preview
    async with app.run_test(size=(80, 24)):
        screen = await wait_for_screen_ready(app, HetznerStorageBoxesScreen, required=("#btn_boxes_inspect",))
        await _press(screen, "#btn_boxes_inspect")
        await _press(screen, "#btn_boxes_snapshots")
        chooser = await wait_for_screen_ready(app, BoxChoiceDialog, required=("#box_choice_select",))
        chooser.query_one("#box_choice_select", Select).value = "snapshot_schedule"
        await _press(chooser, "#btn_box_continue")
        form = await wait_for_screen_ready(app, BoxActionForm, required=("#box_form_schedule",))
        form.query_one("#box_form_schedule", Select).value = "on"
        for field, value in (("max_snapshots", "3"), ("hour", "2"), ("minute", "5")):
            form.query_one(f"#box_plan_{field}", Input).value = value
        await _press(form, "#btn_box_form_review")
        review = await wait_for_screen_ready(app, BoxReviewDialog, required=("#box_review_content",))
        description = review.query_one("#box_review_content", Static).render().plain
        assert "Previous schedule Off" in description and "02:05 UTC" in description and "Retain 3 snapshots" in description
        await _press(review, "#btn_box_cancel")
        await wait_until(lambda: not screen._busy)
    service.prepare_storage_box_action.assert_awaited_once_with("snapshot_schedule", **args)
    service.apply_storage_box_action.assert_not_awaited()


@pytest.mark.asyncio
async def test_unknown_monthly_price_review_closes_without_asking_for_a_password() -> None:
    app = _BoxHost()
    _service(app.primary, 401, "primary-box")
    _service(app.extra, 402, "secondary-box")
    service = app.primary
    service.list_storage_box_types = AsyncMock(return_value=[{
        "id": 11, "name": "bx11", "capacity_bytes": 10**12, "prices": [{"location": "fsn1"}],
    }])
    arguments = {"name": "new-backups", "type_id": 11, "location": "fsn1"}
    service.prepare_storage_box_action.return_value = {
        "operation": "create", "target": "new-backups", "arguments": arguments, "requires_password": True,
        "box": None, "snapshot": None, "subaccount": None, "impact": None, "marker": "example-reference",
        "pricing": {"type": "bx11", "capacity_bytes": 10**12, "location": "fsn1", "price_status": "unknown"},
    }

    async with app.run_test(size=(80, 24)) as pilot:
        screen = await wait_for_screen_ready(app, HetznerStorageBoxesScreen, required=("#btn_boxes_create",))
        await _press(screen, "#btn_boxes_create")
        form = await wait_for_screen_ready(app, BoxActionForm, required=("#box_form_type",))
        form.query_one("#box_form_name", Input).value = "new-backups"
        form.query_one("#box_form_type", Select).value = 11
        location = form.query_one("#box_form_location", Select)
        await wait_until(lambda: not location.disabled)
        location.value = "fsn1"
        await _press(form, "#btn_box_form_review")
        review = await wait_for_screen_ready(app, BoxReviewDialog, required=("#box_review_content",))
        content = review.query_one("#box_review_content", Static).render().plain
        assert "Monthly price unknown" in content and "new-backups" in content
        assert not review.query(Input) and [button.id for button in review.query(Button)] == ["btn_box_cancel"]
        await pilot.press("enter")
        await wait_until(lambda: app.screen is screen)
    service.prepare_storage_box_action.assert_awaited_once_with("create", **arguments)
    service.apply_storage_box_action.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("size", [(80, 24), (100, 27)])
async def test_short_workspace_paints_box_inventory_rows(size: tuple[int, int]) -> None:
    app = _BoxHost()
    first = _service(app.primary, 401, "primary-box")
    _service(app.extra, 402, "secondary-box")
    app.primary.list_storage_boxes.return_value = [first, {**first, "id": 499, "name": "another-box"}]
    async with app.run_test(size=size):
        screen = await wait_for_screen_ready(app, HetznerStorageBoxesScreen, required=("#storage_boxes_table",))
        table = screen.query_one("#storage_boxes_table", DataTable)
        await wait_until(lambda: table.row_count == 2 and table.region.height >= 5)
        visible_rows = _painted(app, table)
        assert "401" in visible_rows and "primary-box" in visible_rows
        assert "499" in visible_rows and "another-box" in visible_rows


@pytest.mark.asyncio
async def test_pending_check_labels_box_inventory_as_observation_and_redraws_in_demo() -> None:
    app = _BoxHost()
    box = _service(app.primary, 401, "primary-box")
    _service(app.extra, 402, "secondary-box")
    service = app.primary
    receipt = {"operation": "create", "target": "new-backups", "marker": "example-recovery", "status": "unknown"}
    service.list_pending_storage_box_actions = AsyncMock(return_value=[receipt])
    service.get_storage_box_action_status = AsyncMock(return_value={
        **receipt, "box_id": None, "action_id": None, "observed_box": {**box, "id": 825, "name": "new-backups"},
    })
    async with app.run_test(size=(100, 27)) as pilot:
        screen = await wait_for_screen_ready(app, HetznerStorageBoxesScreen, required=("#btn_boxes_pending",))
        await _press(screen, "#btn_boxes_pending")
        chooser = await wait_for_screen_ready(app, BoxChoiceDialog, required=("#box_choice_select",))
        chooser.query_one("#box_choice_select", Select).value = 0
        await _press(chooser, "#btn_box_continue")
        status = screen.query_one("#storage_boxes_status", Static)
        await wait_until(lambda: "1 Storage Box." in status.render().plain)
        displayed = status.render().plain
        assert "outcome unknown" in displayed and "Current inventory match new-backups (ID 825)" in displayed
        assert "Box ID" not in displayed and "example-recovery" in displayed
        await pilot.press("ctrl+e")
        await wait_until(lambda: "new-backups" not in status.render().plain)
        assert "825" not in status.render().plain and "example-recovery" not in status.render().plain
    service.get_storage_box_action_status.assert_awaited_once_with("create", "new-backups", marker="example-recovery")
    service.apply_storage_box_action.assert_not_awaited()
