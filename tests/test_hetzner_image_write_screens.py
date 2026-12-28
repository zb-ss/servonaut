"""Pilot coverage for project-scoped image writes and recovery."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, call

import pytest
from textual.widgets import Button, Checkbox, DataTable, Input, Select, Static, TextArea

from servonaut.screens._hetzner_image_write import ImageWrite, check_image_write, image_writes, redact_write_result
from servonaut.screens.confirm_action import ConfirmActionScreen
from servonaut.screens.hetzner_create import HetznerCreateScreen
from servonaut.screens.hetzner_image_dialogs import (
    HetznerImageActionsModal,
    HetznerImageMetadataModal,
    HetznerImageReceiptsModal,
    HetznerRebuildTargetModal,
    HetznerSnapshotCreateModal,
)
from servonaut.services.hetzner_service import HetznerError, HetznerImageNotFoundError
from servonaut.widgets.dialogs import DialogBody
from tests._async_bounds import wait_for_screen_ready, wait_until
from tests.test_hetzner_images_screen import _EXTRA, _PRIMARY, _PROJECT, _Host, _image, _ready, _rows, _text
from tests.test_workspace_reflow import _painted


async def _press(app: _Host, selector: str) -> None:
    button = app.screen.query_one(selector, Button)
    await wait_until(lambda: not button.disabled)
    button.press()


async def _confirm(app: _Host, phrase: str) -> ConfirmActionScreen:
    dialog = await wait_for_screen_ready(app, ConfirmActionScreen, required=("#confirm_input",))
    dialog.query_one("#confirm_input", Input).value = phrase
    await _press(app, "#btn_confirm")
    return dialog


def _writes(service: SimpleNamespace) -> None:
    service.update_server_image = AsyncMock(return_value={"status": "success", "image_id": 51847})
    service.set_server_image_protection = AsyncMock(return_value={"status": "success", "image_id": 51847})
    service.delete_server_image = AsyncMock(return_value={"status": "success", "image_id": 51847})
    service.convert_backup_to_snapshot = AsyncMock(return_value={"status": "success", "image_id": 51847})
    service.get_snapshot_price = AsyncMock(return_value=None)


def test_unknown_clone_presents_the_observed_candidate_with_demo_redaction() -> None:
    redact = Mock(return_value="hidden-server-id")
    app = SimpleNamespace(demo_mode=False, redaction_service=SimpleNamespace(redact_identifier=redact))
    write = ImageWrite(
        "clone", {"name": "snapshot-clone"},
        {"status": "unknown", "server_id": None, "accepted": None, "observed_server_id": 873241},
        SimpleNamespace(),
    )

    message = redact_write_result(app, write)
    assert "Outcome unknown." in message
    assert "Observed server ID: 873241" in message
    assert "Server: 873241" not in message
    assert write.unresolved

    app.demo_mode = True
    redacted_message = redact_write_result(app, write)
    assert "Observed server ID: hidden-server-id" in redacted_message
    assert "873241" not in redacted_message
    redact.assert_called_once_with("873241")


@pytest.mark.asyncio
async def test_snapshot_cancel_then_pending_waits_without_submitting_again() -> None:
    app = _Host()
    svc = app.extra
    svc.get_snapshot_source = AsyncMock(return_value={"id": "413", "name": "web-1"})
    svc.get_snapshot_price = AsyncMock(return_value={
        "currency": "EUR", "monthly_price_per_gb_gross": "0.02",
    })
    receipt = {"status": "pending", "image_id": 71, "action_id": 72, "marker": "example-marker"}
    svc.create_snapshot = AsyncMock(return_value=receipt)
    released = asyncio.Event()

    async def wait_for_snapshot(*args: object, **kwargs: object) -> dict:
        await released.wait()
        return {**receipt, "status": "success", "image": _image(71)}

    svc.wait_for_snapshot = AsyncMock(side_effect=wait_for_snapshot)
    async with app.run_test(size=(80, 24)) as pilot:
        await _ready(app)
        form = HetznerSnapshotCreateModal(_EXTRA, 413, "web-1", svc, lambda: True)
        await app.push_screen(form)
        form.query_one("#hetzner_snapshot_description", Input).value = "Before upgrade"
        await _press(app, "#btn_hetzner_snapshot_review")
        review = await wait_for_screen_ready(app, ConfirmActionScreen, required=("#modal_description",))
        preview = review.query_one("#modal_description", Static)
        assert _EXTRA in preview.render().plain
        assert "Before upgrade" in preview.render().plain
        assert "Recovery reference: example-marker" in preview.render().plain
        await pilot.press("ctrl+e")
        await wait_until(lambda: app.demo_mode)
        assert "example-marker" not in preview.render().plain
        await pilot.press("ctrl+e")
        await wait_until(lambda: not app.demo_mode)
        assert "0.02 EUR/GB" in str(review._consequences)
        assert "Attached volumes are excluded" in str(review._consequences)
        await _press(app, "#btn_cancel")
        await wait_for_screen_ready(app, form)
        svc.create_snapshot.assert_not_awaited()

        svc.get_snapshot_price.side_effect = [
            {"currency": "EUR", "monthly_price_per_gb_gross": "0.02"},
            {"currency": "EUR", "monthly_price_per_gb_gross": "0.03"},
        ]
        await _press(app, "#btn_hetzner_snapshot_review")
        await _confirm(app, "snapshot")
        await wait_until(lambda: "price changed" in form.query_one("#hetzner_snapshot_status", Static).render().plain)
        svc.create_snapshot.assert_not_awaited()
        svc.get_snapshot_price.side_effect = None

        await _press(app, "#btn_hetzner_snapshot_review")
        await _confirm(app, "snapshot")
        await wait_until(lambda: svc.wait_for_snapshot.await_count == 1)
        assert form.query_one("#btn_hetzner_snapshot_review", Button).disabled
        svc.create_snapshot.assert_awaited_once_with(413, "Before upgrade", labels=None, marker="example-marker")
        assert svc.prepare_image_recovery.await_args_list[-2:] == [
            call("create", server_id=413, marker=None),
            call("create", server_id=413, marker="example-marker"),
        ]
        svc.wait_for_snapshot.assert_awaited_once_with(
            413, initial=receipt, image_id=71, action_id=72, marker="example-marker",
        )
        released.set()
        await wait_until(
            lambda: "Image: 71" in form.query_one("#hetzner_snapshot_status", Static).render().plain,
        )


@pytest.mark.asyncio
async def test_failed_snapshot_receipt_requires_readback_before_new_review() -> None:
    app = _Host()
    svc = app.extra
    failed = {"status": "failed", "image_id": 71, "action_id": 72, "marker": "example-marker"}
    svc.get_snapshot_source = AsyncMock(return_value={"id": "413", "name": "web-1"})
    svc.get_snapshot_price = AsyncMock(return_value=None)
    svc.create_snapshot = AsyncMock(return_value=failed)
    svc.get_snapshot_status = AsyncMock(return_value=failed)
    svc.get_server_image.side_effect = [_image(71), HetznerImageNotFoundError(71)]
    async with app.run_test(size=(100, 27)):
        await _ready(app)
        form = HetznerSnapshotCreateModal(_EXTRA, 413, "web-1", svc, lambda: True)
        await app.push_screen(form)
        form.query_one("#hetzner_snapshot_description", Input).value = "Before upgrade"
        await _press(app, "#btn_hetzner_snapshot_review")
        await _confirm(app, "snapshot")
        status = form.query_one("#hetzner_snapshot_status", Static)
        review = form.query_one("#btn_hetzner_snapshot_review", Button)
        await wait_until(lambda: "resource ID was returned" in status.render().plain)
        assert review.disabled

        await _press(app, "#btn_hetzner_snapshot_check")
        await wait_until(lambda: svc.get_server_image.await_count == 1 and "resource ID was returned" in status.render().plain)
        assert review.disabled
        await _press(app, "#btn_hetzner_snapshot_check")
        await wait_until(lambda: "No matching resource was found" in status.render().plain)
        await wait_until(lambda: not review.disabled)
        svc.create_snapshot.assert_awaited_once()

        await _press(app, "#btn_hetzner_snapshot_review")
        await wait_for_screen_ready(app, ConfirmActionScreen)
        # Closing the app with this new review open neither crashes nor submits it.
    svc.create_snapshot.assert_awaited_once()


@pytest.mark.asyncio
async def test_failed_snapshot_without_image_id_waits_for_service_reconciliation() -> None:
    app = _Host()
    service = app.extra
    failed = {
        "status": "failed", "server_id": 413, "image_id": None, "marker": "example-marker",
        "requires_reconciliation": True,
    }
    service.get_snapshot_source = AsyncMock(return_value={"id": "413", "name": "web-1"})
    service.get_snapshot_price = AsyncMock(return_value=None)
    service.create_snapshot = AsyncMock(return_value=failed)
    service.get_snapshot_status = AsyncMock(side_effect=[
        failed,
        {**failed, "requires_reconciliation": False, "failure_reconciled": True},
    ])
    async with app.run_test(size=(80, 24)):
        await _ready(app)
        form = HetznerSnapshotCreateModal(_EXTRA, 413, "web-1", service, lambda: True)
        await app.push_screen(form)
        form.query_one("#hetzner_snapshot_description", Input).value = "Before upgrade"
        await _press(app, "#btn_hetzner_snapshot_review")
        await _confirm(app, "snapshot")
        status = form.query_one("#hetzner_snapshot_status", Static)
        review = form.query_one("#btn_hetzner_snapshot_review", Button)
        check = form.query_one("#btn_hetzner_snapshot_check", Button)
        await wait_until(lambda: "A resource may still exist" in status.render().plain and not check.disabled)
        assert review.disabled

        await _press(app, "#btn_hetzner_snapshot_check")
        await wait_until(lambda: service.get_snapshot_status.await_count == 1 and not check.disabled)
        assert review.disabled
        await _press(app, "#btn_hetzner_snapshot_check")
        await wait_until(lambda: not review.disabled)
        assert "No matching resource was found" in status.render().plain

    service.create_snapshot.assert_awaited_once()
    service.get_server_image.assert_not_awaited()
    assert service.get_snapshot_status.await_args_list == [
        call(413, action_id=None, image_id=None, marker="example-marker"),
        call(413, action_id=None, image_id=None, marker="example-marker"),
    ]


@pytest.mark.asyncio
async def test_failed_clone_with_resource_id_unlocks_only_after_exact_not_found() -> None:
    class _MissingServer(Exception):
        code = "not_found"

    app = _Host()
    svc = app.extra
    failed = {"status": "failed", "image_id": 51847, "server_id": 73, "action_id": 72}
    svc.get_clone_status = AsyncMock(return_value=failed)
    svc.get_snapshot_source = AsyncMock(side_effect=[{"id": "73"}, _MissingServer()])
    write = ImageWrite("clone", {"name": "example-clone", "image_id": 51847}, failed, svc)
    assert write.unresolved
    assert (await check_image_write(write)).unresolved
    reconciled = await check_image_write(write)
    assert not reconciled.unresolved and reconciled.failure_reconciled
    assert reconciled.result["server_id"] == 73
    assert svc.get_snapshot_source.await_count == 2


@pytest.mark.asyncio
async def test_image_confirmation_aborts_when_selected_project_changes() -> None:
    app = _Host()
    _writes(app.primary)
    _writes(app.extra)
    async with app.run_test(size=(100, 27)):
        screen = await _ready(app)
        await wait_until(lambda: len(_rows(screen)) == 1)
        await _press(app, "#btn_hetzner_images_manage")
        await wait_for_screen_ready(app, HetznerImageActionsModal)
        await _press(app, "#btn_hetzner_images_delete")
        await wait_for_screen_ready(app, ConfirmActionScreen)
        screen.query_one(_PROJECT, Select).value = _EXTRA
        await wait_until(lambda: "backup" in str(_rows(screen)))
        await _confirm(app, "delete")
        await wait_for_screen_ready(app, screen)
        app.primary.delete_server_image.assert_not_awaited()
        app.extra.delete_server_image.assert_not_awaited()


@pytest.mark.asyncio
async def test_protected_image_refused_and_conversion_checks_status_with_reads() -> None:
    app = _Host()
    _writes(app.primary)
    _writes(app.extra)
    app.primary.get_server_image.return_value = _image(51847, delete_protected=True)
    app.extra.convert_backup_to_snapshot.return_value = {"status": "unknown", "image_id": 51847}
    async with app.run_test(size=(100, 27)):
        screen = await _ready(app)
        await wait_until(lambda: len(_rows(screen)) == 1)
        await _press(app, "#btn_hetzner_images_manage")
        dialog = await wait_for_screen_ready(app, HetznerImageActionsModal)
        assert dialog.query_one("#btn_hetzner_images_delete", Button).disabled
        assert dialog.query_one("#btn_hetzner_images_convert", Button).disabled
        await _press(app, "#btn_hetzner_images_actions_back")
        await wait_for_screen_ready(app, screen)

        screen.query_one(_PROJECT, Select).value = _EXTRA
        await wait_until(lambda: "backup" in str(_rows(screen)))
        await _press(app, "#btn_hetzner_images_manage")
        await wait_for_screen_ready(app, HetznerImageActionsModal)
        await _press(app, "#btn_hetzner_images_convert")
        review = await wait_for_screen_ready(app, ConfirmActionScreen)
        assert any(
            "Estimated monthly storage charge unknown" in line.render().plain
            for line in review.query(".consequence_item")
        )
        await _confirm(app, "convert")
        await wait_until(lambda: "Outcome unknown" in _text(screen, "#hetzner_images_status"))
        app.extra.convert_backup_to_snapshot.assert_awaited_once_with(image_id=51847)
        app.extra.get_server_image.return_value = _image(51847)
        app.extra.list_server_images.return_value = [_image(51847)]
        await _press(app, "#btn_hetzner_images_manage")
        await wait_until(lambda: "snapshot" in str(_rows(screen)))
        app.extra.convert_backup_to_snapshot.assert_awaited_once()
        app.primary.convert_backup_to_snapshot.assert_not_awaited()


@pytest.mark.asyncio
async def test_image_metadata_edit_reviews_clear_and_replace_in_the_selected_project() -> None:
    app = _Host()
    _writes(app.primary)
    _writes(app.extra)
    app.extra.get_server_image.return_value = _image(51847, type="backup", labels={"old": "value"})
    async with app.run_test(size=(100, 27)) as pilot:
        screen = await _ready(app)
        await wait_until(lambda: len(_rows(screen)) == 1)
        screen.query_one(_PROJECT, Select).value = _EXTRA
        await wait_until(lambda: "backup" in str(_rows(screen)))
        await _press(app, "#btn_hetzner_images_manage")
        await wait_for_screen_ready(app, HetznerImageActionsModal)
        await _press(app, "#btn_hetzner_images_edit")
        form = await wait_for_screen_ready(app, HetznerImageMetadataModal)
        form.query_one("#hetzner_image_change_description", Checkbox).value = True
        form.query_one("#hetzner_image_description", Input).value = ""
        form.query_one("#hetzner_image_change_labels", Checkbox).value = True
        form.query_one("#hetzner_image_labels", TextArea).load_text("purpose=upgrade")
        await _press(app, "#btn_hetzner_image_edit_review")
        review = await wait_for_screen_ready(app, ConfirmActionScreen)
        description = review.query_one("#modal_description", Static)
        body = description.render().plain
        assert _EXTRA in body and "New description: (clear)" in body and "purpose=upgrade" in body
        assert app.focused is review.query_one("#confirm_input", Input)
        await pilot.press("ctrl+e")
        await wait_until(lambda: app.demo_mode)
        masked = description.render().plain
        for value in (_EXTRA, "51847", "Base [bold] image", "purpose", "upgrade"):
            assert value not in masked
        await _confirm(app, "save")
        await wait_until(lambda: app.extra.update_server_image.await_count == 1)
        app.extra.update_server_image.assert_awaited_once_with(
            image_id=51847, description="", labels={"purpose": "upgrade"},
        )
        app.primary.update_server_image.assert_not_awaited()


@pytest.mark.asyncio
async def test_pending_receipt_does_not_block_actions_on_another_image() -> None:
    app = _Host()
    svc = app.primary
    _writes(svc)
    first = _image(51847)
    second = _image(62840, type="backup", description="Other image")
    svc.list_server_images.return_value = [first, second]
    svc.delete_server_image.return_value = {"status": "unknown", "image_id": 51847}
    svc.convert_backup_to_snapshot.return_value = {"status": "unknown", "image_id": 62840}
    first_absent = False

    async def image_detail(identifier: int) -> dict:
        if identifier == 51847 and first_absent:
            raise HetznerImageNotFoundError(identifier)
        return first if identifier == 51847 else second

    svc.get_server_image.side_effect = image_detail
    async with app.run_test(size=(80, 24)) as pilot:
        screen = await _ready(app)
        await wait_until(lambda: len(_rows(screen)) == 2)
        await _press(app, "#btn_hetzner_images_manage")
        await wait_for_screen_ready(app, HetznerImageActionsModal)
        await _press(app, "#btn_hetzner_images_delete")
        await _confirm(app, "delete")
        await wait_until(lambda: "Outcome unknown" in _text(screen, "#hetzner_images_status"))

        table = screen.query_one("#hetzner_images_table", DataTable)
        table.move_cursor(row=1)
        await pilot.pause()
        assert "62840" in _painted(app, table)
        await _press(app, "#btn_hetzner_images_manage")
        await wait_for_screen_ready(app, HetznerImageActionsModal)
        await _press(app, "#btn_hetzner_images_convert")
        await _confirm(app, "convert")
        await wait_until(lambda: svc.convert_backup_to_snapshot.await_count == 1)
        first_absent = True
        svc.list_server_images.return_value = [second]
        screen.action_refresh()
        await wait_until(lambda: table.row_count == 1)

        await _press(app, "#btn_hetzner_images_pending")
        chooser = await wait_for_screen_ready(app, HetznerImageReceiptsModal)
        assert "Delete · image 51847" in chooser.query_one("#btn_hetzner_receipt_0", Button).label.plain
        assert "Convert backup · image 62840" in chooser.query_one("#btn_hetzner_receipt_1", Button).label.plain
        await _press(app, "#btn_hetzner_receipt_0")
        await wait_for_screen_ready(app, screen)
        await wait_until(lambda: table.row_count == 1 and not screen._managing)
        svc.delete_server_image.assert_awaited_once_with(image_id=51847)
        svc.convert_backup_to_snapshot.assert_awaited_once_with(image_id=62840)
        assert len(screen._project_receipts()) == 1

        svc.list_pending_image_actions.side_effect = HetznerError("Local recovery journal unavailable.")
        await _press(app, "#btn_hetzner_images_pending")
        chooser = await wait_for_screen_ready(app, HetznerImageReceiptsModal)
        assert "Convert backup · image 62840" in chooser.query_one("#btn_hetzner_receipt_0", Button).label.plain
        assert "Could not load saved operations" in _text(screen, "#hetzner_images_status")
        await _press(app, "#btn_hetzner_receipts_back")
        await wait_for_screen_ready(app, screen)


@pytest.mark.asyncio
@pytest.mark.parametrize("operation", ["create", "clone"])
async def test_saved_paid_receipt_is_available_without_inventory_or_session(operation: str) -> None:
    app = _Host()
    service = app.extra
    marker = "example-recovery-reference"
    is_snapshot = operation == "create"
    receipt = {
        "operation": operation, "status": "unknown", "marker": marker,
        "server_id": 413 if is_snapshot else None, "image_id": None if is_snapshot else 51847,
        "name": None if is_snapshot else "example-clone", "action_id": None,
    }
    completed = {**receipt, "status": "success"}
    if is_snapshot:
        completed["image_id"] = 7143
        result_id = "Image: 7143"
    else:
        completed["server_id"] = 7283
        result_id = "Server: 7283"
    service.list_pending_image_actions.return_value = [receipt]
    service.list_server_images.return_value = []
    service.get_snapshot_status = AsyncMock(return_value=completed)
    service.get_clone_status = AsyncMock(return_value=completed)
    service.create_snapshot = AsyncMock()
    service.clone_from_snapshot = AsyncMock()
    refresh_started, finish_refresh = asyncio.Event(), asyncio.Event()

    async def refreshed_inventory() -> list[dict]:
        refresh_started.set()
        await finish_refresh.wait()
        return [_image(7143)]

    async with app.run_test(size=(80, 24)) as pilot:
        screen = await _ready(app)
        assert not image_writes(app)
        status_id = "#hetzner_images_status"
        pending_id = "#btn_hetzner_images_pending"
        await wait_until(lambda: len(_rows(screen)) == 1)
        await _press(app, pending_id)
        await wait_until(lambda: "No pending operations" in _text(screen, status_id))
        service.list_pending_image_actions.assert_not_awaited()

        select = screen.query_one(_PROJECT, Select)
        select.value = _EXTRA
        await wait_until(lambda: "No snapshots or backups" in _text(screen, status_id))
        pending = screen.query_one(pending_id, Button)
        assert screen.region.contains_region(pending.region)
        await _press(app, pending_id)
        chooser = await wait_for_screen_ready(app, HetznerImageReceiptsModal)
        target = chooser.query_one("#btn_hetzner_receipt_0", Button)
        acknowledge = chooser.query_one("#btn_hetzner_acknowledge_0", Button)
        assert acknowledge.display
        reference = chooser.query_one("#hetzner_receipt_reference_0", Static)
        expected_target = "Create snapshot · server 413" if is_snapshot else "Launch · image 51847 · example-clone"
        assert expected_target in target.label.plain
        assert marker in reference.render().plain
        target.focus()
        await wait_until(lambda: app.focused is target)
        await pilot.press("ctrl+e" if is_snapshot else "ctrl+shift+d")
        await wait_until(lambda: app.demo_mode)
        assert marker not in reference.render().plain
        assert not acknowledge.display
        assert ("413" if is_snapshot else "51847") not in target.label.plain
        assert "example-clone" not in target.label.plain

        select.value = _PRIMARY
        await wait_until(lambda: len(_rows(screen)) == 1)
        await _press(app, "#btn_hetzner_receipt_0")
        await wait_for_screen_ready(app, screen)
        service.get_snapshot_status.assert_not_awaited()
        service.get_clone_status.assert_not_awaited()

        select.value = _EXTRA
        await wait_until(lambda: "No snapshots or backups" in _text(screen, status_id))
        await _press(app, pending_id)
        await wait_for_screen_ready(app, HetznerImageReceiptsModal)
        await pilot.press("ctrl+e")
        await wait_until(lambda: not app.demo_mode)
        service.list_server_images.side_effect = refreshed_inventory
        await _press(app, "#btn_hetzner_receipt_0")
        await wait_until(refresh_started.is_set)
        finish_refresh.set()
        await wait_until(lambda: len(_rows(screen)) == 1)
        status = _text(screen, status_id)
        assert "Operation completed." in status
        assert marker in status and result_id in status
        await pilot.press("ctrl+e")
        await wait_until(lambda: app.demo_mode)
        status = _text(screen, status_id)
        assert "Operation completed." in status
        assert marker not in status and result_id not in status
        assert all(marker not in note.message for note in app._notifications)
        await pilot.press("ctrl+e")
        await wait_until(lambda: not app.demo_mode)
        status = _text(screen, status_id)
        assert "Operation completed." in status
        assert marker in status and result_id in status
        screen.action_refresh()
        await wait_until(lambda: _text(screen, status_id) == "1 image.")

    if is_snapshot:
        service.get_snapshot_status.assert_awaited_once_with(413, action_id=None, image_id=None, marker=marker)
        service.get_clone_status.assert_not_awaited()
    else:
        service.get_clone_status.assert_awaited_once_with(
            "example-clone", server_id=None, action_id=None, image_id=51847, marker=marker,
        )
        service.get_snapshot_status.assert_not_awaited()
    service.create_snapshot.assert_not_awaited()
    service.clone_from_snapshot.assert_not_awaited()


@pytest.mark.asyncio
async def test_clone_wizard_pins_project_and_filters_server_types() -> None:
    app = _Host()
    svc = app.extra
    selected = _image(51847, architecture="arm", disk_size=40)
    svc.get_server_image.return_value = selected
    svc.list_server_types = AsyncMock(return_value=[
        {"name": "cx22", "architecture": "x86", "disk_gb": 40},
        {"name": "cax11", "architecture": "arm", "disk_gb": 40},
        {"name": "example-arm", "architecture": "arm", "disk_gb": 20},
    ])
    svc.list_locations = AsyncMock(return_value=[{"name": "hel1"}])
    svc.list_ssh_keys = AsyncMock(return_value=[{"id": 88, "name": "example-key"}])
    svc.get_clone_ssh_keys = AsyncMock(return_value=[{"id": 88, "name": "example-key"}])
    svc.image_clone_defaults = Mock(return_value=("cax11", "hel1"))
    svc.get_clone_price = AsyncMock(return_value={
        "currency": "EUR", "hourly_price_gross": None, "monthly_price_gross": "6.25",
    })
    svc.clone_from_snapshot = AsyncMock(return_value={"status": "pending", "action_id": 17})
    app.accounts.settings.return_value = app.config_manager.get().hetzner
    async with app.run_test(size=(100, 27)) as pilot:
        await _ready(app)
        wizard = HetznerCreateScreen(_EXTRA, source_image=selected)
        await app.push_screen(wizard)
        picker = wizard.query_one("#hetzner_create_account_select", Select)
        assert picker.value == _EXTRA and picker.disabled
        types = wizard.query_one("#hetzner_types_table", DataTable)
        keys = wizard.query_one("#hetzner_keys_table", DataTable)
        await wait_until(lambda: types.row_count == 1 and keys.row_count == 1)
        assert types.get_row_at(0)[0] == "cax11"
        wizard.query_one("#hetzner_input_name", Input).value = "example-clone"
        await _press(app, "#btn_hetzner_create_submit")
        review = await wait_for_screen_ready(app, ConfirmActionScreen)
        assert "Recovery reference: example-marker" in review.query_one("#modal_description", Static).render().plain
        quote = [line.render().plain for line in review.query(".consequence_item")]
        assert any("Compute only" in line and "hourly price unknown" in line for line in quote)
        assert any("6.25 EUR/month" in line for line in quote)
        assert any("Primary IPv4 (billed separately" in line and "monthly price unknown" in line for line in quote)
        body = review.query_one(DialogBody)
        await pilot.pause()
        if "Primary IPv4" not in _painted(app, body):
            body.focus()
            await pilot.press("end")
            await pilot.wait_for_scheduled_animations()
        assert "Primary IPv4" in _painted(app, body)
        await _confirm(app, "launch")
        await wait_until(lambda: "Operation pending" in wizard.query_one("#hetzner_clone_status", Static).render().plain)
        svc.clone_from_snapshot.assert_awaited_once_with(
            51847, "example-clone", server_type="cax11", location="hel1",
            ssh_keys=[88], allow_no_ssh_keys=False, marker="example-marker",
        )
        assert svc.prepare_image_recovery.await_args_list == [
            call("clone", image_id=51847, name="example-clone", marker=None),
            call("clone", image_id=51847, name="example-clone", marker="example-marker"),
        ]


def _mock_rebuild(service: SimpleNamespace) -> None:
    service.fetch_instances = AsyncMock(return_value=[{"id": "413", "name": "example-target"}])
    service.prepare_server_rebuild = AsyncMock(return_value={
        "server": {"id": 413, "name": "example-target", "volume_ids": [74352]},
        "image": _image(51847, type="backup"),
        "marker": "example-rebuild-reference",
    })
    service.rebuild_from_image = AsyncMock(return_value={
        "status": "pending", "server_id": 413, "image_id": 51847,
        "action_id": 74353, "marker": "example-rebuild-reference",
    })
    service.get_rebuild_status = AsyncMock(
        return_value={**service.rebuild_from_image.return_value, "status": "success"},
    )


async def _open_rebuild(app: _Host) -> None:
    await _press(app, "#btn_hetzner_images_manage")
    await wait_for_screen_ready(app, HetznerImageActionsModal)
    await _press(app, "#btn_hetzner_images_rebuild")


@pytest.mark.asyncio
async def test_rebuild_review_redacts_exact_target_and_checks_pending_without_rebuilding() -> None:
    app = _Host()
    service = app.extra
    _mock_rebuild(service)
    async with app.run_test(size=(80, 24)) as pilot:
        screen = await _ready(app)
        screen.query_one(_PROJECT, Select).value = _EXTRA
        await wait_until(lambda: "backup" in str(_rows(screen)))
        await _open_rebuild(app)
        chooser = await wait_for_screen_ready(app, HetznerRebuildTargetModal)
        selection = chooser.query_one("#hetzner_rebuild_server_select", Select)
        selection.value = 413
        await pilot.press("ctrl+e")
        await wait_until(lambda: app.demo_mode)
        assert selection.value == 413
        assert "example-target" not in str(chooser.redact_options())
        await pilot.press("ctrl+e")
        await wait_until(lambda: not app.demo_mode)
        await _press(app, "#btn_hetzner_rebuild_review")
        review = await wait_for_screen_ready(app, ConfirmActionScreen)
        description = review.query_one("#modal_description", Static)
        assert all(text in description.render().plain for text in (f"{_EXTRA}/server/413", f"{_EXTRA}/image/51847", "example-target", "74352"))
        assert "primary disk" in description.render().plain
        assert review.query_one("#btn_confirm", Button).disabled
        await pilot.press("ctrl+e")
        await wait_until(lambda: app.demo_mode)
        assert all(text not in description.render().plain for text in ("example-target", "51847", "74352", "example-rebuild-reference"))
        await pilot.press("ctrl+e")
        await wait_until(lambda: not app.demo_mode)
        await _confirm(app, "rebuild")
        await wait_until(lambda: "Action: 74353" in _text(screen, "#hetzner_images_status"))
        service.rebuild_from_image.assert_awaited_once_with(413, 51847, marker="example-rebuild-reference")
        assert service.prepare_server_rebuild.await_args_list == [
            call(413, 51847, marker=None), call(413, 51847, marker="example-rebuild-reference"),
        ]
        await _press(app, "#btn_hetzner_images_pending")
        await wait_for_screen_ready(app, HetznerImageReceiptsModal)
        await _press(app, "#btn_hetzner_receipt_0")
        await wait_until(lambda: "Operation completed." in _text(screen, "#hetzner_images_status"))
        assert "Action: 74353" in _text(screen, "#hetzner_images_status")
    service.get_rebuild_status.assert_awaited_once_with(413, image_id=51847, action_id=74353, marker="example-rebuild-reference")
    service.rebuild_from_image.assert_awaited_once()


@pytest.mark.asyncio
async def test_rebuild_target_reply_is_discarded_after_project_change() -> None:
    app = _Host()
    service = app.extra
    _mock_rebuild(service)
    entered = asyncio.Event()
    released = asyncio.Event()

    async def delayed_server_list() -> list[dict]:
        entered.set()
        await released.wait()
        return [{"id": "413", "name": "example-target"}]

    service.fetch_instances.side_effect = delayed_server_list
    async with app.run_test(size=(100, 27)):
        screen = await _ready(app)
        screen.query_one(_PROJECT, Select).value = _EXTRA
        await wait_until(lambda: "backup" in str(_rows(screen)))
        await _open_rebuild(app)
        await asyncio.wait_for(entered.wait(), 10)
        assert "Loading rebuild target" in _text(screen, "#hetzner_images_status")
        screen.query_one(_PROJECT, Select).value = _PRIMARY
        await wait_until(lambda: "snapshot" in str(_rows(screen)))
        released.set()
        await wait_until(lambda: not screen._managing)
        assert app.screen is screen
    service.prepare_server_rebuild.assert_not_awaited()
    service.rebuild_from_image.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("change_project", [False, True], ids=["same-project", "project-changed"])
async def test_image_pending_acknowledgement_requires_exact_phrase_and_current_project(change_project: bool) -> None:
    app = _Host()
    service = app.extra
    marker = "a" * 32
    phrase = f"{_EXTRA}/cloud/snapshot/413/{marker}/acknowledge"
    receipt = {
        "operation": "create", "status": "unknown", "marker": marker,
        "server_id": 413, "image_id": None, "action_id": None,
    }
    review = {"confirmation_target": phrase}
    service.list_pending_image_actions.return_value = [receipt]
    service.prepare_cloud_recovery_acknowledgement = AsyncMock(return_value=review)
    service.acknowledge_cloud_recovery = AsyncMock(return_value={
        **receipt, "operator_disposition": {"fence_active": False},
    })
    service.create_snapshot = AsyncMock()
    async with app.run_test(size=(100, 32)):
        screen = await _ready(app)
        selector = screen.query_one(_PROJECT, Select)
        selector.value = _EXTRA
        await wait_until(lambda: screen._account == _EXTRA)
        await _press(app, "#btn_hetzner_images_pending")
        await wait_for_screen_ready(app, HetznerImageReceiptsModal)
        await _press(app, "#btn_hetzner_acknowledge_0")
        modal = await wait_for_screen_ready(app, ConfirmActionScreen, required=("#confirm_input",))
        assert "may have taken effect or incurred charges" in modal.query_one("#modal_description", Static).render().plain
        modal.query_one("#confirm_input", Input).value = "wrong"
        assert modal.query_one("#btn_confirm", Button).disabled
        if change_project:
            selector.value = _PRIMARY
            await wait_until(lambda: screen._account == _PRIMARY)
        await _confirm(app, phrase)
        await wait_for_screen_ready(app, screen)
        await wait_until(lambda: not screen._managing)
        if change_project:
            service.acknowledge_cloud_recovery.assert_not_awaited()
        else:
            service.acknowledge_cloud_recovery.assert_awaited_once_with(
                "snapshot", 413, marker=marker, review=review, confirmation=phrase, surface="tui",
            )
            assert "Outcome unknown. Local hold acknowledged." in _text(screen, "#hetzner_images_status")
        service.create_snapshot.assert_not_awaited()


def _unverified_row(operation: str) -> dict:
    marker = "a" * 32
    if operation == "grouped_server_create":
        return {
            "operation": operation, "status": "unknown", "marker": marker, "name": "web-1",
            "server_id": None, "image_id": None, "action_id": None, "credential_verified": False,
            "accepted": None,
        }
    return {
        "operation": "clone", "status": "unknown", "marker": marker, "name": "web-1",
        "server_id": None, "image_id": 51, "action_id": None, "credential_verified": False,
        "accepted": None,
    }


@pytest.mark.asyncio
@pytest.mark.parametrize("size", [(100, 30), (160, 50)], ids=["100x30", "160x50"])
@pytest.mark.parametrize("operation", ["clone", "grouped_server_create"])
@pytest.mark.parametrize("change_project", [False, True], ids=["same-project", "project-changed"])
async def test_image_pending_unverified_row_offers_typed_release(
    size: tuple[int, int], operation: str, change_project: bool,
) -> None:
    app = _Host()
    service = app.extra
    row = _unverified_row(operation)
    phrase = f"{_EXTRA}/{operation}/web-1/release-unverified"
    review = {
        "confirmation_target": phrase, "notice": "The current token can't check the outcome of this submission.",
        "impact": "A repeat may exist and be billed.",
        "release": {"operation": operation, "name": "web-1", "submitted_around": None,
                    "provider_ids": {}, "checklist": ["Check the Console."]},
    }
    service.list_pending_image_actions.return_value = [row]
    service.prepare_cloud_recovery_release = AsyncMock(return_value=review)
    service.release_cloud_recovery = AsyncMock(return_value={
        **row, "operator_disposition": {
            "fence_active": False, "disposition": "operator_released_without_provider_evidence",
        },
    })
    async with app.run_test(size=size):
        screen = await _ready(app)
        selector = screen.query_one(_PROJECT, Select)
        selector.value = _EXTRA
        await wait_until(lambda: screen._account == _EXTRA)
        await _press(app, "#btn_hetzner_images_pending")
        chooser = await wait_for_screen_ready(app, HetznerImageReceiptsModal)
        assert not chooser.query("#btn_hetzner_receipt_0")
        assert not chooser.query("#btn_hetzner_acknowledge_0")
        label = chooser.query_one("#hetzner_receipt_unverified_0", Static).render().plain
        assert "can't verify with the current token" in label
        if operation == "grouped_server_create":
            assert label.startswith("Grouped launch")
        await _press(app, "#btn_hetzner_release_0")
        modal = await wait_for_screen_ready(app, ConfirmActionScreen, required=("#confirm_input",))
        modal.query_one("#confirm_input", Input).value = "wrong"
        assert modal.query_one("#btn_confirm", Button).disabled
        if change_project:
            selector.value = _PRIMARY
            await wait_until(lambda: screen._account == _PRIMARY)
        await _confirm(app, phrase)
        await wait_for_screen_ready(app, screen)
        await wait_until(lambda: not screen._managing)
        if change_project:
            service.release_cloud_recovery.assert_not_awaited()
        else:
            target = "web-1"
            service.release_cloud_recovery.assert_awaited_once_with(
                "grouped-launch" if operation == "grouped_server_create" else "clone", target,
                marker="a" * 32, review=review, confirmation=phrase, surface="tui",
            )
            assert "Hold released without provider evidence" in _text(screen, "#hetzner_images_status")


@pytest.mark.asyncio
async def test_image_pending_verified_row_keeps_its_buttons_beside_unverified_row() -> None:
    app = _Host()
    service = app.extra
    verified = {
        "operation": "create", "status": "unknown", "marker": "c" * 32,
        "server_id": 413, "image_id": None, "action_id": None,
    }
    service.list_pending_image_actions.return_value = [verified, _unverified_row("clone")]
    async with app.run_test(size=(160, 50)):
        screen = await _ready(app)
        screen.query_one(_PROJECT, Select).value = _EXTRA
        await wait_until(lambda: screen._account == _EXTRA)
        await _press(app, "#btn_hetzner_images_pending")
        chooser = await wait_for_screen_ready(app, HetznerImageReceiptsModal)
        assert chooser.query_one("#btn_hetzner_receipt_0", Button)
        assert chooser.query_one("#btn_hetzner_acknowledge_0", Button)
        assert not chooser.query("#btn_hetzner_release_0")
        assert chooser.query_one("#hetzner_receipt_unverified_1", Static)
        assert chooser.query_one("#btn_hetzner_release_1", Button)


@pytest.mark.asyncio
@pytest.mark.parametrize("size", [(100, 30), (160, 50)], ids=["100x30", "160x50"])
async def test_image_pending_unverified_row_with_saved_ids_offers_a_status_check(size: tuple[int, int]) -> None:
    app = _Host()
    service = app.extra
    checkable = {**_unverified_row("clone"), "server_id": 31, "action_id": 29, "accepted": True}
    lost_reply = {**_unverified_row("clone"), "marker": "b" * 32}
    service.list_pending_image_actions.return_value = [checkable, lost_reply]
    async with app.run_test(size=size):
        screen = await _ready(app)
        screen.query_one(_PROJECT, Select).value = _EXTRA
        await wait_until(lambda: screen._account == _EXTRA)
        await _press(app, "#btn_hetzner_images_pending")
        chooser = await wait_for_screen_ready(app, HetznerImageReceiptsModal)
        check = chooser.query_one("#btn_hetzner_receipt_0", Button)
        assert "can't verify" not in str(check.label)
        assert "Not yet checked with the current token" in chooser.query_one(
            "#hetzner_receipt_unchecked_0", Static,
        ).render().plain
        body = chooser.query_one(DialogBody)
        assert body.content_region.contains_region(check.region), "the status check must fit the dialog"
        assert chooser.query_one("#btn_hetzner_release_0", Button)
        assert not chooser.query("#hetzner_receipt_unverified_0")
        assert not chooser.query("#btn_hetzner_receipt_1")
        assert "can't verify with the current token" in chooser.query_one(
            "#hetzner_receipt_unverified_1", Static,
        ).render().plain
        assert chooser.query_one("#btn_hetzner_release_1", Button)
        assert not chooser.query("#btn_hetzner_acknowledge_0")


def test_failed_unreconciled_unverified_row_offers_release() -> None:
    base = {"operation": "create", "marker": "d" * 32, "server_id": 413, "image_id": None,
            "credential_verified": False, "status": "failed"}
    arguments = {"server_id": 413}
    offered = ImageWrite("create", arguments, {**base, "requires_reconciliation": True}, Mock())
    assert offered.release_target == ("snapshot", 413, "d" * 32)
    assert ImageWrite("create", arguments, dict(base), Mock()).release_target is None
    assert ImageWrite("create", arguments, {**base, "requires_reconciliation": True}, Mock(), True).release_target is None


def test_failed_verified_row_offers_no_acknowledgement() -> None:
    row = {"operation": "create", "marker": "d" * 32, "server_id": 413, "image_id": None,
           "credential_verified": True, "status": "failed", "requires_reconciliation": True}
    assert ImageWrite("create", {"server_id": 413}, row, Mock()).acknowledgement_target is None


@pytest.mark.asyncio
async def test_check_image_write_reads_a_grouped_launch_by_name_and_marker() -> None:
    svc = _Host().extra
    marker = "c" * 32
    unknown = {"status": "unknown", "marker": marker, "server_id": None}
    svc.get_grouped_server_create_status = AsyncMock(return_value={**unknown, "status": "pending"})
    write = ImageWrite("grouped_server_create", {"name": "web-1"}, unknown, svc)
    checked = await check_image_write(write)
    svc.get_grouped_server_create_status.assert_awaited_once_with("web-1", marker=marker)
    assert checked.result["status"] == "pending"
