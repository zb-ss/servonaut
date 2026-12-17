"""Review placement changes against the currently selected Hetzner project."""

from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock

import pytest
from textual.coordinate import Coordinate
from textual.widgets import Button, DataTable, Input, Select, Static

from servonaut.screens.confirm_action import ConfirmActionScreen
from servonaut.screens.hetzner_create import HetznerCreateScreen
from servonaut.screens.hetzner_manager import HetznerManagerScreen
from servonaut.screens.hetzner_placement_groups import HetznerPlacementGroupsScreen
from servonaut.services.hetzner_service import (
    HetznerCreateDeclined, HetznerPlacementCreateIncomplete, HetznerServerLaunchReview,
)
from servonaut.services.redaction_service import RedactionService
from servonaut.utils.hetzner_recovery_acknowledgement import RELEASE_DISPOSITION
from servonaut.widgets.sidebar_section import SidebarSection
from tests._async_bounds import wait_for_screen_ready, wait_until
from tests._native_actions import enter_navigation
from tests.test_cloud_screens_multi_account import _config, _registry
from tests.test_workspace_cloud_managers import _CloudApp


def _group(identifier: int, name: str = "spread-group", **values) -> dict:
    return {"id": identifier, "name": name, "type": "spread", "server_ids": [], "members": [], **values}


def _server(identifier: int, *, source: int | None = None, status: str = "off") -> dict:
    return {"id": identifier, "name": "private-server", "status": status,
            "placement_group_id": source, "placement_group_name": "source-group" if source else None}


def _service(service, *groups: dict, servers: list[dict] | None = None) -> None:
    by_id = {group["id"]: group for group in groups}
    service.list_placement_groups = AsyncMock(return_value=list(groups))
    service.get_placement_group = AsyncMock(side_effect=by_id.__getitem__)
    service.list_placement_group_candidates = AsyncMock(return_value=servers or [])

    async def prepare(operation: str, **arguments) -> dict:
        return {"group": (by_id[arguments["group_id"]] if "group_id" in arguments else None),
                "server": next((server for server in servers or [] if server["id"] == arguments.get("server_id")), None)}

    async def apply(operation: str, *, expected: dict, **arguments) -> dict:
        return {"operation": operation, "status": "success", "group_id": arguments.get("group_id")}

    service.prepare_placement_group_action = AsyncMock(side_effect=prepare)
    service.apply_placement_group_action = AsyncMock(side_effect=apply)
    service.get_placement_group_action_status = AsyncMock()
    service.get_grouped_server_monthly_price = AsyncMock(return_value=(None, None))

    async def create_review(name: str, server_type: str, image: str, location: str, *, grouped: bool):
        quote = await service.get_grouped_server_monthly_price(server_type, location)
        return HetznerServerLaunchReview((1, 2, 3), quote, None, None)

    service.get_server_launch_review = AsyncMock(side_effect=create_review)


def _app(screen_type):
    config = _config(ovh_extra=False)
    accounts = _registry(config)
    app = _CloudApp(screen_type)
    app.config_manager.get.return_value = config
    app.accounts = accounts.registry
    app.hetzner_service = accounts.hetzner["hetzner"]
    return app, accounts.hetzner["hetzner"], accounts.hetzner["staging"]


async def _confirm(app, phrase: str) -> ConfirmActionScreen:
    await wait_until(lambda: isinstance(app.screen, ConfirmActionScreen) and app.screen.is_mounted
                     and app.screen._confirm_text == phrase)
    modal = app.screen
    assert modal._confirm_text == phrase
    modal.query_one("#confirm_input", Input).value = phrase
    button = modal.query_one("#btn_confirm", Button)
    await wait_until(lambda: not button.disabled)
    button.press()
    return modal


@pytest.mark.asyncio
async def test_manager_opens_placement_at_narrow_size_and_shows_running_refusal() -> None:
    app, service, _ = _app(HetznerManagerScreen)
    _service(service, _group(4571), servers=[_server(8561, status="running")])
    async with app.run_test(size=(100, 30)) as pilot:
        await wait_until(lambda: isinstance(app.screen, HetznerManagerScreen))
        await wait_until(lambda: app.screen.query_one("#hetzner_mgr_table", DataTable).row_count)
        await pilot.press("g")
        await wait_until(lambda: isinstance(app.screen, HetznerPlacementGroupsScreen))
        screen = app.screen
        picker = screen.query_one("#placement_server", Select)
        await wait_until(lambda: not picker.disabled)
        assert screen.query_one("#placement_group", Select).value == 4571
        picker.value = 8561
        await wait_until(lambda: "Stop this server" in str(screen.query_one("#placement_eligibility", Static).content))
        assert screen.query_one("#btn_placement_add", Button).disabled
        service.apply_placement_group_action.assert_not_awaited()


@pytest.mark.asyncio
async def test_manager_does_not_open_primary_for_a_stale_secondary_selection(monkeypatch) -> None:
    app, primary, _ = _app(HetznerManagerScreen)
    _service(primary, _group(4571))
    async with app.run_test(size=(100, 30)):
        await wait_until(lambda: isinstance(app.screen, HetznerManagerScreen) and app.screen.is_mounted)
        screen = app.screen
        await wait_until(lambda: screen.query_one("#hetzner_mgr_table", DataTable).row_count)
        displayed = {"id": "41", "account": "demo-project"}
        screen._instances = [displayed]
        screen._raw_instances = [{"id": "41", "account": "removed-project"}]
        monkeypatch.setattr(screen, "_selected_instance", lambda: displayed)
        screen.action_placement_groups()
        assert app.screen is screen
        await wait_until(lambda: any("project is unavailable" in notice.message for notice in app._notifications))
        primary.list_placement_groups.assert_not_awaited()


@pytest.mark.asyncio
async def test_project_switch_ignores_old_group_load_and_remasks_fields() -> None:
    app, primary, staging = _app(HetznerPlacementGroupsScreen)
    _service(primary, _group(4571, "first-private-group"))
    _service(staging, _group(4572, "second-private-group"))
    started, release = asyncio.Event(), asyncio.Event()

    async def slow_first() -> list[dict]:
        started.set()
        try:
            await release.wait()
        except asyncio.CancelledError:
            await release.wait()
        return [_group(4571, "first-private-group")]

    primary.list_placement_groups.side_effect = slow_first
    async with app.run_test(size=(100, 30)):
        await started.wait()
        screen = app.screen
        assert screen.query_one("#placement_busy").is_active
        screen.query_one("#placement_account_select", Select).value = "staging"
        picker = screen.query_one("#placement_group", Select)
        await wait_until(lambda: picker.value == 4572 and not picker.disabled)
        release.set()
        name = screen.query_one("#placement_name", Input)
        name.value = "private-group-input"
        app.demo_mode = True
        app.redaction_service = RedactionService()
        screen.refresh_after_demo_toggle()
        assert name.password and name.value == "private-group-input"
        assert picker.value == 4572
        assert "second-private-group" not in str(picker._options)
        primary.get_placement_group.assert_not_awaited()
        staging.get_placement_group.assert_awaited_once_with(4572)


@pytest.mark.asyncio
async def test_move_confirms_two_mutations_and_reports_partial_failure() -> None:
    app, service, _ = _app(HetznerPlacementGroupsScreen)
    server = _server(8561, source=4571)
    _service(service, _group(4572, "destination-group"), _group(4571, "source-group"), servers=[server])

    async def apply(operation: str, *, expected: dict, **arguments) -> dict:
        if operation == "remove_server":
            server["placement_group_id"] = None
            return {"operation": operation, "status": "success"}
        return {"operation": operation, "status": "failed", "action_id": 3571,
                "error": "Assignment failed for private-server."}

    service.apply_placement_group_action.side_effect = apply
    async with app.run_test(size=(100, 30)):
        await wait_until(lambda: isinstance(app.screen, HetznerPlacementGroupsScreen) and app.screen.is_mounted)
        screen = app.screen
        picker = screen.query_one("#placement_server", Select)
        await wait_until(lambda: not picker.disabled)
        picker.value = 8561
        add = screen.query_one("#btn_placement_add", Button)
        await wait_until(lambda: not add.disabled)
        add.press()
        remove = await _confirm(app, "remove")
        assert "Move step 1 of 2" in remove._title
        assignment = await _confirm(app, "add")
        assert "Move step 2 of 2" in assignment._title
        result = screen.query_one("#placement_result", Static)
        await wait_until(lambda: "Removed from source group. Server assignment failed." in str(result.content))
        calls = service.apply_placement_group_action.await_args_list
        assert [(call.args[0], call.kwargs["group_id"], call.kwargs["server_id"]) for call in calls] == [
            ("remove_server", 4571, 8561), ("add_server", 4572, 8561),
        ]
        app.demo_mode = True
        app.redaction_service = RedactionService()
        screen.refresh_after_demo_toggle()
        assert "private-server" not in str(result.content)
        assert "3571" not in str(result.content)


@pytest.mark.asyncio
async def test_worker_can_exit_while_move_review_is_open() -> None:
    app, service, _ = _app(HetznerPlacementGroupsScreen)
    _service(service, _group(4572), _group(4571), servers=[_server(8561, source=4571)])
    async with app.run_test(size=(100, 30)):
        await wait_until(lambda: isinstance(app.screen, HetznerPlacementGroupsScreen) and app.screen.is_mounted)
        screen = app.screen
        picker = screen.query_one("#placement_server", Select)
        await wait_until(lambda: not picker.disabled)
        picker.value = 8561
        add = screen.query_one("#btn_placement_add", Button)
        await wait_until(lambda: not add.disabled)
        add.press()
        await wait_until(lambda: isinstance(app.screen, ConfirmActionScreen) and app.screen.is_mounted)
    service.apply_placement_group_action.assert_not_awaited()


@pytest.mark.asyncio
async def test_unresolved_action_survives_reopening_and_only_blocks_related_writes() -> None:
    app, service, _ = _app(HetznerPlacementGroupsScreen)
    _service(service, _group(4572), servers=[_server(8561), _server(8562)])
    receipt = {"operation": "add_server", "status": "unknown", "group_id": 4572, "action_id": 3531}
    service.apply_placement_group_action.side_effect = None
    service.apply_placement_group_action.return_value = receipt
    service.get_placement_group_action_status.return_value = {
        **receipt, "status": "success", "observed": "member_present", "server": _server(8561, source=4572),
    }
    async with app.run_test(size=(100, 30)):
        await wait_until(lambda: isinstance(app.screen, HetznerPlacementGroupsScreen) and app.screen.is_mounted)
        screen = app.screen
        picker = screen.query_one("#placement_server", Select)
        await wait_until(lambda: not picker.disabled)
        picker.value = 8561
        add = screen.query_one("#btn_placement_add", Button)
        await wait_until(lambda: not add.disabled)
        add.press()
        await _confirm(app, "add")
        await wait_until(lambda: not screen.query_one("#btn_placement_check", Button).disabled)
        screen.action_back()
        await wait_until(lambda: app.screen is not screen)
        await app.push_screen(HetznerPlacementGroupsScreen())
        reopened = app.screen
        picker = reopened.query_one("#placement_server", Select)
        await wait_until(lambda: not picker.disabled)
        add = reopened.query_one("#btn_placement_add", Button)
        picker.value = 8561
        await wait_until(lambda: add.tooltip == "A related operation is unresolved. Use Check status.")
        assert add.disabled
        picker.value = 8562
        await wait_until(lambda: not add.disabled)
        reopened.query_one("#btn_placement_check", Button).press()
        result = reopened.query_one("#placement_result", Static)
        await wait_until(lambda: "Observed the server belongs to the group" in str(result.content))
        service.apply_placement_group_action.assert_awaited_once()
        service.get_placement_group_action_status.assert_awaited_once_with(receipt)


@pytest.mark.asyncio
@pytest.mark.parametrize("switch_during_review", [False, True])
async def test_wizard_pins_reviewed_group_to_project(switch_during_review: bool) -> None:
    app, primary, staging = _app(HetznerCreateScreen)
    _service(primary, _group(4571, "reviewed-group"))
    _service(staging, _group(4572, "reviewed-group"))
    async with app.run_test(size=(160, 50)) as pilot:
        await wait_until(lambda: isinstance(app.screen, HetznerCreateScreen) and app.screen.is_mounted)
        screen = app.screen
        account = screen.query_one("#hetzner_create_account_select", Select)
        account.value = "staging"
        picker = screen.query_one("#hetzner_create_placement_group", Select)
        tables = list(screen.query(DataTable))
        await wait_until(lambda: not picker.disabled and screen._account == "staging" and all(table.row_count for table in tables))
        picker.value = 4572
        name = screen.query_one("#hetzner_input_name", Input)
        name.value = "private-new-server"
        name.focus()
        await pilot.press("ctrl+s")
        await wait_until(lambda: isinstance(app.screen, ConfirmActionScreen) and app.screen.is_mounted)
        description = app.screen.query_one("#modal_description", Static)
        assert "staging" in str(description.content) and "4572" in str(description.content)
        app.demo_mode = True
        app.redaction_service = RedactionService()
        screen.refresh_after_demo_toggle()
        app.screen.refresh_after_demo_toggle()
        assert name.password and "private-new-server" not in str(description.content)
        if switch_during_review:
            account.value = "hetzner"
            await wait_until(lambda: screen._account == "hetzner")
        await _confirm(app, "create")
        await wait_until(lambda: not isinstance(app.screen, ConfirmActionScreen))
        if switch_during_review:
            assert not any(call[0] == "create_server" for call in primary.calls + staging.calls)
        else:
            await wait_until(lambda: any(call[0] == "create_server" for call in staging.calls))
            (call,) = [call[1] for call in staging.calls if call[0] == "create_server"]
            assert call["placement_group_id"] == 4572
            assert not any(item[0] == "create_server" for item in primary.calls)


@pytest.mark.asyncio
@pytest.mark.parametrize("quote_changed", [False, True])
async def test_grouped_create_binds_location_price_and_surfaces_partial_receipt(quote_changed: bool) -> None:
    app, service, _ = _app(HetznerCreateScreen)
    group = _group(4571, "reviewed-group", server_ids=[8561])
    _service(service, group)
    service.get_grouped_server_monthly_price.return_value = ("6.12", "USD")
    observed = _server(8561, source=4571)
    service.get_placement_group_server = AsyncMock(return_value=observed)
    submissions = []

    async def create(*, confirm, **arguments) -> dict:
        summary = {**arguments, "placement_group": {"id": 4571, "name": "reviewed-group"},
                   "ssh_key_ids": [2], "monthly_price_gross": "8.00" if quote_changed else "6.12", "currency": "USD"}
        if not confirm(summary):
            raise HetznerCreateDeclined("The review changed.")
        submissions.append(arguments)
        raise HetznerPlacementCreateIncomplete(4571, 8561, 3531)

    service.create_server = create
    async with app.run_test(size=(160, 50)) as pilot:
        await wait_until(lambda: isinstance(app.screen, HetznerCreateScreen) and app.screen.is_mounted)
        screen = app.screen
        picker = screen.query_one("#hetzner_create_placement_group", Select)
        tables = list(screen.query(DataTable))
        await wait_until(lambda: not picker.disabled and all(table.row_count for table in tables))
        screen.query_one("#hetzner_input_name", Input).value = "new-server"
        picker.value = 4571
        await pilot.press("ctrl+s")
        await wait_until(lambda: isinstance(app.screen, ConfirmActionScreen))
        assert any("6.12 USD/month gross" in item for item in app.screen._consequences)
        await _confirm(app, "create")
        await wait_until(lambda: app.screen is screen)
        price_reads = service.get_grouped_server_monthly_price.await_args_list
        assert len(price_reads) >= 2
        assert all(read.args == ("hetzner-type", "hetzner-dc") for read in price_reads)
        if quote_changed:
            await wait_until(lambda: any("price changed" in item.message for item in app._notifications))
            assert not submissions
        else:
            receipt = screen.query_one("#hetzner_create_placement_receipt", Static)
            await wait_until(lambda: "Server ID 8561" in str(receipt.content))
            assert len(submissions) == 1
            assert screen.query_one("#btn_hetzner_create_submit", Button).disabled
            screen.query_one("#btn_hetzner_create_placement_check", Button).press()
            await wait_until(lambda: "reports the server in the requested group" in str(receipt.content))
            service.get_placement_group_server.assert_awaited_once_with(8561)
            screen.action_back()
            await wait_until(lambda: app.screen is not screen)
            await app.push_screen(HetznerCreateScreen())
            reopened = app.screen
            name = reopened.query_one("#hetzner_input_name", Input)
            submit = reopened.query_one("#btn_hetzner_create_submit", Button)
            name.value = "new-server"
            await wait_until(lambda: submit.disabled)
            assert "8561" in str(reopened.query_one("#hetzner_create_placement_receipt", Static).content)
            name.value = "another-server"
            await wait_until(lambda: not submit.disabled)


@pytest.mark.asyncio
@pytest.mark.parametrize("navigation", ["back", "sidebar"])
async def test_grouped_submission_keeps_the_name_reserved_during_wizard_navigation(navigation: str) -> None:
    app, service, _ = _app(HetznerCreateScreen)
    _service(service, _group(4571, "reviewed-group"))
    started, complete = asyncio.Event(), asyncio.Event()

    async def create(*, confirm, **arguments) -> dict:
        assert confirm({**arguments, "placement_group": {"id": 4571, "name": "reviewed-group"},
                        "ssh_key_ids": [2], "monthly_price_gross": None, "currency": None})
        started.set()
        await complete.wait()
        raise HetznerPlacementCreateIncomplete(4571, 8561, 3531)

    service.create_server = AsyncMock(side_effect=create)
    async with app.run_test(size=(160, 50)) as pilot:
        await wait_until(lambda: isinstance(app.screen, HetznerCreateScreen) and app.screen.is_mounted)
        screen = app.screen
        picker = screen.query_one("#hetzner_create_placement_group", Select)
        tables = list(screen.query(DataTable))
        await wait_until(lambda: not picker.disabled and all(table.row_count for table in tables))
        screen.query_one("#hetzner_input_name", Input).value = "new-server"
        picker.value = 4571
        await pilot.press("ctrl+s")
        await _confirm(app, "create")
        try:
            await asyncio.wait_for(started.wait(), timeout=5)
            if navigation == "back":
                screen.action_back()
                assert app.screen is screen
                assert screen.query_one("#btn_hetzner_create_back", Button).disabled
            else:
                sidebar = await enter_navigation(pilot, screen)
                section = sidebar.query_one("#section_hetzner", SidebarSection)
                if section.collapsed:
                    header = section.query_one(".section-header", Button)
                    header.focus()
                    await wait_until(lambda: app.focused is header)
                    await pilot.press("enter")
                nav = section.query_one("#nav_hetzner_manage", Button)
                await wait_until(lambda: not section.collapsed and nav.can_focus)
                nav.focus()
                await wait_until(lambda: app.focused is nav)
                await pilot.press("enter")
                manager = await wait_for_screen_ready(app, HetznerManagerScreen, required=("#btn_hetzner_mgr_new",))
                await wait_until(lambda: not screen.is_attached)
                manager.query_one("#btn_hetzner_mgr_new", Button).press()
                reopened = await wait_for_screen_ready(
                    app, HetznerCreateScreen, required=("#hetzner_input_name", "#btn_hetzner_create_submit"),
                )
                assert reopened is not screen
                assert not reopened.query_one("#btn_hetzner_create_back", Button).disabled
                reopened.query_one("#hetzner_input_name", Input).value = "new-server"
                screen = reopened
            submit = screen.query_one("#btn_hetzner_create_submit", Button)
            receipt = screen.query_one("#hetzner_create_placement_receipt", Static)
            await wait_until(lambda: submit.disabled and "Creating the server" in str(receipt.content))
            await pilot.press("ctrl+s")
            assert app.screen is screen
            service.create_server.assert_awaited_once()
        finally:
            complete.set()
        await wait_until(lambda: submit.disabled and "Server ID 8561" in str(receipt.content))
        service.create_server.assert_awaited_once()


@pytest.mark.asyncio
@pytest.mark.parametrize("acknowledged", [False, True])
async def test_wizard_can_recover_a_durable_receipt_by_original_name(acknowledged: bool) -> None:
    app, service, _ = _app(HetznerCreateScreen)
    _service(service, _group(4571))
    marker = "b" * 32
    service.get_grouped_server_create_status = AsyncMock(return_value={
        "name": "reviewed-server", "group_id": 4571, "server_id": 8561 if acknowledged else None,
        "action_id": 3531 if acknowledged else None, "status": "partial" if acknowledged else "unknown",
        "marker": marker, "observed_name": "renamed-server", "observed_server_id": 8561,
    })
    async with app.run_test(size=(100, 30)):
        await wait_until(lambda: isinstance(app.screen, HetznerCreateScreen) and app.screen.is_mounted)
        screen = app.screen
        screen.query_one("#hetzner_input_name", Input).value = "reviewed-server"
        button = screen.query_one("#btn_hetzner_create_placement_check", Button)
        await wait_until(lambda: not button.has_class("hidden"))
        button.press()
        result = screen.query_one("#hetzner_create_placement_receipt", Static)
        expected = "Server ID 8561" if acknowledged else "Observed candidate server ID 8561"
        await wait_until(lambda: expected in str(result.content))
        if not acknowledged:
            assert "not confirmed" in str(result.content) and "Action ID" not in str(result.content)
            assert "Observed candidate name renamed-server" in str(result.content)
        assert "renamed-server" in str(result.content) and marker in str(result.content)
        assert screen.query_one("#btn_hetzner_create_submit", Button).disabled
        service.get_grouped_server_create_status.assert_awaited_once_with("reviewed-server", marker=None)
        assert not any(call[0] == "create_server" for call in service.calls)
        app.demo_mode = True
        app.redaction_service = RedactionService()
        screen.refresh_after_demo_toggle()
        assert "renamed-server" not in str(result.content) and marker not in str(result.content)


@pytest.mark.asyncio
async def test_wizard_catalog_currency_and_quote_follow_selected_project_and_location() -> None:
    app, primary, staging = _app(HetznerCreateScreen)
    _service(primary)
    _service(staging, _group(4572))
    staging.list_locations = AsyncMock(return_value=[
        {"id": 1, "name": "hel1", "city": "Helsinki", "country": "FI"},
        {"id": 2, "name": "fsn1", "city": "Falkenstein", "country": "DE"},
    ])
    started, release, finished = asyncio.Event(), asyncio.Event(), asyncio.Event()

    async def quote(_type: str, location: str):
        if location == "hel1":
            started.set()
            try:
                await release.wait()
            except asyncio.CancelledError:
                await release.wait()
            finally:
                finished.set()
            return "5.42", "USD"
        return "3.79", "USD"

    staging.get_grouped_server_monthly_price.side_effect = quote
    async with app.run_test(size=(100, 30)):
        await wait_until(lambda: isinstance(app.screen, HetznerCreateScreen) and app.screen.is_mounted)
        screen = app.screen
        screen.query_one("#hetzner_create_account_select", Select).value = "staging"
        types = screen.query_one("#hetzner_types_table", DataTable)
        locations = screen.query_one("#hetzner_locations_table", DataTable)
        await wait_until(lambda: screen._account == "staging" and locations.row_count == 2 and types.row_count == 1)
        assert "€" not in " ".join(str(column.label) for column in types.columns.values())
        try:
            locations.move_cursor(row=0)
            await asyncio.wait_for(started.wait(), timeout=5)
            locations.move_cursor(row=1)
            await wait_until(lambda: str(types.get_cell_at(Coordinate(0, 5))) == "3.79 USD")
        finally:
            release.set()
        await asyncio.wait_for(finished.wait(), timeout=5)
        assert str(types.get_cell_at(Coordinate(0, 5))) == "3.79 USD"


@pytest.mark.asyncio
async def test_grouped_wizard_acknowledges_local_hold_and_keeps_unknown() -> None:
    app, service, _ = _app(HetznerCreateScreen)
    _service(service, _group(4571))
    marker = "b" * 32
    name = "reviewed-server"
    phrase = f"hetzner/cloud/grouped-launch/{name}/{marker}/acknowledge"
    original = {
        "name": name, "group_id": 4571, "server_id": None,
        "action_id": None, "status": "unknown", "marker": marker,
    }
    acknowledged = {**original, "operator_disposition": {"fence_active": False}}
    service.get_grouped_server_create_status = AsyncMock(side_effect=[original, acknowledged])
    review = {"confirmation_target": phrase}
    service.prepare_cloud_recovery_acknowledgement = AsyncMock(return_value=review)
    service.acknowledge_cloud_recovery = AsyncMock(return_value=acknowledged)
    async with app.run_test(size=(100, 30)):
        await wait_until(lambda: isinstance(app.screen, HetznerCreateScreen) and app.screen.is_mounted)
        screen = app.screen
        screen.query_one("#hetzner_input_name", Input).value = name
        check = screen.query_one("#btn_hetzner_create_placement_check", Button)
        await wait_until(lambda: not check.has_class("hidden") and not check.disabled)
        check.press()
        ack = screen.query_one("#btn_hetzner_create_placement_ack", Button)
        await wait_until(lambda: not ack.has_class("hidden") and not ack.disabled)
        submit = screen.query_one("#btn_hetzner_create_submit", Button)
        assert submit.disabled
        ack.press()
        await _confirm(app, phrase)
        result = screen.query_one("#hetzner_create_placement_receipt", Static)
        await wait_until(lambda: "Provider outcome unknown. Local hold acknowledged." in str(result.content))
        assert not submit.disabled
        service.acknowledge_cloud_recovery.assert_awaited_once_with(
            "grouped-launch", name, marker=marker, review=review, confirmation=phrase, surface="tui",
        )
        await wait_until(lambda: not check.disabled)
        check.press()
        await wait_until(lambda: service.get_grouped_server_create_status.await_count == 2 and not check.disabled)
        assert not submit.disabled
        assert not any(call[0] == "create_server" for call in service.calls)


@pytest.mark.asyncio
async def test_grouped_wizard_shows_released_hold_read_by_a_rotated_token() -> None:
    app, service, _ = _app(HetznerCreateScreen)
    _service(service, _group(4571))
    name = "reviewed-server"
    service.get_grouped_server_create_status = AsyncMock(return_value={
        "status": "unknown", "disposition": RELEASE_DISPOSITION,
        "next_step": "The hold was released without provider evidence.",
    })
    async with app.run_test(size=(100, 30)):
        await wait_until(lambda: isinstance(app.screen, HetznerCreateScreen) and app.screen.is_mounted)
        screen = app.screen
        screen.query_one("#hetzner_input_name", Input).value = name
        check = screen.query_one("#btn_hetzner_create_placement_check", Button)
        await wait_until(lambda: not check.has_class("hidden") and not check.disabled)
        check.press()
        result = screen.query_one("#hetzner_create_placement_receipt", Static)
        await wait_until(lambda: "Local hold acknowledged." in str(result.content))
        await wait_until(lambda: not check.disabled)
        assert "could not verify" not in str(result.content).lower()
        service.get_grouped_server_create_status.assert_awaited_once_with(name, marker=None)
