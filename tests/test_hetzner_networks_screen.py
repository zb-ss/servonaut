"""Exercise the shared Hetzner networks workspace with project-scoped services."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, call

import pytest
from textual import events
from textual.widgets import Button, DataTable, Input, Select, Static

from servonaut.app import ServonautApp
from servonaut.config.accounts import AccountRef
from servonaut.config.schema import AppConfig
from servonaut.screens.hetzner_manager import HetznerManagerScreen
from servonaut.screens.hetzner_network_dialogs import (
    HetznerNetworkActionsModal,
    HetznerNetworkConfirmation,
    HetznerNetworkForm,
)
from servonaut.screens.hetzner_networks import HetznerNetworksScreen
from servonaut.screens.instance_list import InstanceListScreen
from servonaut.services.accounts.registry import AccountRegistry, UnknownAccountError
from servonaut.services.redaction_service import RedactionService
from servonaut.widgets.sidebar import Sidebar
from tests._async_bounds import wait_for_screen_ready, wait_until


_PRIMARY = "example-main"
_SECONDARY = "example-staging"
_PROJECT = "#hetzner_networks_project_select"
_TABLE = "#hetzner_networks_table"
_DETAIL = "#hetzner_networks_detail"
_STATUS = "#hetzner_networks_status"


def _network(network_id: int, prefix: str) -> dict:
    return {
        "id": network_id, "name": "example-network", "ip_range": f"{prefix}.0.0/16",
        "subnets": [
            {"ip_range": f"{prefix}.0.0/24", "type": "cloud", "network_zone": "eu-central", "gateway": f"{prefix}.0.1"},
            {"ip_range": f"{prefix}.1.0/24", "type": "server", "network_zone": "eu-central", "gateway": f"{prefix}.1.1"},
        ],
        "routes": [{"destination": "192.168.0.0/24", "gateway": f"{prefix}.0.3"}],
        "members": [
            {"id": 4384, "type": "server", "ip": f"{prefix}.0.3", "alias_ips": [f"{prefix}.0.8"],
             "subnet": f"{prefix}.0.0/24", "status": "ready"},
            {"id": 6398, "type": "load_balancer", "ip": f"{prefix}.1.4", "alias_ips": [],
             "subnet": f"{prefix}.1.0/24", "status": "ready"},
        ],
        "delete_protected": False,
    }


def _service(network: dict) -> SimpleNamespace:
    def preview(operation: str, **arguments: object) -> dict:
        return {
            "operation": operation, "network": dict(arguments) if operation == "create" else network,
            "arguments": arguments,
            "server": {"id": 8196, "name": "example-server", "network_zone": "eu-central"},
        }

    return SimpleNamespace(
        list_networks=AsyncMock(return_value=[network]),
        get_network=AsyncMock(return_value=network),
        prepare_network_action=AsyncMock(side_effect=preview),
        apply_network_action=AsyncMock(),
        get_network_action_status=AsyncMock(),
        fetch_instances=AsyncMock(return_value=[
            {"id": "4384", "name": "example-member", "region": "fsn1"},
            {"id": "8196", "name": "example-server", "region": "fsn1"},
        ]),
        list_locations=AsyncMock(return_value=[
            {"name": "fsn1", "network_zone": "eu-central"},
            {"name": "nbg1", "network_zone": "eu-central"},
        ]),
    )


class _Host(ServonautApp):
    def __init__(self, *, home: bool = False, multi: bool = True, manager_rows: list[dict] | None = None) -> None:
        super().__init__()
        self.start_at_home = home
        self.cache_service = SimpleNamespace(get_age=lambda: None)
        self.config_manager = Mock()
        self.config_manager.get.return_value = AppConfig()
        self.primary = _service(_network(3514, "10.13"))
        self.secondary = _service(_network(3514, "10.34"))
        refs = {_PRIMARY: AccountRef("hetzner", _PRIMARY, True)}
        if multi:
            refs[_SECONDARY] = AccountRef("hetzner", _SECONDARY, False)
        services = {_PRIMARY: self.primary, _SECONDARY: self.secondary}
        self.accounts = Mock(spec=AccountRegistry)
        self.accounts.configured_accounts.return_value = []
        self.accounts.accounts.side_effect = lambda provider: list(refs.values()) if provider == "hetzner" else []
        self.accounts.account.side_effect = lambda provider, label: refs[label]
        self.accounts.service.side_effect = lambda provider, label: services[label]
        self.hetzner_service = self.primary
        self.test_inventory = (
            SimpleNamespace(
                fetch_instances_cached=AsyncMock(return_value=manager_rows),
                get_cached_instances=lambda: [],
                is_cache_fresh=lambda: True,
            ) if manager_rows is not None else None
        )
        self.redaction_service = RedactionService()
        self.redaction_service.register_account_labels(list(refs))

    def on_mount(self, event: events.Mount) -> None:
        event.prevent_default()
        self.push_screen(InstanceListScreen() if self.start_at_home else HetznerNetworksScreen())

    async def on_unmount(self, event: events.Unmount) -> None:
        event.prevent_default()

    def provider_available(self, provider: str) -> bool:
        return provider == "hetzner"

    def provider_inventory(self, provider: str) -> SimpleNamespace | None:
        return self.test_inventory if provider == "hetzner" else None


async def _ready(app: _Host) -> HetznerNetworksScreen:
    return await wait_for_screen_ready(app, HetznerNetworksScreen, required=(_TABLE, _PROJECT, _DETAIL))


def _text(screen: HetznerNetworksScreen, selector: str) -> str:
    return screen.query_one(selector, Static).render().plain


def _rows(screen: HetznerNetworksScreen) -> list[tuple[str, ...]]:
    table = screen.query_one(_TABLE, DataTable)
    return [tuple(str(value) for value in table.get_row_at(index)) for index in range(table.row_count)]


async def _press(app: _Host, selector: str) -> None:
    button = app.screen.query_one(selector, Button)
    await wait_until(lambda: not button.disabled)
    button.press()


async def _confirm(app: _Host, word: str) -> None:
    confirmation = await wait_for_screen_ready(app, HetznerNetworkConfirmation, required=("#confirm_input",))
    confirmation.query_one("#confirm_input", Input).value = word
    await _press(app, "#btn_confirm")


@pytest.mark.asyncio
@pytest.mark.parametrize(("multi", "size"), [(False, (160, 50)), (True, (100, 30))])
async def test_manager_opens_networks_for_the_selected_project(
    multi: bool, size: tuple[int, int],
) -> None:
    accounts = [_PRIMARY, _SECONDARY] if multi else [_PRIMARY]
    manager_rows = [
        {
            "id": str(8196 + index), "name": f"example-server-{index}", "provider": "hetzner",
            "is_hetzner": True,
            "account": account, "state": "running", "type": "cx22", "region": "fsn1",
        }
        for index, account in enumerate(accounts)
    ]
    app = _Host(home=True, multi=multi, manager_rows=manager_rows)
    async with app.run_test(size=size) as pilot:
        await wait_for_screen_ready(app, InstanceListScreen)
        manager = HetznerManagerScreen()
        await app.push_screen(manager)
        await wait_for_screen_ready(app, manager, required=("#btn_hetzner_mgr_networks", "#hetzner_mgr_table"))
        table = manager.query_one("#hetzner_mgr_table", DataTable)
        await wait_until(lambda: table.row_count == len(manager_rows))
        button = manager.query_one("#btn_hetzner_mgr_networks", Button)
        assert "Networks" in button.label.plain
        if multi:
            await pilot.press("ctrl+e")
            await wait_until(lambda: app.demo_mode)
            table.move_cursor(row=len(manager_rows) - 1)
            await pilot.press("w")
        else:
            await _press(app, "#btn_hetzner_mgr_networks")
        screen = await _ready(app)
        await wait_until(lambda: len(_rows(screen)) == 1)
        assert screen.query_one(_PROJECT, Select).value == accounts[-1]
        await pilot.press("escape")
        await wait_for_screen_ready(app, manager)
        assert table.cursor_row == len(manager_rows) - 1
    selected = app.secondary if multi else app.primary
    ignored = app.primary if multi else app.secondary
    selected.list_networks.assert_awaited_once_with()
    ignored.list_networks.assert_not_awaited()


@pytest.mark.asyncio
async def test_networks_navigation_and_late_inventory_reply_stay_project_scoped() -> None:
    app = _Host(home=True)
    started, release, returned = asyncio.Event(), asyncio.Event(), asyncio.Event()

    async def held_networks() -> list[dict]:
        started.set()
        try:
            await release.wait()
        except asyncio.CancelledError:
            await release.wait()
        returned.set()
        return [_network(3514, "10.13")]

    app.primary.list_networks.side_effect = held_networks
    async with app.run_test(size=(80, 24)) as pilot:
        home = await wait_for_screen_ready(app, InstanceListScreen, required=("#nav_hetzner_networks",))
        assert any(command.title == "Go to Hetzner networks" for command in app.get_system_commands(home))
        app.post_message(Sidebar.NavigationRequested("nav_hetzner_networks"))
        screen = await _ready(app)
        try:
            await wait_until(started.is_set)
            assert "Loading networks" in _text(screen, _STATUS)
            screen.query_one(_PROJECT, Select).value = _SECONDARY
            await wait_until(lambda: _rows(screen) == [("3514", "example-network", "10.34.0.0/16")])
        finally:
            release.set()
        await wait_until(returned.is_set)
        assert _rows(screen) == [("3514", "example-network", "10.34.0.0/16")]
        await _press(app, "#btn_hetzner_networks_inspect")
        await wait_until(lambda: "Members (2)" in _text(screen, _DETAIL))
        detail = _text(screen, _DETAIL)
        for text in ("10.34.0.0/16", "eu-central · cloud", "eu-central · server", "10.34.0.3",
                     "10.34.0.8", "192.168.0.0/24", "load_balancer 6398"):
            assert text in detail
        await pilot.press("ctrl+e")
        await wait_until(lambda: app.demo_mode)
        assert "10.34.0.3" not in _text(screen, _DETAIL)
        assert "6398" not in _text(screen, _DETAIL)
        assert "example-network" not in str(_rows(screen))
        assert screen.query_one(_PROJECT, Select).value == _SECONDARY
        app.secondary.get_network.assert_awaited_once_with(3514)
        app.primary.get_network.assert_not_awaited()


@pytest.mark.asyncio
async def test_networks_navigation_without_cloud_points_to_hetzner_settings(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    app = _Host(home=True)
    async with app.run_test(size=(100, 30), notifications=True):
        home = await wait_for_screen_ready(app, InstanceListScreen)
        monkeypatch.setattr(app, "provider_available", lambda _provider: False)
        app.post_message(Sidebar.NavigationRequested("nav_hetzner_networks"))
        await wait_until(lambda: bool(home.query("Toast")))
        notes = [(notice.message, notice.severity) for notice in app._notifications]
        assert (
            "Hetzner is not configured. Visit Settings → Hetzner to set up a token.",
            "warning",
        ) in notes
        assert app.screen is home


@pytest.mark.asyncio
async def test_networks_unavailable_project_points_to_hetzner_settings() -> None:
    app = _Host()
    app.accounts.service.side_effect = UnknownAccountError("Project is unavailable")
    async with app.run_test(size=(100, 30)):
        screen = await _ready(app)
        assert _text(screen, _STATUS) == "Hetzner project unavailable. Check Settings → Hetzner."
        assert _rows(screen) == []
        app.primary.list_networks.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize(("explicit_ip", "subnet", "first_status"), [
    (None, None, "pending"), (None, "10.34.1.0/24", "pending"), ("10.34.0.10", None, "unknown"),
])
async def test_attachment_reconciles_without_repeating_the_write(
    explicit_ip: str | None, subnet: str | None, first_status: str,
) -> None:
    app = _Host()
    service = app.secondary
    address = "10.34.1.10" if subnet else "10.34.0.10"
    member = {"id": 8196, "type": "server", "ip": address, "alias_ips": [],
              "subnet": subnet or "10.34.0.0/24", "status": "ready"}
    args = {"network_id": 3514, "server_id": 8196, "ip": explicit_ip}
    if subnet:
        args["ip_range"] = subnet
    pending = {
        "operation": "attach", "status": first_status, "network_id": 3514,
        "action_id": 7162 if first_status == "pending" else None,
        "arguments": args, "verification": "example-signed-receipt",
    }
    service.apply_network_action.return_value = pending
    final_status = "unknown" if first_status == "unknown" else "success"
    checked = {**pending, "status": final_status, "member": member}
    service.get_network_action_status.return_value = checked
    status_service = service
    async with app.run_test(size=(100, 27)) as pilot:
        screen = await _ready(app)
        screen.query_one(_PROJECT, Select).value = _SECONDARY
        await wait_until(lambda: "10.34.0.0/16" in str(_rows(screen)))
        await _press(app, "#btn_hetzner_networks_actions")
        await wait_for_screen_ready(app, HetznerNetworkActionsModal)
        await _press(app, "#btn_hetzner_network_attach")
        form = await wait_for_screen_ready(app, HetznerNetworkForm, required=("#hetzner_network_server_id",))
        form.query_one("#hetzner_network_server_id", Select).value = 0
        ip = form.query_one("#hetzner_network_ip", Input)
        if explicit_ip:
            ip.value = explicit_ip
        if subnet:
            form.query_one("#hetzner_network_ip_range", Select).value = 1
            ip.value = address
            await _press(app, "#btn_hetzner_network_review")
            await wait_until(lambda: "or enter an explicit private IP" in _text(form, "#hetzner_network_form_status"))
            service.prepare_network_action.assert_not_awaited()
            ip.value = ""
        await _press(app, "#btn_hetzner_network_review")
        confirmation = await wait_for_screen_ready(app, HetznerNetworkConfirmation, required=("#modal_description",))
        body = confirmation.query_one("#modal_description", Static)
        await wait_until(lambda: _SECONDARY in body.render().plain)
        assert f"Private IP: {explicit_ip or 'Automatic'}" in body.render().plain
        assert "Server: example-server (ID 8196)" in body.render().plain
        if subnet:
            assert f"Subnet: {subnet}" in body.render().plain
        await pilot.press("ctrl+e")
        await wait_until(lambda: app.demo_mode)
        assert all(value not in body.render().plain for value in (_SECONDARY, "8196", "10.34.0.0/16"))
        await pilot.press("ctrl+e")
        await wait_until(lambda: not app.demo_mode)
        await _confirm(app, "attach")
        await wait_until(lambda: first_status in _text(screen, _STATUS) and len(_rows(screen)) == 1)
        assert not screen.query_one("#btn_hetzner_networks_check", Button).has_class("hidden")
        service.prepare_network_action.assert_awaited_once_with("attach", **args)
        call = service.apply_network_action.await_args
        assert call.args == ("attach",)
        assert call.kwargs == {
            **args, "expected": service.prepare_network_action.side_effect("attach", **args),
        }

        updated = {**service.get_network.return_value, "members": [*service.get_network.return_value["members"], member]}
        service.get_network.return_value = updated
        if subnet:
            status_service = _service(updated)
            status_service.get_network_action_status.return_value = checked
            app.accounts.service.side_effect = lambda _provider, label: (
                status_service if label == _SECONDARY else app.primary
            )
        await _press(app, "#btn_hetzner_networks_check")
        expected = "Network outcome unknown" if final_status == "unknown" else "Network operation completed"
        await wait_until(lambda: expected in _text(screen, _STATUS))
        await wait_until(lambda: "Members (3)" in _text(screen, _DETAIL))
        assert f"8196 · {address} · ready" in _text(screen, _STATUS)
        assert "example-signed-receipt" not in _text(screen, _STATUS)
        assert not screen.query_one("#btn_hetzner_networks_actions", Button).disabled
        if final_status == "unknown":
            await _exercise_unrelated_change(app, screen)
    status_service.get_network_action_status.assert_awaited_once_with(pending)
    assert [item.args[0] for item in service.apply_network_action.await_args_list] == (
        ["attach", "add_route"] if final_status == "unknown" else ["attach"]
    )
    app.primary.apply_network_action.assert_not_awaited()


async def _exercise_unrelated_change(app: _Host, screen: HetznerNetworksScreen) -> None:
    service = app.secondary
    await _press(app, "#btn_hetzner_networks_actions")
    await wait_for_screen_ready(app, HetznerNetworkActionsModal)
    await _press(app, "#btn_hetzner_network_delete")
    await wait_until(lambda: "related network operation is still unresolved" in _text(screen, _STATUS))
    service.apply_network_action.assert_awaited_once()

    service.apply_network_action.return_value = {"operation": "add_route", "status": "success", "network_id": 3514}
    await _press(app, "#btn_hetzner_networks_actions")
    await wait_for_screen_ready(app, HetznerNetworkActionsModal)
    await _press(app, "#btn_hetzner_network_add_route")
    form = await wait_for_screen_ready(app, HetznerNetworkForm, required=("#hetzner_network_destination",))
    form.query_one("#hetzner_network_destination", Input).value = "192.168.8.0/24"
    form.query_one("#hetzner_network_gateway", Input).value = "10.34.0.3"
    await _press(app, "#btn_hetzner_network_review")
    await _confirm(app, "add")
    await wait_until(lambda: "Network operation completed" in _text(screen, _STATUS))
    assert not screen.query_one("#btn_hetzner_networks_check", Button).has_class("hidden")


@pytest.mark.asyncio
async def test_create_masks_input_and_keeps_observed_network_distinct_from_submission_result() -> None:
    app = _Host()
    service = app.primary
    name, ip_range = "example-private-net", "10.56.0.0/16"
    args = {"name": name + "x", "ip_range": ip_range}
    pending = {"operation": "create", "arguments": args, "status": "unknown", "network_id": None}
    service.apply_network_action.return_value = pending
    service.get_network_action_status.return_value = {
        **pending, "observed": "network_present", "observed_network_id": 5891,
    }
    async with app.run_test(size=(100, 30)) as pilot:
        screen = await _ready(app)
        await _press(app, "#btn_hetzner_networks_new")
        form = await wait_for_screen_ready(app, HetznerNetworkForm, required=("#hetzner_network_name",))
        name_input = form.query_one("#hetzner_network_name", Input)
        range_input = form.query_one("#hetzner_network_ip_range", Input)
        name_input.value = name
        range_input.value = ip_range
        await wait_until(lambda: name in name_input.render_line(0).text)
        await pilot.press("ctrl+e")
        await wait_until(lambda: name_input.password and range_input.password)
        assert name not in name_input.render_line(0).text and ip_range not in range_input.render_line(0).text
        name_input.focus()
        name_input.cursor_position = len(name)
        await pilot.press("x")
        assert name_input.value == args["name"]
        assert args["name"] not in name_input.render_line(0).text
        await pilot.press("ctrl+e")
        await wait_until(lambda: args["name"] in name_input.render_line(0).text)
        assert ip_range in range_input.render_line(0).text
        await pilot.press("ctrl+e")
        await wait_until(lambda: name_input.password)
        await _press(app, "#btn_hetzner_network_review")
        await _confirm(app, "create")
        await wait_until(lambda: "Network outcome unknown" in _text(screen, _STATUS))
        network = {**_network(5891, "10.56"), "name": args["name"]}
        service.list_networks.return_value = [network]
        service.get_network.return_value = network
        service.prepare_network_action.side_effect = lambda operation, **arguments: {
            "operation": operation, "network": network, "arguments": arguments,
        }
        await pilot.press("f5")
        await wait_until(lambda: screen._selected_id() == 5891)
        await pilot.press("ctrl+e")
        await wait_until(lambda: not app.demo_mode)
        await _press(app, "#btn_hetzner_networks_actions")
        await wait_for_screen_ready(app, HetznerNetworkActionsModal)
        await _press(app, "#btn_hetzner_network_delete")
        await wait_until(lambda: "related network operation is still unresolved" in _text(screen, _STATUS))
        await pilot.press("ctrl+e")
        await wait_until(lambda: app.demo_mode)
        await _press(app, "#btn_hetzner_networks_check")
        await wait_until(lambda: "Matching network observed" in _text(screen, _STATUS))
        assert "Network operation completed" not in _text(screen, _STATUS)
        assert "5891" not in _text(screen, _STATUS)
        await pilot.press("ctrl+e")
        await wait_until(lambda: "Observed network ID: 5891" in _text(screen, _STATUS))
        assert not screen.query_one("#btn_hetzner_networks_check", Button).has_class("hidden")
    assert service.prepare_network_action.await_args_list == [call("create", **args), call("delete", network_id=5891)]
    assert service.apply_network_action.await_args.kwargs["name"] == args["name"]
    assert service.apply_network_action.await_args.kwargs["ip_range"] == ip_range
    service.apply_network_action.assert_awaited_once()
    service.get_network_action_status.assert_awaited_once_with(pending)


@pytest.mark.asyncio
async def test_delete_reviews_affected_members_and_project_changes_abort_submit() -> None:
    app = _Host()
    app.primary.get_network.return_value["subnets"].append({
        "type": "vswitch", "ip_range": "10.13.4.0/24", "network_zone": "eu-central",
        "gateway": "10.13.4.1", "vswitch_id": 5335,
    })
    async with app.run_test(size=(80, 24)):
        screen = await _ready(app)
        await wait_until(lambda: len(_rows(screen)) == 1)
        await _press(app, "#btn_hetzner_networks_actions")
        await wait_for_screen_ready(app, HetznerNetworkActionsModal)
        await _press(app, "#btn_hetzner_network_delete")
        confirmation = await wait_for_screen_ready(app, HetznerNetworkConfirmation, required=("#modal_description",))
        body = confirmation.query_one("#modal_description", Static)
        await wait_until(lambda: "Affected members (2)" in body.render().plain)
        assert "server 4384" in body.render().plain and "load_balancer 6398" in body.render().plain
        assert "Linked vSwitch subnets" in body.render().plain and "vSwitch 5335" in body.render().plain
        screen.query_one(_PROJECT, Select).value = _SECONDARY
        await wait_until(lambda: "10.34.0.0/16" in str(_rows(screen)))
        await _confirm(app, "delete")
        await wait_for_screen_ready(app, screen)
    app.primary.apply_network_action.assert_not_awaited()
    app.secondary.apply_network_action.assert_not_awaited()


@pytest.mark.asyncio
async def test_subnet_validation_uses_selected_project_locations_and_stays_read_only() -> None:
    app = _Host()
    service = app.primary
    service.prepare_network_action.side_effect = ValueError("Subnet 10.13.0.0/25 overlaps an existing subnet.")
    async with app.run_test(size=(80, 24)) as pilot:
        screen = await _ready(app)
        await wait_until(lambda: len(_rows(screen)) == 1)
        await _press(app, "#btn_hetzner_networks_actions")
        await wait_for_screen_ready(app, HetznerNetworkActionsModal)
        await _press(app, "#btn_hetzner_network_add_subnet")
        form = await wait_for_screen_ready(app, HetznerNetworkForm, required=("#hetzner_network_network_zone",))
        form.query_one("#hetzner_network_ip_range", Input).value = "10.13.0.0/25"
        zone = form.query_one("#hetzner_network_network_zone", Select)
        zone.value = 0
        await wait_until(lambda: "eu-central · fsn1, nbg1" in zone.query_one("#label", Static).render().plain)
        await _press(app, "#btn_hetzner_network_review")
        await wait_until(lambda: "10.13.0.0/25 overlaps" in _text(screen, _STATUS))
        await pilot.press("ctrl+e")
        await wait_until(lambda: app.demo_mode)
        assert "10.13.0.0/25" not in _text(screen, _STATUS)
    app.secondary.list_locations.assert_not_awaited()
    service.list_locations.assert_awaited_once_with()
    service.prepare_network_action.assert_awaited_once_with(
        "add_subnet", network_id=3514, ip_range="10.13.0.0/25", network_zone="eu-central",
    )
    service.apply_network_action.assert_not_awaited()


@pytest.mark.asyncio
async def test_network_inventory_failure_empty_state_and_single_project_demo_label() -> None:
    app = _Host(multi=False)
    app.primary.list_networks.side_effect = RuntimeError("Connection unavailable")
    async with app.run_test(size=(80, 24)) as pilot:
        screen = await _ready(app)
        await wait_until(lambda: "Could not load networks" in _text(screen, _STATUS))
        assert not _rows(screen)
        assert screen.query_one("#btn_hetzner_networks_actions", Button).disabled
        app.primary.list_networks.side_effect = None
        app.primary.list_networks.return_value = []
        await pilot.press("f5")
        await wait_until(lambda: "No networks in this project" in _text(screen, _STATUS))
        picker = screen.query_one(_PROJECT, Select)
        label = picker.query_one("SelectCurrent #label", Static)
        assert picker.value == _PRIMARY
        assert _PRIMARY in label.render().plain
        await pilot.press("ctrl+e")
        await wait_until(lambda: app.demo_mode)
        assert picker.value == _PRIMARY
        assert _PRIMARY not in label.render().plain
