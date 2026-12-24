"""Names and values from a cloud account appear in full on the AWS and OVH screens."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any

import pytest
from textual.content import Content
from textual.screen import Screen
from textual.widgets import DataTable, Select

from servonaut.app import ServonautApp
from servonaut.screens.cloudwatch_browser import CloudWatchBrowserScreen
from servonaut.screens.ip_ban import IPBanScreen
from servonaut.screens.ovh_cloud_create import OVHCloudCreateScreen
from servonaut.screens.ovh_dns import OVHDNSScreen
from servonaut.screens.ovh_firewall import OVHFirewallScreen
from servonaut.screens.ovh_ip_management import OVHIPManagementScreen
from servonaut.screens.ovh_reinstall import OVHReinstallScreen
from servonaut.screens.ovh_resize import OVHResizeScreen
from servonaut.screens.ovh_ssh_keys import OVHSSHKeysScreen
from tests._async_bounds import wait_until
from tests._literal_probe import PAYLOADS, assert_literal, no_backstop  # noqa: F401 - fixture
from tests.i18n._cloud_samples import VPS_ROW, Host as SampleHost


class Host(SampleHost):
    CSS_PATH = ServonautApp.CSS_PATH

    def notify(self, message: str, *, markup: bool = True, **options: Any) -> None:
        """Keep the text as the notice draws it."""
        super().notify(Content.from_markup(message).plain if markup else message, **options)

    def action_ran(self) -> None:  # an action an outside name could name
        raise AssertionError("an action named by a provider name must not run")


def _rules(app: Host, name: str) -> None:
    rule = {"sequence": 0, "action": name, "protocol": "tcp", "source": name}
    app.accounts.ovh_services().ip.list_firewall_rules.return_value = [rule]


def _plans(app: Host, name: str) -> None:
    app.accounts.ovh_services().vps.list_upgrade_models.return_value = [{"name": name, "vcpus": 2}]


def _images(app: Host, name: str) -> None:
    app.accounts.ovh_services().vps.list_images.return_value = [{"id": "1", "name": name, "os_type": name}]


def _sizes(app: Host, name: str) -> None:
    app.accounts.ovh_services().cloud.list_flavors.return_value = [
        {"id": "1", "name": name, "vcpus": 2, "ram": 4, "disk": 40, "region": "GRA7", "available": True},
    ]


def _project(app: Host, name: str) -> None:
    app.config_manager.get().ovh.cloud_project_ids = [name]


def _ban_entries(app: Host, name: str) -> None:
    entry = app.ip_ban_service.get_configs()[0]
    entry.name = name


def _log_groups(app: Host, name: str) -> None:
    app.accounts.aws_services().cloudwatch.list_log_groups.return_value = [{"name": name}]


# The pages that load their data for a chosen region.
REGIONS = {CloudWatchBrowserScreen: ("#cw_select_region", "us-east-1"), OVHCloudCreateScreen: ("#input_region", "GRA7")}


async def _open(app: Host, pilot, page: Screen, ready: Callable[[], bool]) -> None:
    await app.push_screen(page)
    if region := REGIONS.get(type(page)):
        menu = page.query_one(region[0], Select)
        await wait_until(lambda: any(value == region[1] for _, value in menu._options))
        menu.value = region[1]
    await wait_until(ready)
    await pilot.pause()


TABLES = {
    "firewall rules": (lambda: OVHFirewallScreen(dict(VPS_ROW)), "#rules_table", _rules),
    "plans": (lambda: OVHResizeScreen(dict(VPS_ROW)), "DataTable", _plans),
    "images": (lambda: OVHReinstallScreen(dict(VPS_ROW)), "#images_table", _images),
    "server sizes": (OVHCloudCreateScreen, "#flavors_table", _sizes),
}


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", list(PAYLOADS))
@pytest.mark.parametrize("table", list(TABLES))
async def test_a_table_shows_the_whole_name(no_backstop, table: str, kind: str) -> None:  # noqa: F811
    make, selector, inject = TABLES[table]
    app = Host()
    inject(app, PAYLOADS[kind])
    async with app.run_test(size=(160, 50)) as pilot:
        page = make()
        await _open(app, pilot, page, lambda: any(found.row_count for found in page.query(selector).results(DataTable)))
        assert_literal(app, PAYLOADS[kind])


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", list(PAYLOADS))
async def test_the_project_line_shows_the_whole_name(no_backstop, kind: str) -> None:  # noqa: F811
    app = Host()
    _project(app, PAYLOADS[kind])
    async with app.run_test(size=(160, 50)) as pilot:
        page = OVHSSHKeysScreen()
        await _open(app, pilot, page, lambda: page.query_one(DataTable).row_count > 0)
        assert_literal(app, PAYLOADS[kind])


MENUS = {
    "ban entries": (IPBanScreen, "#ban_config_selector", _ban_entries),
    "log groups": (CloudWatchBrowserScreen, "#cw_select_log_group", _log_groups),
}


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", list(PAYLOADS))
@pytest.mark.parametrize("menu", list(MENUS))
async def test_a_menu_shows_the_whole_name(no_backstop, menu: str, kind: str) -> None:  # noqa: F811
    make, selector, inject = MENUS[menu]
    app = Host()
    inject(app, PAYLOADS[kind])
    async with app.run_test(size=(160, 50)) as pilot:
        page = make()
        await _open(app, pilot, page, lambda: any(value == PAYLOADS[kind] for _, value in page.query_one(selector, Select)._options))
        page.query_one(selector, Select).value = PAYLOADS[kind]
        await pilot.pause()
        assert_literal(app, PAYLOADS[kind])


NOTICES: dict[str, tuple[type[Screen], Callable[[Any, str], Awaitable[None]]]] = {
    "record created": (OVHDNSScreen, lambda page, name: page._create_record(name, "A", "www", "9.9.9.9", 600)),
    "record changed": (OVHDNSScreen, lambda page, name: page._update_record(name, 1, "www", "9.9.9.9", 600)),
    "record deleted": (OVHDNSScreen, lambda page, name: page._delete_record(name, 1)),
    "zone refreshed": (OVHDNSScreen, lambda page, name: page._do_refresh_zone(name)),
    "name set": (OVHDNSScreen, lambda page, name: page._save_rdns(name, name, "mail.example.net")),
    "name removed": (OVHDNSScreen, lambda page, name: page._do_delete_rdns(name, name)),
    "address moved": (OVHIPManagementScreen, lambda page, name: page._do_move_ip("9.9.9.9", name)),
    "address name set": (
        OVHIPManagementScreen, lambda page, name: page._do_set_rdns(page._ip_service(), name, name, "mail.example.net"),
    ),
    "address name removed": (
        OVHIPManagementScreen, lambda page, name: page._do_delete_rdns(page._ip_service(), name, name),
    ),
}


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", list(PAYLOADS))
@pytest.mark.parametrize("notice", list(NOTICES))
async def test_a_notice_shows_the_whole_name(no_backstop, notice: str, kind: str) -> None:  # noqa: F811
    make, act = NOTICES[notice]
    app = Host()
    async with app.run_test(size=(160, 50)) as pilot:
        page = make()
        await _open(app, pilot, page, lambda: page.query_one(DataTable).row_count > 0)
        app.notices.clear()
        await act(page, PAYLOADS[kind])
        assert any(PAYLOADS[kind] in text for text in app.notices), app.notices
