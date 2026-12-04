"""Escape closes an open inline form first; a second Escape leaves the screen.

The screens are mounted on a bare host with their data loaders and sidebar
stubbed out: only the form helpers and the focus return are under test.
"""

from __future__ import annotations

from unittest.mock import AsyncMock, patch

import pytest
from textual.app import App
from textual.widgets import DataTable, Static

from servonaut.screens.hetzner_ssh_keys import HetznerSSHKeysScreen
from servonaut.screens.ovh_dns import OVHDNSScreen
from servonaut.screens.ovh_ip_management import OVHIPManagementScreen
from servonaut.screens.ovh_ssh_keys import OVHSSHKeysScreen
from servonaut.screens.ovh_storage import OVHStorageScreen
from servonaut.styles import CSS_FILES


class _Host(App):
    CSS_PATH = CSS_FILES
    demo_mode = False
    redaction_service = None

    def __init__(self, screen_factory) -> None:
        super().__init__()
        self._factory = screen_factory
        self.instances = []

    def on_mount(self) -> None:
        self.push_screen(self._factory())


def _open_dns_record_form(screen) -> None:
    screen._selected_zone = "example.net"
    screen._show_add_form()


def _open_dns_rdns_form(screen) -> None:
    screen._show_rdns_form("192.0.2.1", "192.0.2.0/24", "web-1.example.net")


CASES = {
    "dns_record": (OVHDNSScreen, ("_load_domains",), _open_dns_record_form, "#records_table"),
    "dns_rdns": (OVHDNSScreen, ("_load_domains",), _open_dns_rdns_form, "#rdns_table"),
    "ip_move": (OVHIPManagementScreen, ("_start_load",), lambda s: s._show_move_form(), "#ip_table"),
    "ip_rdns": (OVHIPManagementScreen, ("_start_load",), lambda s: s._show_rdns_form(), "#ip_table"),
    "storage_create": (OVHStorageScreen, ("_start_load",), lambda s: s._show_create_form(), "#volumes_table"),
    "storage_attach": (OVHStorageScreen, ("_start_load",), lambda s: s._show_attach_form(), "#volumes_table"),
    "storage_snapshot": (OVHStorageScreen, ("_start_load",), lambda s: s._show_snapshot_form(), "#volumes_table"),
    "ovh_keys": (OVHSSHKeysScreen, ("_refresh",), lambda s: s._show_form(), "#ssh_keys_table"),
    "hetzner_keys": (HetznerSSHKeysScreen, ("_refresh",), lambda s: s._show_form(), "#hetzner_ssh_keys_table"),
}


@pytest.mark.asyncio
@pytest.mark.parametrize("case", CASES)
async def test_escape_closes_the_form_then_leaves(case: str) -> None:
    screen_cls, loaders, open_form, table_id = CASES[case]
    app = _Host(screen_cls)
    patches = [patch.object(screen_cls, "workspace_sidebar", new=lambda self: Static(id="sidebar"))]
    patches += [
        patch.object(screen_cls, name, new=AsyncMock() if name.startswith("_load") else lambda self: None)
        for name in loaders
    ]
    for item in patches:
        item.start()
    try:
        async with app.run_test(size=(166, 47)) as pilot:
            await pilot.pause()
            screen = app.screen
            assert isinstance(screen, screen_cls)
            open_form(screen)
            await pilot.pause()
            await pilot.press("escape")
            await pilot.pause()
            assert app.screen is screen
            assert screen._close_open_form() is False  # the first Escape closed it
            assert app.focused is screen.query_one(table_id, DataTable)
            await pilot.press("escape")
            await pilot.pause()
            assert app.screen is not screen
    finally:
        for item in patches:
            item.stop()
