"""Drive the shared Hetzner image workspace with project-scoped fake services."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest
from textual import events
from textual.containers import VerticalScroll
from textual.widgets import Button, DataTable, Select, Static

from servonaut.app import ServonautApp
from servonaut.config.accounts import HETZNER, AccountRef
from servonaut.config.schema import AppConfig
from servonaut.screens.hetzner_images import HetznerImagesScreen
from servonaut.screens.hetzner_manager import HetznerManagerScreen
from servonaut.screens.instance_list import InstanceListScreen
from servonaut.services.accounts.registry import AccountRegistry
from servonaut.services.hetzner_service import HetznerImageNotFoundError
from servonaut.services.redaction_service import RedactionService
from servonaut.widgets.sidebar_section import SidebarSection
from tests._async_bounds import wait_for_screen_ready, wait_until
from tests._native_actions import enter_navigation
from tests.test_workspace_reflow import _painted


_TABLE = "#hetzner_images_table"
_PROJECT = "#hetzner_images_project_select"
_STATUS = "#hetzner_images_status"
_DETAIL = "#hetzner_images_detail"
_INSPECT = "#btn_hetzner_images_inspect"
_PRIMARY = "example-main"
_EXTRA = "example-extra"


def _image(image_id: int, **fields: object) -> dict:
    return {
        "id": image_id, "description": "Base [bold] image", "type": "snapshot",
        "architecture": "x86", "status": "available", "image_size": 2.5,
        "source_server_id": 74351, "source_server_name": "example-source",
        "delete_protected": False, **fields,
    }


def _service(image: dict) -> SimpleNamespace:
    return SimpleNamespace(
        fetch_instances_cached=AsyncMock(return_value=[]),
        is_cache_fresh=lambda: True,
        list_server_images=AsyncMock(return_value=[image]),
        get_server_image=AsyncMock(return_value=image),
        list_pending_image_actions=AsyncMock(return_value=[]),
        prepare_image_recovery=AsyncMock(return_value="example-marker"),
    )


class _Host(ServonautApp):
    def __init__(self, *, home: bool = False, multi: bool = True) -> None:
        super().__init__()
        self.start_at_home = home
        self.config_manager = Mock()
        self.config_manager.get.return_value = AppConfig()
        self.primary = _service(_image(51847))
        self.extra = _service(_image(51847, type="backup", source_server_name="web-1"))
        refs = {_PRIMARY: AccountRef(HETZNER, _PRIMARY, True)}
        if multi:
            refs[_EXTRA] = AccountRef(HETZNER, _EXTRA, False)
        services = {_PRIMARY: self.primary, _EXTRA: self.extra}
        self.accounts = Mock(spec=AccountRegistry)
        self.accounts.configured_accounts.return_value = []
        self.accounts.accounts.side_effect = lambda provider: list(refs.values()) if provider == HETZNER else []
        self.accounts.account.side_effect = lambda provider, label: refs[label]
        self.accounts.service.side_effect = lambda provider, label: services[label]
        self.hetzner_service = self.primary
        self.redaction_service = RedactionService()
        self.redaction_service.register_account_labels(list(refs))

    def on_mount(self, event: events.Mount) -> None:
        event.prevent_default()
        self.push_screen(InstanceListScreen() if self.start_at_home else HetznerImagesScreen())

    async def on_unmount(self, event: events.Unmount) -> None:
        event.prevent_default()

    def provider_inventory(self, provider: str) -> SimpleNamespace | None:
        return self.primary if provider == HETZNER else None


def _text(screen: HetznerImagesScreen, selector: str) -> str:
    return screen.query_one(selector, Static).render().plain


def _rows(screen: HetznerImagesScreen) -> list[tuple[str, ...]]:
    table = screen.query_one(_TABLE, DataTable)
    return [tuple(str(cell) for cell in table.get_row_at(index)) for index in range(table.row_count)]


async def _ready(app: _Host) -> HetznerImagesScreen:
    return await wait_for_screen_ready(app, HetznerImagesScreen, required=(_TABLE, _PROJECT, _DETAIL))


@pytest.mark.asyncio
@pytest.mark.parametrize("size", [(160, 50), (100, 30)])
async def test_images_are_reachable_from_home_and_back(size: tuple[int, int]) -> None:
    app = _Host(home=True)
    async with app.run_test(size=size) as pilot:
        home = await wait_for_screen_ready(app, InstanceListScreen, required=("#nav_hetzner_manage",))
        await enter_navigation(pilot, home)
        section = home.query_one("#section_hetzner", SidebarSection)
        header = section.query_one(".section-header", Button)
        header.focus()
        await wait_until(lambda: app.focused is header)
        await pilot.press("enter")
        nav = home.query_one("#nav_hetzner_manage", Button)
        await wait_until(lambda: not section.collapsed and nav.can_focus)
        nav.focus()
        await wait_until(lambda: app.focused is nav)
        await pilot.press("enter")
        manager = await wait_for_screen_ready(
            app, HetznerManagerScreen, required=("#btn_hetzner_mgr_images",),
        )
        images = manager.query_one("#btn_hetzner_mgr_images", Button)
        assert manager.region.contains_region(images.region)
        assert await pilot.click(images)
        screen = await _ready(app)
        await wait_until(lambda: len(_rows(screen)) == 1)
        assert _rows(screen) == [("51847", "snapshot", "Base [bold] image")]

        select = screen.query_one(_PROJECT, Select)
        assert select.value == _PRIMARY
        select.focus()
        await pilot.press("enter", "down", "enter")
        await wait_until(lambda: _rows(screen) == [("51847", "backup", "Base [bold] image")])

        table = screen.query_one(_TABLE, DataTable)
        table.focus()
        await pilot.press("enter")
        await wait_until(lambda: "Source server name: web-1" in _text(screen, _DETAIL))
        assert "ID: 51847" in _text(screen, _DETAIL)
        assert "Deletion protected: No" in _text(screen, _DETAIL)
        assert screen.region.contains_region(select.region)
        assert screen.region.contains_region(screen.query_one("#hetzner_images_detail_panel").region)
        app.extra.get_server_image.assert_awaited_once_with(51847)
        app.primary.get_server_image.assert_not_awaited()

        await pilot.press("escape")
        await wait_for_screen_ready(app, manager)


@pytest.mark.asyncio
@pytest.mark.parametrize("size", [(80, 24), (100, 27)])
async def test_short_workspaces_paint_inventory_and_scroll_details(size: tuple[int, int]) -> None:
    app = _Host()
    async with app.run_test(size=size) as pilot:
        screen = await _ready(app)
        await wait_until(lambda: len(_rows(screen)) == 1)
        await pilot.pause()
        table = screen.query_one(_TABLE, DataTable)
        painted = _painted(app, table)
        assert "ID" in painted and "51847" in painted and "snapshot" in painted

        await pilot.press("enter")
        await wait_until(lambda: "Deletion protected: No" in _text(screen, _DETAIL))
        panel = screen.query_one("#hetzner_images_detail_panel", VerticalScroll)
        await pilot.pause()
        assert "Image details" in _painted(app, panel)
        assert "ID: 51847" in _painted(app, panel)
        await pilot.press("tab")
        assert app.focused is panel
        await pilot.press("end")
        await pilot.wait_for_scheduled_animations()
        assert "Deletion protected: No" in _painted(app, panel)
        assert "example-main" in _painted(app, screen.query_one(_PROJECT, Select))


@pytest.mark.asyncio
@pytest.mark.parametrize("pending_detail", [False, True])
async def test_project_switch_clears_existing_rows_and_discards_late_responses(
    pending_detail: bool,
) -> None:
    app = _Host()
    old_started, old_cancelled, old_release, old_returned = (asyncio.Event() for _ in range(4))
    extra_started, extra_release = asyncio.Event(), asyncio.Event()
    old_image = _image(51847, description="Previous project image")

    async def old_reply(*args: object) -> dict | list[dict]:
        old_started.set()
        try:
            await old_release.wait()
        except asyncio.CancelledError:
            old_cancelled.set()
            await old_release.wait()
        old_returned.set()
        return old_image if pending_detail else [old_image]

    async def extra_reply() -> list[dict]:
        extra_started.set()
        await extra_release.wait()
        return [_image(62743, type="backup")]

    pending = app.primary.get_server_image if pending_detail else app.primary.list_server_images
    pending.side_effect = old_reply
    app.extra.list_server_images.side_effect = extra_reply
    async with app.run_test(size=(100, 30)) as pilot:
        screen = await _ready(app)
        if pending_detail:
            await wait_until(lambda: len(_rows(screen)) == 1)
            await pilot.press("enter")
        await wait_until(old_started.is_set)
        assert "Loading image" in _text(screen, _DETAIL if pending_detail else _STATUS)
        screen.query_one(_PROJECT, Select).value = _EXTRA
        await wait_until(extra_started.is_set)
        await wait_until(old_cancelled.is_set)
        assert not _rows(screen)
        assert _text(screen, _STATUS) == "Loading images…"
        assert _text(screen, _DETAIL) == "Select an image to inspect."
        assert screen.query_one(_INSPECT, Button).disabled

        extra_release.set()
        await wait_until(lambda: len(_rows(screen)) == 1)
        old_release.set()
        await wait_until(old_returned.is_set)
        assert _rows(screen) == [("62743", "backup", "Base [bold] image")]
        assert _text(screen, _DETAIL) == "Select an image to inspect."


@pytest.mark.asyncio
async def test_empty_failed_and_missing_image_states_are_distinct() -> None:
    app = _Host()
    app.primary.get_server_image.side_effect = HetznerImageNotFoundError(51847)
    app.extra.list_server_images.side_effect = [RuntimeError("provider metadata"), []]
    async with app.run_test() as pilot:
        screen = await _ready(app)
        await wait_until(lambda: len(_rows(screen)) == 1)
        await pilot.press("enter")
        await wait_until(lambda: _text(screen, _DETAIL) == "Image not found in this project.")

        screen.query_one(_PROJECT, Select).value = _EXTRA
        await wait_until(lambda: _text(screen, _STATUS).startswith("Could not load images."))
        assert not _rows(screen)
        assert screen.query_one(_INSPECT, Button).disabled

        await pilot.press("f5")
        await wait_until(lambda: _text(screen, _STATUS) == "No snapshots or backups in this project.")
        assert not _rows(screen)
        app.primary.list_server_images.assert_awaited_once()


@pytest.mark.asyncio
async def test_demo_mode_masks_single_project_labels_and_image_fields_but_keeps_the_real_target() -> None:
    app = _Host(multi=False)
    app.primary.get_server_image.return_value = _image(
        51847, image_size=None, source_server_id=None,
    )
    async with app.run_test() as pilot:
        screen = await _ready(app)
        await wait_until(lambda: len(_rows(screen)) == 1)
        await pilot.press("enter")
        await wait_until(lambda: "Size: Unknown" in _text(screen, _DETAIL))
        assert "Source server ID: Unknown" in _text(screen, _DETAIL)
        assert "Size: 2.5 GB" not in _text(screen, _DETAIL)

        app.demo_mode = True
        app._refresh_screens_after_demo_toggle()
        shown = _text(screen, _DETAIL)
        assert "51847" not in shown
        assert "example-source" not in shown
        assert "Base [bold] image" not in shown
        shown_row, = _rows(screen)
        assert shown_row[0] not in {"51847", "Unknown"}
        assert shown_row[2] != "Base [bold] image"
        picker = screen.query_one(_PROJECT, Select)
        assert picker.region.width > 0 and picker.value == _PRIMARY
        assert _PRIMARY not in picker.query_one("SelectCurrent").query_one("#label", Static).render().plain

        await pilot.press("enter")
        assert app.primary.get_server_image.await_count == 2
        app.primary.get_server_image.assert_awaited_with(51847)
