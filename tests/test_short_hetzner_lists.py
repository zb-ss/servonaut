"""The Hetzner lists show their rows in a small terminal.

At 80x24 the title, the project choice and the details left the list with one
row or none. Under 32 lines the project is chosen on one line, the title is
left to the bar above the page, and the list gets two thirds of what remains.
"""

from __future__ import annotations

import inspect
from typing import Any
from unittest.mock import Mock, patch

import pytest
from textual.app import App
from textual.screen import Screen
from textual.widgets import DataTable, Select, Static

from servonaut.config.accounts import HETZNER, AccountRef
from servonaut.screens.hetzner_firewalls import HetznerFirewallsScreen
from servonaut.screens.hetzner_images import HetznerImagesScreen
from servonaut.screens.hetzner_load_balancers import HetznerLoadBalancersScreen
from servonaut.screens.hetzner_volumes import HetznerVolumesScreen
from servonaut.services.accounts.registry import AccountRegistry
from servonaut.styles import CSS_FILES
from servonaut.widgets.account_picker import AccountPicker
from tests._async_bounds import wait_until

SCREENS = {
    "volumes": HetznerVolumesScreen,
    "firewalls": HetznerFirewallsScreen,
    "load_balancers": HetznerLoadBalancersScreen,
    "images": HetznerImagesScreen,
}


class _Host(App):
    CSS_PATH = CSS_FILES
    demo_mode = False
    redaction_service = None
    hetzner_service = None

    def __init__(self, screen: Screen) -> None:
        super().__init__()
        self._first = screen
        refs = [AccountRef(HETZNER, "main", True), AccountRef(HETZNER, "staging", False)]
        self.accounts = Mock(spec=AccountRegistry)
        self.accounts.accounts.side_effect = lambda provider: refs if provider == HETZNER else []

    def on_mount(self) -> None:
        self.push_screen(self._first)


def _loads_nothing(_screen: Screen, work: Any, *_args: Any, **_kwargs: Any) -> None:
    if inspect.iscoroutine(work):
        work.close()


def _no_sidebar(_screen: Screen) -> Static:
    """A narrow terminal hides the navigation; here it never shows."""
    sidebar = Static(id="sidebar")
    sidebar.display = False
    return sidebar


@pytest.fixture(params=SCREENS)
def page(request):
    """One of the four pages, and the ids its widgets start with."""
    cls = SCREENS[request.param]
    with (
        patch.object(cls, "run_worker", new=_loads_nothing),
        patch.object(cls, "workspace_sidebar", new=_no_sidebar),
    ):
        yield cls(), f"#hetzner_{request.param}"


def _rows_shown(screen: Screen, ids: str) -> int:
    """How many rows fit in the list below its column names."""
    table = screen.query_one(f"{ids}_table", DataTable)
    return table.scrollable_content_region.height - table.header_height


@pytest.mark.asyncio
async def test_the_list_has_rows_and_the_project_one_line_at_80x24(page) -> None:
    screen, ids = page
    async with _Host(screen).run_test(size=(80, 24)) as pilot:
        await pilot.pause()
        picker = screen.query_one(f"{ids}_project", AccountPicker)
        await wait_until(lambda: picker.region.height == 1)
        await wait_until(lambda: _rows_shown(screen, ids) >= 5)
        select = picker.query_one(Select)
        assert select.region.height == 1 and select.region.width >= 20
        assert picker.region.contains_region(select.region)
        # The details stay on the page, smaller than the list.
        detail = screen.query_one(f"{ids}_detail_panel")
        assert 3 <= detail.region.height < screen.query_one(f"{ids}_table").region.height
        assert detail.region.bottom <= screen.query_one(f"{ids}_workspace").region.bottom


@pytest.mark.asyncio
async def test_the_project_can_be_changed_on_its_one_line(page) -> None:
    screen, ids = page
    async with _Host(screen).run_test(size=(80, 24)) as pilot:
        await pilot.pause()
        picker = screen.query_one(f"{ids}_project", AccountPicker)
        await wait_until(lambda: picker.region.height == 1)
        picker.query_one(Select).focus()
        await pilot.press("enter")
        await wait_until(lambda: picker.query_one(Select).expanded)
        await pilot.press("down", "enter")
        await wait_until(lambda: picker.account == "staging")
        assert picker.region.height == 1


@pytest.mark.asyncio
async def test_a_taller_terminal_keeps_its_title_and_boxed_choice(page) -> None:
    screen, ids = page
    title = f"{ids}_workspace > .screen-title"
    async with _Host(screen).run_test(size=(100, 32)) as pilot:
        await pilot.pause()
        picker = screen.query_one(f"{ids}_project", AccountPicker)
        await wait_until(lambda: picker.region.height == 4)
        assert screen.query_one(title).display

        await pilot.resize_terminal(100, 31)
        await wait_until(lambda: picker.region.height == 1)
        assert not screen.query_one(title).display

        await pilot.resize_terminal(100, 32)
        await wait_until(lambda: picker.region.height == 4)
        assert screen.query_one(title).display
