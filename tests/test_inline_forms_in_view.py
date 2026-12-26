"""A form of the storage pages opens where the user is looking.

It used to open below the action buttons, out of sight in most terminals. Now
it takes the place of the buttons, and a page that scrolls moves to it.
"""

from __future__ import annotations

from collections.abc import Callable
from unittest.mock import patch

import pytest
from textual.app import App
from textual.containers import ScrollableContainer
from textual.geometry import Region
from textual.screen import Screen
from textual.widgets import Button, DataTable, Static

from servonaut.screens._inline_forms import show_at_once
from servonaut.screens.object_storage import ObjectStorageScreen
from servonaut.screens.ovh_storage import OVHStorageScreen
from servonaut.styles import CSS_FILES
from tests._async_bounds import wait_until

SIZES = [(80, 24), (100, 30), (160, 50)]


class _Host(App):
    CSS_PATH = CSS_FILES
    demo_mode = False
    redaction_service = None

    def __init__(self, screen: Screen) -> None:
        super().__init__()
        self._first = screen
        self.instances = []

    def on_mount(self) -> None:
        self.push_screen(self._first)


def _no_sidebar(_screen: Screen) -> Static:
    """A narrow terminal hides the navigation; here it never shows."""
    sidebar = Static(id="sidebar")
    sidebar.display = False
    return sidebar


def _object(screen: ObjectStorageScreen) -> None:
    """An open bucket with one object under the cursor."""
    screen._view = "objects"
    screen._current_bucket = "app-assets"
    screen._objects = [{"key": "docs/readme.txt", "size": 1, "last_modified": ""}]
    screen._render_objects_table()


def _s3() -> ObjectStorageScreen:
    return ObjectStorageScreen("aws")


# form id, how it opens, its first field, its Cancel button
S3_FORMS: dict[str, tuple[str, Callable, str, str]] = {
    "bucket": ("s3_new_bucket_form", lambda s: s._show_new_bucket_form(),
               "s3_input_bucket_name", "btn_s3_cancel_bucket"),
    "upload": ("s3_upload_form", lambda s: s._show_upload_form(),
               "s3_input_upload_path", "btn_s3_cancel_upload"),
    "download": ("s3_download_form", lambda s: s._show_download_form(),
                 "s3_input_download_path", "btn_s3_cancel_download"),
    "copy": ("s3_copy_form", lambda s: s._show_copy_form(),
             "s3_input_copy_dst_bucket", "btn_s3_cancel_copy"),
    "move": ("s3_move_form", lambda s: s._show_move_form(),
             "s3_input_move_dst_bucket", "btn_s3_cancel_move"),
    "link": ("s3_url_display", lambda s: s._open_form("s3_url_display", "btn_s3_close_url"),
             "btn_s3_close_url", "btn_s3_close_url"),
}
OVH_FORMS: dict[str, tuple[str, Callable, str, str]] = {
    "create": ("create_vol_form", lambda s: s._show_create_form(), "input_vol_name", "btn_cancel_form"),
    "attach": ("attach_vol_form", lambda s: s._show_attach_form(),
               "input_attach_instance_id", "btn_cancel_attach"),
    "snapshot": ("snapshot_form", lambda s: s._show_snapshot_form(),
                 "input_snapshot_name", "btn_cancel_snapshot"),
}
CASES = {
    **{f"s3-{name}": (_s3, "s3_actions", "s3_table", *form) for name, form in S3_FORMS.items()},
    **{f"ovh-{name}": (OVHStorageScreen, "storage_actions", "volumes_table", *form)
       for name, form in OVH_FORMS.items()},
}


@pytest.fixture(autouse=True)
def _nothing_is_loaded():
    with (
        patch.object(ObjectStorageScreen, "_refresh", new=lambda self: None),
        patch.object(ObjectStorageScreen, "_load_regions", new=_no_regions),
        patch.object(ObjectStorageScreen, "workspace_sidebar", new=_no_sidebar),
        patch.object(OVHStorageScreen, "_start_load", new=lambda self: None),
        patch.object(OVHStorageScreen, "workspace_sidebar", new=_no_sidebar),
    ):
        yield


async def _no_regions(self) -> None:
    """The region list is not under test."""


def _in_view(screen: Screen, selector: str) -> bool:
    """Whether the whole widget is inside the visible part of the page."""
    page = screen.query_one(".workspace-content", ScrollableContainer)
    return screen.query_one(selector).region in page.scrollable_content_region


def _top_in_view(screen: Screen, selector: str) -> bool:
    """Whether the widget's first rows are inside the visible part of the page."""
    page = screen.query_one(".workspace-content", ScrollableContainer)
    x, y, width, _height = screen.query_one(selector).region
    return Region(x, y, width, 2) in page.scrollable_content_region


@pytest.mark.asyncio
@pytest.mark.parametrize("size", SIZES, ids=lambda size: f"{size[0]}x{size[1]}")
@pytest.mark.parametrize("case", CASES)
async def test_an_open_form_is_in_view_and_gives_the_buttons_back(case: str, size: tuple[int, int]) -> None:
    factory, actions, table, form, open_form, first, cancel = CASES[case]
    screen = factory()
    async with _Host(screen).run_test(size=size) as pilot:
        await pilot.pause()
        if isinstance(screen, ObjectStorageScreen):
            _object(screen)
        await pilot.pause()

        # The second time a form still has its position from the first.
        for _time in range(2):
            open_form(screen)
            await wait_until(lambda: screen.focused is screen.query_one(f"#{first}"))
            await wait_until(lambda: _in_view(screen, f"#{first}"))
            assert screen.query_one(f"#{form}").display
            assert not screen.query_one(f"#{actions}").display
            top = screen.query_one(f"#{form} .section_header")
            assert case == "s3-link" or _in_view(screen, f"#{form} .section_header"), top.region

            screen.query_one(f"#{cancel}", Button).press()
            await wait_until(lambda: screen.query_one(f"#{actions}").display)
            assert not screen.query_one(f"#{form}").display
            await wait_until(lambda: screen.focused is screen.query_one(f"#{table}", DataTable))
            await wait_until(lambda: _top_in_view(screen, f"#{table}"))


@pytest.mark.asyncio
@pytest.mark.parametrize("is_drawn_between", [False, True], ids=["in-one-go", "after-a-redraw"])
@pytest.mark.parametrize("case", ["s3-copy", "ovh-create", "ovh-attach"])
async def test_a_form_reopened_right_after_closing_stays_in_view(case: str, is_drawn_between: bool) -> None:
    # The page used to go back to the table a moment later, past the new form.
    factory, _actions, _table, form, open_form, first, _cancel = CASES[case]
    screen = factory()
    async with _Host(screen).run_test(size=(80, 24)) as pilot:
        await pilot.pause()
        if isinstance(screen, ObjectStorageScreen):
            _object(screen)
        await pilot.pause()
        open_form(screen)
        await wait_until(lambda: _in_view(screen, f"#{first}"))

        assert screen._close_open_form()
        if is_drawn_between:
            await wait_until(lambda: not screen.query_one(f"#{form}").region)
        open_form(screen)
        await pilot.wait_for_scheduled_animations()
        await pilot.pause()
        assert _in_view(screen, f"#{form} .section_header")
        assert _in_view(screen, f"#{first}")


@pytest.mark.asyncio
async def test_a_moving_page_stops_at_the_form() -> None:
    screen = OVHStorageScreen()
    app = _Host(screen)
    async with app.run_test(size=(80, 24)) as pilot:
        await pilot.pause()
        screen._show_create_form()
        await wait_until(lambda: _in_view(screen, "#input_vol_name"))
        page = screen.query_one(".workspace-content", ScrollableContainer)
        # Still in view, but about to leave.
        page.scroll_to(y=0, duration=30, immediate=True)
        assert app.animator.is_being_animated(page, "scroll_y")
        show_at_once(screen.query_one("#create_vol_form"))
        assert not app.animator.is_being_animated(page, "scroll_y")
        await pilot.pause()
        assert _in_view(screen, "#input_vol_name")


@pytest.mark.asyncio
@pytest.mark.parametrize("case", ["s3-copy", "ovh-create", "ovh-attach"])
async def test_escape_in_a_field_returns_to_the_list(case: str) -> None:
    factory, _actions, table, _form, open_form, first, _cancel = CASES[case]
    screen = factory()
    async with _Host(screen).run_test(size=(80, 24)) as pilot:
        await pilot.pause()
        if isinstance(screen, ObjectStorageScreen):
            _object(screen)
        open_form(screen)
        await wait_until(lambda: _in_view(screen, f"#{first}"))
        await pilot.press("x", "escape")
        await wait_until(lambda: screen.focused is screen.query_one(f"#{table}", DataTable))
        await wait_until(lambda: _top_in_view(screen, f"#{table}"))


@pytest.mark.asyncio
async def test_a_key_of_a_hidden_button_does_nothing_until_the_form_closes() -> None:
    screen = _s3()
    async with _Host(screen).run_test(size=(100, 30)) as pilot:
        await pilot.pause()
        _object(screen)
        screen.query_one("#s3_table", DataTable).focus()
        await pilot.pause()
        await pilot.press("c")
        await wait_until(lambda: screen.query_one("#s3_copy_form").display)

        screen.query_one("#s3_table", DataTable).focus()
        await pilot.pause()
        await pilot.press("m")
        await pilot.pause()
        assert screen.query_one("#s3_copy_form").display
        assert not screen.query_one("#s3_move_form").display

        await pilot.press("escape")
        await wait_until(lambda: screen.query_one("#s3_actions").display)
        await pilot.press("m")
        await wait_until(lambda: screen.query_one("#s3_move_form").display)
        assert not screen.query_one("#s3_copy_form").display


@pytest.mark.asyncio
async def test_a_reload_closes_the_form_and_keeps_the_focus_on_the_page() -> None:
    screen = OVHStorageScreen()
    async with _Host(screen).run_test(size=(100, 30)) as pilot:
        await pilot.pause()
        screen._show_create_form()
        await wait_until(lambda: screen.focused is screen.query_one("#input_vol_name"))
        screen.action_refresh()
        await wait_until(lambda: screen.focused is screen.query_one("#volumes_table"))
        assert screen.query_one("#storage_actions").display
