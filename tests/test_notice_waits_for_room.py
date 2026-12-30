"""A notice waits while showing it would push a warning's first row out of its lane."""

from __future__ import annotations

import asyncio

import pytest
from textual.widgets import Footer, Static
from textual.widgets._toast import Toast, ToastRack

from servonaut.styles import CSS_FILES
from servonaut.widgets.notice_start import SMALLEST_LANE_ROWS, NoticeStartApp
from servonaut.widgets.workspace.screen import WorkspaceScreen
from tests._async_bounds import wait_until

pytestmark = pytest.mark.asyncio

# Two rows at 100 columns, one at 160.
WARNING = "Alpha warning: the service is unavailable until you restart the app to retry."


class _Screen(WorkspaceScreen):
    def compose(self):
        yield Static("x")
        yield Footer()


class _SlowScreen(_Screen):
    """Knows its lane late: the base class sizes it after this."""

    async def on_mount(self) -> None:
        await asyncio.sleep(0.6)


class _Host(NoticeStartApp):
    CSS_PATH = CSS_FILES


def _sent(app) -> list[str]:
    return [shown.message for shown in app._notifications]


async def test_on_a_short_terminal_a_notice_waits_and_the_warning_keeps_its_start() -> None:
    app = _Host()
    async with app.run_test(size=(100, 30), notifications=True) as pilot:
        app.push_screen(_Screen())
        await pilot.pause()
        app.notify(WARNING, severity="warning", timeout=1.5)
        app.notify("Connecting…", timeout=60)
        await wait_until(lambda: "Alpha" in app.export_screenshot())
        await pilot.pause()

        assert "Connecting…" not in _sent(app)
        assert "Alpha" in app.export_screenshot()

        await wait_until(lambda: "Connecting…" in app.export_screenshot())
        assert _sent(app) == ["Connecting…"]


@pytest.mark.parametrize("screen, wait", [
    (_Screen, 0.0), (_Screen, 0.5), (_SlowScreen, 0.0),
], ids=["at-once", "late", "slow-to-mount"])
async def test_a_warning_sent_before_the_first_screen_opens_keeps_its_start(
    screen: type[_Screen], wait: float,
) -> None:
    app = _Host()
    async with app.run_test(size=(100, 30), notifications=True) as pilot:
        app.notify(WARNING, severity="warning", timeout=60)
        app.notify("Connecting…", timeout=60)
        await pilot.pause(wait)  # the empty start screen is open for this long
        app.push_screen(screen())
        await wait_until(lambda: app.screen.has_class("-lane-compact"))
        await pilot.pause(0.5)  # more than one look for room

        assert "Alpha" in app.export_screenshot()
        assert "Connecting…" not in _sent(app)


async def test_a_notice_held_back_at_the_start_comes_once_a_screen_has_room() -> None:
    app = _Host()
    async with app.run_test(size=(100, 50), notifications=True) as pilot:
        app.notify(WARNING, severity="warning", timeout=60)
        app.notify("Connecting…", timeout=60)
        assert [notice.message for notice, _ in app._notices_waiting] == ["Connecting…"]
        app.push_screen(_Screen())
        await wait_until(lambda: "Connecting…" in app.export_screenshot())

        assert "Alpha" in app.export_screenshot()


async def test_with_room_for_both_nothing_waits() -> None:
    app = _Host()
    async with app.run_test(size=(160, 50), notifications=True) as pilot:
        app.push_screen(_Screen())
        await pilot.pause()
        app.notify(WARNING, severity="warning", timeout=60)
        app.notify("Connecting…", timeout=60)

        await wait_until(lambda: "Connecting…" in app.export_screenshot())
        assert "Alpha" in app.export_screenshot()
        assert not app._notices_waiting


async def test_notices_wait_in_order_and_a_repeat_waits_once() -> None:
    app = _Host()
    async with app.run_test(size=(100, 30), notifications=True) as pilot:
        app.push_screen(_Screen())
        await pilot.pause()
        app.notify(WARNING, severity="warning", timeout=60)
        for message in ("first", "second", "first"):
            app.notify(message, timeout=60)

        assert [notice.message for notice, _ in app._notices_waiting] == ["first", "second"]
        app.clear_notifications()
        assert not app._notices_waiting


async def test_the_smallest_lane_is_the_one_of_a_short_terminal() -> None:
    app = _Host()
    async with app.run_test(size=(100, 30), notifications=True) as pilot:
        app.push_screen(_Screen())
        await pilot.pause()

        rack = app.screen.get_child_by_type(ToastRack)
        assert app._lane_rows(app.screen, rack) == SMALLEST_LANE_ROWS


async def test_the_toast_is_as_wide_and_tall_as_the_row_count_expects() -> None:
    """The count of rows rests on Textual's toast; an upgrade that changes it shows here."""
    app = _Host()
    async with app.run_test(size=(100, 30), notifications=True) as pilot:
        app.push_screen(_Screen())
        await pilot.pause()
        app.notify(WARNING, severity="warning", timeout=60)
        await wait_until(lambda: bool(app.screen.query(Toast)))
        await pilot.pause()

        toast = app.screen.query_one(Toast)
        assert toast.has_class("-warning")
        assert (toast.content_size.width, toast.outer_size.height) == (47, 2)
