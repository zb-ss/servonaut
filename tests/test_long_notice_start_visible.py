"""A long notice shows its beginning, also on a short and narrow terminal."""

from __future__ import annotations

import pytest
from textual.notifications import Notification, Notify
from textual.screen import ModalScreen, Screen
from textual.widgets import Footer, Static
from textual.widgets._toast import Toast

from servonaut.styles import CSS_FILES
from servonaut.widgets.notice_start import NoticeStartApp
from servonaut.widgets.workspace.screen import WorkspaceScreen
from tests._async_bounds import wait_until

pytestmark = pytest.mark.asyncio

LONG = " ".join(f"w{i:03d}" for i in range(400))


class _Plain(Screen):
    def compose(self):
        yield Static("x")
        yield Footer()


class _Workspace(WorkspaceScreen):
    def compose(self):
        yield Static("x")
        yield Footer()


class _Dialog(ModalScreen):
    DEFAULT_CLASSES = "dialog-screen"

    def compose(self):
        yield Static("x")


class _Host(NoticeStartApp):
    CSS_PATH = CSS_FILES


@pytest.mark.parametrize("screen", [_Plain, _Workspace, _Dialog])
@pytest.mark.parametrize("size", [(100, 30), (160, 50)], ids=["narrow", "wide"])
async def test_a_long_notice_starts_on_screen(screen, size) -> None:
    app = _Host()
    async with app.run_test(size=size, notifications=True) as pilot:
        app.push_screen(screen())
        await pilot.pause()
        app.notify("A short notice before it", timeout=60)
        app.notify(LONG, title="Heading", severity="error", timeout=60)

        def starts_on_screen() -> bool:
            drawn = app.export_screenshot()
            return "Heading" in drawn and "w000" in drawn

        await wait_until(starts_on_screen)


async def test_a_notice_without_a_screen_does_not_end_the_app() -> None:
    """One can arrive before the first screen opens or after the last one closed."""
    app = _Host()
    async with app.run_test(notifications=True) as pilot:
        screens = list(app._screen_stack)
        app._screen_stack.clear()
        app._on_notify(Notify(Notification("Saved")))
        app._screen_stack.extend(screens)
        await pilot.pause()

        app.notify("Next")
        await wait_until(lambda: "Next" in app.export_screenshot())
        assert "Saved" in app.export_screenshot()
