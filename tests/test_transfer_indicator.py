"""The transfer indicator in the workspace controls follows the transfer manager."""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import patch

import pytest
from textual.app import App, ComposeResult
from textual.screen import Screen
from textual.widgets import Button

from servonaut.widgets.workspace import WorkspaceControls
from servonaut.widgets.workspace.controls import transfers_label


def _summary(running=1, queued=0, percent=None, direction="upload", paused=False):
    return SimpleNamespace(
        running=running, queued=queued, done=0, failed=0,
        percent=percent, direction=direction, paused=paused,
    )


class FakeManager:
    def __init__(self) -> None:
        self.current = None
        self.listeners = []
        self.unsubscribed = 0

    def has_active(self) -> bool:
        return self.current is not None

    def summary(self):
        return self.current

    def latest_active_instance(self):
        return {"id": "i-1", "name": "web-1"}

    def subscribe(self, callback):
        self.listeners.append(callback)

        def unsubscribe():
            self.unsubscribed += 1
            self.listeners.remove(callback)

        return unsubscribe

    def set(self, summary) -> None:
        self.current = summary
        for callback in list(self.listeners):
            callback()


class PlainScreen(Screen):
    def compose(self) -> ComposeResult:
        yield WorkspaceControls("ctx")


class FilesScreen(PlainScreen):
    """Stands in for the real screen; the indicator compares by class name."""


class Host(App):
    def __init__(self, screen_class=PlainScreen) -> None:
        super().__init__()
        self.transfer_manager = FakeManager()
        self._screen_class = screen_class

    def on_mount(self) -> None:
        self.push_screen(self._screen_class())


def _button(app) -> Button:
    return app.screen.query_one("#workspace_transfers", Button)


@pytest.mark.parametrize("summary, expected", [
    (_summary(running=2, percent=71), "↑ 2 transfers · 71%  Show"),
    (_summary(running=1, percent=5, direction="download"), "↓ 1 transfer · 5%  Show"),
    (_summary(running=1, queued=1, percent=40, direction="mixed"), "↕ 2 transfers · 40%  Show"),
    (_summary(running=1, percent=10, direction="relay"), "⇄ 1 transfer · 10%  Show"),
    (_summary(running=1, percent=10, direction="in_place"), "⇄ 1 transfer · 10%  Show"),
    (_summary(running=0, queued=3, percent=None), "↑ 3 transfers  Show"),
    (_summary(running=0, queued=1, percent=0, paused=True), "↑ 1 transfer · 0% · paused  Show"),
    # Pause all holds only the queue: with nothing queued there is nothing on hold.
    (_summary(running=1, queued=0, percent=30, paused=True), "↑ 1 transfer · 30%  Show"),
])
def test_label_variants(summary, expected):
    assert transfers_label(summary) == expected


@pytest.mark.asyncio
async def test_hidden_when_idle_then_shown_and_hidden_again():
    app = Host()
    async with app.run_test() as pilot:
        await pilot.pause()
        assert _button(app).display is False
        app.transfer_manager.set(_summary(running=2, percent=71))
        await pilot.pause()
        assert _button(app).display is True
        assert _button(app).label.plain == "↑ 2 transfers · 71%  Show"
        app.transfer_manager.set(None)
        await pilot.pause()
        assert _button(app).display is False


@pytest.mark.asyncio
async def test_hidden_on_files_screen():
    app = Host(FilesScreen)
    async with app.run_test() as pilot:
        await pilot.pause()
        app.transfer_manager.set(_summary())
        await pilot.pause()
        assert _button(app).display is False


@pytest.mark.asyncio
async def test_press_opens_files_with_transfer_queue():
    app = Host()
    async with app.run_test() as pilot:
        await pilot.pause()
        app.transfer_manager.set(_summary())
        await pilot.pause()
        with patch("servonaut.screens.server_tools.open_files") as open_files:
            _button(app).press()
            await pilot.pause()
        open_files.assert_called_once_with(
            app, {"id": "i-1", "name": "web-1"}, show_transfers=True,
        )


@pytest.mark.asyncio
async def test_unsubscribes_on_unmount():
    app = Host()
    async with app.run_test() as pilot:
        await pilot.pause()
        manager = app.transfer_manager
        assert len(manager.listeners) == 1
        await app.pop_screen()
        await pilot.pause()
        assert manager.listeners == []
        assert manager.unsubscribed == 1
