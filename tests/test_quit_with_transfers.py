"""Quitting with transfers running asks first."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from textual.widgets import Input

from servonaut.app import ServonautApp
from servonaut.screens.confirm_action import ConfirmActionScreen


class FakeManager:
    def __init__(self, active: bool, running: int = 1, paused: bool = False) -> None:
        self.active = active
        self.running = running
        self.paused = paused
        self.shut_down = 0

    def has_active(self) -> bool:
        return self.active

    def summary(self):
        return SimpleNamespace(running=self.running, queued=1, done=0, failed=0, percent=10,
                               direction="upload", paused=self.paused)

    async def shutdown(self) -> None:
        self.shut_down += 1


class FakePool:
    def __init__(self) -> None:
        self.closed = 0

    async def close_all(self) -> None:
        self.closed += 1


def _install(app: ServonautApp, active: bool) -> None:
    # Services are built on mount, so a running app needs the fakes again.
    app.transfer_manager = FakeManager(active)
    app.server_connections = FakePool()
    app._refuse_navigation = lambda: False


def _app(active: bool) -> ServonautApp:
    app = ServonautApp()
    _install(app, active)
    return app


@pytest.mark.asyncio
async def test_no_dialog_when_idle(monkeypatch):
    app = _app(False)
    exits = []
    monkeypatch.setattr(app, "exit", lambda *a, **k: exits.append(1))
    await app.action_quit()
    assert exits == [1]


@pytest.mark.asyncio
async def test_dialog_when_active_and_cancel_keeps_running(monkeypatch):
    app = _app(True)
    exits = []
    monkeypatch.setattr(app, "exit", lambda *a, **k: exits.append(1))
    async with app.run_test() as pilot:
        _install(app, True)
        await app.action_quit()
        await pilot.pause()
        screen = app.screen
        assert isinstance(screen, ConfirmActionScreen)
        assert "not finished: 1 running · 1 queued." in screen._description
        await pilot.press("escape")
        await pilot.pause()
        assert not isinstance(app.screen, ConfirmActionScreen)
        assert exits == []
        assert app.transfer_manager.shut_down == 0


@pytest.mark.asyncio
async def test_confirm_continues_quit(monkeypatch):
    app = _app(True)
    exits = []
    monkeypatch.setattr(app, "exit", lambda *a, **k: exits.append(1))
    async with app.run_test() as pilot:
        _install(app, True)
        await app.action_quit()
        await pilot.pause()
        assert isinstance(app.screen, ConfirmActionScreen)
        app.screen.query_one("#confirm_input", Input).value = "quit"
        await pilot.pause()
        await pilot.click("#btn_confirm")
        await pilot.pause()
        assert exits
        assert app._quit_confirmed is False


@pytest.mark.asyncio
async def test_shutdown_closes_manager_then_pool():
    app = _app(True)
    await app._close_file_transfers()
    assert app.transfer_manager.shut_down == 1
    assert app.server_connections.closed == 1


@pytest.mark.asyncio
async def test_shutdown_never_raises():
    app = _app(True)

    async def boom():
        raise RuntimeError("x")

    app.transfer_manager.shutdown = boom
    await app._close_file_transfers()
    assert app.server_connections.closed == 1


@pytest.mark.asyncio
async def test_dialog_names_a_paused_queue_instead_of_running(monkeypatch):
    app = _app(True)
    monkeypatch.setattr(app, "exit", lambda *a, **k: None)
    async with app.run_test() as pilot:
        _install(app, True)
        app.transfer_manager = FakeManager(True, running=0, paused=True)
        await app.action_quit()
        await pilot.pause()
        screen = app.screen
        assert isinstance(screen, ConfirmActionScreen)
        assert "not finished: 1 queued (paused)." in screen._description
        assert "running" not in screen._description
