"""The main menu's quit goes through the app's quit, which checks transfers."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from servonaut.screens.confirm_action import ConfirmActionScreen
from servonaut.screens.main_menu import MainMenuScreen
from tests.test_quit_with_transfers import _app, _install


@pytest.mark.asyncio
async def test_menu_quit_asks_when_transfers_run(monkeypatch):
    app = _app(True)
    exits = []
    monkeypatch.setattr(app, "exit", lambda *a, **k: exits.append(1))
    async with app.run_test() as pilot:
        _install(app, True)
        await MainMenuScreen.action_quit(SimpleNamespace(app=app))
        await pilot.pause()
        assert isinstance(app.screen, ConfirmActionScreen)
        assert exits == []


@pytest.mark.asyncio
async def test_menu_quit_exits_when_idle(monkeypatch):
    app = _app(False)
    exits = []
    monkeypatch.setattr(app, "exit", lambda *a, **k: exits.append(1))
    async with app.run_test() as pilot:
        _install(app, False)
        await MainMenuScreen.action_quit(SimpleNamespace(app=app))
        await pilot.pause()
        assert exits == [1]
