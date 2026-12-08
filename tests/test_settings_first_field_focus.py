"""Opening Settings on the Updates panel starts in its first field, however slowly the status loads."""

from __future__ import annotations

import threading
from pathlib import Path
from typing import Any, Callable

import pytest
from textual.widgets import Button, Input

from servonaut.screens.settings.panels import updates as updates_mod
from servonaut.screens.settings.shell import SettingsScreen
from tests._async_bounds import wait_until
from tests.test_settings_updates_panel import _UpdatesHost, _reset_identity, _seed_pipx_files, pipx_env  # noqa: F401

pytestmark = pytest.mark.asyncio


def _hold_status_read(monkeypatch: pytest.MonkeyPatch) -> threading.Event:
    """Keep the panel's status read waiting until the returned event is set."""
    released = threading.Event()
    read = updates_mod.read_update_status

    def held(runtime: Any) -> Any:
        released.wait(10)
        return read(runtime)

    monkeypatch.setattr(updates_mod, "read_update_status", held)
    return released


def _count_calls(monkeypatch: pytest.MonkeyPatch, name: str) -> list[str]:
    """Record each call of SettingsScreen.<name> by the panel it was made for."""
    calls: list[str] = []
    method: Callable[..., Any] = getattr(SettingsScreen, name)

    def counted(self: SettingsScreen, panel: Any, *args: Any, **kwargs: Any) -> Any:
        calls.append(panel.PANEL_ID)
        return method(self, panel, *args, **kwargs)

    monkeypatch.setattr(SettingsScreen, name, counted)
    return calls


async def test_the_first_action_is_focused_once_a_slow_status_read_ends(
    tmp_path: Path, pipx_env: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    _seed_pipx_files(pipx_env, state={"status": "up_to_date"})
    released = _hold_status_read(monkeypatch)
    attempts = _count_calls(monkeypatch, "_focus_panel_field")
    app = _UpdatesHost(tmp_path)
    async with app.run_test(size=(160, 50)):
        try:
            # The screen tries to focus the form while every field is still disabled.
            await wait_until(lambda: attempts == ["updates"])
            screen = app.screen
            panel = screen._current_panel()
            assert panel._status is None
            released.set()
            check = panel.query_one("#updates_btn_check", Button)
            await wait_until(lambda: screen.focused is check)
        finally:
            released.set()


async def test_a_focus_the_user_moved_while_the_status_loaded_stays(
    tmp_path: Path, pipx_env: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    _seed_pipx_files(pipx_env, state={"status": "up_to_date"})
    released = _hold_status_read(monkeypatch)
    attempts = _count_calls(monkeypatch, "_focus_panel_field")
    retries = _count_calls(monkeypatch, "_focus_field_when_ready")
    app = _UpdatesHost(tmp_path)
    async with app.run_test(size=(160, 50)):
        try:
            await wait_until(lambda: attempts == ["updates"])
            screen = app.screen
            assert isinstance(screen.focused, Input)
            nav = screen.query_one("#navbtn_updates", Button)
            nav.focus()
            await wait_until(lambda: screen.focused is nav)
            released.set()
            await wait_until(lambda: retries == ["updates"])
            assert screen.focused is nav
        finally:
            released.set()


async def test_a_search_typed_while_the_status_loaded_keeps_its_focus(
    tmp_path: Path, pipx_env: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    _seed_pipx_files(pipx_env, state={"status": "up_to_date"})
    released = _hold_status_read(monkeypatch)
    attempts = _count_calls(monkeypatch, "_focus_panel_field")
    retries = _count_calls(monkeypatch, "_focus_field_when_ready")
    app = _UpdatesHost(tmp_path)
    async with app.run_test(size=(160, 50)) as pilot:
        try:
            await wait_until(lambda: attempts == ["updates"])
            screen = app.screen
            search = screen.query_one("#settings-search", Input)
            assert screen.focused is search
            await pilot.press("p", "r")
            await wait_until(lambda: search.value == "pr")
            released.set()
            await wait_until(lambda: retries == ["updates"])
            assert screen.focused is search
        finally:
            released.set()


async def test_an_action_gets_focus_back_after_a_status_recheck(tmp_path: Path, pipx_env: Path) -> None:
    _seed_pipx_files(pipx_env, state={"status": "up_to_date"})
    app = _UpdatesHost(tmp_path)
    async with app.run_test(size=(160, 50)):
        screen = app.screen
        await wait_until(lambda: isinstance(screen._current_panel(), updates_mod.UpdatesPanel))
        panel = screen._current_panel()
        check = panel.query_one("#updates_btn_check", Button)
        await wait_until(lambda: screen.focused is check)
        # A re-check (an APT install checks on every status refresh) disables every action.
        panel._checking_apt = True
        panel._sync_action_busy()
        assert check.disabled and screen.focused is None
        panel._checking_apt = False
        panel._sync_action_busy()
        await wait_until(lambda: screen.focused is check)


async def test_a_focus_moved_during_a_recheck_stays(tmp_path: Path, pipx_env: Path) -> None:
    _seed_pipx_files(pipx_env, state={"status": "up_to_date"})
    app = _UpdatesHost(tmp_path)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = app.screen
        await wait_until(lambda: isinstance(screen._current_panel(), updates_mod.UpdatesPanel))
        panel = screen._current_panel()
        check = panel.query_one("#updates_btn_check", Button)
        await wait_until(lambda: screen.focused is check)
        panel._checking_apt = True
        panel._sync_action_busy()
        nav = screen.query_one("#navbtn_updates", Button)
        nav.focus()
        await wait_until(lambda: screen.focused is nav)
        panel._checking_apt = False
        panel._sync_action_busy()
        await pilot.pause()
        assert screen.focused is nav and panel._refocus_after_lock is None
