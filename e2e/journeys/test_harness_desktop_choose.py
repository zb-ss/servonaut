"""Self-test for the desktop harness's option picker.

A small app of its own stands in for the browser session: a key sent to it
arrives a few hundred milliseconds later, as it can through a busy browser.
"""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from types import SimpleNamespace

import pytest
from textual.app import App, ComposeResult
from textual.widgets import Select

from e2e.harness import desktop
from e2e.harness.pilot import JourneyTimeout, TuiDriver

pytestmark = [pytest.mark.e2e_pr, pytest.mark.asyncio]

_LATENCY = 0.4
_PICKER = "#project"
_KEYS = {"ArrowUp": "up", "ArrowDown": "down", "Enter": "enter"}


class _Picker(App):
    def compose(self) -> ComposeResult:
        yield Select.from_values(["primary", "staging"], allow_blank=False, id="project")


class _LatePage:
    """Delivers each key after a delay, in the order it was sent."""

    def __init__(self, app: App) -> None:
        self._app = app

    async def press(self, key: str) -> None:
        asyncio.get_running_loop().call_later(_LATENCY, self._app.simulate_key, _KEYS[key])


@asynccontextmanager
async def _session(journey, monkeypatch):
    app = _Picker()
    async with app.run_test(size=(60, 20)) as pilot:
        session = SimpleNamespace(app=app, tui=TuiDriver(app, pilot, [], journey.directory))

        async def click(page, desktop_app, widget) -> None:
            await pilot.click(widget)

        monkeypatch.setattr(desktop, "click_widget", click)
        yield _LatePage(app), session


async def _press_after_one_frame(page, session) -> None:
    """The picker some journeys had: it does not wait for the key to arrive."""
    tui = session.tui
    picker = tui.on_screen(_PICKER)
    await desktop.click_widget(page, session, picker)
    await tui.wait_until(lambda: picker.expanded, desc="project list open")
    menu = picker.query_one("SelectOverlay")
    for _ in range(2):
        if menu.highlighted == 1:
            break
        await page.press("ArrowDown")
        await tui.settle(frames=1)
    await page.press("Enter")
    await tui.wait_until(lambda: picker.value == "staging", timeout=3, desc="staging selected")


async def test_not_waiting_for_a_late_key_picks_the_wrong_option(journey, monkeypatch):
    async with _session(journey, monkeypatch) as (page, session):
        with pytest.raises(JourneyTimeout, match="staging selected"):
            await _press_after_one_frame(page, session)


async def test_choose_option_waits_for_each_late_key(journey, monkeypatch):
    async with _session(journey, monkeypatch) as (page, session):
        await desktop.choose_option(page, session, _PICKER, label="staging", value="staging")
        assert session.tui.on_screen(_PICKER).value == "staging"
        await desktop.choose_option(page, session, _PICKER, value="primary")
        assert session.tui.on_screen(_PICKER).value == "primary"
