"""Escape on the fleet scan summary closes only the summary."""

from __future__ import annotations

import pytest

from servonaut.screens.fleet_memory import FleetMemoryScreen, FleetScanSummaryModal
from tests.test_workspace_memory_fleet_reflow import (
    _MemoryHost, _fake_memory_boundaries as _fake_memory_boundaries, _opener,
)

pytestmark = pytest.mark.usefixtures("navigation_open")


@pytest.mark.asyncio
async def test_escape_closes_only_the_summary() -> None:
    app = _MemoryHost()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _opener("fleet")(app, pilot)
        await app.push_screen(FleetScanSummaryModal(["web-1"], [], ["db-1"]))
        await pilot.pause()
        await pilot.press("escape")
        await pilot.pause()
        assert app.screen is screen
        assert screen in app.screen_stack
        assert not any(isinstance(s, FleetScanSummaryModal) for s in app.screen_stack)
        await pilot.press("escape")
        await pilot.pause()
        assert not isinstance(app.screen, FleetMemoryScreen)
