"""Reach Hetzner workspaces from the browser terminal at its minimum size."""

import pytest

from e2e.harness.desktop import click_widget, open_session
from e2e.harness.hetzner_floating_ips import seed_floating_ip_projects
from e2e.journeys.desktop.test_desktop_ui import _palette_highlight

pytestmark = [pytest.mark.e2e_pr, pytest.mark.needs_browser, pytest.mark.asyncio]


async def _palette(page, tui, title):
    await page.press("Control+p")
    await tui.wait_for_screen("CommandPalette")
    await page.type(title)
    await tui.wait_until(lambda: _palette_highlight(tui).startswith(title), desc=title)
    await page.press("Enter")


async def test_small_desktop_manager_opens_with_workspace_buttons_in_view(desktop, seed, providers):
    seed_floating_ip_projects(seed, providers)
    async with desktop.in_process() as app, desktop.browser() as browser:
        page = await open_session(browser, app)
        tui = app.tui
        assert await page.resize(640, 456) == {"width": 80, "height": 24}
        await _palette(page, tui, "Go to Hetzner manage")
        await tui.wait_for_screen("HetznerManagerScreen")
        toolbar = tui.on_screen("#hetzner_mgr_workspaces")
        container = tui.on_screen("#hetzner_mgr_container")
        await tui.settle()
        assert container.region.contains_region(toolbar.region)

        button = tui.on_screen("#btn_hetzner_mgr_floating_ips")
        await click_widget(page, app, button)
        await tui.wait_for_screen("HetznerFloatingIPsScreen")
        await page.wait_for_text("192.0.2.40")
        assert page.errors() == []
    assert providers.mutations() == []
