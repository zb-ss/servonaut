"""Inspect Hetzner network members and switch projects in the desktop window."""

from __future__ import annotations

import pytest

from e2e.harness import fleet as servers
from e2e.harness import network_fleet as fleet
from e2e.harness.desktop import click_widget, nav, open_session

pytestmark = [pytest.mark.e2e_pr, pytest.mark.needs_browser, pytest.mark.asyncio]

TABLE = "#hetzner_networks_table"
DETAIL = "#hetzner_networks_detail"
INSPECT = "#btn_hetzner_networks_inspect"


async def test_network_detail_switches_project_and_reports_refusal(desktop, seed, providers) -> None:
    ids = fleet.seed_networks(providers)
    fleet.configure_projects(seed)
    seed.cache(servers.cache_rows(servers.APP_1), fresh=True)

    async with desktop.in_process() as app, desktop.browser() as browser:
        page = await open_session(browser, app)
        terminal = app.tui
        await nav(page, app, "nav_hetzner_networks")
        await terminal.wait_for_screen("HetznerNetworksScreen")
        await page.wait_for_text(fleet.PRIMARY_RANGE)
        await click_widget(page, app, terminal.on_screen(INSPECT))
        await page.wait_for_text(fleet.LEGACY_IP)
        await page.wait_for_text(fleet.MEMBER_ALIAS)

        select = terminal.on_screen("#hetzner_networks_project_select")
        await click_widget(page, app, select)
        await terminal.wait_until(lambda: select.expanded, desc="project choices open")
        menu = select.query_one("SelectOverlay")
        await page.press("ArrowDown")
        await terminal.wait_until(lambda: menu.highlighted == 1, desc="second project highlighted")
        await page.press("Enter")
        await page.wait_for_text(fleet.SECOND_RANGE)
        assert fleet.LEGACY_IP not in terminal.on_screen(DETAIL).render().plain
        await click_widget(page, app, terminal.on_screen(INSPECT))
        await page.wait_for_text(fleet.SECOND_IP)
        assert fleet.MEMBER_ALIAS not in terminal.on_screen(DETAIL).render().plain

        providers.hetzner_projects.get(fleet.SECOND).fail_with = "unauthorized"
        await click_widget(page, app, terminal.on_screen("#btn_hetzner_networks_refresh"))
        await page.wait_for_text("Could not load networks")
        assert terminal.table_rows(TABLE) == []
        assert page.errors() == []

    assert providers.requests("hetzner", path=f"/networks/{ids.second}/members", account=fleet.SECOND)
    assert providers.mutations("hetzner") == []
