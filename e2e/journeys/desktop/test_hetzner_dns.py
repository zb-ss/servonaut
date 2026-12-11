"""Inspect a secondary zone and cancel a reviewed DNS change in Chromium."""
from __future__ import annotations

import pytest
from textual.widgets import Button, Select, Static

from e2e.harness import hetzner_dns as fixtures
from e2e.harness.controls import _select_parts, table_text
from e2e.harness.desktop import click_widget, nav, open_session
from e2e.harness.hetzner_dns_fixtures import seed_projects

pytestmark = [pytest.mark.e2e_pr, pytest.mark.needs_browser, pytest.mark.asyncio]


async def _choose(page, app, match):
    t = app.tui
    select = t.on_screen("#hetzner_dns_choice", Select)
    parts = _select_parts(select)
    target = parts.values.index(match)
    await click_widget(page, app, parts.current)
    await t.wait_until(lambda: select.expanded and parts.menu.has_focus, desc="action chooser open")
    while parts.menu.highlighted != target:
        current = parts.menu.highlighted if parts.menu.highlighted is not None else -1
        step = 1 if current < target else -1
        await page.press("ArrowDown" if step > 0 else "ArrowUp")
        await t.wait_until(lambda: parts.menu.highlighted == current + step, desc="action highlight moved")
    await page.press("Enter")
    await t.wait_until(lambda: select.value == match, desc="action selected")
    await click_widget(page, app, t.on_screen("#btn_hetzner_dns_continue"))


async def _highlight_zone(page, app, table, row):
    await click_widget(page, app, table)
    await app.tui.wait_until(lambda: table.has_focus, desc="zone table focused")
    while table.cursor_row != row:
        step = 1 if table.cursor_row < row else -1
        expected = table.cursor_row + step
        await page.press("ArrowDown" if step > 0 else "ArrowUp")
        await app.tui.wait_until(lambda: table.cursor_row == expected, desc="zone highlighted")


async def test_desktop_secondary_is_readonly_and_primary_review_can_cancel(desktop, seed, providers):
    seed_projects(seed, providers)
    async with desktop.in_process() as app, desktop.browser() as browser:
        page = await open_session(browser, app)
        t = app.tui
        await nav(page, app, "nav_hetzner_manage")
        await t.wait_for_screen("HetznerManagerScreen")
        await click_widget(page, app, t.on_screen("#btn_hetzner_mgr_dns"))
        await t.wait_for_screen("HetznerDNSScreen")
        await t.wait_until(lambda: len(table_text(t, "#hetzner_dns_zones")) == 2, desc="both primary zones loaded")
        await page.resize(800, 513)
        await t.wait_for_text(str(fixtures.PRIMARY_ZONE_ID), fixtures.ZONE_NAME, fixtures.SECONDARY_ZONE_NAME, screen_only=True)
        table = t.on_screen("#hetzner_dns_zones")
        await _highlight_zone(page, app, table, 1)
        await click_widget(page, app, t.on_screen("#btn_hetzner_dns_inspect"))
        await t.wait_for_text("Transfer status Unknown", screen_only=True)
        assert t.on_screen("#btn_hetzner_dns_record_actions", Button).disabled
        assert t.on_screen("#btn_hetzner_dns_zone_actions", Button).disabled
        await _highlight_zone(page, app, table, 0)
        await click_widget(page, app, t.on_screen("#btn_hetzner_dns_inspect"))
        await t.wait_until(lambda: len(table_text(t, "#hetzner_dns_rrsets")) == 2, desc="primary records listed")
        await click_widget(page, app, t.on_screen("#btn_hetzner_dns_zone_actions"))
        await t.wait_for_screen("DNSChoiceDialog")
        await _choose(page, app, "delete_zone")
        await t.wait_for_screen("DNSReviewDialog")
        description = t.on_screen("#hetzner_dns_review_content", Static)
        assert fixtures.MAIN_TXT["value"] in description.render().plain
        assert t.on_screen("#btn_hetzner_dns_confirm", Button).disabled
        await click_widget(page, app, t.on_screen("#btn_hetzner_dns_cancel"))
        await t.wait_for_screen("HetznerDNSScreen")
        assert page.errors() == []
    assert providers.mutations("hetzner") == []
