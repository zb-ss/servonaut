"""Rollback impact and cancellation in the Chromium-hosted desktop."""
from __future__ import annotations

import pytest
from textual.widgets import Button, Select, Static

from e2e.harness import hetzner_storage_boxes as fixtures
from e2e.harness.controls import _select_parts, table_text
from e2e.harness.desktop import click_widget, nav, open_session

pytestmark = [pytest.mark.e2e_pr, pytest.mark.needs_browser, pytest.mark.asyncio]


async def _choose(page, app, value):
    t = app.tui
    dialog = await t.wait_for_screen("BoxChoiceDialog")
    select = t.on_screen("#box_choice_select", Select)
    parts = _select_parts(select)
    target = parts.values.index(value)
    await click_widget(page, app, parts.current)
    await t.wait_until(lambda: select.expanded and parts.menu.has_focus, desc="choice menu open")
    while parts.menu.highlighted != target:
        current = parts.menu.highlighted if parts.menu.highlighted is not None else -1
        step = 1 if current < target else -1
        await page.press("ArrowDown" if step > 0 else "ArrowUp")
        await t.wait_until(lambda: parts.menu.highlighted == current + step, desc="focused choice changed")
    await page.press("Enter")
    await t.wait_until(lambda: select.value == value, desc="choice selected")
    await click_widget(page, app, t.on_screen("#btn_box_continue"))
    # Another choice can follow at once, under the same screen name: wait for
    # this one to close so the next wait cannot match it on its way out.
    await t.wait_until(lambda: dialog not in t.app.screen_stack, desc="choice dialog closed")


async def test_desktop_rollback_shows_the_newer_snapshot_and_cancels_before_any_write(desktop, seed, providers):
    fixtures.seed_box_projects(seed, providers)
    async with desktop.in_process() as app, desktop.browser() as browser:
        page = await open_session(browser, app)
        t = app.tui
        await nav(page, app, "nav_hetzner_manage")
        await t.wait_for_screen("HetznerManagerScreen")
        await click_widget(page, app, t.on_screen("#btn_hetzner_mgr_boxes"))
        await t.wait_for_screen("HetznerStorageBoxesScreen")
        await t.wait_until(lambda: len(table_text(t, "#storage_boxes_table")) == 2, desc="primary Storage Boxes loaded")
        await t.wait_for_text(str(fixtures.PRIMARY_BOX), str(fixtures.PROTECTED_BOX), screen_only=True)
        await page.resize(800, 513)
        await t.wait_for_text(str(fixtures.PRIMARY_BOX), str(fixtures.PROTECTED_BOX), screen_only=True)
        await click_widget(page, app, t.on_screen("#btn_boxes_inspect"))
        await t.wait_until(lambda: not t.on_screen("#btn_boxes_snapshots", Button).disabled, desc="snapshots ready")
        await click_widget(page, app, t.on_screen("#btn_boxes_snapshots"))
        await _choose(page, app, fixtures.OLDER_SNAPSHOT)
        await _choose(page, app, "snapshot_rollback")
        await t.wait_for_screen("BoxReviewDialog")
        details = t.on_screen("#box_review_content", Static).render().plain
        assert all(value in details for value in (str(fixtures.OLDER_SNAPSHOT), str(fixtures.LATEST_SNAPSHOT), "permanently discarded"))
        assert t.on_screen("#btn_box_confirm", Button).disabled
        await click_widget(page, app, t.on_screen("#btn_box_cancel"))
        await t.wait_for_screen("HetznerStorageBoxesScreen")
        assert page.errors() == []
    assert providers.mutations("hetzner-storage") == []
