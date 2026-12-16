"""Review destructive disk replacement in the desktop and cancel it."""

from __future__ import annotations

import pytest
from textual.widgets import Select

from e2e.harness.controls import _select_parts
from e2e.harness.desktop import click_widget, nav, open_session
from e2e.journeys.hetzner_images import (
    IMAGES_BUTTON, PROJECT_SELECT, REBUILD_IMAGE_ID, REBUILD_SERVER_ID, REBUILD_SERVER_SELECT,
    STAGING, image_ids, seed_rebuild_target,
)

pytestmark = [pytest.mark.e2e_pr, pytest.mark.needs_browser, pytest.mark.asyncio]


async def _choose(page, app, selector, expected):
    control = app.tui.on_screen(selector, Select)
    parts = _select_parts(control)
    target = parts.values.index(expected)
    await click_widget(page, app, parts.current)
    await app.tui.wait_until(lambda: control.expanded and parts.menu.has_focus, desc=f"{selector} expanded")
    while parts.menu.highlighted != target:
        current = parts.menu.highlighted if parts.menu.highlighted is not None else -1
        step = 1 if current < target else -1
        await page.press("ArrowDown" if step == 1 else "ArrowUp")
        await app.tui.wait_until(lambda: parts.menu.highlighted == current + step, desc="target approached")
    await page.press("Enter")
    await app.tui.wait_until(lambda: control.value == expected, desc=f"{selector} selected")


async def test_desktop_rebuild_preview_cancel_sends_no_post(desktop, seed, providers):
    seed_rebuild_target(seed, providers)
    async with desktop.in_process() as app, desktop.browser() as browser:
        page = await open_session(browser, app)
        t = app.tui
        await nav(page, app, "nav_hetzner_manage")
        await t.wait_for_screen("HetznerManagerScreen")
        await click_widget(page, app, t.on_screen(IMAGES_BUTTON))
        await t.wait_for_screen("HetznerImagesScreen")
        await _choose(page, app, PROJECT_SELECT, STAGING)
        await t.wait_until(lambda: image_ids(t) == {REBUILD_IMAGE_ID}, desc="staging snapshot")
        await click_widget(page, app, t.on_screen("#btn_hetzner_images_manage"))
        await t.wait_for_screen("HetznerImageActionsModal")
        await click_widget(page, app, t.on_screen("#btn_hetzner_images_rebuild"))
        await t.wait_for_screen("HetznerRebuildTargetModal")
        await _choose(page, app, REBUILD_SERVER_SELECT, REBUILD_SERVER_ID)
        mark = page.output_mark()
        await click_widget(page, app, t.on_screen("#btn_hetzner_rebuild_review"))
        await t.wait_for_screen("ConfirmActionScreen")
        await page.wait_for_text("primary disk", since=mark)
        await t.wait_for_text(STAGING, str(REBUILD_SERVER_ID), str(REBUILD_IMAGE_ID), screen_only=True)
        assert t.on_screen("#btn_confirm").disabled
        await click_widget(page, app, t.on_screen("#btn_cancel"))
        await t.wait_for_screen("HetznerImagesScreen")
        assert page.errors() == []
    assert providers.mutations("hetzner") == []
