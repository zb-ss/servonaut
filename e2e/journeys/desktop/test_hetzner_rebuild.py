"""Review destructive disk replacement in the desktop and cancel it."""

from __future__ import annotations

import pytest

from e2e.harness.desktop import choose_option, click_widget, nav, open_session
from e2e.journeys.hetzner_images import (
    IMAGES_BUTTON, PROJECT_SELECT, REBUILD_IMAGE_ID, REBUILD_SERVER_ID, REBUILD_SERVER_SELECT,
    STAGING, image_ids, seed_rebuild_target,
)

pytestmark = [pytest.mark.e2e_pr, pytest.mark.needs_browser, pytest.mark.asyncio]


async def test_desktop_rebuild_preview_cancel_sends_no_post(desktop, seed, providers):
    seed_rebuild_target(seed, providers)
    async with desktop.in_process() as app, desktop.browser() as browser:
        page = await open_session(browser, app)
        t = app.tui
        await nav(page, app, "nav_hetzner_manage")
        await t.wait_for_screen("HetznerManagerScreen")
        await click_widget(page, app, t.on_screen(IMAGES_BUTTON))
        await t.wait_for_screen("HetznerImagesScreen")
        await choose_option(page, app, PROJECT_SELECT, value=STAGING)
        await t.wait_until(lambda: image_ids(t) == {REBUILD_IMAGE_ID}, desc="staging snapshot")
        await click_widget(page, app, t.on_screen("#btn_hetzner_images_manage"))
        await t.wait_for_screen("HetznerImageActionsModal")
        await click_widget(page, app, t.on_screen("#btn_hetzner_images_rebuild"))
        await t.wait_for_screen("HetznerRebuildTargetModal")
        await choose_option(page, app, REBUILD_SERVER_SELECT, value=REBUILD_SERVER_ID)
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
