"""Review and grow a volume through the browser-hosted desktop."""

from __future__ import annotations

import pytest

from e2e.harness.desktop import click_widget, nav, open_session
from e2e.harness.hetzner_volumes import PRIMARY_VOLUME, SECOND_VOLUME, STAGING, seed_volume_projects
from e2e.journeys.hetzner_volumes import MANAGE, PROJECT_PICKER, WORKSPACE, displayed_ids

pytestmark = [pytest.mark.e2e_pr, pytest.mark.needs_browser, pytest.mark.asyncio]


async def _review_grow(page, app) -> None:
    tui = app.tui
    await click_widget(page, app, tui.on_screen(MANAGE))
    await tui.wait_for_screen("HetznerVolumeActions")
    await click_widget(page, app, tui.on_screen("#btn_hetzner_volume_grow"))
    await tui.wait_for_screen("HetznerVolumeForm")
    size = tui.on_screen("#hetzner_volume_size")
    await click_widget(page, app, size)
    await page.type("50")
    await tui.wait_until(lambda: size.value == "50", desc="size entered from the desktop")
    mark = page.output_mark()
    await click_widget(page, app, tui.on_screen("#btn_hetzner_volume_review"))
    await tui.wait_for_screen("HetznerVolumeConfirmation")
    await page.wait_for_text("USD gross", since=mark)
    await tui.wait_for_text(STAGING, "hel1", "50 GB", screen_only=True)


async def test_desktop_volume_growth_uses_the_picked_project_and_typed_confirmation(
    desktop, seed, providers,
) -> None:
    seed_volume_projects(seed, providers)
    async with desktop.in_process() as app, desktop.browser() as browser:
        page = await open_session(browser, app)
        tui = app.tui
        await nav(page, app, "nav_hetzner_manage")
        await tui.wait_for_screen("HetznerManagerScreen")
        await click_widget(page, app, tui.on_screen("#btn_hetzner_mgr_volumes"))
        await tui.wait_for_screen(WORKSPACE)
        await page.wait_for_text(str(PRIMARY_VOLUME))
        picker = tui.on_screen(PROJECT_PICKER)
        await click_widget(page, app, picker)
        await tui.wait_until(lambda: picker.expanded, desc="project list open")
        menu = picker.query_one("SelectOverlay")
        await page.press("ArrowDown")
        await tui.wait_until(lambda: menu.highlighted == 1, desc="staging project highlighted")
        await page.press("Enter")
        await tui.wait_until(lambda: picker.value == STAGING, desc="staging selected")
        await tui.wait_until(lambda: displayed_ids(tui) == {SECOND_VOLUME}, desc="only staging volume shown")

        await _review_grow(page, app)
        assert tui.on_screen("#btn_confirm").disabled
        await click_widget(page, app, tui.on_screen("#btn_cancel"))
        await tui.wait_for_screen(WORKSPACE)
        await tui.wait_until(lambda: not tui.on_screen(MANAGE).disabled, desc="workspace ready again")
        assert providers.mutations("hetzner") == []

        await _review_grow(page, app)
        confirm = tui.on_screen("#btn_confirm")
        await click_widget(page, app, tui.on_screen("#confirm_input"))
        await page.type("grow")
        await tui.wait_until(lambda: not confirm.disabled, desc="typed confirmation enabled")
        await click_widget(page, app, confirm)
        await tui.wait_for_screen(WORKSPACE)
        await tui.wait_for_text("completed", screen_only=True)
        assert page.errors() == []

    assert [(event["account"], event["api_path"], event["body"]) for event in providers.mutations("hetzner")] == [
        (STAGING, f"/volumes/{SECOND_VOLUME}/actions/resize", {"size": 50}),
    ]
    assert providers.hetzner_projects.get(STAGING).volume(SECOND_VOLUME)["size"] == 50
