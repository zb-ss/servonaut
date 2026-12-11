"""Cancel and confirm an exact disposable cleanup in the actual browser desktop."""

from __future__ import annotations

import re

import pytest

from e2e.harness.controls import option_labels
from e2e.harness.desktop import click_widget, nav, open_session
from e2e.journeys.hetzner_cleanup import CLEANUP_KEY, seed_cleanup_projects
from e2e.journeys.hetzner_images import STAGING

pytestmark = [pytest.mark.e2e_pr, pytest.mark.needs_browser, pytest.mark.asyncio]


async def _choose_staging(page, app) -> None:
    tui = app.tui
    picker = tui.on_screen("#hetzner_cleanup_project_select")
    if picker.value == STAGING:
        return
    options = option_labels(picker)
    index = options.index(STAGING)
    await click_widget(page, app, picker)
    await tui.wait_until(lambda: picker.expanded, desc="project list open")
    menu = picker.query_one("SelectOverlay")
    for _ in options:
        if menu.highlighted == index:
            break
        await page.press("ArrowDown" if menu.highlighted is None or menu.highlighted < index else "ArrowUp")
        await tui.settle(frames=1)
    await page.press("Enter")
    await tui.wait_until(lambda: picker.value == STAGING, desc="staging project chosen")


async def _review(page, app) -> str:
    tui = app.tui
    apply = tui.on_screen("#btn_hetzner_cleanup_apply")
    await tui.wait_until(lambda: not apply.disabled, desc="exact deletion review available")
    await click_widget(page, app, apply)
    await tui.wait_for_screen("HetznerCleanupReview")
    await tui.wait_for_text("Project · staging", "Servers to delete · 1", screen_only=True)
    code = tui.on_screen("#hetzner_cleanup_confirmation").render().plain
    return re.search(r"[0-9a-f]{32}", code).group()


async def test_desktop_disposable_cleanup_cancel_and_typed_project_scope(desktop, seed, providers) -> None:
    project = seed_cleanup_projects(seed, providers)
    async with desktop.in_process() as app, desktop.browser() as browser:
        page = await open_session(browser, app)
        tui = app.tui
        await tui.wait_until(lambda: app.app.accounts is not None, desc="project registry loaded")
        service = app.app.accounts.service("hetzner", STAGING)
        tracked = await service.create_server(
            name="browser-scratch", server_type="cx23", image="ubuntu-22.04", location="fsn1",
            ssh_keys=[CLEANUP_KEY], wait_until_running=False, disposable=True,
        )
        await nav(page, app, "nav_hetzner_manage")
        await tui.wait_for_screen("HetznerManagerScreen")
        await click_widget(page, app, tui.on_screen("#btn_hetzner_mgr_disposable_cleanup"))
        await tui.wait_for_screen("HetznerDisposableCleanupScreen")
        await _choose_staging(page, app)
        await click_widget(page, app, tui.on_screen("#btn_hetzner_cleanup_preview"))

        code = await _review(page, app)
        assert tui.on_screen("#btn_confirm").disabled
        await click_widget(page, app, tui.on_screen("#btn_cancel"))
        await tui.wait_for_screen("HetznerDisposableCleanupScreen")
        assert providers.requests("hetzner", method="DELETE") == []

        assert await _review(page, app) == code
        await click_widget(page, app, tui.on_screen("#confirm_input"))
        await page.type(code)
        confirm = tui.on_screen("#btn_confirm")
        await tui.wait_until(lambda: not confirm.disabled, desc="typed original confirmation accepted")
        await click_widget(page, app, confirm)
        await tui.wait_for_screen("HetznerDisposableCleanupScreen")
        await tui.wait_for_text("1 deleted", "0 ready", screen_only=True)
        assert page.errors() == []

    assert project.server_named("browser-scratch") is None
    assert [(row["account"], row["api_path"]) for row in providers.requests("hetzner", method="DELETE")] == [
        (STAGING, f"/servers/{tracked['id']}"),
    ]
