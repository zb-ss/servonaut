"""Exercise the shared Floating IP workspace with real browser input."""

from __future__ import annotations

import pytest
from textual.widgets import Button, Select, Static

from e2e.harness.controls import option_labels, table_text
from e2e.harness.desktop import click_widget, nav, open_session, scroll_into_view
from e2e.harness.hetzner_floating_ips import (
    PRIMARY,
    STAGING,
    STAGING_IP,
    STAGING_TARGET,
    seed_floating_ip_projects,
)
from servonaut.widgets.dialogs import DialogBody


pytestmark = [pytest.mark.e2e_pr, pytest.mark.needs_browser, pytest.mark.asyncio]


async def _click(page, desktop, selector: str) -> None:
    tui = desktop.tui
    target = await tui.wait_for_widget(selector)
    body = next((item for item in target.ancestors if isinstance(item, DialogBody)), None)
    if body is not None:
        await scroll_into_view(page, desktop, target, body)
    await click_widget(page, desktop, target)


async def _choose(page, desktop, selector: str, label: str) -> None:
    tui = desktop.tui
    select = tui.on_screen(selector, Select)
    options = option_labels(select)
    wanted = next(index for index, value in enumerate(options) if value.startswith(label))
    await _click(page, desktop, selector)
    await tui.wait_until(lambda: select.expanded, desc=f"{selector} opened")
    menu = select.query_one("SelectOverlay")
    while menu.highlighted != wanted:
        current = menu.highlighted if menu.highlighted is not None else -1
        step = 1 if current < wanted else -1
        await page.press("ArrowDown" if step == 1 else "ArrowUp")
        # Wait for the exact row: nothing highlighted yet (None) also differs from -1.
        await tui.wait_until(lambda: menu.highlighted == current + step, desc="next option highlighted")
    await page.press("Enter")
    await tui.wait_until(lambda: not select.expanded, desc="selected option confirmed")


async def _review(page, desktop, word: str) -> None:
    tui = desktop.tui
    await tui.wait_for_screen("FloatingIPReview")
    assert tui.on_screen("#floating-ip-confirm", Button).disabled
    await _click(page, desktop, "#floating-ip-confirm-text")
    await page.type(word)
    await tui.wait_until(lambda: not tui.on_screen("#floating-ip-confirm", Button).disabled,
                         desc="exact approval entered")
    await _click(page, desktop, "#floating-ip-confirm")


async def test_desktop_bills_and_assigns_only_in_the_selected_project(desktop, seed, providers) -> None:
    seed_floating_ip_projects(seed, providers)

    async with desktop.in_process() as app, desktop.browser() as browser:
        page = await open_session(browser, app)
        tui = app.tui
        await nav(page, app, "nav_hetzner_manage")
        await tui.wait_for_screen("HetznerManagerScreen")
        await _click(page, app, "#btn_hetzner_mgr_floating_ips")
        await tui.wait_for_screen("HetznerFloatingIPsScreen")
        await page.wait_for_text("192.0.2.40")
        await page.resize(900, 560)
        await _choose(page, app, "#floating-ip-project_select", STAGING)
        await page.wait_for_text("192.0.2.50")
        assert table_text(tui, "#floating-ip-table") == [("192.0.2.50", "IPv4", "Unassigned", "No")]

        await _click(page, app, "#floating-ip-allocate")
        await tui.wait_for_screen("FloatingIPForm")
        await _click(page, app, "#floating-ip-name")
        await page.type("browser-extra")
        await _choose(page, app, "#floating-ip-family", "IPv4")
        await _choose(page, app, "#floating-ip-location", "hel1")
        await _click(page, app, "#floating-ip-review")
        await tui.wait_for_screen("FloatingIPReview")
        summary = tui.on_screen("#floating-ip-review-summary", Static).render().plain
        assert all(value in summary for value in (STAGING, "USD", "browser-extra", "hel1", "bills it while allocated"))
        assert providers.mutations("hetzner") == []
        await _click(page, app, "#floating-ip-cancel")
        await tui.wait_for_screen("HetznerFloatingIPsScreen")
        await page.wait_for_text("Operation cancelled")
        assert providers.mutations("hetzner") == []

        await _click(page, app, "#floating-ip-manage")
        await tui.wait_for_screen("FloatingIPChoices")
        await _click(page, app, "#floating-ip-assign")
        await tui.wait_for_screen("FloatingIPForm")
        await _choose(page, app, "#floating-ip-destination", STAGING_TARGET.name)
        await _click(page, app, "#floating-ip-review")
        await tui.wait_for_screen("FloatingIPReview")
        summary = tui.on_screen("#floating-ip-review-summary", Static).render().plain
        assert all(value in summary for value in (STAGING, str(STAGING_TARGET.server_id), "operating system"))
        original_review = tui.app.screen
        staging = providers.hetzner_projects.get(STAGING)
        server = staging.server(STAGING_TARGET.server_id)
        assert server is not None
        server["name"] = "web-renamed"
        await _review(page, app, "assign")
        await tui.wait_until(lambda: tui.app.screen is not original_review
                             and type(tui.app.screen).__name__ == "FloatingIPReview", desc="updated typed review")
        changed = tui.on_screen("#floating-ip-review-summary", Static).render().plain
        assert "web-renamed" in changed and "updated details" in changed
        assert providers.mutations("hetzner") == []
        mark = page.output_mark()
        await _review(page, app, "assign")
        await tui.wait_for_screen("HetznerFloatingIPsScreen")
        await page.wait_for_text("Verified", since=mark)
        assert page.errors() == []

    writes = providers.mutations("hetzner")
    assert [(row["account"], row["api_path"], row["body"]) for row in writes] == [
        (STAGING, f"/floating_ips/{STAGING_IP}/actions/assign", {"server": STAGING_TARGET.server_id}),
    ]
    assert not providers.requests("hetzner", account=PRIMARY, method="POST")
