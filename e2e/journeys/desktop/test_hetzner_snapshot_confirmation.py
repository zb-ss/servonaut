"""Journey: review and reconcile a new snapshot in the desktop."""

from __future__ import annotations

import pytest

from e2e.harness import fleet
from e2e.harness.controls import table_text
from e2e.harness.desktop import click_widget, input_fence, nav, open_session, scroll_into_view
from e2e.journeys.hetzner_images import STAGING, seed_projects

pytestmark = [pytest.mark.e2e_pr, pytest.mark.needs_browser, pytest.mark.asyncio]

TABLE = "#hetzner_mgr_table"
NAME = f"{STAGING}/{fleet.HZ_SECOND_WEB_1.name}"
DESCRIPTION = "Before maintenance"


@pytest.mark.parametrize("submit", [False, True], ids=["cancelled", "lost-reply"])
async def test_desktop_snapshot_review_and_status_stay_in_the_selected_project(
    desktop, seed, providers, submit: bool,
) -> None:
    seed_projects(seed, providers)

    async with desktop.in_process() as app, desktop.browser() as browser:
        page = await open_session(browser, app)
        tui = app.tui
        await nav(page, app, "nav_hetzner_manage")
        await tui.wait_for_screen("HetznerManagerScreen")
        await tui.wait_until(
            lambda: NAME in {row[1] for row in table_text(tui, TABLE)},
            desc="staging server in the manager",
        )
        target = [row[1] for row in table_text(tui, TABLE)].index(NAME)
        table = tui.on_screen(TABLE)
        await click_widget(page, app, table)
        # The click moves the cursor to the row it lands on, and the table
        # already has focus, so wait until the app has the click and the
        # table has handled it before reading the cursor.
        await input_fence(page, app)
        await tui.settle(1)
        await tui.wait_until(lambda: table.has_focus, desc="server table focused")
        while table.cursor_row != target:
            step = 1 if table.cursor_row < target else -1
            expected = table.cursor_row + step
            await page.press("ArrowDown" if step == 1 else "ArrowUp")
            await tui.wait_until(lambda: table.cursor_row == expected, desc="server row selected")

        await click_widget(page, app, tui.on_screen("#btn_hetzner_mgr_open"))
        await tui.wait_for_screen("ServerActionsScreen")
        snapshot = await tui.wait_for_widget("#btn_hetzner_snapshot_create")
        await scroll_into_view(page, app, snapshot, tui.on_screen("#sa-overview"))
        await click_widget(page, app, snapshot)
        await tui.wait_for_screen("HetznerSnapshotCreateModal")
        description = await tui.wait_for_widget("#hetzner_snapshot_description")
        await click_widget(page, app, description)
        await page.type(DESCRIPTION)
        await tui.wait_until(lambda: description.value == DESCRIPTION, desc="description entered")
        mark = page.output_mark()
        await click_widget(page, app, tui.on_screen("#btn_hetzner_snapshot_review"))

        await tui.wait_for_screen("ConfirmActionScreen")
        await page.wait_for_text(DESCRIPTION, since=mark)
        await tui.wait_for_text(STAGING, str(fleet.HZ_SECOND_WEB_1.server_id), screen_only=True)
        assert tui.on_screen("#btn_confirm").disabled
        if submit:
            project = providers.hetzner_projects.get(STAGING)
            project.script_next_snapshot(lose_response=True)
            await click_widget(page, app, tui.on_screen("#confirm_input"))
            await page.type("snapshot")
            await tui.wait_until(lambda: not tui.on_screen("#btn_confirm").disabled, desc="snapshot consent entered")
            await click_widget(page, app, tui.on_screen("#btn_confirm"))
            await tui.wait_for_screen("HetznerSnapshotCreateModal")
            status = tui.on_screen("#hetzner_snapshot_status")
            check = tui.on_screen("#btn_hetzner_snapshot_check")
            await tui.wait_until(
                lambda: "Outcome unknown." in status.render().plain and not check.disabled,
                desc="unknown snapshot outcome with read-only status available",
            )
            with project._lock:
                candidate = next(image_id for image_id, row in project.images.items() if row["description"] == DESCRIPTION)
            lookups = len(providers.requests("hetzner", method="GET", path="/images", account=STAGING))
            await click_widget(page, app, check)
            await tui.wait_until(
                lambda: len(providers.requests("hetzner", method="GET", path="/images", account=STAGING)) > lookups,
                desc="snapshot status request reached the selected project",
            )
            await tui.wait_until(
                lambda: f"Observed image ID: {candidate}" in status.render().plain and not check.disabled,
                desc="snapshot candidate after the read-only check",
            )
            assert "Outcome unknown." in status.render().plain
            assert f"Image: {candidate}" not in status.render().plain
            assert tui.on_screen("#btn_hetzner_snapshot_review").disabled
        else:
            await click_widget(page, app, tui.on_screen("#btn_cancel"))
            await tui.wait_for_screen("HetznerSnapshotCreateModal")
            await tui.wait_for_text("Snapshot cancelled.", screen_only=True)
        assert page.errors() == []

    writes = providers.mutations("hetzner")
    expected = [
        (STAGING, "POST", f"/servers/{fleet.HZ_SECOND_WEB_1.server_id}/actions/create_image"),
    ] if submit else []
    assert [(row["account"], row["method"], row["api_path"]) for row in writes] == expected
