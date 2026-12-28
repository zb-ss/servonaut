"""Drive placement management using the desktop's browser terminal."""
from __future__ import annotations

import pytest

from e2e.harness import fleet, placement_fleet as pf
from e2e.harness.controls import option_labels
from e2e.harness.desktop import choose_option, click_widget, nav, open_session, scroll_into_view

pytestmark = [pytest.mark.e2e_pr, pytest.mark.needs_browser, pytest.mark.asyncio]

SCREEN = "HetznerPlacementGroupsScreen"
GROUP = "#placement_group"
DETAIL = "#placement_details"
NEW_GROUP = "spread-desktop"


async def test_desktop_switches_placement_projects_and_creates_in_staging(desktop, seed, providers):
    pf.seed_placement_projects(providers)
    seed.config(hetzner=seed.hetzner_config(accounts=[seed.hetzner_account(pf.STAGING)]))
    seed.cache(fleet.cache_rows(fleet.APP_1), fresh=True)

    async with desktop.in_process() as app, desktop.browser() as browser:
        page = await open_session(browser, app)
        terminal = app.tui
        await nav(page, app, "nav_hetzner_manage")
        await terminal.wait_for_screen("HetznerManagerScreen")
        await click_widget(page, app, terminal.on_screen("#btn_hetzner_mgr_placement"))
        await terminal.wait_for_screen(SCREEN)

        await choose_option(page, app, "#placement_account_select", label=pf.PRIMARY)
        await choose_option(page, app, GROUP, label=pf.COLLIDING_GROUP_NAME)
        await terminal.wait_for_text(fleet.HZ_CACHE_1.name, screen_only=True)
        assert terminal.on_screen("#btn_placement_delete").disabled
        assert str(pf.PRIMARY_GROUP.group_id) in terminal.rendered_text(screen_only=True)

        await choose_option(page, app, "#placement_account_select", label=pf.STAGING)
        await terminal.wait_until(
            lambda: any(str(pf.STAGING_TARGET.group_id) in label for label in option_labels(
                terminal.on_screen(GROUP),
            )), desc="staging group options",
        )
        await choose_option(page, app, GROUP, label=pf.COLLIDING_GROUP_NAME)
        await terminal.wait_until(
            lambda: all(text in terminal.on_screen(DETAIL).render().plain for text in (
                str(pf.STAGING_TARGET.group_id), "no members",
            )), desc="empty staging group details",
        )
        assert fleet.HZ_CACHE_1.name not in terminal.on_screen(DETAIL).render().plain

        field = terminal.on_screen("#placement_name")
        await click_widget(page, app, field)
        await page.type(NEW_GROUP)
        await terminal.wait_until(lambda: field.value == NEW_GROUP, desc="group name typed")
        await click_widget(page, app, terminal.on_screen("#btn_placement_create"))
        await terminal.wait_for_screen("PlacementConfirmation")
        await terminal.wait_for_text(pf.STAGING, NEW_GROUP, screen_only=True)
        assert terminal.on_screen("#btn_confirm").disabled
        await click_widget(page, app, terminal.on_screen("#confirm_input"))
        await page.type("create")
        await terminal.wait_until(lambda: not terminal.on_screen("#btn_confirm").disabled,
                                  desc="typed approval enables create")
        await click_widget(page, app, terminal.on_screen("#btn_confirm"))
        await terminal.wait_for_screen(SCREEN)
        await terminal.wait_for_text("Group creation completed.", screen_only=True)
        await terminal.wait_until(
            lambda: any(label.startswith(NEW_GROUP) for label in option_labels(terminal.on_screen(GROUP))),
            desc="new group in staging inventory",
        )

        providers.hetzner_projects.get(pf.STAGING).fail_with = "unauthorized"
        refresh = terminal.on_screen("#btn_placement_refresh")
        await scroll_into_view(page, app, refresh, terminal.on_screen("#placement_workspace"))
        await click_widget(page, app, refresh)
        await page.wait_for_text("Could not load placement groups.")
        assert page.errors() == []

    writes = providers.mutations("hetzner")
    assert len(writes) == 1
    assert (writes[0]["account"], writes[0]["api_path"]) == (pf.STAGING, "/placement_groups")
    body = writes[0]["body"]
    assert body["name"] == NEW_GROUP and body["type"] == "spread"
    assert len(body["labels"]["servonaut-placement-group-request"]) == 32
