"""Read and change placement groups through native Textual controls."""
from __future__ import annotations

import pytest

from e2e.harness import fleet, placement_fleet as pf
from e2e.harness.controls import choose, option_labels
from e2e.harness.fake_providers.hetzner_placement import ADD, REMOVE, PlacementOutcome
from e2e.journeys.tui.ovh_ui import press, select_row

pytestmark = [pytest.mark.e2e_pr, pytest.mark.asyncio]

SCREEN = "HetznerPlacementGroupsScreen"
CONFIRM = "PlacementConfirmation"
ACCOUNT = "#placement_account_select"
GROUP = "#placement_group"
SERVER = "#placement_server"
KEY_NAME = pf.DEPLOY_KEY[0]


def _seed(seed, providers):
    pf.seed_placement_projects(providers)
    seed.config(hetzner=seed.hetzner_config(accounts=[seed.hetzner_account(pf.STAGING)]))
    seed.cache(fleet.cache_rows(fleet.APP_1), fresh=True)
    staging = providers.hetzner_projects.get(pf.STAGING)
    staging.seed_ssh_key(*pf.DEPLOY_KEY)
    return staging


async def _open_manager(t):
    await t.nav("nav_hetzner_manage")
    await t.wait_for_screen("HetznerManagerScreen")
    await t.wait_until(lambda: bool(t.table_rows("#hetzner_mgr_table")), desc="manager rows")


async def _staging_workspace(t):
    await _open_manager(t)
    await press(t, "#btn_hetzner_mgr_placement")
    await t.wait_for_screen(SCREEN)
    await choose(t, ACCOUNT, pf.STAGING)
    await t.wait_until(
        lambda: not t.on_screen(GROUP).disabled and not t.on_screen(SERVER).disabled,
        desc="staging group and servers loaded",
    )
    assert await choose(t, GROUP, pf.COLLIDING_GROUP_NAME) == pf.STAGING_TARGET.group_id


async def _confirm(t, word):
    await t.wait_for_screen(CONFIRM)
    await t.fill("#confirm_input", word)
    await t.wait_until(lambda: not t.on_screen("#btn_confirm").disabled, desc="confirmation enabled")
    await press(t, "#btn_confirm")


async def test_native_move_shows_removal_before_assignment_failure(tui, seed, providers):
    staging = _seed(seed, providers)
    staging.script_placement_outcome(ADD, PlacementOutcome(fails=True))

    async with tui() as t:
        await _staging_workspace(t)
        await choose(t, SERVER, pf.RUNNING.name)
        await t.wait_for_text("Stop this server before adding it to a group.", screen_only=True)
        assert t.on_screen("#btn_placement_add").disabled
        assert providers.mutations("hetzner") == []

        await choose(t, SERVER, pf.STOPPED_GROUPED.name)
        await t.wait_for_text("Moving this server requires separate removal", screen_only=True)
        await press(t, "#btn_placement_add")
        await t.wait_for_screen(CONFIRM)
        await t.wait_for_text(pf.STAGING_SOURCE.name, pf.STOPPED_GROUPED.name, screen_only=True)
        await _confirm(t, "remove")
        await t.wait_until(
            lambda: staging.server(pf.STOPPED_GROUPED.server_id)["placement_group"] is None,
            desc="the source placement membership has been removed",
        )
        await t.wait_for_screen(CONFIRM)
        await t.wait_for_text(pf.STAGING_TARGET.name, pf.STOPPED_GROUPED.name, screen_only=True)
        assert [entry["method"] for entry in providers.mutations("hetzner")] == ["POST"]
        await _confirm(t, "add")
        await t.wait_for_screen(SCREEN)
        await t.wait_for_text("Removed from source group.", "failed", screen_only=True)

    server_id = pf.STOPPED_GROUPED.server_id
    assert staging.server(server_id)["placement_group"] is None
    assert [(entry["account"], entry["api_path"], entry["body"]) for entry in providers.mutations("hetzner")] == [
        (pf.STAGING, f"/servers/{server_id}/actions/{REMOVE}", None),
        (pf.STAGING, f"/servers/{server_id}/actions/{ADD}", {"placement_group": pf.STAGING_TARGET.group_id}),
    ]


async def test_native_server_wizard_refuses_a_group_deleted_after_review(tui, seed, providers):
    staging = _seed(seed, providers)
    group_selector = "#hetzner_create_placement_group"
    keys_table = "#hetzner_keys_table"

    async with tui() as t:
        await _open_manager(t)
        await press(t, "#btn_hetzner_mgr_new")
        await t.wait_for_screen("HetznerCreateScreen")
        await choose(t, "#hetzner_create_account_select", pf.STAGING)
        await t.wait_until(
            lambda: any(label.startswith(pf.COLLIDING_GROUP_NAME) for label in option_labels(
                t.on_screen(group_selector),
            )) and bool(t.table_rows(keys_table)),
            desc="staging placement groups and keys loaded",
        )
        await select_row(t, keys_table, 0, KEY_NAME)
        assert await choose(t, group_selector, pf.COLLIDING_GROUP_NAME) == pf.STAGING_TARGET.group_id
        await t.fill("#hetzner_input_name", "web-stale")
        await press(t, "#btn_hetzner_create_submit")
        await t.wait_for_screen(CONFIRM)
        await t.wait_for_text("web-stale", pf.STAGING_TARGET.name, screen_only=True)
        with staging._lock:
            staging.placement_groups.delete(pf.STAGING_TARGET.group_id)
        await _confirm(t, "create")
        await t.wait_for_screen("HetznerCreateScreen")
        await t.wait_for_toast(r"^Creation failed:")
        assert providers.mutations("hetzner") == []
