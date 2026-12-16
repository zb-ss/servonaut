"""Use the grouped disposable workflow in the narrow native wizard."""

from __future__ import annotations

import asyncio
import json

import pytest

from e2e.harness import placement_fleet as pf
from e2e.harness.controls import choose, option_labels
from e2e.journeys.tui.ovh_ui import press, select_row
from e2e.journeys.tui.test_hetzner_placement_groups import CONFIRM, _confirm, _open_manager, _seed
from servonaut.services.hetzner_disposable_cleanup import DISPOSABLE_SERVER_LABEL
from servonaut.services.hetzner_grouped_launch_recovery import GROUPED_LAUNCH_LABEL

pytestmark = [pytest.mark.e2e_pr, pytest.mark.asyncio]


async def test_narrow_grouped_disposable_wizard_reviews_both_and_tracks_creation(tui, seed, providers, cli, journey):
    project = _seed(seed, providers)
    name = "wizard-temporary"
    group_selector = "#hetzner_create_placement_group"
    key_selector = "#hetzner_keys_table"
    async with tui(size=(100, 30)) as t:
        await _open_manager(t)
        await press(t, "#btn_hetzner_mgr_new")
        await t.wait_for_screen("HetznerCreateScreen")
        await choose(t, "#hetzner_create_account_select", pf.STAGING)
        await t.wait_until(
            lambda: any(label.startswith(pf.COLLIDING_GROUP_NAME) for label in option_labels(t.on_screen(group_selector)))
            and bool(t.table_rows(key_selector)),
            desc="catalogue and spread group loaded",
        )
        await select_row(t, key_selector, 0, pf.DEPLOY_KEY[0])
        await choose(t, group_selector, pf.COLLIDING_GROUP_NAME)
        await t.fill("#hetzner_input_name", name)
        option = t.on_screen("#hetzner_create_disposable")
        assert option.value is False
        await press(t, option)
        await press(t, "#btn_hetzner_create_submit")
        await t.wait_for_screen(CONFIRM)
        await t.wait_for_text(name, pf.STAGING_TARGET.name, screen_only=True)
        consequences = " ".join(widget.render().plain for widget in t.app.screen.query(".dialog-consequence"))
        assert "reviewed disposable cleanup" in consequences
        await _confirm(t, "create")
        await t.wait_for_screen("HetznerManagerScreen")

    server = project.server_named(name)
    assert server is not None
    labels = server["labels"]
    assert len(labels[DISPOSABLE_SERVER_LABEL]) == len(labels[GROUPED_LAUNCH_LABEL]) == 32
    assert labels[DISPOSABLE_SERVER_LABEL] != labels[GROUPED_LAUNCH_LABEL]
    assert server["placement_group"]["id"] == pf.STAGING_TARGET.group_id
    cleanup = await asyncio.to_thread(
        cli, journey.ctx.sandbox, "hetzner", "cleanup", "preview", "--account", pf.STAGING, "--json",
    )
    assert cleanup.returncode == 0, cleanup.describe()
    assert json.loads(cleanup.stdout)["candidates"] == [{"id": server["id"], "name": name}]
    (post,) = providers.mutations("hetzner")
    assert (post["account"], post["method"], post["api_path"]) == (pf.STAGING, "POST", "/servers")
