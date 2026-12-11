"""Review and rebuild the selected existing project server in the terminal."""

from __future__ import annotations

import pytest

from e2e.harness import fleet
from e2e.harness.controls import choose
from e2e.journeys.hetzner_images import (
    IMAGES_BUTTON, PROJECT_SELECT, REBUILD_IMAGE_ID, REBUILD_SERVER_ID, REBUILD_SERVER_SELECT,
    REBUILD_VOLUME_ID, STAGING, image_ids, seed_rebuild_target,
)
from e2e.journeys.tui.ovh_ui import confirm_typed

pytestmark = [pytest.mark.e2e_pr, pytest.mark.asyncio]


async def test_terminal_rebuild_review_and_read_only_pending_status(tui, seed, providers):
    seed_rebuild_target(seed, providers)
    state = providers.hetzner_projects.get(STAGING)
    state.script_next_rebuild(pending=True)

    async with tui() as t:
        await t.nav("nav_hetzner_manage")
        await t.wait_for_screen("HetznerManagerScreen")
        await t.click(IMAGES_BUTTON)
        await t.wait_for_screen("HetznerImagesScreen")
        await choose(t, PROJECT_SELECT, STAGING)
        await t.wait_until(lambda: image_ids(t) == {REBUILD_IMAGE_ID}, desc="staging snapshot")
        await t.click("#btn_hetzner_images_manage")
        await t.click("#btn_hetzner_images_rebuild")
        await t.wait_for_screen("HetznerRebuildTargetModal")
        await choose(t, REBUILD_SERVER_SELECT, fleet.HZ_SECOND_WEB_1.name)
        await t.click("#btn_hetzner_rebuild_review")
        await t.wait_for_screen("ConfirmActionScreen")
        await t.wait_for_text("primary disk", str(REBUILD_SERVER_ID), str(REBUILD_IMAGE_ID), str(REBUILD_VOLUME_ID), screen_only=True)
        assert providers.mutations("hetzner") == []
        await confirm_typed(t, "rebuild", wrong="delete")
        await t.wait_for_screen("HetznerImagesScreen")
        await t.wait_for_text("Operation pending", screen_only=True)
        action_id = next(iter(state.actions))
        state.finish_rebuild(action_id)
        await t.click("#btn_hetzner_images_pending")
        await t.wait_for_screen("HetznerImageReceiptsModal")
        await t.click("#btn_hetzner_receipt_0")
        await t.wait_for_text("Operation completed", str(action_id), screen_only=True)

    (request,) = providers.mutations("hetzner")
    assert (request["account"], request["body"]) == (STAGING, {"image": REBUILD_IMAGE_ID})
