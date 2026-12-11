"""Journey: inspect the selected Hetzner project's snapshots and backups."""

from __future__ import annotations

import pytest

from e2e.harness.controls import choose
from e2e.harness.fake_providers.hetzner import PRIMARY_LABEL
from e2e.harness.hetzner_images import (
    EMPTY_PROJECT,
    PRIMARY_BACKUP_ID,
    PRIMARY_SNAPSHOT_ID,
    SECOND_SNAPSHOT_ID,
    UNAVAILABLE_PROJECT,
    UNKNOWN_SOURCE_SNAPSHOT_ID,
)
from e2e.harness.pilot import TuiDriver
from e2e.journeys.hetzner_images import (
    IMAGES_BUTTON,
    INSPECT_BUTTON,
    PROJECT_SELECT,
    STAGING,
    image_ids,
    seed_projects,
)

pytestmark = [pytest.mark.e2e_pr, pytest.mark.asyncio]


async def _open_images(t: TuiDriver) -> None:
    await t.nav("nav_hetzner_manage")
    await t.wait_for_screen("HetznerManagerScreen")
    await t.click(IMAGES_BUTTON)
    await t.wait_for_screen("HetznerImagesScreen")


async def test_switching_projects_while_images_load_ignores_the_old_reply(tui, seed, providers) -> None:
    seed_projects(seed, providers)

    async with tui() as t:
        await _open_images(t)
        primary_ids = {PRIMARY_SNAPSHOT_ID, PRIMARY_BACKUP_ID, UNKNOWN_SOURCE_SNAPSHOT_ID}
        await t.wait_until(
            lambda: image_ids(t) == primary_ids,
            desc="the primary project's paginated inventory",
        )
        await choose(t, PROJECT_SELECT, STAGING)
        await t.wait_until(lambda: image_ids(t) == {SECOND_SNAPSHOT_ID}, desc="the staging snapshot")
        await t.click(INSPECT_BUTTON)
        await t.wait_for_text("retired-1", str(SECOND_SNAPSHOT_ID), screen_only=True)

        completed = len(providers.requests("hetzner", path="/images", account=PRIMARY_LABEL))
        hold = providers.hetzner.hold_image_list()
        try:
            await choose(t, PROJECT_SELECT, PRIMARY_LABEL)
            await t.wait_until(hold.entered.is_set, desc="the primary request waiting at the provider")
            loading = await t.wait_for_text("Loading images", screen_only=True)
            assert image_ids(t) == set()
            assert "retired-1" not in loading

            await choose(t, PROJECT_SELECT, STAGING)
            await t.wait_until(
                lambda: image_ids(t) == {SECOND_SNAPSHOT_ID}, desc="staging loads during primary delay"
            )
        finally:
            hold.release.set()

        await t.wait_until(
            lambda: len(providers.requests("hetzner", path="/images", account=PRIMARY_LABEL))
            >= 2 * completed,
            desc="all pages of the delayed primary listing complete",
        )
        await t.settle()
        assert image_ids(t) == {SECOND_SNAPSHOT_ID}
        assert t.on_screen(PROJECT_SELECT).value == STAGING

    detail_path = f"/images/{SECOND_SNAPSHOT_ID}"
    assert [
        (entry["account"], entry["status"])
        for entry in providers.requests("hetzner", method="GET", path=detail_path)
    ] == [(STAGING, 200)]
    assert providers.mutations("hetzner") == []


async def test_empty_and_failed_projects_have_distinct_inventory_states(tui, seed, providers) -> None:
    seed_projects(seed, providers)

    async with tui(size=(100, 32)) as t:
        await _open_images(t)
        await t.wait_until(lambda: bool(image_ids(t)), desc="primary inventory")
        await choose(t, PROJECT_SELECT, EMPTY_PROJECT)
        await t.wait_for_text("No snapshots or backups", screen_only=True)
        assert image_ids(t) == set()
        assert t.on_screen(INSPECT_BUTTON).disabled

        await choose(t, PROJECT_SELECT, UNAVAILABLE_PROJECT)
        await t.wait_for_text("Could not load images", screen_only=True)
        assert image_ids(t) == set()
        assert t.on_screen(INSPECT_BUTTON).disabled
        await t.press("escape")
        await t.wait_for_screen("HetznerManagerScreen")

    assert providers.requests("hetzner", method="GET", path="/images", account=EMPTY_PROJECT)
    assert providers.requests("hetzner", method="GET", path="/images", account=UNAVAILABLE_PROJECT)
    assert providers.mutations("hetzner") == []
