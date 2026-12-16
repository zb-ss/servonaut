"""Walk the volume workspace on the narrow native terminal."""

from __future__ import annotations

import pytest

from e2e.harness import fleet
from e2e.harness.controls import choose
from e2e.harness.fake_providers.hetzner_volumes import SeedVolume
from e2e.harness.hetzner_volumes import (
    ATTACHED_FILESYSTEM_GB, ATTACHED_VOLUME, EMPTY_PROJECT, PRIMARY, PRIMARY_VOLUME,
    PROTECTED_VOLUME, SECOND_VOLUME, STAGING, UNAVAILABLE_PROJECT, seed_volume_projects,
)
from e2e.journeys.hetzner_volumes import MANAGE, PROJECT_PICKER, TABLE, WORKSPACE, displayed_ids, open_workspace
from e2e.journeys.tui.ovh_ui import select_row

pytestmark = [pytest.mark.e2e_pr, pytest.mark.asyncio]

_PENDING = "#btn_hetzner_volumes_pending"


async def test_narrow_volume_inventory_distinguishes_empty_and_unavailable(tui, seed, providers) -> None:
    seed_volume_projects(seed, providers)
    server = fleet.HZ_CACHE_1
    mixed_assignment_id = 8_100_004
    providers.hetzner.seed_volumes([
        SeedVolume(
            mixed_assignment_id, "mixed-assignment", 30, server.location,
            server_id=server.server_id, payload="both",
        ),
    ])
    with providers.hetzner._lock:
        providers.hetzner.volumes[mixed_assignment_id]["server"] = None
    async with tui(size=(100, 30)) as t:
        await open_workspace(t)
        await t.wait_until(
            lambda: displayed_ids(t) == {PRIMARY_VOLUME, PROTECTED_VOLUME, ATTACHED_VOLUME, mixed_assignment_id},
            desc="primary volumes across all pages",
        )
        await choose(t, PROJECT_PICKER, STAGING)
        await t.wait_until(lambda: displayed_ids(t) == {SECOND_VOLUME}, desc="staging volume")
        await t.wait_for_text("data-1", "hel1", screen_only=True)
        await choose(t, PROJECT_PICKER, EMPTY_PROJECT)
        await t.wait_for_text("No volumes in this project.", screen_only=True)
        assert displayed_ids(t) == set()
        assert t.on_screen(MANAGE).disabled

        await choose(t, PROJECT_PICKER, UNAVAILABLE_PROJECT)
        await t.wait_for_text("Could not load volumes.", screen_only=True)
        assert displayed_ids(t) == set()
        assert t.on_screen(MANAGE).disabled
        await choose(t, PROJECT_PICKER, PRIMARY)
        await t.wait_until(lambda: ATTACHED_VOLUME in displayed_ids(t), desc="primary inventory restored")
        await select_row(t, TABLE, 0, str(ATTACHED_VOLUME))
        await t.click("#btn_hetzner_volumes_inspect")
        detail = await t.wait_for_widget("#hetzner_volumes_detail")
        attachment = f"Attachment · Server ID {fleet.HZ_CACHE_1.server_id}"
        await t.wait_until(lambda: attachment in detail.render().plain, desc="legacy server assignment in volume details")
        t.on_screen("#hetzner_volumes_detail_panel").scroll_end(animate=False)
        await t.wait_for_text(str(fleet.HZ_CACHE_1.server_id), screen_only=True)

        await select_row(t, TABLE, 0, str(mixed_assignment_id))
        await t.click("#btn_hetzner_volumes_inspect")
        await t.wait_until(lambda: "Attachment unknown" in detail.render().plain, desc="contradictory provider assignment")
        await t.click(MANAGE)
        await t.wait_for_screen("HetznerVolumeActions")
        for operation in ("attach", "detach", "delete"):
            assert t.on_screen(f"#btn_hetzner_volume_{operation}").disabled

    for account in (PRIMARY, STAGING, EMPTY_PROJECT, UNAVAILABLE_PROJECT):
        assert providers.requests("hetzner", method="GET", path="/volumes", account=account)
    assert providers.mutations("hetzner") == []


async def test_narrow_grow_reviews_billing_and_checks_pending_action(tui, seed, providers) -> None:
    seed_volume_projects(seed, providers)
    providers.hetzner.script_next_volume(running_reads=None)
    async with tui(size=(100, 30)) as t:
        await open_workspace(t)
        await t.wait_until(lambda: ATTACHED_VOLUME in displayed_ids(t), desc="attached primary volume")
        await select_row(t, TABLE, 0, str(ATTACHED_VOLUME))
        await t.click(MANAGE)
        await t.wait_for_screen("HetznerVolumeActions")
        assert t.on_screen("#btn_hetzner_volume_attach").disabled
        assert t.on_screen("#btn_hetzner_volume_delete").disabled
        await t.click("#btn_hetzner_volume_grow")
        await t.wait_for_screen("HetznerVolumeForm")
        await t.fill("#hetzner_volume_size", "20")
        await t.click("#btn_hetzner_volume_review")
        await t.wait_for_text("Volumes cannot shrink.", screen_only=True)
        assert providers.mutations("hetzner") == []

        await t.fill("#hetzner_volume_size", "42")
        await t.click("#btn_hetzner_volume_review")
        await t.wait_for_screen("HetznerVolumeConfirmation")
        await t.wait_for_text("fsn1", "Billed allocation", "42 GB", "EUR gross", screen_only=True)
        assert providers.mutations("hetzner") == []
        confirm = t.on_screen("#btn_confirm")
        await t.fill("#confirm_input", "delete")
        assert confirm.disabled
        await t.fill("#confirm_input", "grow")
        await t.wait_until(lambda: not confirm.disabled, desc="typed grow confirmation accepted")
        await t.click(confirm)

        await t.wait_for_screen(WORKSPACE)
        await t.wait_until(lambda: not t.on_screen(_PENDING).disabled, desc="pending operation available")
        await t.wait_for_text("pending", screen_only=True)
        assert providers.hetzner.volume(ATTACHED_VOLUME)["size"] == ATTACHED_FILESYSTEM_GB
        (action_id,) = providers.hetzner.actions
        providers.hetzner.settle_volume_action(action_id)
        await t.click(_PENDING)
        await t.wait_for_screen("HetznerVolumePending")
        await t.click("#btn_hetzner_volume_pending_0")
        await t.wait_for_screen(WORKSPACE)
        await t.wait_for_text("completed", screen_only=True)

    assert providers.hetzner.volume(ATTACHED_VOLUME)["size"] == 42
    assert providers.hetzner.volume_filesystem_sizes[ATTACHED_VOLUME] == ATTACHED_FILESYSTEM_GB
    assert [(item["account"], item["api_path"], item["body"]) for item in providers.mutations("hetzner")] == [
        (PRIMARY, f"/volumes/{ATTACHED_VOLUME}/actions/resize", {"size": 42}),
    ]


async def test_narrow_volume_acknowledgement_keeps_the_provider_outcome_unknown(tui, seed, providers) -> None:
    seed_volume_projects(seed, providers)
    providers.hetzner.script_next_volume(lose_response=True)
    async with tui(size=(100, 30)) as t:
        await open_workspace(t)
        await t.wait_until(lambda: PRIMARY_VOLUME in displayed_ids(t), desc="primary volume inventory")
        await select_row(t, TABLE, 0, str(PRIMARY_VOLUME))
        await t.click(MANAGE)
        await t.wait_for_screen("HetznerVolumeActions")
        await t.click("#btn_hetzner_volume_grow")
        await t.wait_for_screen("HetznerVolumeForm")
        await t.fill("#hetzner_volume_size", "25")
        await t.click("#btn_hetzner_volume_review")
        await t.wait_for_screen("HetznerVolumeConfirmation")
        await t.fill("#confirm_input", "grow")
        await t.click("#btn_confirm")
        await t.wait_for_screen(WORKSPACE)
        await t.wait_for_text("outcome unknown", screen_only=True)
        await t.click(_PENDING)
        await t.wait_for_screen("HetznerVolumePending")
        await t.click("#btn_hetzner_volume_acknowledge_0")
        await t.wait_for_screen("HetznerReceiptAcknowledgement")
        phrase = t.on_screen("#confirm_prompt").render().plain.split('"')[1]
        assert phrase.startswith(f"{PRIMARY}/volumes/grow/{PRIMARY_VOLUME}/")
        await t.fill("#confirm_input", "acknowledge")
        assert t.on_screen("#btn_confirm").disabled
        await t.fill("#confirm_input", phrase)
        await t.wait_until(lambda: not t.on_screen("#btn_confirm").disabled, desc="exact receipt confirmation")
        await t.click("#btn_confirm")
        await t.wait_for_screen(WORKSPACE)
        await t.wait_for_text("Acknowledged locally", screen_only=True)
    (write,) = providers.mutations("hetzner")
    assert write["body"] == {"size": 25}
