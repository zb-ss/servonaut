"""Storage Boxes from the native terminal at a narrow size."""
from __future__ import annotations

import pytest
from textual.widgets import Button, Input, Static

from e2e.harness import hetzner_storage_boxes as fixtures
from e2e.harness.controls import choose, table_text
from e2e.harness.fake_providers.hetzner_storage_boxes import BoxOutcome

pytestmark = [pytest.mark.e2e_pr, pytest.mark.asyncio]
_DEMO_SECRET = "FixturePass2026!"


async def _open(t):
    await t.nav("nav_hetzner_manage")
    await t.wait_for_screen("HetznerManagerScreen")
    await t.press("x")
    await t.wait_for_screen("HetznerStorageBoxesScreen")
    await t.wait_until(lambda: len(table_text(t, "#storage_boxes_table")) == 2, desc="paginated primary boxes")


async def _choose(t, label):
    await t.wait_for_screen("BoxChoiceDialog")
    await choose(t, "#box_choice_select", label)
    await t.click("#btn_box_continue")


async def _approve(t, phrase="apply"):
    await t.wait_for_screen("BoxReviewDialog")
    await t.fill("#box_review_phrase", phrase)
    await t.wait_until(lambda: not t.on_screen("#btn_box_confirm", Button).disabled, desc="confirmation enabled")
    await t.click("#btn_box_confirm")


async def test_narrow_snapshot_pending_recovers_through_read_only_status(tui, seed, providers):
    fixtures.seed_box_projects(seed, providers)
    state = providers.storage_box_projects.get(fixtures.PRIMARY)
    state.next_outcome = BoxOutcome(running_reads=None)
    async with tui(size=(80, 24)) as t:
        await _open(t)
        await t.click("#btn_boxes_inspect")
        await t.wait_until(lambda: not t.on_screen("#btn_boxes_snapshots", Button).disabled, desc="box detail ready")
        await t.click("#btn_boxes_snapshots")
        await _choose(t, "Take snapshot")
        await t.wait_for_screen("BoxActionForm")
        await t.fill("#box_form_description", "Before maintenance")
        await t.click("#btn_box_form_review")
        await _approve(t)
        await t.wait_for_screen("HetznerStorageBoxesScreen")
        await t.wait_for_text("Storage Box operation pending", screen_only=True)
        action_id = next(iter(state.actions))
        state.finish_action(action_id)
        await t.click("#btn_boxes_pending")
        await _choose(t, "Take snapshot")
        await t.wait_for_text("Storage Box operation completed", str(action_id), screen_only=True)
    (mutated,) = providers.mutations("hetzner-storage")
    assert mutated["account"] == fixtures.PRIMARY
    assert mutated["api_path"] == f"/storage_boxes/{fixtures.PRIMARY_BOX}/snapshots"
    assert providers.requests("hetzner-storage", account=fixtures.PRIMARY, path=f"/storage_boxes/actions/{action_id}")


async def test_narrow_box_acknowledgement_is_local_and_keeps_the_outcome_unknown(tui, seed, providers):
    fixtures.seed_box_projects(seed, providers)
    state = providers.storage_box_projects.get(fixtures.PRIMARY)
    state.next_outcome = BoxOutcome(lose_response=True)
    async with tui(size=(80, 24)) as t:
        await _open(t)
        await t.click("#btn_boxes_inspect")
        await t.wait_until(lambda: not t.on_screen("#btn_boxes_actions", Button).disabled, desc="Box actions ready")
        await t.click("#btn_boxes_actions")
        await _choose(t, "Change deletion protection")
        await _approve(t)
        await t.wait_for_screen("HetznerStorageBoxesScreen")
        await t.wait_for_text("Storage Box outcome unknown", screen_only=True)
        await t.click("#btn_boxes_pending")
        await _choose(t, "Acknowledge · Change deletion protection")
        await t.wait_for_screen("HetznerReceiptAcknowledgement")
        phrase = t.on_screen("#confirm_prompt", Static).render().plain.split('"')[1]
        assert phrase.startswith(f"{fixtures.PRIMARY}/storage-boxes/protect/{fixtures.PRIMARY_BOX}/")
        await t.fill("#confirm_input", phrase)
        await t.wait_until(lambda: not t.on_screen("#btn_confirm", Button).disabled, desc="exact receipt confirmation")
        await t.click("#btn_confirm")
        await t.wait_for_screen("HetznerStorageBoxesScreen")
        await t.wait_for_text("Acknowledged locally", screen_only=True)
    (write,) = providers.mutations("hetzner-storage")
    assert write["body"] == {"delete": True}


@pytest.mark.parametrize("lost_reply", [False, True])
async def test_provisioning_reviews_price_before_accepting_a_masked_local_secret(tui, seed, providers, lost_reply):
    fixtures.seed_box_projects(seed, providers)
    state = providers.storage_box_projects.get(fixtures.PRIMARY)
    if lost_reply:
        state.next_outcome = BoxOutcome(lose_response=True)
    async with tui(size=(80, 24)) as t:
        await _open(t)
        await t.click("#btn_boxes_create")
        await t.wait_for_screen("BoxActionForm")
        await t.fill("#box_form_name", "extra-backups")
        await choose(t, "#box_form_type", "bx11")
        await choose(t, "#box_form_location", "fsn1")
        await t.click("#btn_box_form_review")
        await t.wait_for_screen("BoxReviewDialog")
        preview = t.on_screen("#box_review_content", Static).render().plain
        assert "Monthly gross 4" in preview and "1 TB" in preview and _DEMO_SECRET not in preview
        assert providers.mutations("hetzner-storage") == []
        await _approve(t)
        await t.wait_for_screen("BoxPasswordDialog")
        field = t.on_screen("#box_secret_input", Input)
        assert field.password
        await t.fill("#box_secret_input", _DEMO_SECRET)
        await t.press("ctrl+e")
        assert field.password and _DEMO_SECRET not in field.render_line(0).text
        await t.press("ctrl+e")
        await t.click("#btn_box_secret_submit")
        await t.wait_for_screen("HetznerStorageBoxesScreen")
        if lost_reply:
            await t.wait_for_text("Storage Box outcome unknown", screen_only=True)
            await t.click("#btn_boxes_pending")
            await _choose(t, "Provision Storage Box")
            await t.wait_for_screen("HetznerStorageBoxesScreen")
            status = t.on_screen("#storage_boxes_status", Static)
            await t.wait_until(lambda: "Current inventory match extra-backups" in status.render().plain, desc="uncertain outcome with observed Box")
            finished = status.render().plain
            assert "Storage Box outcome unknown" in finished and "Box ID" not in finished
            await t.press("ctrl+e")
            await t.wait_until(lambda: "extra-backups" not in status.render().plain, desc="inventory match redacted")
        else:
            finished = await t.wait_for_text("Storage Box operation completed", screen_only=True)
        assert _DEMO_SECRET not in finished
    (created,) = providers.mutations("hetzner-storage")
    assert created["account"] == fixtures.PRIMARY and created["api_path"] == "/storage_boxes"
    assert created["body"]["password"] == "<redacted>"


async def test_narrow_storage_box_inventory_clears_details_across_empty_and_failed_projects(tui, seed, providers):
    fixtures.seed_box_projects(seed, providers)
    async with tui(size=(80, 24)) as t:
        await _open(t)
        await t.click("#btn_boxes_inspect")
        detail = t.on_screen("#storage_boxes_detail", Static)
        await t.wait_until(lambda: "backup-box" in detail.render().plain and "Subaccounts (1)" in detail.render().plain,
                           desc="primary usage, snapshots and subaccounts")
        await t.press("ctrl+e")
        await t.wait_until(lambda: "backup-box" not in detail.render().plain and "archive-user" not in detail.render().plain,
                           desc="details redacted during demo")
        await t.press("ctrl+e")
        picker = "#storage_boxes_project_select"
        await choose(t, picker, fixtures.EMPTY)
        await t.wait_for_text("No Storage Boxes in this project", screen_only=True)
        assert table_text(t, "#storage_boxes_table") == []
        assert "archive-user" not in detail.render().plain
        await choose(t, picker, fixtures.UNAVAILABLE)
        await t.wait_for_text("Hetzner denied this operation", screen_only=True)
        assert t.on_screen("#btn_boxes_create", Button).disabled
        await choose(t, picker, fixtures.STAGING)
        await t.wait_until(lambda: {row[0] for row in table_text(t, "#storage_boxes_table")} == {str(fixtures.STAGING_BOX)},
                           desc="staging becomes the only visible project")
    assert not providers.mutations("hetzner-storage")
