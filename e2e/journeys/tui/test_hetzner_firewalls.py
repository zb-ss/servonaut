"""Walk project inventory and complete firewall reviews in the native TUI."""

from __future__ import annotations

import json

import pytest

from e2e.harness.controls import choose
from e2e.harness.hetzner_firewalls import (
    EMPTY_PROJECT,
    SHARED_FIREWALL_ID,
    STAGING,
    STAGING_DIRECT_SERVER_ID,
    STAGING_SELECTED_SERVER_ID,
    UNAVAILABLE_PROJECT,
    UNUSED_FIREWALL_ID,
    inbound_rule,
)
from e2e.journeys.hetzner_firewalls import seed_projects
from e2e.journeys.tui.ovh_ui import select_row

pytestmark = [pytest.mark.e2e_pr, pytest.mark.asyncio]

WORKSPACE = "HetznerFirewallsScreen"
TABLE = "#hetzner_firewalls_table"
PROJECT_PICKER = "#hetzner_firewalls_project_select"
MANAGE = "#btn_hetzner_firewalls_manage"
PENDING = "#btn_hetzner_firewalls_pending"


async def open_workspace(t) -> None:
    await t.nav("nav_hetzner_manage")
    await t.wait_for_screen("HetznerManagerScreen")
    await t.click("#btn_hetzner_mgr_firewalls")
    await t.wait_for_screen(WORKSPACE)


async def _open_rules(t) -> None:
    await t.wait_until(lambda: not t.on_screen(MANAGE).disabled, desc="firewall ready to manage")
    await t.click(MANAGE)
    await t.wait_for_screen("_FirewallChoices")
    await t.click("#btn_hetzner_firewall_set_rules")
    await t.wait_for_screen("HetznerFirewallForm")


async def _confirm(t, word: str) -> None:
    await t.wait_for_screen("HetznerFirewallConfirmation")
    await t.fill("#confirm_input", word)
    confirm = t.on_screen("#btn_confirm")
    await t.wait_until(lambda: not confirm.disabled, desc=f"{word} confirmation accepted")
    await t.click(confirm)


async def test_narrow_firewall_inventory_shows_scoped_attachments_empty_and_unavailable(tui, seed, providers) -> None:
    seed_projects(seed, providers)
    async with tui(size=(100, 30)) as t:
        await open_workspace(t)
        await choose(t, PROJECT_PICKER, STAGING)
        await t.wait_until(lambda: t.on_screen(TABLE).row_count == 2, desc="both paginated staging firewalls")
        await select_row(t, TABLE, 0, str(SHARED_FIREWALL_ID))
        await t.click("#btn_hetzner_firewalls_inspect")
        detail = t.on_screen("#hetzner_firewalls_detail")
        await t.wait_until(lambda: "Label selector role=edge" in detail.render().plain, desc="both kinds of attachments")
        assert f"Direct server ID {STAGING_DIRECT_SERVER_ID}" in detail.render().plain
        assert f"ID {STAGING_SELECTED_SERVER_ID}" in detail.render().plain
        t.on_screen("#hetzner_firewalls_detail_panel").scroll_end(animate=False)
        await t.wait_for_text("Effective servers", screen_only=True)
        await t.click(MANAGE)
        await t.wait_for_screen("_FirewallChoices")
        assert t.on_screen("#btn_hetzner_firewall_delete").disabled
        await t.press("escape")
        await t.wait_for_screen(WORKSPACE)

        await choose(t, PROJECT_PICKER, EMPTY_PROJECT)
        await t.wait_for_text("No firewalls in this project.", screen_only=True)
        assert t.on_screen(MANAGE).disabled
        await choose(t, PROJECT_PICKER, UNAVAILABLE_PROJECT)
        await t.wait_for_text("Could not load firewalls.", screen_only=True)
        assert t.on_screen(TABLE).row_count == 0
    assert providers.mutations("hetzner") == []


async def test_narrow_firewall_unchanged_invalid_and_clear_with_zero_actions(tui, seed, providers) -> None:
    seed_projects(seed, providers)
    staging = providers.hetzner_projects.get(STAGING).firewalls
    async with tui(size=(100, 30)) as t:
        await open_workspace(t)
        await choose(t, PROJECT_PICKER, STAGING)
        await t.wait_until(lambda: t.on_screen(TABLE).row_count == 2, desc="staging firewalls")
        await _open_rules(t)
        await t.click("#btn_hetzner_firewall_review")
        await _confirm(t, "replace")
        await t.wait_for_text("Already in the reviewed state", screen_only=True)
        assert providers.mutations("hetzner") == []

        await _open_rules(t)
        editor = t.on_screen("#hetzner_firewall_rules")
        editor.load_text(json.dumps([inbound_rule("443", "invalid-cidr")]))
        await t.click("#btn_hetzner_firewall_review")
        await t.wait_for_text("Enter IPv4 or IPv6 addresses in CIDR notation.", screen_only=True)
        assert providers.mutations("hetzner") == []

        assert "invalid-cidr" in editor.text
        editor.load_text("[]")
        await t.click("#btn_hetzner_firewall_review")
        await t.wait_for_screen("HetznerFirewallConfirmation")
        review = t.on_screen("#modal_description")
        await t.wait_until(lambda: "No inbound rules" in review.render().plain, desc="impact of clearing rules")
        assert "Before" in review.render().plain and "port 443" in review.render().plain
        assert "Other assigned firewalls can still allow traffic" in review.render().plain
        assert "Affected servers · 2" in review.render().plain
        await t.fill("#confirm_input", "delete")
        assert t.on_screen("#btn_confirm").disabled
        staging.script_next_action(())
        await _confirm(t, "replace")
        await t.wait_for_text("Verified", screen_only=True)
        assert "Provider actions returned · 0" in t.on_screen("#hetzner_firewalls_detail").render().plain

    assert staging.get(SHARED_FIREWALL_ID)["rules"] == []
    assert [(request["account"], request["body"]) for request in providers.mutations("hetzner")] == [
        (STAGING, {"rules": []}),
    ]


@pytest.mark.parametrize("persisted_rules", [False, True], ids=["mixed-actions", "all-actions-failed"])
async def test_narrow_firewall_status_keeps_all_actions_and_allows_fresh_review(tui, seed, providers, persisted_rules: bool) -> None:
    seed_projects(seed, providers)
    staging = providers.hetzner_projects.get(STAGING).firewalls
    statuses = ("error", "error") if persisted_rules else ("success", "error")
    staging.script_next_action(statuses, apply=persisted_rules,
                               effective_server_ids=(STAGING_DIRECT_SERVER_ID, STAGING_SELECTED_SERVER_ID))
    async with tui(size=(100, 30)) as t:
        await open_workspace(t)
        await choose(t, PROJECT_PICKER, STAGING)
        await t.wait_until(lambda: t.on_screen(TABLE).row_count == 2, desc="staging firewalls")
        await _open_rules(t)
        t.on_screen("#hetzner_firewall_rules").load_text(json.dumps([inbound_rule("8443")]))
        await t.click("#btn_hetzner_firewall_review")
        await _confirm(t, "replace")
        await t.wait_for_text("Partially applied", screen_only=True)
        detail = t.on_screen("#hetzner_firewalls_detail")
        assert "Provider actions returned · 2" in detail.render().plain
        assert "error" in detail.render().plain
        assert (" · success" in detail.render().plain) is not persisted_rules
        port = "8443" if persisted_rules else "443"
        assert "Last observed firewall" in detail.render().plain and f"port {port}" in detail.render().plain
        await select_row(t, TABLE, 0, str(UNUSED_FIREWALL_ID))
        await t.wait_until(lambda: not t.on_screen(MANAGE).disabled, desc="unused firewall is independent")
        await t.click(PENDING)
        await t.wait_for_screen("_FirewallChoices")
        assert not t.screen.query("#btn_hetzner_firewall_check_status")
        await t.click("#btn_hetzner_firewall_choices_cancel")
        await t.wait_for_screen(WORKSPACE)
        staging.replace_rules(SHARED_FIREWALL_ID, [inbound_rule("8080")])
        await select_row(t, TABLE, 0, str(SHARED_FIREWALL_ID))
        await _open_rules(t)
        editor = t.on_screen("#hetzner_firewall_rules")
        assert "8080" in editor.text
        editor.load_text("[]")
        await t.click("#btn_hetzner_firewall_review")
        await t.wait_for_screen("HetznerFirewallConfirmation")
        review = t.on_screen("#modal_description").render().plain
        assert review.index(" · error") < review.index("Before")
        if not persisted_rules:
            assert review.index(" · error") < review.index(" · success") < review.index("Before")
        assert "port 8080" in review
        await t.click("#btn_cancel")
        await t.wait_for_screen(WORKSPACE)
    assert len(providers.mutations("hetzner")) == 1


@pytest.mark.parametrize("foreign_action", [False, True], ids=["terminal-divergence", "unknown-provenance"])
async def test_narrow_firewall_reopens_only_verified_terminal_receipt(tui, seed, providers, foreign_action) -> None:
    seed_projects(seed, providers)
    state = providers.hetzner_projects.get(STAGING).firewalls
    if foreign_action:
        state.script_next_action(("success",), extra_action_resource={"type": "volume", "id": 120})
    else:
        state.script_next_action(("success",), apply=False)
    async with tui(size=(100, 30)) as t:
        await open_workspace(t)
        await choose(t, PROJECT_PICKER, STAGING)
        await t.wait_until(lambda: t.on_screen(TABLE).row_count == 2, desc="staging firewalls")
        await _open_rules(t)
        t.on_screen("#hetzner_firewall_rules").load_text("[]")
        await t.click("#btn_hetzner_firewall_review")
        await _confirm(t, "replace")
        await t.wait_for_text("Outcome unknown" if foreign_action else "Partially applied", screen_only=True)
        detail = t.on_screen("#hetzner_firewalls_detail").render().plain
        if foreign_action:
            assert "Provider actions returned · 0" in detail
            assert t.on_screen(MANAGE).disabled
        else:
            assert "Provider actions returned · 1" in detail and "port 443" in detail
            await _open_rules(t)
            t.on_screen("#hetzner_firewall_rules").load_text("[]")
            await t.click("#btn_hetzner_firewall_review")
            await t.wait_for_screen("HetznerFirewallConfirmation")
            review = t.on_screen("#modal_description").render().plain
            assert review.index(" · success") < review.index("Before")
            await t.click("#btn_cancel")
    assert len(providers.mutations("hetzner")) == 1


async def test_single_project_can_create_and_delete_an_unassigned_firewall(tui, seed, providers) -> None:
    seed_projects(seed, providers, multi=False)
    async with tui(size=(100, 30)) as t:
        await open_workspace(t)
        create = t.on_screen("#btn_hetzner_firewalls_create")
        await t.wait_until(lambda: not create.disabled, desc="single project ready to create")
        await t.click(create)
        await t.wait_for_screen("HetznerFirewallForm")
        await t.fill("#hetzner_firewall_name", "new-policy")
        await t.click("#btn_hetzner_firewall_review")
        await t.wait_for_screen("HetznerFirewallConfirmation")
        await t.wait_for_text("No inbound rules", screen_only=True)
        await _confirm(t, "create")
        await t.wait_for_text("Verified", screen_only=True)
        table = t.on_screen(TABLE)
        await t.wait_until(lambda: table.row_count == 2 and not t.on_screen(MANAGE).disabled, desc="new firewall listed")
        index = next(index for index in range(table.row_count) if table.get_row_at(index)[1].plain == "new-policy")
        firewall_id = str(table.get_row_at(index)[0].plain)
        await select_row(t, TABLE, 0, firewall_id)
        await t.click(MANAGE)
        await t.wait_for_screen("_FirewallChoices")
        await t.click("#btn_hetzner_firewall_delete")
        await t.wait_for_screen("HetznerFirewallConfirmation")
        review = t.on_screen("#modal_description").render().plain
        assert "new-policy" in review and "Firewall absent" in review
        await _confirm(t, "delete")
        await t.wait_for_text("Verified", screen_only=True)
        await t.wait_until(lambda: table.row_count == 1, desc="deleted firewall removed from the inventory")
    assert [(request["method"], request["api_path"]) for request in providers.mutations("hetzner")] == [
        ("POST", "/firewalls"), ("DELETE", f"/firewalls/{firewall_id}"),
    ]
