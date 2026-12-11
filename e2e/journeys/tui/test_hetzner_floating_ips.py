"""Native Floating IP journeys against the project-scoped HTTP fake."""

from __future__ import annotations

import pytest
from textual.widgets import Button, DataTable, Static

from e2e.harness.controls import choose, table_text
from e2e.harness.fake_providers.hetzner import token_for
from e2e.harness.hetzner_floating_ips import (
    EMPTY_PROJECT,
    FREE_IPV6,
    INCOMPATIBLE_ZONE,
    MISSING_IPV6,
    PRIMARY,
    PROTECTED_IP,
    SOURCE,
    STAGING,
    TARGET,
    TRANSFER_IP,
    UNAVAILABLE_PROJECT,
    seed_floating_ip_projects,
)


pytestmark = [pytest.mark.e2e_pr, pytest.mark.asyncio]
_TABLE = "#floating-ip-table"
_PROJECT = "#floating-ip-project_select"


async def open_floating_ips(t) -> None:
    await t.nav("nav_hetzner_manage")
    await t.wait_for_screen("HetznerManagerScreen")
    await t.click("#btn_hetzner_mgr_floating_ips")
    await t.wait_for_screen("HetznerFloatingIPsScreen")
    await t.wait_for_text("Floating IPs · 3", screen_only=True)


async def _manage(t, floating_ip_id: int) -> None:
    table = t.on_screen(_TABLE, DataTable)
    index = table.get_row_index(str(floating_ip_id))
    if table.cursor_row != index:
        table.focus()
        await t.wait_until(lambda: table.has_focus, desc="the Floating IP inventory has focus")
        delta = index - table.cursor_row
        await t.press(*(("down" if delta > 0 else "up",) * abs(delta)))
        await t.wait_until(lambda: table.cursor_row == index, desc=f"selected Floating IP {floating_ip_id}")
    await t.click("#floating-ip-manage")
    await t.wait_for_screen("FloatingIPChoices")


async def _approve(t, word: str) -> None:
    confirm = t.on_screen("#floating-ip-confirm", Button)
    assert confirm.disabled
    await t.fill("#floating-ip-confirm-text", word)
    assert not confirm.disabled
    await t.click(confirm)


async def _check_pending(t) -> None:
    await t.click("#floating-ip-pending")
    await t.wait_for_screen("FloatingIPPending")
    await t.click("#floating-ip-check-status")
    await t.wait_for_screen("HetznerFloatingIPsScreen")


async def test_move_waits_for_unassign_and_retries_only_the_failed_destination(tui, seed, providers) -> None:
    seed_floating_ip_projects(seed, providers)
    project = providers.hetzner
    project.script_floating_ip_action("unassign", "pending")
    project.script_floating_ip_action("assign", "failed")

    async with tui(size=(100, 32)) as t:
        await open_floating_ips(t)
        await _manage(t, TRANSFER_IP)
        assert t.on_screen("#floating-ip-release", Button).disabled
        await t.click("#floating-ip-move")
        await t.wait_for_screen("FloatingIPForm")
        assert await choose(t, "#floating-ip-destination", INCOMPATIBLE_ZONE.name) == INCOMPATIBLE_ZONE.server_id
        assert t.on_screen("#floating-ip-review", Button).disabled
        await t.wait_for_text("network zone", screen_only=True)
        assert await choose(t, "#floating-ip-destination", TARGET.name) == TARGET.server_id
        await t.click("#floating-ip-review")
        await t.wait_for_screen("FloatingIPReview")
        summary = t.on_screen("#floating-ip-review-summary", Static).render().plain
        assert "Step 1 of 2" in summary
        assert all(value in summary for value in (PRIMARY, SOURCE.name, TARGET.name, "Primary IPv4"))
        assert providers.mutations("hetzner") == []
        await _approve(t, "unassign")

        await t.wait_for_screen("HetznerFloatingIPsScreen")
        await t.wait_for_text("Provider action pending", screen_only=True)
        assert project.floating_ips.rows[TRANSFER_IP]["server"] == SOURCE.server_id
        assert [item["api_path"] for item in providers.mutations("hetzner")] == [
            f"/floating_ips/{TRANSFER_IP}/actions/unassign",
        ]
        assert not t.on_screen("#floating-ip-continue-move", Button).display
        action_id = next(iter(project.floating_ips.actions))
        project.settle_floating_ip_action(action_id)
        await _check_pending(t)
        await t.wait_until(lambda: t.on_screen("#floating-ip-continue-move", Button).display,
                           desc="the second review is enabled after provider verification")
        assert project.floating_ips.rows[TRANSFER_IP]["server"] is None

        await t.click("#floating-ip-continue-move")
        await t.wait_for_screen("FloatingIPReview")
        summary = t.on_screen("#floating-ip-review-summary", Static).render().plain
        assert "Step 2 of 2" in summary
        assert "operating system" in summary
        assert len(providers.mutations("hetzner")) == 1
        await _approve(t, "assign")
        await t.wait_for_screen("HetznerFloatingIPsScreen")
        await t.wait_for_text("Provider action failed", screen_only=True)
        await t.wait_until(lambda: not t.on_screen("#floating-ip-continue-move", Button).disabled,
                           desc="destination may be freshly reviewed after failure")
        assert project.floating_ips.rows[TRANSFER_IP]["server"] is None
        assert any(row[0] == "192.0.2.40" and row[2] == "Unassigned" for row in table_text(t, _TABLE))
        await t.click("#floating-ip-continue-move")
        await t.wait_for_screen("FloatingIPReview")
        await _approve(t, "assign")
        await t.wait_for_screen("HetznerFloatingIPsScreen")
        await t.wait_for_text("Verified", screen_only=True)

    writes = providers.mutations("hetzner")
    assert [(item["account"], item["api_path"]) for item in writes] == [
        (PRIMARY, f"/floating_ips/{TRANSFER_IP}/actions/unassign"),
        (PRIMARY, f"/floating_ips/{TRANSFER_IP}/actions/assign"),
        (PRIMARY, f"/floating_ips/{TRANSFER_IP}/actions/assign"),
    ]
    assert project.floating_ips.rows[TRANSFER_IP]["server"] == TARGET.server_id
    assert project.floating_ips.guest_addresses[TARGET.server_id] == ()


async def test_narrow_inventory_rejects_ineligible_targets_and_masks_projects(tui, seed, providers) -> None:
    seed_floating_ip_projects(seed, providers)

    async with tui(size=(80, 26)) as t:
        await open_floating_ips(t)
        await _manage(t, PROTECTED_IP)
        assert t.on_screen("#floating-ip-release", Button).disabled
        await t.press("escape")
        await t.wait_for_screen("HetznerFloatingIPsScreen")
        await _manage(t, FREE_IPV6)
        await t.click("#floating-ip-assign")
        await t.wait_for_screen("FloatingIPForm")
        await choose(t, "#floating-ip-destination", MISSING_IPV6.name)
        assert t.on_screen("#floating-ip-review", Button).disabled
        assert "needs a matching Primary IPv6" in t.on_screen("#floating-ip-form-detail", Static).render().plain
        await t.press("escape")
        await t.wait_for_screen("HetznerFloatingIPsScreen")
        await t.wait_until(lambda: not t.on_screen("#floating-ip-manage", Button).disabled,
                           desc="operation cancelled")

        await choose(t, _PROJECT, STAGING)
        await t.wait_for_text("Floating IPs · 1", screen_only=True)
        staging_rows = [("192.0.2.50", "IPv4", "Unassigned", "No")]
        assert table_text(t, _TABLE) == staging_rows
        primary_reads = len(providers.requests("hetzner", method="GET", path="/floating_ips", account=PRIMARY))
        hold = providers.hetzner.hold_floating_ip_list()
        try:
            await choose(t, _PROJECT, PRIMARY)
            await t.wait_until(hold.entered.is_set, desc="primary project read held at the provider")
            await t.wait_for_text("Loading Floating IPs", screen_only=True)
            assert table_text(t, _TABLE) == []
            await choose(t, _PROJECT, STAGING)
            await t.wait_for_text("Floating IPs · 1", screen_only=True)
        finally:
            hold.release.set()
        await t.wait_until(
            lambda: len(providers.requests("hetzner", method="GET", path="/floating_ips", account=PRIMARY))
            >= primary_reads + 3,
            desc="stale primary pagination completed",
        )
        await t.settle()
        assert table_text(t, _TABLE) == staging_rows
        await t.press("ctrl+e")
        await t.wait_until(lambda: t.app.demo_mode, desc="demo mode on")
        detail = t.on_screen("#floating-ip-detail", Static).render().plain
        assert "shared-address" not in detail and "9200001" not in detail
        assert t.on_screen("#floating-ip-manage", Button).disabled
        await choose(t, _PROJECT, t.app.redaction_service.redact_account_label(EMPTY_PROJECT))
        await t.wait_for_text("No Floating IPs in this project", screen_only=True)
        assert EMPTY_PROJECT not in t.on_screen("#floating-ip-detail", Static).render().plain
        await t.press("ctrl+e")
        await t.wait_until(lambda: not t.app.demo_mode, desc="demo mode off")

        await choose(t, _PROJECT, UNAVAILABLE_PROJECT)
        await t.wait_for_text("Could not load Floating IPs", screen_only=True)
        assert table_text(t, _TABLE) == []
        assert t.on_screen("#floating-ip-allocate", Button).disabled
    assert providers.mutations("hetzner") == []


async def test_allocate_protect_and_release_an_unassigned_address(tui, seed, providers) -> None:
    seed_floating_ip_projects(seed, providers)
    project = providers.hetzner

    async with tui(size=(120, 36)) as t:
        await open_floating_ips(t)
        await t.click("#floating-ip-allocate")
        await t.wait_for_screen("FloatingIPForm")
        await t.fill("#floating-ip-name", "extra-v6")
        await choose(t, "#floating-ip-family", "IPv6")
        await choose(t, "#floating-ip-location", "fsn1")
        await t.click("#floating-ip-review")
        await t.wait_for_screen("FloatingIPReview")
        summary = t.on_screen("#floating-ip-review-summary", Static).render().plain
        assert all(value in summary for value in ("extra-v6", "IPv6", "fsn1", "eu-central", "EUR"))
        assert not providers.mutations("hetzner")
        await _approve(t, "allocate")
        await t.wait_for_screen("HetznerFloatingIPsScreen")
        await t.wait_for_text("Verified", screen_only=True)
        await t.wait_until(lambda: t.on_screen(_TABLE, DataTable).row_count == 4, desc="new address in inventory")
        address = next(row for row in project.floating_ips.rows.values() if row["name"] == "extra-v6")
        floating_ip_id = address["id"]
        assert address["server"] is None

        for protection in (True, False):
            await _manage(t, floating_ip_id)
            assert t.on_screen("#floating-ip-release", Button).disabled is not protection
            await t.click("#floating-ip-protect")
            await t.wait_for_screen("FloatingIPReview")
            expected = "Enable" if protection else "Disable"
            summary = t.on_screen("#floating-ip-review-summary", Static).render().plain
            assert f"{expected} deletion protection" in summary
            await _approve(t, "protect")
            await t.wait_for_screen("HetznerFloatingIPsScreen")
            await t.wait_until(lambda: not t.on_screen("#floating-ip-manage", Button).disabled,
                               desc="protection verified and inventory refreshed")
            assert address["protection"]["delete"] is protection

        await _manage(t, floating_ip_id)
        await t.click("#floating-ip-release")
        await t.wait_for_screen("FloatingIPReview")
        await _approve(t, "release")
        await t.wait_for_screen("HetznerFloatingIPsScreen")
        await t.wait_until(lambda: t.on_screen(_TABLE, DataTable).row_count == 3 and not
                           t.on_screen("#floating-ip-allocate", Button).disabled, desc="address released")

    assert floating_ip_id not in project.floating_ips.rows
    assert [(row["method"], row["api_path"]) for row in providers.mutations("hetzner")] == [
        ("POST", "/floating_ips"),
        ("POST", f"/floating_ips/{floating_ip_id}/actions/change_protection"),
        ("POST", f"/floating_ips/{floating_ip_id}/actions/change_protection"),
        ("DELETE", f"/floating_ips/{floating_ip_id}"),
    ]


async def test_credential_replacement_clears_the_old_review_and_inventory(tui, seed, providers, monkeypatch) -> None:
    seed_floating_ip_projects(seed, providers)
    variable = "SERVONAUT_E2E_FLOATING_IP_TEST_TOKEN"
    monkeypatch.setenv(variable, token_for(PRIMARY))
    seed.config(hetzner=seed.hetzner_config(api_token=f"${variable}", accounts=[seed.hetzner_account(STAGING)]))

    async with tui() as t:
        await open_floating_ips(t)
        await _manage(t, TRANSFER_IP)
        await t.click("#floating-ip-unassign")
        await t.wait_for_screen("FloatingIPReview")
        summary = t.on_screen("#floating-ip-review-summary", Static).render().plain
        assert "192.0.2.40" in summary

        # The same live project service now resolves the staging credential.
        monkeypatch.setenv(variable, token_for(STAGING))
        await _approve(t, "unassign")
        await t.wait_for_screen("HetznerFloatingIPsScreen")
        await t.wait_for_text("Could not verify this project's credentials", screen_only=True)
        assert table_text(t, _TABLE) == []
        assert not providers.mutations("hetzner")
        assert t.on_screen("#floating-ip-pending", Button).disabled

        await t.click("#floating-ip-refresh")
        await t.wait_for_text("Floating IPs · 1", screen_only=True)
        assert table_text(t, _TABLE) == [("192.0.2.50", "IPv4", "Unassigned", "No")]
        assert t.on_screen("#floating-ip-pending", Button).disabled
