"""Review a project-bound direct assignment through the browser desktop."""

from __future__ import annotations

import json

import pytest

from e2e.harness.controls import option_labels
from e2e.harness.desktop import click_widget, nav, open_session
from e2e.harness.hetzner_firewalls import (
    SHARED_FIREWALL_ID, STAGING, STAGING_FREE_SERVER_ID, STAGING_FREE_SERVER_NAME, UNUSED_FIREWALL_ID,
)
from e2e.journeys.hetzner_firewalls import seed_projects

pytestmark = [pytest.mark.e2e_pr, pytest.mark.needs_browser, pytest.mark.asyncio]


async def _choose(page, app, selector: str, label: str, value) -> None:
    tui = app.tui
    picker = tui.on_screen(selector)
    index = next(index for index, option in enumerate(option_labels(picker)) if option.startswith(label))
    await click_widget(page, app, picker)
    await tui.wait_until(lambda: picker.expanded, desc=f"{selector} expanded")
    menu = picker.query_one("SelectOverlay")
    for _ in range(len(option_labels(picker))):
        if menu.highlighted == index:
            break
        key = "ArrowDown" if menu.highlighted is None or menu.highlighted < index else "ArrowUp"
        await page.press(key)
        await tui.settle(frames=1)
    await page.press("Enter")
    await tui.wait_until(lambda: picker.value == value, desc=f"{label} selected")


async def _review_direct_assignment(page, app) -> None:
    tui = app.tui
    manage = tui.on_screen("#btn_hetzner_firewalls_manage")
    await tui.wait_until(lambda: not manage.disabled, desc="project ready")
    await click_widget(page, app, manage)
    await tui.wait_for_screen("_FirewallChoices")
    await click_widget(page, app, tui.on_screen("#btn_hetzner_firewall_apply"))
    await tui.wait_for_screen("HetznerFirewallForm")
    await _choose(page, app, "#hetzner_firewall_server", STAGING_FREE_SERVER_NAME, STAGING_FREE_SERVER_ID)
    await click_widget(page, app, tui.on_screen("#btn_hetzner_firewall_review"))
    await tui.wait_for_screen("HetznerFirewallConfirmation")
    await tui.wait_for_text("Project · staging", "Before", screen_only=True)
    body = tui.on_screen("DialogBody")
    detail = tui.on_screen("#modal_description")
    assert f"Selected assignment · Direct server ID {STAGING_FREE_SERVER_ID}" in detail.render().plain
    assert "After" in detail.render().plain and "Affected servers · 1" in detail.render().plain
    if body.max_scroll_y:
        await page.hover_cell(body.region.x + 4, body.region.y + 2)
        await page.page.mouse.wheel(0, 120)


async def test_desktop_firewall_assignment_cancel_and_bound_confirm(desktop, seed, providers) -> None:
    seed_projects(seed, providers)
    async with desktop.in_process() as app, desktop.browser() as browser:
        page = await open_session(browser, app)
        tui = app.tui
        await nav(page, app, "nav_hetzner_manage")
        await tui.wait_for_screen("HetznerManagerScreen")
        await click_widget(page, app, tui.on_screen("#btn_hetzner_mgr_firewalls"))
        await tui.wait_for_screen("HetznerFirewallsScreen")
        await _choose(page, app, "#hetzner_firewalls_project_select", STAGING, STAGING)
        await tui.wait_until(lambda: tui.on_screen("#hetzner_firewalls_table").row_count == 2, desc="staging firewalls loaded")

        await _review_direct_assignment(page, app)
        assert tui.on_screen("#btn_confirm").disabled
        await click_widget(page, app, tui.on_screen("#btn_cancel"))
        await tui.wait_for_screen("HetznerFirewallsScreen")
        assert providers.mutations("hetzner") == []

        await _review_direct_assignment(page, app)
        confirm_input = tui.on_screen("#confirm_input")
        await click_widget(page, app, confirm_input)
        await page.type("apply")
        confirm = tui.on_screen("#btn_confirm")
        await tui.wait_until(lambda: not confirm.disabled, desc="typed apply confirmation")
        await click_widget(page, app, confirm)
        await tui.wait_for_screen("HetznerFirewallsScreen")
        await tui.wait_for_text("Verified", screen_only=True)
        assert "Provider actions returned · 1" in tui.on_screen("#hetzner_firewalls_detail").render().plain
        assert page.errors() == []

    assert [(request["account"], request["api_path"], request["body"]) for request in providers.mutations("hetzner")] == [
        (STAGING, f"/firewalls/{SHARED_FIREWALL_ID}/actions/apply_to_resources", {
            "apply_to": [{"type": "server", "server": {"id": STAGING_FREE_SERVER_ID}}],
        }),
    ]


async def test_desktop_recovers_a_missing_deletion_receipt_by_id(desktop, seed, providers, cli) -> None:
    seed_projects(seed, providers)
    stage = providers.hetzner_projects.get(STAGING).firewalls
    stage.script_lost_delete_reply(UNUSED_FIREWALL_ID, removed=False)
    command = ("hetzner", "firewalls", "delete", str(UNUSED_FIREWALL_ID), "--account", STAGING, "--json")
    sandbox = desktop.journey.ctx.sandbox
    reviewed = cli(sandbox, *command, "--preview")
    assert reviewed.returncode == 0, reviewed.describe()
    attempted = cli(sandbox, *command, "--confirm", json.loads(reviewed.stdout)["confirm"])
    assert attempted.returncode == 1, attempted.describe()

    async with desktop.in_process() as app, desktop.browser() as browser:
        page = await open_session(browser, app)
        tui = app.tui
        await nav(page, app, "nav_hetzner_manage")
        await tui.wait_for_screen("HetznerManagerScreen")
        await click_widget(page, app, tui.on_screen("#btn_hetzner_mgr_firewalls"))
        await tui.wait_for_screen("HetznerFirewallsScreen")
        await _choose(page, app, "#hetzner_firewalls_project_select", STAGING, STAGING)
        pending = tui.on_screen("#btn_hetzner_firewalls_pending")
        await tui.wait_until(lambda: not pending.disabled, desc="project can check pending operations")
        async def recover_deletion() -> None:
            await tui.wait_until(lambda: not pending.disabled, desc="project can check pending operations")
            await click_widget(page, app, pending)
            await tui.wait_for_screen("_FirewallChoices")
            await click_widget(page, app, tui.on_screen("#hetzner_firewall_recovery_id"))
            await page.type(str(UNUSED_FIREWALL_ID))
            recover = tui.on_screen("#btn_hetzner_firewall_recover_delete")
            await tui.wait_until(lambda: not recover.disabled, desc="exact ID entered")
            await click_widget(page, app, recover)
            await tui.wait_for_screen("HetznerFirewallsScreen")

        await recover_deletion()
        await tui.wait_for_text("Last observed firewall", screen_only=True)
        await tui.wait_until(lambda: not pending.disabled, desc="receipt is ready")
        await click_widget(page, app, pending)
        await tui.wait_for_screen("_FirewallChoices")
        await click_widget(page, app, tui.on_screen("#btn_hetzner_firewall_acknowledge"))
        await tui.wait_for_screen("HetznerReceiptAcknowledgement")
        description = tui.on_screen("#modal_description").render().plain
        assert "Current firewall" in description and '"rules"' in description
        assert tui.on_screen("#btn_confirm").disabled
        await click_widget(page, app, tui.on_screen("#btn_cancel"))
        await tui.wait_for_screen("HetznerFirewallsScreen")

        stage.remove_for_readback(UNUSED_FIREWALL_ID)
        await recover_deletion()
        await tui.wait_for_text("The firewall is absent in the original project", screen_only=True)
        detail = tui.on_screen("#hetzner_firewalls_detail").render().plain
        assert "The firewall is absent in the original project" in detail
        assert "did not acknowledge the deletion request" in detail
        assert page.errors() == []
    (request,) = providers.mutations("hetzner")
    assert request["account"] == STAGING and request["method"] == "DELETE"
