"""The Vault screen of a vault of the newer format that an earlier identity signed."""
from __future__ import annotations

import sys

import pytest
from textual.widgets import Button, Static

from e2e.journeys.vault.test_newer_recovery_cli import _NEWER_APP
from e2e.journeys.vault.test_start_over_newer_cli import _lost_computer
from tests.format2_position import only_on

pytestmark = [
    pytest.mark.e2e_pr, pytest.mark.asyncio, pytest.mark.xdist_group("custody-start-over"),
    only_on("an app that does not read the newer format says to update Servonaut"),
]


async def test_the_screen_offers_no_removal_and_names_the_command(
    tui, fake_cloud, journey, cli, account_home, custody_device, signed_in_home,
):
    signed_in_home()
    command = [sys.executable, "-c", _NEWER_APP]
    _here, vault_id = _lost_computer(
        journey, fake_cloud, cli, account_home, command, here=journey.ctx.sandbox)

    async with tui() as t:
        await t.nav("nav_vault")
        screen = await t.wait_for_screen("VaultScreen")
        await t.wait_until(
            lambda: screen._identity_state == "ready" and not screen._busy_work and screen._vaults,
            desc="vault ready", timeout=60)
        await t.wait_until(
            lambda: "vault start-over" in " ".join(str(screen.query_one("#vault_status", Static).render()).split()),
            desc="the command is named")
        assert not screen.query_one("#vault_start_over", Button).display
        await t.press("N")
        await t.settle()
        assert t.app.screen is screen

    assert vault_id in fake_cloud.vault._vaults
