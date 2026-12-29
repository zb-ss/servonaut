"""Journey: a vault of the newer format that an earlier identity signed is replaced on the Vault screen."""
from __future__ import annotations

import sys

import pytest
from textual.widgets import Button, Input

from e2e.journeys.vault.test_newer_recovery_cli import _NEWER_APP
from e2e.journeys.vault.test_start_over_newer_cli import _lost_computer
from servonaut.widgets.tick_boxes import TickBox
from tests.format2_position import only_on

pytestmark = [
    pytest.mark.e2e_pr, pytest.mark.asyncio, pytest.mark.xdist_group("custody-start-over"),
    only_on("an app that does not read the newer format says to update Servonaut"),
]


async def test_the_vault_is_replaced_after_each_printed_key_is_answered_for(
    tui, fake_cloud, journey, cli, account_home, custody_device, signed_in_home,
):
    signed_in_home()
    command = [sys.executable, "-c", _NEWER_APP]
    _here, old = _lost_computer(
        journey, fake_cloud, cli, account_home, command, here=journey.ctx.sandbox)

    async with tui() as t:
        await t.nav("nav_vault")
        vaults = await t.wait_for_screen("VaultScreen")
        await t.wait_until(
            lambda: vaults._identity_state == "ready" and not vaults._busy_work and vaults._vaults,
            desc="vault ready", timeout=60)
        await t.wait_until(lambda: vaults.query_one("#vault_start_over", Button).display, desc="Start over is offered")

        await t.press("N")
        screen = await t.wait_for_screen("VaultStartOverScreen")
        await t.wait_until(lambda: screen._step == "review", desc="the review")
        await t.press("ctrl+s")
        await t.wait_until(lambda: screen._step == "give_up", desc="the question about the printed keys")

        go_on = screen.query_one("#vso_without", Button)
        boxes = list(screen.query(TickBox))
        assert len(boxes) == 2, boxes  # the listed key, and any other one
        for box in boxes:
            assert go_on.disabled
            box.focus()
            await t.press("space")
        await t.wait_until(lambda: not go_on.disabled, desc="every key answered for")
        await t.click("#vso_without")
        await t.wait_until(lambda: screen._step == "name", desc="the phrase")
        assert old in fake_cloud.vault._vaults

        await t.wait_until(lambda: isinstance(screen.focused, Input), desc="the phrase's field has the focus")
        await t.type("START OVER")
        await t.press("enter", "enter")
        await t.wait_until(lambda: screen._step == "done", desc="done", timeout=60)
        assert old not in fake_cloud.vault._vaults
        await t.press("escape")
        await t.wait_for_screen("VaultScreen")
        await t.wait_until(
            lambda: [vault.get("kind") for vault in vaults._vaults] == ["personal"], desc="the new vault listed")

    (new,) = fake_cloud.vault._vaults.values()
    assert fake_cloud.vault._vault_format(new) == 2
