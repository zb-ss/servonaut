"""Journey: manage Hetzner Cloud server power controls from Server actions.

Stopping an active server asks for confirmation first with No focused, so
declining sends nothing. Confirming sends one shutdown request, updates state
and enables Start. Starting a stopped server sends poweron without confirmation
and re-enables Stop and Reboot. Rebooting confirms before sending reboot.
"""

from __future__ import annotations

import re

import pytest

from e2e.harness import fleet

pytestmark = [pytest.mark.e2e_pr, pytest.mark.asyncio]


def _seed(seed, providers) -> None:
    seed.config(hetzner=seed.hetzner_config())
    seed.cache(fleet.cache_rows(fleet.APP_1), fresh=True)
    providers.hetzner.seed_servers(fleet.HETZNER_FLEET)


def _actions(providers, server_id: int) -> list[str]:
    return [
        entry["api_path"].rsplit("/", 1)[-1]
        for entry in providers.requests(
            "hetzner", method="POST", path=rf"/servers/{server_id}/actions/\w+"
        )
    ]


async def _answer_confirm(t, *, confirm: bool) -> None:
    await t.wait_for_screen("PowerActionConfirmModal")
    await t.wait_until(
        lambda: t.focused_id() == "btn_power_confirm_no", desc="No focused"
    )
    if confirm:
        await t.click("#btn_power_confirm_yes")
    else:
        await t.press("enter")
    await t.wait_for_screen("ServerActionsScreen")


async def test_server_actions_hetzner_power_lifecycle(tui, seed, providers):
    _seed(seed, providers)
    target = fleet.HETZNER_FLEET[0]

    async with tui() as t:
        await t.wait_until(
            lambda: target.name in [row[1] for row in t.table_rows("InstanceTable")],
            desc=f"{target.name} row",
        )
        await t.select_instance(target.name)
        await t.press("enter")
        await t.wait_for_screen("ServerActionsScreen")
        await t.wait_until(
            lambda: t.find("#btn_power_start") is not None,
            desc="power card mounted",
        )

        # Running: Start disabled; Stop and Reboot enabled.
        assert t.on_screen("#btn_power_start").disabled is True
        assert t.on_screen("#btn_power_stop").disabled is False
        assert t.on_screen("#btn_power_reboot").disabled is False

        # Decline Stop -> no provider API call.
        await t.click("#btn_power_stop")
        await _answer_confirm(t, confirm=False)
        await t.settle()
        assert _actions(providers, target.server_id) == []

        # Confirm Stop -> shutdown called once, provider status becomes "off", Start enabled.
        await t.click("#btn_power_stop")
        await _answer_confirm(t, confirm=True)
        await t.wait_for_toast(rf"^Stopped {re.escape(target.name)}\.$")
        await t.wait_until(
            lambda: t.on_screen("#btn_power_start").disabled is False,
            desc="Start enabled after stop",
        )
        assert t.on_screen("#btn_power_stop").disabled is True
        assert _actions(providers, target.server_id) == ["shutdown"]
        assert providers.hetzner.server(target.server_id)["status"] == "off"

        # Start -> poweron called, state returns to running.
        await t.click("#btn_power_start")
        await t.wait_for_toast(rf"^Started {re.escape(target.name)}\.$")
        await t.wait_until(
            lambda: t.on_screen("#btn_power_stop").disabled is False,
            desc="Stop enabled after start",
        )
        assert t.on_screen("#btn_power_start").disabled is True
        assert _actions(providers, target.server_id) == ["shutdown", "poweron"]
        assert providers.hetzner.server(target.server_id)["status"] == "running"

        # Reboot -> confirm then reboot called, remains running.
        await t.click("#btn_power_reboot")
        await _answer_confirm(t, confirm=True)
        await t.wait_for_toast(rf"^Reboot sent to {re.escape(target.name)}\.$")
        await t.wait_until(
            lambda: _actions(providers, target.server_id) == ["shutdown", "poweron", "reboot"],
            desc="reboot recorded",
        )
        assert providers.hetzner.server(target.server_id)["status"] == "running"
