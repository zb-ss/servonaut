"""Journey: demo mode shows nothing that says whose Azure it is.

With two accounts and one subscription refused, no subscription, directory or
application ID, no resource group, label or SSH user of the config, and not the
server names db-1 and build-1 can be read on the fleet, in the notifications,
on a server's page or on the settings page. The same walk without demo mode
sees them.
"""

from __future__ import annotations

from typing import Any

import pytest

from e2e.harness import azure_fleet
from e2e.harness.fake_providers import azure
from e2e.journeys.tui.test_azure_fleet import rows, seed_azure
from e2e.journeys.tui.test_demo_mode import DEMO_SIZE, _find_leaks, _secret, _visible_texts
from e2e.journeys.tui.test_multi_account_settings import (
    _focus,
    _loaded_accounts,
    _open_settings_panel,
)

pytestmark = [pytest.mark.e2e_pr, pytest.mark.asyncio]

LABEL = "acme-retail"
SECOND_LABEL = "acme-tools"
SSH_USER = "acme-admin"
FLEET_SIZE = 5  # the AWS server and the four of the two readable subscriptions

VALUES = {
    "shop subscription": azure.SHOP_SUBSCRIPTION,
    "lab subscription": azure.LAB_SUBSCRIPTION,
    "tools subscription": azure.TOOLS_SUBSCRIPTION,
    "directory": azure.PRIMARY_TENANT,
    "second directory": azure.SECOND_TENANT,
    "application": azure.SECOND_CLIENT_ID,
    "client secret": azure.secret_for(azure_fleet.SECOND),
    "shop group": "shop-rg",
    "data group": "data-rg",
    "tools group": "tools-rg",
    "label": LABEL,
    "second label": SECOND_LABEL,
    "SSH user": SSH_USER,
    "server db-1": "db-1",
    "server build-1": "build-1",
    # The connection test names subscriptions by their first characters.
    "shop subscription, short": azure.SHOP_SUBSCRIPTION[:8],
    "lab subscription, short": azure.LAB_SUBSCRIPTION[:8],
}


def _seed(seed, moto, providers, journey) -> None:
    config = azure_fleet.azure_config(
        label=LABEL,
        default_username=SSH_USER,
        resource_groups=["shop-rg", "data-rg"],
        accounts=[azure_fleet.second_account(
            label=SECOND_LABEL, resource_groups=["tools-rg"],
        )],
    )
    config.subscription_ids = [azure.SHOP_SUBSCRIPTION, azure.LAB_SUBSCRIPTION]
    seed_azure(seed, moto, providers, journey, azure=config)
    # Named in a problem text of the listing.
    providers.azure.subscriptions[azure.LAB_SUBSCRIPTION].hidden = True


async def _walk(t: Any) -> list[str]:
    """Visit every place Azure shows; what could be read there."""
    secrets = [_secret(label, value) for label, value in VALUES.items()]
    seen: list[str] = []

    async def look(where: str) -> None:
        await t.settle()
        seen.extend(leak.label for leak in _find_leaks(secrets, _visible_texts(t, where)))

    await t.wait_until(lambda: len(rows(t)) == FLEET_SIZE, desc="the fleet")
    await t.wait_for_toast(r"refresh incomplete\.", severity="warning")
    await look("the fleet and its notice")

    table = await t.focus_instance_table()
    azure_row = next(n for n, i in enumerate(rows(t)) if i.startswith("azure-"))
    table.move_cursor(row=azure_row)
    await t.press("enter")
    await t.wait_for_screen("ServerActionsScreen")
    await t.wait_until(lambda: t.find("#btn_power_start"), desc="the power card")
    await look("a server's page")

    await _open_settings_panel(t, "azure")
    await _loaded_accounts(t, "azure")
    await look("the settings page")
    await _focus(t, "#azure_accounts_table")
    await t.press("t")
    await t.wait_until(
        lambda: not t.on_screen("#azure_test_loading").display, desc="the connection tested"
    )
    await look("the connection test")

    # Each account's form; demo mode refuses to open it.
    for move, where in ((None, "the first account's form"), ("down", "the second one's")):
        await _focus(t, "#azure_accounts_table")
        if move:
            await t.press(move)
        await t.press("e")
        await t.settle()
        await look(where)
        if t.on_screen("#azure_account_form").display:
            await t.press("escape")
    return sorted(set(seen))


async def test_nothing_of_the_azure_account_can_be_read(
    tui, seed, moto, providers, journey, monkeypatch
):
    from servonaut.app import ServonautApp

    _seed(seed, moto, providers, journey)
    monkeypatch.setattr(ServonautApp, "demo_mode", True)

    async with tui(size=DEMO_SIZE) as t:
        assert await _walk(t) == []


async def test_the_same_walk_without_demo_mode_sees_them(
    tui, seed, moto, providers, journey
):
    _seed(seed, moto, providers, journey)

    async with tui(size=DEMO_SIZE) as t:
        seen = await _walk(t)

    # The saved secret is never put back on screen, in demo mode or not.
    assert set(VALUES) - set(seen) == {"client secret"}, seen


MISTYPED_GROUP = "acme-gone-rg"


@pytest.mark.parametrize("demo", [True, False], ids=["demo", "plain"])
async def test_a_notice_that_names_a_missing_group(
    tui, seed, moto, providers, journey, monkeypatch, demo
):
    """Nothing but the config says that this word is a resource group."""
    from servonaut.app import ServonautApp

    seed_azure(seed, moto, providers, journey, azure=azure_fleet.azure_config(
        accounts=[azure_fleet.second_account(resource_groups=[MISTYPED_GROUP])],
    ))
    monkeypatch.setattr(ServonautApp, "demo_mode", demo)

    async with tui(size=DEMO_SIZE) as t:
        message = await t.wait_for_toast("does not exist in the subscriptions")

    assert (MISTYPED_GROUP in message) is not demo, message
