"""Journey: set Azure up in Settings and try the connection.

Azure starts switched off. The user adds a subscription to the first account
(the machine's Azure login), switches it on, then adds an app registration;
the servers of both join the fleet. Test connection says who signed in, what
each subscription holds and whether power actions are allowed, and names what
is wrong: no role, a wrong or expired secret, another directory, a limit. A
config from before accounts opens and saves without losing anything.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from e2e.harness import azure_fleet, fleet
from e2e.harness.fake_providers import azure
from e2e.journeys.tui.test_multi_account_settings import (
    _activate,
    _choose,
    _fleet,
    _focus,
    _loaded_accounts,
    _open_settings_panel,
    _type_into,
)

pytestmark = [pytest.mark.e2e_pr, pytest.mark.asyncio]

NARROW = (100, 30)


async def _test_connection(t: Any, contains: str) -> str:
    """Test the selected account; the result once it says *contains*."""
    from textual.widgets import LoadingIndicator, Static

    def finished() -> str:
        if t.on_screen("#azure_test_loading", LoadingIndicator).display:
            return ""
        text = str(t.on_screen("#azure_test_text", Static).content)
        return text if contains in text else ""

    await _focus(t, "#azure_accounts_table")
    await t.press("t")
    return await t.wait_until(finished, desc=f"a test result saying {contains!r}")


async def _form_open(t: Any) -> None:
    await t.wait_until(lambda: t.on_screen("#azure_account_form").display, desc="the form")


async def _save_form(t: Any) -> None:
    await _activate(t, "#btn_azure_account_save")
    await t.wait_until(
        lambda: not t.on_screen("#azure_account_form").display, desc="the form closed"
    )


def _seed(seed, providers, journey, **config: Any) -> None:
    seed.cache(fleet.cache_rows(fleet.APP_1), fresh=True)
    azure.seed_fleet(providers.azure)
    azure_fleet.install_az(journey.shims)
    seed.config(**config)


def _power_requests(providers) -> list:
    return providers.requests(
        "azure", method="POST", path=r".*/virtualMachines/[^/]+/(start|deallocate|restart)"
    )


@pytest.mark.parametrize("size", [(160, 50), NARROW], ids=["wide", "narrow"])
async def test_two_accounts_from_switched_off_to_listed(tui, seed, providers, journey, size):
    _seed(seed, providers, journey)

    async with tui(size=size) as t:
        assert providers.requests("azure") == []

        # The first account: a subscription and an SSH user, then the switch.
        await _open_settings_panel(t, "azure")
        assert list(await _loaded_accounts(t, "azure")) == [azure_fleet.PRIMARY]
        await _focus(t, "#azure_accounts_table")
        await t.press("e")
        await _form_open(t)
        await _type_into(t, "#azure_account_subscriptions", azure.SHOP_SUBSCRIPTION)
        await _choose(t, "#azure_account_sign_in", "This computer's Azure login")
        await _type_into(t, "#azure_account_ssh_user", azure_fleet.PRIMARY_SSH_USER)
        await _save_form(t)
        await t.wait_for_toast("Saved the Azure account azure.")
        switch = await _focus(t, "#azure_enabled")
        await t.press("space")
        await t.wait_until(lambda: switch.value, desc="Enabled on")
        await t.press("ctrl+s")
        await t.wait_for_toast("Azure is switched on.")
        await _fleet(t, contains={"web-1", "db-1", "batch-1"})

        # A second account: an app registration in another directory.
        await _open_settings_panel(t, "azure")
        await _focus(t, "#azure_accounts_table")
        await t.press("n")
        await _form_open(t)
        await _type_into(t, "#azure_account_label", azure_fleet.SECOND)
        await _type_into(t, "#azure_account_subscriptions", azure.TOOLS_SUBSCRIPTION)
        await _choose(t, "#azure_account_sign_in", "App registration (client secret)")
        await _type_into(t, "#azure_account_tenant", azure.SECOND_TENANT)
        await _type_into(t, "#azure_account_client_id", azure.SECOND_CLIENT_ID)
        await _type_into(t, "#azure_account_secret", azure.secret_for(azure_fleet.SECOND))
        await _save_form(t)
        await t.wait_for_toast(f"Saved the Azure account {azure_fleet.SECOND}.")
        await _fleet(t, contains={azure_fleet.WEB_1, azure_fleet.DB_1, azure_fleet.BUILD_1})

    assert _power_requests(providers) == []


async def test_the_connection_test_says_what_is_wrong(tui, seed, providers, journey):
    _seed(seed, providers, journey, azure=azure_fleet.azure_config(
        subscription_ids=[azure.SHOP_SUBSCRIPTION],
    ))
    machine = providers.azure.machine_login
    app_login = providers.azure.logins[azure.SECOND_APP]
    shop = providers.azure.subscriptions[azure.SHOP_SUBSCRIPTION]

    async with tui() as t:
        await _open_settings_panel(t, "azure")
        assert list(await _loaded_accounts(t, "azure")) == [
            azure_fleet.PRIMARY, azure_fleet.SECOND,
        ]

        # The first account: the machine's login.
        text = await _test_connection(t, "3 servers will be listed.")
        assert "Signed in with the Azure CLI login (az login)." in text, text
        assert "Power actions are allowed." in text, text

        machine.read_only = True
        await _test_connection(t, "Power actions are not allowed.")
        machine.read_only = False

        machine.no_role = True
        await _test_connection(t, "No access to this subscription")
        machine.no_role = False

        machine.token_wrong_tenant = True
        await _test_connection(t, "belongs to a different directory")
        machine.token_wrong_tenant = False

        shop.rate_limited, shop.retry_after = 100, 600
        await _test_connection(t, "Azure is limiting requests")
        shop.rate_limited = 0

        # The second account: the app registration and its secret.
        await _focus(t, "#azure_accounts_table")
        await t.press("down")
        text = await _test_connection(t, "1 server will be listed.")
        assert "Signed in with the app registration." in text, text

        app_login.secret_invalid = True
        await _test_connection(t, "Azure refused the client secret.")
        app_login.secret_invalid = False

        app_login.secret_expired = True
        text = await _test_connection(t, "The client secret has expired.")
        assert azure.secret_for(azure_fleet.SECOND) not in text

    assert _power_requests(providers) == []


async def test_a_config_from_before_accounts_opens_and_saves_without_loss(
    tui, seed, providers, journey
):
    _seed(seed, providers, journey)
    old = {
        "enabled": True,
        "subscription_ids": [azure.SHOP_SUBSCRIPTION],
        "resource_groups": ["shop-rg"],
    }
    config = json.loads(seed.config_path.read_text(encoding="utf-8"))
    config["azure"] = old
    seed.config_path.write_text(json.dumps(config), encoding="utf-8")

    def saved() -> dict:
        return json.loads(seed.config_path.read_text(encoding="utf-8"))["azure"]

    async with tui() as t:
        # The old settings list with the machine's login.
        await _fleet(t, contains={"web-1", "batch-1"}, lacks={"db-1"})
        await _open_settings_panel(t, "azure")
        await _loaded_accounts(t, "azure")
        assert saved() == old, "loading does not rewrite the file"

        switch = await _focus(t, "#azure_enabled")
        await t.press("space")
        await t.wait_until(lambda: not switch.value, desc="Enabled off")
        await t.press("ctrl+s")
        await t.wait_for_toast("Azure is switched off.")

    after = saved()
    assert {name: after[name] for name in old} == {**old, "enabled": False}
    assert after["accounts"] == [] and after["client_secret"] == ""
