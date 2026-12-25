"""Journey: set Google Cloud up in Settings and try the connection.

Google Cloud starts switched off. The user adds a project to the first
account (the machine's Google login), switches it on, then adds a second
account with a key file; the servers of both join the fleet. Test connection
says who signed in, what each project holds and whether power actions are
allowed, and names what is wrong: the API off, a permission missing, a wrong
project id, an expired login.
"""

from __future__ import annotations

from typing import Any

import pytest

from e2e.harness import fleet, gcp_fleet
from e2e.harness.fake_providers import gcp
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


async def _result(t: Any, contains: str) -> str:
    """The connection test's text once it has finished and says *contains*."""
    from textual.widgets import LoadingIndicator, Static

    def finished() -> str:
        if t.on_screen("#gcp_test_loading", LoadingIndicator).display:
            return ""
        text = str(t.on_screen("#gcp_test_text", Static).content)
        return text if contains in text else ""

    return await t.wait_until(finished, desc=f"a test result saying {contains!r}")


async def _test_connection(t: Any, contains: str) -> str:
    await _focus(t, "#gcp_accounts_table")
    await t.press("t")
    return await _result(t, contains)


async def _form_open(t: Any) -> None:
    await t.wait_until(
        lambda: t.on_screen("#gcp_account_form").display, desc="the account form"
    )


async def _save_form(t: Any) -> None:
    await _activate(t, "#btn_gcp_account_save")
    await t.wait_until(
        lambda: not t.on_screen("#gcp_account_form").display, desc="the form closed"
    )


def _seed(seed, providers) -> None:
    seed.cache(fleet.cache_rows(fleet.APP_1), fresh=True)
    seed.config()
    gcp.seed_fleet(providers.gcp)
    gcp_fleet.install_sign_ins(seed.home, providers)


async def test_two_accounts_from_switched_off_to_listed(tui, seed, providers):
    _seed(seed, providers)

    async with tui() as t:
        assert providers.requests("gcp") == []

        # The first account: a project and an SSH user, then the switch.
        await _open_settings_panel(t, "gcp")
        table = await _loaded_accounts(t, "gcp")
        assert list(table) == [gcp_fleet.PRIMARY]
        await _focus(t, "#gcp_accounts_table")
        await t.press("e")
        await _form_open(t)
        await _type_into(t, "#gcp_account_projects .list-new", gcp.SHOP_PROJECT)
        await _type_into(t, "#gcp_account_ssh_user", gcp_fleet.PRIMARY_SSH_USER)
        await _save_form(t)
        await t.wait_for_toast("Saved the Google Cloud account gcp.")
        switch = await _focus(t, "#gcp_enabled")
        await t.press("space")
        await t.wait_until(lambda: switch.value, desc="Enabled on")
        await t.press("ctrl+s")
        await t.wait_for_toast("Google Cloud is switched on.")
        await _fleet(t, contains={"web-1", "db-1"})

        # A second account with a key file.
        await _open_settings_panel(t, "gcp")
        await _focus(t, "#gcp_accounts_table")
        await t.press("n")
        await _form_open(t)
        await _type_into(t, "#gcp_account_label", gcp_fleet.SECOND)
        await _choose(t, "#gcp_account_sign_in", "Service account key file")
        await _type_into(t, "#gcp_account_key_file", gcp_fleet.SECOND_KEY_FILE)
        await _type_into(t, "#gcp_account_projects .list-new", gcp.TOOLS_PROJECT)
        await _save_form(t)
        await t.wait_for_toast(f"Saved the Google Cloud account {gcp_fleet.SECOND}.")
        await _fleet(t, contains={gcp_fleet.WEB_1, gcp_fleet.DB_1, gcp_fleet.BUILD_1})

    assert providers.requests("gcp", method="POST", path=r".*/(start|stop|reset|resume)") == []


async def test_the_connection_test_of_each_account(tui, seed, providers):
    seed.cache(fleet.cache_rows(fleet.APP_1), fresh=True)
    seed.config(gcp=gcp_fleet.gcp_config(project_ids=[gcp.SHOP_PROJECT]))
    gcp.seed_fleet(providers.gcp)
    gcp_fleet.install_sign_ins(seed.home, providers)
    cloud = providers.gcp
    shop = cloud.projects[gcp.SHOP_PROJECT]

    async with tui() as t:
        await _open_settings_panel(t, "gcp")
        assert list(await _loaded_accounts(t, "gcp")) == [gcp_fleet.PRIMARY, gcp_fleet.SECOND]
        await _focus(t, "#gcp_accounts_table")
        await t.press("down")

        # Everything fine, with the key file named.
        text = await _test_connection(t, "1 server.")
        assert f"Signed in with the key file of {gcp.identity_for(gcp_fleet.SECOND)}." in text, text
        assert f"{gcp.TOOLS_PROJECT}: 1 server." in text, text
        assert "Start, stop and reset are allowed." in text, text

        cloud.accounts[gcp.SECOND_ACCOUNT].read_only = True
        text = await _test_connection(t, "not allowed for this login")
        assert f"{gcp.TOOLS_PROJECT}: 1 server." in text, text

        # The first account: the machine's login, two answers that are refusals.
        await _focus(t, "#gcp_accounts_table")
        await t.press("up")
        shop.api_disabled = True
        text = await _test_connection(t, "the Compute Engine API is not enabled")
        assert "Signed in with this machine's Google login." in text, text
        assert f"{gcp.SHOP_PROJECT}: the Compute Engine API is not enabled." in text, text

        shop.api_disabled = False
        shop.forbidden = True
        text = await _test_connection(t, "may not list servers")
        assert "compute.instances.list" in text, text

        shop.forbidden = False
        shop.not_found = True
        await _test_connection(t, f"{gcp.SHOP_PROJECT}: no such project")

        shop.not_found = False
        cloud.primary.invalid_grant = True
        await _test_connection(t, "has expired or was withdrawn")

    assert providers.requests("gcp", method="POST", path=r".*/(start|stop|reset|resume)") == []
