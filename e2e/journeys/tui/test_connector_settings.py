"""Journey: add an account of a connector in Settings and use its server.

The connector was added from its folder with one account. On its settings page
the user adds a second one, tests it before saving (nothing is saved by the
test), saves it, finds its server in the fleet, stops it after the app's own
question and quits, which leaves no connector process behind.
"""

from __future__ import annotations

from typing import Any

import pytest

from e2e.harness import fake_connector, fleet
from e2e.harness.fake_connector import forget_connectors  # noqa: F401 (fixture)
from e2e.harness.fake_providers import contract
from e2e.journeys.tui.test_multi_account_settings import (
    _activate,
    _fleet,
    _focus,
    _loaded_accounts,
    _open_settings_panel,
    _type_into,
)

pytestmark = [pytest.mark.e2e_pr, pytest.mark.asyncio]

PAGE = f"connector_{fake_connector.FAMILY}"
MAIN = f"{contract.PRIMARY_ACCOUNT}/web-1"
LAB = f"{contract.SECOND_ACCOUNT}/web-1"


async def _result(t: Any, contains: str) -> str:
    """The connection test's text once it has finished and says *contains*."""
    from textual.widgets import LoadingIndicator, Static

    def finished() -> str:
        if t.on_screen(f"#{PAGE}_test_loading", LoadingIndicator).display:
            return ""
        text = str(t.on_screen(f"#{PAGE}_test_text", Static).content)
        return text if contains in text else ""

    return await t.wait_until(finished, desc=f"a test result saying {contains!r}")


async def test_add_test_save_list_stop_and_quit(
    tui, seed, servonaut_cmd, moto, providers, journey, forget_connectors  # noqa: F811
):
    moto.seed_fleet([fleet.APP_1])
    seed.cache(fleet.cache_rows(fleet.APP_1), fresh=True)
    seed.config(
        aws=seed.aws_config(regions=[fleet.APP_1.region]),
        # The shortest wait between two state reads after a power action.
        power_poll_interval_seconds=0.2,
    )
    contract.seed_fleet(providers.contract, ssh_port=22)
    sandbox = journey.ctx.sandbox
    python = fake_connector.install(journey.directory, journey.child_env(sandbox))
    main = providers.contract.get(contract.PRIMARY_ACCOUNT)
    lab = providers.contract.get(contract.SECOND_ACCOUNT)
    fake_connector.add_account(
        servonaut_cmd, journey, sandbox, python, providers.contract_url, main
    )
    token = sandbox.home / "lab.token"
    token.write_text(lab.token, encoding="utf-8")

    async with tui() as t:
        await _fleet(t, contains={"web-1"})
        await _open_settings_panel(t, PAGE)
        assert list(await _loaded_accounts(t, PAGE)) == [main.label]

        await _focus(t, f"#{PAGE}_accounts_table")
        await t.press("n")
        await t.wait_until(lambda: t.on_screen(f"#{PAGE}_form").display, desc="the form")
        await _type_into(t, f"#{PAGE}_account_label", lab.label)
        await _type_into(t, f"#{PAGE}_field_api_url", providers.contract_url)
        await _type_into(t, f"#{PAGE}_field_token", f"file:{token}")

        await _activate(t, f"#btn_{PAGE}_account_form_test")
        await _result(t, "Connected. 1 server on the first page.")
        assert list(await _loaded_accounts(t, PAGE)) == [main.label]

        await _activate(t, f"#btn_{PAGE}_account_save")
        await t.wait_for_toast(f"Saved the account {lab.label}.")
        await t.wait_until(
            lambda: not t.on_screen(f"#{PAGE}_form").display, desc="the form closed"
        )
        assert lab.token not in str(await _loaded_accounts(t, PAGE))
        await _fleet(t, contains={MAIN, LAB})

        # Stop the server of the new account: the app asks first.
        table = await t.focus_instance_table()
        for _ in range(table.row_count):
            await t.press("up")
        for _ in range(table.row_count):
            if table.get_selected_instance()["name"] == LAB:
                break
            await t.press("down")
        await t.press("enter")
        await t.wait_for_screen("ServerActionsScreen")
        await t.wait_until(
            lambda: t.find("#btn_power_stop") and t.on_screen("#btn_power_stop").disabled is False,
            desc="Stop enabled",
        )
        await t.click("#btn_power_stop")
        await t.wait_for_screen("PowerActionConfirmModal")
        await t.wait_until(lambda: t.focused_id() == "btn_power_confirm_no", desc="No focused")
        assert providers.mutations("contract") == []
        await t.click("#btn_power_confirm_yes")
        await t.wait_until(
            lambda: providers.mutations("contract"), desc="the request at the provider"
        )
        await t.wait_for_screen("ServerActionsScreen")
        await t.wait_until(
            lambda: t.on_screen("#btn_power_start").disabled is False, desc="Start enabled"
        )

    [change] = providers.mutations("contract")
    assert change["account"] == contract.SECOND_ACCOUNT
    assert change["api_path"].endswith("/actions/stop"), change
    fake_connector.wait_until_gone(journey.armed_log, journey.ctx.root)
