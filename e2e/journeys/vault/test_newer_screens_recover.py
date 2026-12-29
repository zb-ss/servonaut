"""An owner with a new identity on a new computer opens a team vault with the printed key.

The service holds no proof of who made that key, so the Vault screen asks. A
yes opens the vault and changes its key; "Not now" changes nothing.
"""
from __future__ import annotations

import sys

import pytest
from textual.widgets import Button, Checkbox, DataTable, Input

from e2e.harness.waits import wait_for_async
from e2e.journeys.vault.test_newer_recovery_cli import (
    _NEWER_APP,
    _new_identity_on_a_new_computer,
    _sent_to_recovery_keys,
)
from e2e.journeys.vault.test_newer_screens_two_computers import (
    _computer,
    _on,
    _press_when_offered,
    _status,
    _StyledHost,
    _vault_screen,
)
from servonaut.screens.vault import VaultSecretPromptModal
from servonaut.screens.vault_key_change import VaultKeepItemsScreen
from servonaut.screens.vault_recover import VaultRecoveryGiverScreen, VaultRecoveryNoticeModal
from tests.format2_position import only_on

# The people and the vault are set up with real commands before the screen opens.
pytestmark = [pytest.mark.e2e_pr, pytest.mark.timeout(240)]


@pytest.fixture
def servonaut_cmd() -> list[str]:
    return [sys.executable, "-c", _NEWER_APP]


async def _as_far_as_the_question(app, pilot, paper: str, vault_id: str) -> VaultRecoveryGiverScreen:
    screen = await _vault_screen(app)
    table = screen.query_one("#vault_table", DataTable)
    row = next(i for i, vault in enumerate(screen._vaults) if vault.get("vault_id") == vault_id)
    table.move_cursor(row=row)
    await _press_when_offered(app, "#vault_recover_vault")
    notice = await _on(app, VaultRecoveryNoticeModal, "#vault_notice_continue")
    notice.query_one("#vault_notice_continue", Button).press()
    prompt = await _on(app, VaultSecretPromptModal, "#vault_secret_continue")
    prompt.query_one(Input).value = paper
    prompt.query_one("#vault_secret_continue", Button).press()
    return await _on(app, VaultRecoveryGiverScreen, "#vrg_go_on")


async def _keep_the_items(app, pilot) -> None:
    """The key change asks about the item the earlier identity saved: keep it, having read the list."""
    items = await _on(app, VaultKeepItemsScreen, "#vkc_keep_0")
    for box in items.query(Checkbox):
        box.value = True
    accept = items.query_one("#vkc_continue", Button)
    people = items.query_one("#vkc_people")
    while people.scroll_y < people.max_scroll_y:
        before = people.scroll_y
        await pilot.press("pagedown")
        await wait_for_async(lambda: people.scroll_y > before or None, desc="the list to move on")
    await wait_for_async(lambda: not accept.disabled or None, desc="Continue to be offered")
    accept.press()


@only_on("with the newer format off the screen offers no recovery of a vault")
@pytest.mark.asyncio
@pytest.mark.parametrize("answer", ["yes", "not now"])
async def test_the_printed_key_and_the_question_about_who_gave_the_vault_key(
    journey, fake_cloud, cli, account_home, servonaut_cmd, monkeypatch: pytest.MonkeyPatch, answer: str,
) -> None:
    here, vault_id, paper = _new_identity_on_a_new_computer(
        journey, fake_cloud, cli, account_home, servonaut_cmd, tagged=False)
    for name, value in journey.env_overrides.items():
        monkeypatch.setenv(name, value)
    version = fake_cloud.vault._vaults[vault_id]["current_version"]
    sent = len(_sent_to_recovery_keys(fake_cloud))
    service = _computer(here, monkeypatch)

    app = _StyledHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        question = await _as_far_as_the_question(app, pilot, paper, vault_id)
        screen = app.screen_stack[-2]
        go_on = question.query_one("#vrg_go_on", Button)
        if answer == "yes":
            for _ in range(60):
                if not go_on.disabled:
                    break
                await pilot.press("pagedown")
                await pilot.pause()
            go_on.press()
            await _keep_the_items(app, pilot)
            await wait_for_async(
                lambda: "Recovered, and the vault key was changed." in _status(screen) or None,
                desc="the recovery", timeout=90)
        else:
            question.query_one("#vrg_later", Button).press()
            await wait_for_async(
                lambda: (app.screen is screen and not screen._busy_work
                         and "Nothing was recovered and nothing was changed." in _status(screen)) or None,
                desc="the answer to be taken", timeout=90)

    if answer == "yes":
        assert fake_cloud.vault._vaults[vault_id]["current_version"] == version + 1
        items = await service.list_items(vault_id=vault_id)
        assert items["data"], items
    else:
        assert fake_cloud.vault._vaults[vault_id]["current_version"] == version
        assert _sent_to_recovery_keys(fake_cloud)[sent:] == ["recovery-challenge"]
