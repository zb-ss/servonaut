"""A recovery key is made and removed on the Vault screen, and the vault key changes with it."""
from __future__ import annotations

from typing import Any

import pytest
from textual.widgets import Button, DataTable, Input, Static

from e2e.harness.processes import run_cli
from e2e.harness.waits import wait_for_async
from e2e.journeys.vault.test_cli_vault import (
    _assert_only_getpass_tty_access,
    _configure_test_custody,
    _setup_with_recovery_confirmation,
)
from e2e.journeys.vault.test_identity_approval_tui import _status, _VaultHost
from e2e.journeys.vault.test_removed_computer import _service_of
from servonaut.screens.vault import VaultRecoveryConfirmModal, VaultScreen
from servonaut.screens.vault_recovery_keys import RemoveRecoveryKeyScreen, VaultRecoveryLabelModal
from servonaut.services import format2_switch
from servonaut.services.vault import recovery_setup

pytestmark = [pytest.mark.e2e_pr]


@pytest.fixture
def servonaut_cmd(format2_cmd: list[str]) -> list[str]:
    return format2_cmd


async def _on_top(app: Any, kind: type) -> Any:
    return await wait_for_async(
        lambda: app.screen if isinstance(app.screen, kind) and app.screen.is_mounted else None,
        desc=kind.__name__, timeout=60)


async def _said(screen: Any, words: str) -> str:
    return await wait_for_async(
        lambda: _status(screen) if words in _status(screen) and not screen._busy_work else None,
        desc=words, timeout=60)


@pytest.mark.asyncio
async def test_a_recovery_key_is_made_and_removed_on_the_vault_screen(
    journey, fake_cloud, cli, account_home, servonaut_cmd, monkeypatch: pytest.MonkeyPatch,
) -> None:
    _configure_test_custody(journey)
    home = account_home("recovery-keys-screen")
    vaults = fake_cloud.vault
    vaults.set_format2(publish_keys=True, upgrades=True)
    setup, _identity_key = _setup_with_recovery_confirmation(journey, home, servonaut_cmd)
    assert setup.returncode == 0, setup.text
    _assert_only_getpass_tty_access(journey)
    created = run_cli(
        servonaut_cmd, "vault", "create", "--name", "mine", "--json",
        env=journey.child_env(home), cwd=home.base, armed_log=journey.armed_log, log=journey.children)
    assert created.returncode == 0, created.describe()
    (vault_id,) = vaults._vaults
    version = vaults._vaults[vault_id]["versions"][-1]["version"]

    monkeypatch.setattr(format2_switch, "FORMAT2_READY", True)
    # The screen offers no new key for a personal vault yet; this walks its actions as once it does.
    monkeypatch.setattr(recovery_setup, "new_key_helps", lambda vault: True)
    app = _VaultHost(_service_of(journey, home, monkeypatch))
    async with app.run_test(size=(160, 50)):
        screen: Any = await _on_top(app, VaultScreen)
        button = screen.query_one("#vault_recovery_keys", Button)
        await wait_for_async(lambda: (button.display and not button.disabled) or None, desc="Recovery keys")
        button.press()
        table = screen.query_one("#vault_table", DataTable)
        make = screen.query_one("#vault_new_recovery_key", Button)
        await wait_for_async(lambda: (make.display and not make.disabled) or None, desc="New recovery key")
        assert table.row_count == 0

        make.press()
        label = await _on_top(app, VaultRecoveryLabelModal)
        label.query_one("#vault_key_label", Input).value = "Office safe"
        go_on = label.query_one("#vault_key_label_continue", Button)
        await wait_for_async(lambda: (not go_on.disabled) or None, desc="Continue")
        go_on.press()
        shown = await _on_top(app, VaultRecoveryConfirmModal)
        printed = str(shown.query_one("#vault_recovery_key", Static).render())
        assert "Office safe" in str(shown.query_one("#vault_recovery_sheet", Static).render())
        assert shown._recovery_key.split("-")[0] in printed
        for index in shown._checks:
            shown.query_one(f"#vault_recovery_group_{index}", Input).value = shown._groups[index]
        shown.query_one("#vault_recovery_confirm", Button).press()
        await _said(screen, "Recovery key “Office safe”")
        assert "opens “mine” now." in _status(screen), _status(screen)
        await wait_for_async(lambda: table.row_count == 1 or None, desc="the listed key")
        row = [str(cell) for cell in table.get_row_at(0)]
        assert row[0] == "Office safe" and row[2] == "Yes", row
        assert vaults._vaults[vault_id]["versions"][-1]["version"] == version

        remove = screen.query_one("#vault_remove_recovery_key", Button)
        await wait_for_async(lambda: (remove.display and not remove.disabled) or None, desc="Remove key")
        remove.press()
        confirm = await _on_top(app, RemoveRecoveryKeyScreen)
        confirm.query_one("#confirm_input", Input).value = "REMOVE"
        ok = confirm.query_one("#btn_confirm", Button)
        await wait_for_async(lambda: (not ok.disabled) or None, desc="the typed word")
        ok.press()
        await _said(screen, "was removed.")
        await wait_for_async(lambda: table.row_count == 0 or None, desc="the empty list")

    assert vaults._vaults[vault_id]["versions"][-1]["version"] == version + 1
