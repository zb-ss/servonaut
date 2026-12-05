"""Keys for buttons that used to act at once: each key reaches a confirm first."""

from __future__ import annotations

from unittest.mock import patch

import pytest
from textual.app import App
from textual.widgets import Button, Input, OptionList, Select

from servonaut.screens.ip_ban import IPBanScreen
from servonaut.screens.log_picker import REMOVE_PATH_SENTINEL, ManagePathsModal
from servonaut.screens.snapshot_manager import ConfirmModal
from servonaut.screens.vault import VaultScreen
from tests._async_bounds import wait_until
from tests.test_login_screen import _WrapperApp, _make_auth_service
from tests.test_memory_sync_ui import (
    _ConfigStore, _CustodyApp, _CustodyStub, _DisableSyncStub, _open,
)
from servonaut.config.schema import MemoryConfig
from tests.test_workspace_security_reflow import (
    _SecurityHost, _fake_boundaries as _fake_boundaries, _opener,
)

pytestmark = pytest.mark.usefixtures("navigation_open")


async def _confirm_open(app: App) -> ConfirmModal:
    await wait_until(lambda: isinstance(app.screen, ConfirmModal) and app.screen.is_mounted)
    await wait_until(lambda: len(app.screen.query("#btn_confirm_no")) > 0)
    modal = app.screen
    assert modal.focused is modal.query_one("#btn_confirm_no", Button)
    return modal


# --- IP ban ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("key,call", [("b", "ban_ip"), ("u", "unban_ip")])
async def test_ban_and_unban_keys_confirm_before_changing_traffic(key: str, call: str) -> None:
    app = _SecurityHost(False)
    for name in ("ban_ip", "unban_ip"):
        getattr(app.ip_ban_service, name).side_effect = None
        getattr(app.ip_ban_service, name).return_value = {"success": False, "message": "fixture-only"}
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _opener("ban")(app, pilot)
        screen.query_one("#ban_config_selector", Select).value = "example-waf"
        screen.query_one("#ip_input", Input).value = "1.1.1.1"
        screen.set_focus(screen.query_one("#banned_table"))
        await pilot.pause()
        await pilot.press(key)
        modal = await _confirm_open(app)
        assert "1.1.1.1" in str(modal.query_one("#confirm_modal_message").render())
        await pilot.press("n")
        await wait_until(lambda: app.screen is screen)
        assert getattr(app.ip_ban_service, call).await_count == 0
        await pilot.press(key)
        await _confirm_open(app)
        await pilot.press("y")
        await wait_until(lambda: getattr(app.ip_ban_service, call).await_count == 1)
        getattr(app.ip_ban_service, call).assert_awaited_once_with("1.1.1.1", "example-waf")


@pytest.mark.asyncio
async def test_ban_key_is_typed_not_pressed_while_the_address_field_has_focus() -> None:
    app = _SecurityHost(False)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _opener("ban")(app, pilot)
        field = screen.query_one("#ip_input", Input)
        field.value = ""
        field.focus()
        await pilot.pause()
        await pilot.press("b")
        await pilot.pause()
        assert field.value == "b"
        assert app.screen is screen


# --- Manage paths ---------------------------------------------------------------------


class _ModalHost(App):
    def __init__(self, modal) -> None:
        super().__init__()
        self.modal = modal
        self.results: list = []

    def on_mount(self) -> None:
        self.push_screen(self.modal, self.results.append)


@pytest.mark.asyncio
async def test_manage_paths_d_confirms_before_removing() -> None:
    modal = ManagePathsModal(custom_paths=["/srv/app/custom.log"])
    app = _ModalHost(modal)
    async with app.run_test(size=(160, 50)) as pilot:
        await wait_until(lambda: modal.is_mounted and len(modal.query("#manage_paths_list")) > 0)
        modal.query_one("#manage_paths_list", OptionList).highlighted = 0
        await pilot.pause()
        await pilot.press("d")
        await _confirm_open(app)
        await pilot.press("n")
        await wait_until(lambda: app.screen is modal)
        assert app.results == []
        await pilot.press("d")
        await _confirm_open(app)
        await pilot.press("y")
        await wait_until(lambda: app.results == [f"{REMOVE_PATH_SENTINEL}/srv/app/custom.log"])


# --- Login ----------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_login_o_confirms_before_logging_out() -> None:
    auth = _make_auth_service(authenticated=True, plan="solo")
    app = _WrapperApp(auth_service=auth)
    async with app.run_test(headless=True) as pilot:
        await pilot.pause()
        screen = app.screen
        await pilot.press("o")
        await _confirm_open(app)
        await pilot.press("n")
        await wait_until(lambda: app.screen is screen)
        auth.logout.assert_not_called()
        await pilot.press("o")
        await _confirm_open(app)
        await pilot.press("y")
        await wait_until(lambda: auth.logout.call_count == 1)


# --- Memory Sync ----------------------------------------------------------------------


@pytest.mark.asyncio
async def test_memory_sync_D_confirms_before_disabling() -> None:
    sync = _DisableSyncStub(configured=True, key_source="vault")
    app = _CustodyApp(sync, _CustodyStub(marker_vault=True), vault_unlocked=True, host="setup")
    app.config_manager = _ConfigStore(MemoryConfig())
    with patch("servonaut.services.memory.passphrase_store.keyring_available", return_value=False), patch(
        "servonaut.services.memory.passphrase_store.clear_passphrase",
    ):
        async with app.run_test(headless=True, size=(160, 50)) as pilot:
            await _open(app, pilot)
            screen = app.screen
            await pilot.press("D")
            await _confirm_open(app)
            await pilot.press("n")
            await wait_until(lambda: app.screen is screen)
            assert not getattr(sync, "stopped", False)
            assert app.config_manager.memory.sync_disabled is False
            await pilot.press("D")
            await _confirm_open(app)
            await pilot.press("y")
            await wait_until(lambda: app.config_manager.memory.sync_disabled is True)
            assert sync.stopped is True


# --- Vault ----------------------------------------------------------------------------


def test_vault_K_is_bound_to_the_recovery_rotate_button() -> None:
    bound = {(b.key, b.action) for b in VaultScreen.BINDINGS}
    assert ("K", "press_button('vault_recovery_rotate')") in bound


@pytest.mark.asyncio
async def test_vault_recovery_rotate_asks_before_generating_a_key() -> None:
    from tests.test_vault_screen import _StyledVaultHost
    from tests.test_vault_setup_cancel import _IdentityActionService

    service = _IdentityActionService(remote_identity=None)
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = app.screen
        await wait_until(lambda: screen._identity_state == "first_user")
        with patch.object(screen, "_allows_identity_action", return_value=True), patch.object(
            screen, "run_worker",
        ) as run_worker:
            screen.action_recovery_rotate()
            await _confirm_open(app)
            await pilot.press("n")
            await wait_until(lambda: app.screen is screen)
            run_worker.assert_not_called()
            screen.action_recovery_rotate()
            await _confirm_open(app)
            await pilot.press("y")
            await wait_until(lambda: run_worker.call_count == 1)
