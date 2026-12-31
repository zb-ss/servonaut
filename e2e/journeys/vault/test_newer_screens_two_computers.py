"""A second computer is added on the Vault screen, and what differs there is decided.

Both computers are the same person's, each with a home of its own. The new one
already trusts two identities differently from the one that approves it: one
entry is ticked and taken over, the other is kept.
"""
from __future__ import annotations

import pytest
from textual.widgets import Button, Checkbox, DataTable, Static

import servonaut.services.auth_service as auth_module
from e2e.harness.waits import wait_for_async
from e2e.journeys.vault.test_identity_approval_tui import _VaultHost
from e2e.journeys.vault.test_native_import import _vault_config
from e2e.journeys.vault.test_newer_recovery_cli import _NEWER_APP
from e2e.journeys.vault.test_cli_vault import (
    _assert_only_getpass_tty_access,
    _configure_test_custody,
    _setup_with_recovery_confirmation,
)
from servonaut.screens.vault import VaultAddDeviceModal, VaultScreen
from servonaut.screens.vault_add_computer import VaultAddComputerConfirmModal, VaultDifferencesScreen
from servonaut.services.api_client import APIClient
from servonaut.services.auth_service import AuthService
from servonaut.services.vault.command_service import VaultCommandService
from servonaut.styles import CSS_FILES
from tests.format2_position import only_on

pytestmark = [pytest.mark.e2e_pr]

_TAKEN, _KEPT = 4243, 4244
_HERE = {_TAKEN: "c" * 64, _KEPT: "d" * 64}
_HANDED_OVER = {_TAKEN: "a" * 64, _KEPT: "b" * 64}


class _StyledHost(_VaultHost):
    """The product's styles: what fits on screen decides when a list counts as read."""

    CSS_PATH = CSS_FILES


@pytest.fixture
def servonaut_cmd() -> list[str]:
    import sys

    return [sys.executable, "-c", _NEWER_APP]


def _computer(home, monkeypatch: pytest.MonkeyPatch) -> VaultCommandService:
    """The vault service of one computer: every file it keeps is under that home."""
    monkeypatch.setenv("HOME", str(home.home))
    monkeypatch.setattr(auth_module, "AUTH_FILE", home.home / ".servonaut" / "auth.json")
    auth = AuthService()
    config = _vault_config()
    # The new computer polls until the other one answers: not faster than a person could tell.
    config.vault.approval_poll_initial_seconds, config.vault.approval_poll_max_seconds = 0.2, 0.5
    config.vault.name_lookup_seconds = 5.0
    return VaultCommandService(APIClient(auth), auth, config)


def _stored_pins(service: VaultCommandService) -> dict[int, str]:
    pins = service.state.load()["identity_pins"]
    return {user: pins[str(user)] for user in (_TAKEN, _KEPT)}


async def _vault_screen(app) -> VaultScreen:
    return await wait_for_async(
        lambda: app.screen if isinstance(app.screen, VaultScreen) and app.screen._identity_state != "loading"
        and not app.screen._busy_work else None,
        desc="the Vault screen", timeout=60)


async def _press_when_offered(app, selector: str) -> None:
    def offered():
        found = app.screen.query(selector)
        button = found.first(Button) if found else None
        return button if button is not None and button.display and not button.disabled else None

    (await wait_for_async(offered, desc=selector, timeout=60)).press()


def _status(screen: VaultScreen) -> str:
    return " ".join(str(screen.query_one("#vault_status", Static).render()).split())


async def _on(app, kind, control: str):
    """The screen of that kind with *control*, once all of it is mounted."""
    return await wait_for_async(
        lambda: app.screen if isinstance(app.screen, kind) and app.screen.is_mounted
        and app.screen.query(control) else None,
        desc=kind.__name__, timeout=60)


@only_on("with the newer format off a computer is added the older way")
@pytest.mark.asyncio
async def test_a_computer_is_added_on_the_vault_screen_and_differing_entries_are_decided(
    journey, fake_cloud, account_home, servonaut_cmd, monkeypatch: pytest.MonkeyPatch,
) -> None:
    _configure_test_custody(journey)
    for name, value in journey.env_overrides.items():
        monkeypatch.setenv(name, value)
    fake_cloud.vault.set_format2(publish_keys=True)
    first, second = account_home("first-computer"), account_home("second-computer")
    setup, _key = _setup_with_recovery_confirmation(journey, first, servonaut_cmd)
    assert setup.returncode == 0, setup.text
    _assert_only_getpass_tty_access(journey)

    approving = _computer(first, monkeypatch)
    for user, fingerprint in _HANDED_OVER.items():
        approving.state.pin_identity(user, fingerprint)
    adding = _computer(second, monkeypatch)
    for user, fingerprint in _HERE.items():
        adding.state.pin_identity(user, fingerprint)

    new_app = _StyledHost(adding)
    async with new_app.run_test(size=(160, 50)):
        screen = await _vault_screen(new_app)
        await _press_when_offered(new_app, "#vault_add_device")
        await _on(new_app, VaultAddDeviceModal, "#vault_add_device_start")
        await _press_when_offered(new_app, "#vault_add_device_start")
        await wait_for_async(lambda: "open Vault, choose Devices" in _status(screen) or None,
                             desc="the request to be waiting", timeout=60)

        monkeypatch.setenv("HOME", str(first.home))
        old_app = _StyledHost(approving)
        async with old_app.run_test(size=(160, 50)) as pilot:
            approver = await _vault_screen(old_app)
            await pilot.press("d")
            table = approver.query_one("#vault_table", DataTable)
            await wait_for_async(
                lambda: (approver._table_mode == "devices" and table.row_count
                         and not approver._busy_work) or None, desc="the devices", timeout=60)
            await _press_when_offered(old_app, "#vault_approve")
            dialog = await _on(old_app, VaultAddComputerConfirmModal, "#vault_add_match")
            number = " ".join(str(dialog.query_one("#vault_add_number", Static).render()).split())
            # The new computer learns the number once the approving one has asked.
            await wait_for_async(lambda: number in _status(screen) or None, desc="the same number", timeout=60)
            dialog.query_one("#vault_add_match", Button).press()
            await wait_for_async(lambda: "Device approved" in _status(approver) or None,
                                 desc="the approval", timeout=60)
        monkeypatch.setenv("HOME", str(second.home))

        differs = await _on(new_app, VaultDifferencesScreen, "#vdf_replace")
        entries = await wait_for_async(
            lambda: list(differs.query(".vdf-entry")) if len(differs.query(".vdf-entry")) == 2 else None,
            desc="both entries")
        (taken,) = [entry for entry in entries if entry.conflict.name == str(_TAKEN)]
        assert _stored_pins(adding) == _HERE  # nothing is replaced while the person is asked
        # An entry draws its box a moment after it is there itself.
        box = await wait_for_async(lambda: next(iter(taken.query(Checkbox)), None), desc="the entry's box")
        box.value = True
        differs.query_one("#vdf_main").scroll_end(animate=False)
        replace = differs.query_one("#vdf_replace", Button)
        # The button counts the tick, and opens once the whole list was in view.
        await wait_for_async(
            lambda: (str(replace.label) == "Replace the 1 ticked entry" and not replace.disabled) or None,
            desc="the button to open", timeout=60)
        replace.press()
        await wait_for_async(
            lambda: (new_app.screen is screen and not screen._busy_work) or None, desc="the adding to end", timeout=60)

    assert _stored_pins(adding) == {_TAKEN: _HANDED_OVER[_TAKEN], _KEPT: _HERE[_KEPT]}
    assert _stored_pins(approving) == _HANDED_OVER
    assert adding.store.has_persisted_identity()
    assert adding.computer_keys_saved == "added"
