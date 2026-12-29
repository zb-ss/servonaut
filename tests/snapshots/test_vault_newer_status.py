"""The Vault screen's notices, faults and waiting members of the newer format, at both sizes."""
from __future__ import annotations

import pytest
from textual.widgets import DataTable, Input

from servonaut.screens.confirm_action import ConfirmActionScreen
from servonaut.screens.vault import VaultScreen
from servonaut.services.vault.own_keys import OwnKeysState
from tests._async_bounds import wait_until
from tests.test_vault_newer_status import _NewerService
from tests.test_vault_screen import _StyledVaultHost
from tests.test_vault_workspace_views import _facts

_SIZES = [(160, 50), (100, 30)]
_IDS = ["160x50", "100x30"]


async def _settle(app, pilot, said: str) -> VaultScreen:
    screen = app.screen
    await wait_until(lambda: isinstance(screen, VaultScreen) and screen._identity_state == "ready"
                     and not screen._busy_work and said in _facts(screen))
    await pilot.pause()
    return screen


def _picture(screen_snapshot, size, service, said: str, then=None) -> None:
    app = _StyledVaultHost(service)

    async def scene(pilot) -> None:
        screen = await _settle(app, pilot, said)
        if then is not None:
            await then(app, pilot, screen)

    screen_snapshot(app, size, scene)


@pytest.mark.parametrize("size", _SIZES, ids=_IDS)
def test_identity_handed_to_an_older_app(screen_snapshot, size) -> None:
    _picture(screen_snapshot, size, _NewerService(exposed=True), "Identity fingerprint")


@pytest.mark.parametrize("size", _SIZES, ids=_IDS)
def test_keys_need_attention(screen_snapshot, size) -> None:
    _picture(screen_snapshot, size, _NewerService(own=OwnKeysState.ALARM), "Identity fingerprint")


@pytest.mark.parametrize("size", _SIZES, ids=_IDS)
def test_reset_of_an_exposed_identity(screen_snapshot, size) -> None:
    async def ask(app, pilot, screen) -> None:
        screen.action_reset()
        await wait_until(lambda: isinstance(app.screen, ConfirmActionScreen)
                         and isinstance(app.focused, Input))
        await pilot.pause()

    _picture(screen_snapshot, size, _NewerService(exposed=True), "Identity fingerprint", ask)


@pytest.mark.parametrize("size", _SIZES, ids=_IDS)
def test_member_waiting_for_an_update(screen_snapshot, size) -> None:
    async def members(app, pilot, screen) -> None:
        screen.query_one("#vault_table", DataTable).move_cursor(row=1)  # the team vault
        await wait_until(lambda: "Platform team" in _facts(screen))
        screen.action_roster()
        await wait_until(lambda: screen._table_mode == "roster" and not screen._busy_work
                         and "cannot open this vault until" in _facts(screen))
        await pilot.pause()

    service = _NewerService(members=[("Sam Roe", "awaiting_update")])
    _picture(screen_snapshot, size, service, "Stronger encryption keys", members)


@pytest.mark.parametrize("size", _SIZES, ids=_IDS)
def test_service_fault(screen_snapshot, size) -> None:
    _picture(screen_snapshot, size, _NewerService(reduced=True), "service fault")
