"""A member who waits for a team vault reads their safety number, at both sizes."""
from __future__ import annotations

import pytest

from servonaut.screens.vault import VaultScreen
from servonaut.services.vault.identity_approval import ShownNumber
from tests._async_bounds import wait_until
from tests.test_vault_number_approval import TWO, _open
from tests.test_vault_safety_number import _own_device, _Waiting, _WithKeys
from tests.test_vault_screen import _StyledVaultHost


@pytest.mark.parametrize("size", [(160, 50), (100, 30)], ids=["160x50", "100x30"])
def test_waiting_member_with_keys_on_this_computer(screen_snapshot, size) -> None:
    # The keys of the fixture are fixed bytes, so the number is the same on every run.
    app = _StyledVaultHost(_Waiting())

    async def scene(pilot) -> None:
        screen = app.screen
        await wait_until(lambda: isinstance(screen, VaultScreen) and screen._identity_state == "ready"
                         and not screen._busy_work)
        await pilot.pause()
        await wait_until(lambda: screen._facts_timer is None)

    screen_snapshot(app, size, scene)


@pytest.mark.parametrize("size", [(160, 50), (100, 30)], ids=["160x50", "100x30"])
@pytest.mark.parametrize("row", ["waiting", "own device"])
def test_both_own_numbers(screen_snapshot, size, row) -> None:
    app = _StyledVaultHost(_WithKeys())

    async def scene(pilot) -> None:
        screen = app.screen
        await wait_until(lambda: isinstance(screen, VaultScreen) and screen._identity_state == "ready"
                         and not screen._busy_work)
        await pilot.pause()
        if row == "own device":
            await _own_device(screen, pilot)
        await wait_until(lambda: screen._facts_timer is None)

    screen_snapshot(app, size, scene)


@pytest.mark.parametrize("size", [(160, 50), (100, 30)], ids=["160x50", "100x30"])
@pytest.mark.parametrize("kind", ["longest", "seen before"])
def test_the_approval_question_with_two_numbers(screen_snapshot, size, kind) -> None:
    app = _StyledVaultHost(_Waiting())

    async def scene(pilot) -> None:
        screen = app.screen
        await wait_until(lambda: isinstance(screen, VaultScreen) and screen._identity_state == "ready"
                         and not screen._busy_work)
        await _open(app, pilot, kind, ShownNumber(TWO))

    screen_snapshot(app, size, scene)
