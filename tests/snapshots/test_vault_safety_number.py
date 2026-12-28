"""A member who waits for a team vault reads their safety number, at both sizes."""
from __future__ import annotations

import pytest

from servonaut.screens.vault import VaultScreen
from tests._async_bounds import wait_until
from tests.test_vault_safety_number import _Waiting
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
