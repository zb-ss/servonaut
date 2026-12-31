"""The Vault screen with somebody waiting for access to a team vault."""
from __future__ import annotations

import pytest

from servonaut.screens.vault import VaultScreen
from tests._async_bounds import wait_until
from tests.test_vault_member_waits import _WaitingService
from tests.test_vault_screen import _StyledVaultHost
from tests.test_vault_workspace_views import _facts

pytestmark = pytest.mark.usefixtures("navigation_open")


@pytest.mark.parametrize("size", [(160, 50), (100, 30)], ids=["160x50", "100x30"])
def test_somebody_waits_for_access(screen_snapshot, size) -> None:
    async def waiting(pilot) -> None:
        screen = pilot.app.screen
        await wait_until(lambda: isinstance(screen, VaultScreen) and screen._identity_state == "ready"
                         and not screen._busy_work and "Platform team" in _facts(screen))
        await pilot.pause()

    screen_snapshot(_StyledVaultHost(_WaitingService(3)), size, waiting)
