"""The Vault screen with a vault in a newer format than this version opens, at both sizes."""
from __future__ import annotations

from typing import Any

import pytest

from servonaut.screens.vault import VaultScreen
from tests._async_bounds import wait_until
from tests.format2_position import only_off
from tests.test_vault_screen import _StyledVaultHost
from tests.test_vault_workspace_views import _Service

pytestmark = only_off("the app under test is the one without the newer format")


class _UpgradedService(_Service):
    async def list_vaults(self) -> list[dict[str, Any]]:
        vaults = await super().list_vaults()
        none = {"encrypt": False, "grant": False, "rotate": False}
        for vault in vaults:
            vault.update(format=2, permissions=dict(none), my_grant={"version": 1, "update_required": True})
        return vaults


@pytest.mark.parametrize("size", [(160, 50), (100, 30)], ids=["160x50", "100x30"])
def test_vault_that_needs_a_newer_servonaut(screen_snapshot, size) -> None:
    app = _StyledVaultHost(_UpgradedService(local=True))

    async def scene(pilot) -> None:
        screen = app.screen
        await wait_until(lambda: isinstance(screen, VaultScreen) and screen._identity_state == "ready"
                         and not screen._busy_work)
        await pilot.pause()

    screen_snapshot(app, size, scene)
