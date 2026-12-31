"""A vault in a newer format: nothing is said about its recovery key before the request to update."""
from __future__ import annotations

from typing import Any

import pytest

from servonaut.cli import vault
from servonaut.services.vault.command_service import VaultCommandService


@pytest.mark.asyncio
async def test_no_remark_about_its_recovery_key_comes_before_the_update_message(capsys) -> None:
    class Newer:
        async def refuse_closed_vault(self, vault_id: str) -> None:
            return None

        async def others_can_read(self, vault_id: str) -> bool:
            return False

        async def waits_for_update(self, vault_id: str) -> bool:
            return True

    assert await vault._accepts_recovery_key_limit(Newer(), "v-1") is True
    assert capsys.readouterr().err == ""


@pytest.mark.asyncio
@pytest.mark.parametrize(("changes", "waits"), [({"format": 3}, True), ({}, False)], ids=["newer", "current"])
async def test_the_command_service_tells_a_newer_vault(changes: dict[str, Any], waits: bool) -> None:
    class Vaults:
        @staticmethod
        async def get_vault(vault_id: str) -> dict[str, Any]:
            return {"vault_id": vault_id, "kind": "personal", "name": "Personal", **changes}

    class Service:
        vaults = Vaults()

    assert await VaultCommandService.waits_for_update(Service(), "v-1") is waits
