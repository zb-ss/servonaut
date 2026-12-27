"""The app's own item service against the vault fake's answers for the newer format."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from e2e.journeys.vault.test_fake_vault_recovery_app import Owner
from servonaut.services.api_client import APIError
from servonaut.services.format2_switch import Format2Switch
from servonaut.services.vault.items import VaultItemService
from servonaut.services.vault.local_state import VaultLocalState
from servonaut.services.vault.roster_pins import RosterPins
from servonaut.services.vault.team_vault_client import TeamVaultClient

pytestmark = [pytest.mark.e2e_pr]

ITEM = "66666666-6666-4666-8666-666666666666"  # leak-guard:allow, an invented id


class Api:
    """The signed requests of the app, answered by the fake service."""

    format2 = Format2Switch(True, usable=lambda: True)

    def __init__(self, owner: Owner) -> None:
        self.owner = owner

    async def request_signed(self, method: str, path: str, *, json: dict, device: Any) -> dict:
        response = self.owner.world.call(method, path, None if method == "GET" else json)
        answer = response.json()
        if response.status_code >= 400:
            error = answer.get("error") if isinstance(answer.get("error"), dict) else answer
            raise APIError(code=str(error.get("code")), message="refused", status=response.status_code,
                           details=error.get("details"))
        return answer


@pytest.mark.asyncio
async def test_the_app_writes_reads_and_deletes_an_item(fake_cloud):
    owner = Owner(fake_cloud)
    me = owner.me
    local = SimpleNamespace(
        identity_id=me.identity_id, user_id=me.user_id, signing_seed=me.signing_seed,
        encryption_secret_key=me.encryption_secret_key, fingerprint=me.fingerprint.hex(), device=None)
    # HOME is the sandbox of the journey.
    state = VaultLocalState(Path.home() / "newer-items" / "state.json")
    pins = RosterPins(
        lambda: state.load().get("identity_pins", {}),
        update=lambda change: state.update(lambda data: change(data.setdefault("identity_pins", {}))))
    api = Api(owner)
    vaults = TeamVaultClient(api, SimpleNamespace(identity=local, signer=lambda: None), pins, state)
    items = VaultItemService(api, vaults)

    for revision, value in enumerate(("first", "second")):
        await items.write_item(
            owner.vault_id, ITEM, "secret", {"name": "db", "value": value}, expected_revision=revision)
        vault = await vaults.get_vault(owner.vault_id)
        assert items.read_item(vault, await items.get_item(owner.vault_id, ITEM))["value"] == value
    listed = await items.list_items(owner.vault_id)
    assert [row["item_id"] for row in listed["data"]] == [ITEM]
    assert state.items_seen(owner.vault_id)[ITEM].revision == 2

    await items.delete_item(owner.vault_id, ITEM, 2)

    assert ITEM not in state.items_seen(owner.vault_id)
    assert (await items.list_items(owner.vault_id))["data"] == []
