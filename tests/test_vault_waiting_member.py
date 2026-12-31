"""A member without a vault key is told that they wait for access, not that a request failed."""
from __future__ import annotations

from typing import Any

import pytest

from servonaut.services.api_client import APIError
from servonaut.services.vault.errors import VaultUserError, vault_failure_reason
from servonaut.services.vault.items import VaultItemService
from servonaut.services.vault.team_vault_client import TeamVaultClient

_VAULT = "22222222-2222-4222-8222-222222222222"


class _Api:
    """Refuses everything inside the vault; the vault itself is what *vault* says."""

    def __init__(self, vault: dict[str, Any] | Exception, code: str = "forbidden") -> None:
        self.vault, self.code, self.asked = vault, code, []

    async def request_signed(self, method, path, **kwargs):
        self.asked.append(path)
        if path == f"/api/v1/vaults/{_VAULT}":
            if isinstance(self.vault, Exception):
                raise self.vault
            return self.vault
        raise APIError(code=self.code, message="", status=403)


def _client(api: _Api) -> TeamVaultClient:
    client = TeamVaultClient.__new__(TeamVaultClient)
    client._api = api
    client._signer = lambda: None
    client.refuse_change = lambda method, path: None
    return client


def _member(**more: Any) -> dict[str, Any]:
    return {"vault_id": _VAULT, "kind": "team", "my_role": "member", "my_grant": None, **more}


async def _ask(api: _Api, through: str) -> None:
    client = _client(api)
    path = f"/api/v1/vaults/{_VAULT}/items"
    if through == "items":
        await VaultItemService(api, client)._signed("GET", path)
    else:
        await client._signed("GET", path)


@pytest.mark.asyncio
@pytest.mark.parametrize("through", ["items", "vault"])
async def test_a_member_without_a_key_is_told_to_wait(through) -> None:
    with pytest.raises(VaultUserError) as said:
        await _ask(_Api(_member()), through)

    assert vault_failure_reason(said.value).startswith("Waiting for access to your team's vault")


@pytest.mark.asyncio
@pytest.mark.parametrize("api", [
    _Api(_member(my_grant={"version": 1})), _Api(_member(my_role="admin")), _Api(_member(my_role="viewer")), _Api(_member(kind="personal")),
    _Api(APIError(code="not_found", message="", status=404)), _Api(_member(), code="suspended"),
], ids=["holds a key", "an admin", "a viewer", "personal", "unreadable", "another refusal"])
async def test_every_other_refusal_stays_as_it_is(api) -> None:
    with pytest.raises(APIError):
        await _ask(api, "vault")
