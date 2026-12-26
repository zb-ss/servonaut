"""Commands and event hints on a closed personal vault say the sentence the pickers show."""

from __future__ import annotations

import logging
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from servonaut.services.api_client import APIError
from servonaut.services.vault import background
from servonaut.services.vault.app_keys import PersonalVaultUnopenable
from servonaut.services.vault.command_service import VaultCommandService

VAULT_ID = "33333333-3333-4333-8333-333333333333"
SENTENCE = "This vault cannot be opened."


def _row(**changes):
    return {"vault_id": VAULT_ID, "kind": "personal", "my_grant": None,
            "access_recovery": {"state": "locked_out", "escrow_ids": []}, **changes}


def _service(rows, *, failure=None):
    service = VaultCommandService.__new__(VaultCommandService)
    error = failure or APIError(code="forbidden", message="", status=403)
    service.items = SimpleNamespace(
        list_items=AsyncMock(side_effect=error), is_own_personal_vault=lambda _vault: True)
    service.vaults = SimpleNamespace(
        list_vaults=AsyncMock(return_value=rows), get_vault=AsyncMock(side_effect=error))
    service._key_names = {}
    return service


@pytest.fixture(autouse=True)
def _fresh_log_memory():
    background._LOGGED_CLOSED_VAULTS.clear()


@pytest.mark.asyncio
@pytest.mark.parametrize("call", [
    lambda service: service.list_items(vault_id=VAULT_ID),
    lambda service: service.ssh_key_choices(vault_id=VAULT_ID),
    lambda service: service.ssh_key_choices(
        vault_id=VAULT_ID, listing={"data": [{"type": "ssh_key", "item_id": "a", "revision": 1}]}),
])
async def test_a_failing_command_on_a_closed_vault_explains_it(call):
    with pytest.raises(PersonalVaultUnopenable) as refused:
        await call(_service([_row()]))
    assert refused.value.problem and "cannot" in str(refused.value).lower()


@pytest.mark.asyncio
@pytest.mark.parametrize("rows", [
    [], [_row(my_grant={"version": 1}, access_recovery=None)], [_row(vault_id="another")],
])
async def test_any_other_failure_stays_what_it_was(rows):
    with pytest.raises(APIError):
        await _service(rows).list_items(vault_id=VAULT_ID)


@pytest.mark.asyncio
async def test_an_unreadable_list_leaves_the_first_failure():
    service = _service([])
    service.vaults.list_vaults.side_effect = ConnectionError("no answer")
    with pytest.raises(APIError):
        await service.list_items(vault_id=VAULT_ID)


@pytest.mark.asyncio
@pytest.mark.parametrize("event", ["vault.rotation_required", "vault.rotated", "vault.recipient_pending"])
async def test_a_hint_about_a_closed_vault_says_so_once(event, caplog):
    service = _service([_row()], failure=ValueError("technical"))
    service.process_grants = MagicMock()
    with caplog.at_level(logging.WARNING, logger=background.logger.name):
        for _ in range(2):
            await service.handle_event({"type": event, "data": {"vault_id": VAULT_ID}})
    [message] = [record.getMessage() for record in caplog.records]
    assert "technical" not in message and "cannot" in message.lower()
    service.process_grants.assert_not_called()


@pytest.mark.asyncio
async def test_a_hint_about_another_vault_still_fails_as_before():
    service = _service([], failure=ValueError("technical"))
    with pytest.raises(ValueError, match="technical"):
        await service.handle_event({"type": "vault.rotated", "data": {"vault_id": VAULT_ID}})
