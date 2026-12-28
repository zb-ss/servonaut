"""Where a vault in the newer format reaches this app, each place asks for the update."""
from __future__ import annotations

import json
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest

from servonaut.cli.vault import _print_vaults, _vault_records
from servonaut.screens._vault_blocked import unopenable_sentence
from servonaut.services.api_client import APIClient, ClientUpdateRequiredError, VaultFormatRequiredError
from servonaut.services.client_identity import response_is_update_required
from servonaut.services.config_sync_service import ConfigKeyError, _key_refs
from servonaut.services.memory.headless_shared import HeadlessSharedMemory, LockReason
from servonaut.services.memory.sync_service import VaultUnlock
from servonaut.services.vault.app_keys import PersonalVaultNeedsUpdate
from servonaut.services.vault.command_service import VaultCommandService
from servonaut.services.vault.errors import VaultAppUpdateNeeded
from servonaut.services.vault.team_vault_client import require_readable
from tests.format2_position import only_off

_PERSONAL = "Your personal vault uses the new vault format. Update Servonaut on this computer to open it."


def _answer(details: dict[str, Any], status: int = 426) -> MagicMock:
    body = {"error": {"code": "client_update_required", "message": "Update.", "details": details}}
    response = MagicMock(status_code=status, headers={"content-type": "application/json", "Upgrade": "servonaut/999.0.0"})
    response.json.return_value = body
    response.text = json.dumps(body)
    return response


@pytest.mark.parametrize(("reason", "said"), [
    ("vault_format_2", "which this version of Servonaut cannot open"),
    ("approver_outdated", "the computer that approves"),
    ("something_new", "which this version of Servonaut cannot open"),
])
def test_a_refusal_about_the_format_is_not_a_client_below_the_minimum(reason: str, said: str) -> None:
    response = _answer({"required_vault_format": 2, "reason": reason, "minimum_version": "999.0.0"})

    error = APIClient(MagicMock())._parse_error(response)

    assert type(error) is VaultFormatRequiredError
    assert not isinstance(error, ClientUpdateRequiredError) and not error.is_retryable
    assert said in str(error) and "(version 999.0.0 or newer)" in str(error)
    assert not response_is_update_required(response)


def test_a_426_without_the_mark_still_means_the_client_is_too_old() -> None:
    response = _answer({"minimum_version": "999.0.0"})

    assert type(APIClient(MagicMock())._parse_error(response)) is ClientUpdateRequiredError
    assert response_is_update_required(response)


def _row(kind: str) -> dict[str, Any]:
    return {"vault_id": f"v-{kind}", "kind": kind, "name": "Platform", "format": 2, "my_grant": None}


@only_off("an app that reads the newer format opens such a vault")
def test_the_vault_list_marks_and_names_what_takes_an_update(capsys: pytest.CaptureFixture[str]) -> None:
    other = {"vault_id": "v-web", "kind": "team", "name": "Web", "my_grant": None}

    assert _vault_records([_row("personal"), other]) == [{**_row("personal"), "needs_app_update": True}, other]
    _print_vaults([_row("personal"), other])

    assert capsys.readouterr().out.splitlines()[-1] == _PERSONAL


def test_the_auto_bind_screen_speaks_only_for_this_refusal() -> None:
    assert unopenable_sentence(PersonalVaultNeedsUpdate()) == _PERSONAL
    assert unopenable_sentence(RuntimeError("offline")) is None


def test_no_key_of_a_reduced_vault_is_opened() -> None:
    require_readable({"kind": "team", "my_grant": {"version": 1}})
    with pytest.raises(Exception, match="update Servonaut"):
        require_readable(_row("team"))


@pytest.mark.asyncio
async def test_config_sync_says_why_its_key_cannot_be_read() -> None:
    items = MagicMock()
    items.list = AsyncMock(side_effect=PersonalVaultNeedsUpdate())

    with pytest.raises(ConfigKeyError) as refused:
        await _key_refs(items)

    assert "config sync cannot read its key" in str(refused.value)


@pytest.mark.asyncio
async def test_shared_memory_reports_the_update_and_not_a_passphrase() -> None:
    sync = MagicMock()
    sync.unlock_from_vault = AsyncMock(return_value=VaultUnlock.UNAVAILABLE)
    sync.unlock_problem = RuntimeError("personal_vault_needs_update")

    answer = await HeadlessSharedMemory(MagicMock(), sync, MagicMock())._unlock_from_vault()

    assert answer is LockReason.VAULT_NEEDS_UPDATE


def _commands(*rows: dict[str, Any]) -> VaultCommandService:
    command = VaultCommandService.__new__(VaultCommandService)
    command.vaults = MagicMock()
    command.vaults.list_vaults = AsyncMock(return_value=list(rows))
    command.vaults.get_vault = AsyncMock(return_value=rows[0] if rows else {})
    command.vaults.fetch_vault = command.vaults.get_vault
    command.list_vaults = command.vaults.list_vaults
    command.items = MagicMock()
    command.store = MagicMock()
    return command


@only_off("an app that reads the newer format opens such a vault")
@pytest.mark.asyncio
async def test_a_picker_with_nothing_else_to_offer_asks_for_the_update() -> None:
    command = _commands({**_row("team"), "team": {"slug": "ops"}})

    with pytest.raises(VaultAppUpdateNeeded, match='team vault "Platform"'):
        await command.vault_choices()
    assert await command.vault_choices(team="web") == []


@only_off("an app that reads the newer format opens such a vault")
@pytest.mark.asyncio
async def test_looking_up_a_secret_and_recovering_ask_for_the_update_first() -> None:
    command = _commands(_row("team"))
    command._secret_references = {}

    with pytest.raises(VaultAppUpdateNeeded):
        await command._secret_reference("db-password")
    with pytest.raises(VaultAppUpdateNeeded):
        await command.recover_escrow(vault_id="v-team", escrow_key="not read")
    command.items.list_items.assert_not_called()


@only_off("an app that reads the newer format opens such a vault")
@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["personal", "team"])
async def test_nothing_is_said_about_who_can_read_a_vault_that_is_refused_next(kind: str) -> None:
    command = _commands({**_row(kind), "scope": f"{'user' if kind == 'personal' else 'team'}:1"})

    assert await command.others_can_read(f"v-{kind}") is False
