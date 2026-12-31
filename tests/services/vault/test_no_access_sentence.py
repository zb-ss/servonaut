"""A vault this person holds no key for is said as ``vault status`` says it, never as broken data."""
from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

import pytest

from servonaut.screens._vault_command_words import app_words
from servonaut.services.vault import background, onboarding
from servonaut.services.vault.display import grant_summary
from servonaut.services.vault.errors import vault_failure_reason
from servonaut.services.vault.team_vault_client import VaultNoAccessError
from servonaut.services.vault.vault_runs import failed_run

from test_newer_rotation import Owner
from test_rotation_items import OWNER, VAULT_ID, _item
from test_rotation_items import _Service
from test_key_change_refusals import switched_on

ESCROW = {"state": "escrow", "escrow_ids": [], "member_user_ids": []}
LOCKED_OUT = {"state": "locked_out", "escrow_ids": [], "member_user_ids": []}

# Who asks, what the service says can still open the vault, and the words of ``vault status`` for it.
CASES = {
    "another owner or admin gives access": ("admin", None, "Waiting for access to your team's vault"),
    "a member waits": ("member", None, "Waiting for access to your team's vault"),
    "a recovery key opens it": ("owner", ESCROW, "can be opened with its recovery key"),
    "nobody can open it": ("owner", LOCKED_OUT, "Nobody holds the key of the team vault"),
}


def _without_grant(vault: dict[str, Any], role: str, access: Any) -> None:
    vault.update(my_grant=None, my_role=role, access_recovery=access)


def _status_says(vault: dict[str, Any]) -> str:
    """The sentence ``vault status`` picks for this vault."""
    return onboarding.vault_step([vault], status={}, can_create_personal=False).message


@pytest.mark.asyncio
@pytest.mark.parametrize("case", CASES, ids=list(CASES))
async def test_a_key_change_says_how_to_get_access_and_sends_nothing(tmp_path: Path, case: str) -> None:
    role, access, words = CASES[case]
    service = switched_on(_Service([_item(OWNER)]), tmp_path)
    _without_grant(service.vault, role, access)
    sent = []
    signed = service.request_signed

    async def watched(method: str, path: str, **kwargs: Any) -> Any:
        sent.append(method)
        return await signed(method, path, **kwargs)

    service.request_signed = watched

    with pytest.raises(VaultNoAccessError) as refused:
        await service.rotation.rotate(VAULT_ID)

    said = vault_failure_reason(refused.value)
    assert words in said and _status_says(service.vault) in said
    assert "not what this computer expected" not in said
    assert set(sent) <= {"GET"}


@pytest.mark.asyncio
async def test_a_recovery_key_comes_with_its_command_and_its_button(tmp_path: Path) -> None:
    service = switched_on(_Service([_item(OWNER)]), tmp_path)
    _without_grant(service.vault, "owner", ESCROW)

    with pytest.raises(VaultNoAccessError) as refused:
        await service.rotation.rotate(VAULT_ID)

    said = str(refused.value)
    assert said.endswith(f"Run `servonaut vault escrow recover --vault {VAULT_ID}`.")
    assert app_words(said, newer=True).endswith("Choose Recover this vault.")


@pytest.mark.asyncio
@pytest.mark.parametrize("case", CASES, ids=list(CASES))
async def test_a_key_change_of_the_newer_format_says_the_same(tmp_path: Path, case: str) -> None:
    role, access, words = CASES[case]
    owner = Owner(tmp_path)
    _without_grant(owner.service.answer, role, access)

    with pytest.raises(VaultNoAccessError) as refused:
        await owner.rotate()

    assert words in str(refused.value)
    assert not [method for method, _path, _body in owner.service.sent if method != "GET"]


@pytest.mark.asyncio
async def test_reading_and_writing_an_item_say_it_too(tmp_path: Path) -> None:
    item = _item(OWNER)
    service = switched_on(_Service([item]), tmp_path)
    _without_grant(service.vault, "admin", None)

    with pytest.raises(VaultNoAccessError, match="Waiting for access"):
        service.item_service.read_item(service.vault, item)
    with pytest.raises(VaultNoAccessError, match="Waiting for access"):
        await service.item_service.write_item(VAULT_ID, item["item_id"], "secret", {"name": "x", "value": "x"}, expected_revision=1)


def _run_of(vault: dict[str, Any]) -> dict[str, Any]:
    return failed_run(vault, VaultNoAccessError(_status_says(vault)))


@pytest.mark.asyncio
async def test_a_viewer_hears_that_the_role_opens_no_team_vault(tmp_path: Path) -> None:
    service = switched_on(_Service([_item(OWNER)]), tmp_path)
    _without_grant(service.vault, "viewer", None)

    with pytest.raises(VaultNoAccessError, match="viewers can't open its vaults. An owner or admin"):
        await service.rotation.rotate(VAULT_ID)


def test_a_run_over_several_vaults_says_why_and_asks_for_no_second_try() -> None:
    vault = {"vault_id": VAULT_ID, "kind": "team", "name": "Ops", "my_role": "admin", "my_grant": None}

    said = grant_summary([_run_of(vault)])

    assert _status_says(vault) in said
    assert ".." not in said and "Run this again" not in said


def test_the_background_run_logs_the_way_on_once_and_no_name(caplog: pytest.LogCaptureFixture) -> None:
    background._LOGGED_NO_ACCESS.clear()
    vault = {"vault_id": VAULT_ID, "kind": "team", "name": "Ops", "my_role": "admin", "my_grant": None}

    with caplog.at_level(logging.WARNING, logger=background.logger.name):
        for _ in range(2):
            background.log_failed_vaults([_run_of(vault)])

    assert [record.getMessage() for record in caplog.records] == [
        f"Vault {VAULT_ID} can't be opened on this computer: it holds no key for it. "
        "`servonaut vault status` says how to get access."]
