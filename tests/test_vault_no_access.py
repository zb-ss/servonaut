"""The command line and the Vault screen on a vault this person holds no key for."""
from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from textual.widgets import Static

from servonaut.cli import vault
from servonaut.services.vault.team_vault_client import VaultNoAccessError
from tests._async_bounds import wait_until
from tests.test_cli_vault import VAULT_ID, _parser
from tests.test_vault_role_actions import _SIZES, _open, _vault
from tests.test_vault_screen import _OnboardingService, _StyledVaultHost

_SENTENCE = "Waiting for access to your team's vault."


@pytest.mark.parametrize("command", [["rotate", "--yes"], ["grants", "process"]], ids=["rotate", "grants"])
def test_the_command_line_says_the_sentence_alone_and_fails(command, capsys) -> None:
    refused = AsyncMock(side_effect=VaultNoAccessError(_SENTENCE))
    service = SimpleNamespace(rotate=refused, process_grants=refused, first_recipients=AsyncMock(return_value=[]))
    vault.set_vault_service_factory(lambda: service)
    try:
        code = vault.handle_vault_command(_parser().parse_args(["vault", *command, "--vault", VAULT_ID]))
    finally:
        vault.set_vault_service_factory(None)

    said = capsys.readouterr().err
    assert code == 1
    assert _SENTENCE in said.splitlines() and "operation failed" not in said


@pytest.mark.asyncio
@pytest.mark.parametrize("size", _SIZES)
async def test_change_vault_key_asks_nothing_and_says_how_to_get_access(size) -> None:
    row = {**_vault("admin"), "my_grant": None}
    service = _OnboardingService(vaults=[row])
    service.rotate = AsyncMock()
    app = _StyledVaultHost(service)

    async with app.run_test(size=size) as pilot:
        screen = await _open(app, pilot)

        screen.action_rotate()

        status = screen.query_one("#vault_status", Static)
        await wait_until(lambda: "Waiting for access" in str(status.render()))
        assert app.screen is screen
        service.rotate.assert_not_awaited()
