"""`vault items` and `vault show` of somebody who waits for access say so, instead of a bare 403."""
from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from servonaut.cli import vault
from servonaut.services.api_client import APIError
from tests.test_cli_vault import VAULT_ID, _parser


def _service(grant: object, role: str = "member") -> SimpleNamespace:
    refused = APIError(code="forbidden", message="refused", status=403)
    row = {"vault_id": VAULT_ID, "kind": "team", "my_grant": grant, "my_role": role, "format": 1}
    return SimpleNamespace(
        list_items=AsyncMock(side_effect=refused), show_item=AsyncMock(side_effect=refused),
        ssh_key_choices=AsyncMock(return_value=[]), list_vaults=AsyncMock(return_value=[row]))


@pytest.mark.parametrize("command", [["items", "--vault", VAULT_ID], ["show", "item-1", "--vault", VAULT_ID]],
                         ids=["items", "show"])
@pytest.mark.parametrize(("grant", "waits"), [(None, True), ({"version": 1}, False)], ids=["waiting", "has access"])
def test_only_somebody_who_waits_is_told_so(command, grant, waits, capsys) -> None:
    vault.set_vault_service_factory(lambda: _service(grant))
    try:
        assert vault.handle_vault_command(_parser().parse_args(["vault", *command])) == 1
    finally:
        vault.set_vault_service_factory(None)

    said = capsys.readouterr().err
    assert ("waiting for access" in said) is waits and ("Process grants" in said) is waits
    assert ("forbidden" in said) is not waits
