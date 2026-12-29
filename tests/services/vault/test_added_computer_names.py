"""The names shown beside differing entries come from plain reads: nothing is checked, pinned or noted."""
from __future__ import annotations

import contextlib
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from servonaut.config.schema import AppConfig
from servonaut.screens._vault_devices_part import NewerDevicesPart
from servonaut.services.team_service import TeamService
from servonaut.services.vault.roster_pins import RosterPins
from servonaut.services.vault.team_vault_client import TeamVaultClient

from test_device_flow2 import VAULT_ID, Computer, Service

_MEMBER = {"user": {"id": 9, "name": "Sam Roe", "email": "sam@example.com"}}


class _Screen(NewerDevicesPart):
    """Just what the name reads use of the Vault screen."""

    def __init__(self, service, team_service) -> None:
        self.app = SimpleNamespace(team_service=team_service)
        self.service = service

    def _service(self):
        return self.service

    @contextlib.asynccontextmanager
    async def _busy(self, _message):
        yield


def _files(path) -> dict[str, bytes]:
    return {str(file.relative_to(path)): file.read_bytes() for file in path.rglob("*") if file.is_file()}


@pytest.mark.asyncio
async def test_reading_the_names_leaves_the_stored_state_as_it_is(tmp_path) -> None:
    computer = Computer(tmp_path, Service())
    computer.state.pin_identity(9, "ee" * 32)  # differs from what the approving computer hands over
    approval = await computer.approved()
    api = SimpleNamespace(
        request_signed=AsyncMock(return_value={"data": [{"vault_id": VAULT_ID, "name": "Platform"}]}),
        get=AsyncMock(side_effect=lambda path: (
            [{"slug": "ops"}] if path == "/api/v1/teams" else {"members": [_MEMBER]})),
    )
    held: dict = {}
    vaults = TeamVaultClient(api, computer.store, RosterPins(lambda: held, held.update), computer.state)
    screen = _Screen(
        SimpleNamespace(list_vaults=vaults.list_vaults, name_lookup_seconds=5.0),
        TeamService(api, config=AppConfig()))
    seen: list = []

    async def resolve(conflicts):
        assert [conflict.kind for conflict in conflicts] == ["identity"]
        before = _files(tmp_path)
        assert before
        _vaults, members = await screen._names_for(conflicts)
        seen.append(members)
        assert _files(tmp_path) == before
        return ()

    answer = await computer.flow.finish(approval=approval, resolve=resolve)

    assert seen == [{"9": ("Sam Roe", "sam@example.com")}] and answer["entries_left_out"] == 1
    assert computer.state.load()["identity_pins"]["9"] == "ee" * 32
