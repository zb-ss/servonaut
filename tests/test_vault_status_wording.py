"""The Vault screen words member and device states for people, not as service codes."""
from __future__ import annotations

from typing import Any

import pytest
from textual.widgets import DataTable

from tests._vault_target_harness import FakeVaultService, VaultHost, move_cursor, press, ready, vault_screen

_MEMBERS = [
    {"user_id": "u-1", "display_name": "Ada", "role": "admin", "status": "awaiting_identity", "identity": {}},
    {"user_id": "u-2", "display_name": "Bo", "role": "viewer", "status": "not_eligible", "identity": {}},
]


async def _table(view: str, service: FakeVaultService) -> list[list[str]]:
    app = VaultHost(service)
    async with app.run_test(size=(180, 50)) as pilot:
        await ready(app, pilot)
        await move_cursor(app, pilot, 0)
        await press(app, pilot, view)
        table = vault_screen(app).query_one("#vault_table", DataTable)
        return [[str(cell) for cell in table.get_row_at(i)] for i in range(table.row_count)]


@pytest.mark.asyncio
async def test_members_table_shows_roles_and_states_in_words() -> None:
    rows = await _table("vault_roster", FakeVaultService(members=_MEMBERS))
    assert rows[0][:3] == ["Ada", "Admin", "Needs Vault setup"]
    assert rows[1][:3] == ["Bo", "Viewer", "No vault access (viewer)"]


@pytest.mark.asyncio
async def test_devices_table_shows_states_in_words() -> None:
    rows = await _table("vault_devices", FakeVaultService())
    assert [row[2] for row in rows] == ["Active", "Waiting for approval", "Revoked"]
