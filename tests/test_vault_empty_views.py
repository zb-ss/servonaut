"""Views of the Vault screen without a row: what they say, and the way back to the vaults."""
from __future__ import annotations

from typing import Any

import pytest
from textual.widgets import DataTable, Static

from tests._async_bounds import wait_until
from tests._vault_target_harness import (
    VAULT_A, VAULT_B, FakeVaultService, VaultHost, move_cursor, ready, settle,
)

pytestmark = pytest.mark.asyncio

SIZES = [(160, 50), (100, 30)]


class _Service(FakeVaultService):
    """Nothing is exposed; the members of a personal vault are not listed."""

    async def list_exposures(self, **kwargs: Any) -> dict:
        self._rec("list_exposures", vault_id=kwargs["vault_id"])
        return {"data": []}

    async def get_vault(self, *, vault_id: str, **kwargs: Any) -> dict:
        self._rec("get_vault", vault_id=vault_id)
        row = next(row for row in await self.list_vaults() if row["vault_id"] == vault_id)
        return {**row, "roster": []}


async def _view(app: Any, pilot: Any, screen: Any, key: str, mode: str) -> None:
    await pilot.press(key)
    await wait_until(lambda: screen._table_mode == mode)
    await settle(app, pilot)


@pytest.mark.parametrize("size", SIZES)
async def test_the_arrow_keys_work_again_after_a_view_without_rows(size: tuple[int, int]) -> None:
    app = VaultHost(_Service())
    async with app.run_test(size=size) as pilot:
        screen = await ready(app, pilot)
        await move_cursor(app, pilot, 0)
        table = screen.query_one("#vault_table", DataTable)
        table.focus()
        await wait_until(lambda: table.has_focus)

        await _view(app, pilot, screen, "e", "exposures")
        await _view(app, pilot, screen, "m", "roster")  # a second one without rows
        assert not table.display
        await _view(app, pilot, screen, "l", "vaults")
        await wait_until(lambda: table.has_focus)
        await pilot.press("down")

        await wait_until(lambda: screen._selected_vault_id == VAULT_B)


async def test_the_table_does_not_take_the_focus_from_something_chosen_meanwhile() -> None:
    app = VaultHost(_Service())
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await ready(app, pilot)
        await move_cursor(app, pilot, 0)
        table = screen.query_one("#vault_table", DataTable)
        table.focus()
        await wait_until(lambda: table.has_focus)
        await _view(app, pilot, screen, "e", "exposures")
        chosen = screen.query_one("#vault_refresh")
        chosen.focus()
        await wait_until(lambda: chosen.has_focus)

        await _view(app, pilot, screen, "l", "vaults")

        assert table.display and chosen.has_focus


@pytest.mark.parametrize("size", SIZES)
@pytest.mark.parametrize("row, vault, says", [
    (0, VAULT_A, "Only you can open your personal vault. To share a key, save it in a team vault."),
    (1, VAULT_B, "No members returned for this vault."),
], ids=["personal", "team"])
async def test_a_personal_vault_says_that_it_has_no_members(
    row: int, vault: str, says: str, size: tuple[int, int],
) -> None:
    app = VaultHost(_Service())
    async with app.run_test(size=size) as pilot:
        screen = await ready(app, pilot)
        await move_cursor(app, pilot, row)
        await _view(app, pilot, screen, "m", "roster")

        assert screen._selected_vault_id == vault
        assert str(screen.query_one("#vault_records_empty", Static).render()) == says
        assert "safety numbers" not in screen._status_raw
