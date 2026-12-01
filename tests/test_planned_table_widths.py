"""PlannedTable redraws rows drawn before the width pass at the measured width."""

from __future__ import annotations

import pytest
from textual.app import App, ComposeResult

from servonaut.screens.ovh_ssh_keys import _ProjectKeysTable
from servonaut.widgets.planned_table import PlannedTable
from servonaut.widgets.redrawn_table import RedrawnTable

LONG_NAME = "deploy-key-prod-1"


class _Host(App):
    # A fixed height: a resized table drops its stale lines, hiding the bug.
    CSS = "PlannedTable { height: 8; }"

    def compose(self) -> ComposeResult:
        yield PlannedTable()


def _drawn_text(table: PlannedTable) -> str:
    return "\n".join(table.render_line(y).text for y in range(table.size.height))


@pytest.mark.asyncio
async def test_rows_drawn_before_the_width_pass_are_redrawn_at_full_width() -> None:
    app = _Host()
    async with app.run_test(size=(120, 12)) as pilot:
        table = app.query_one(PlannedTable)
        await pilot.pause()
        table.clear(columns=True)
        table.add_columns("Name", "Fingerprint")
        table.add_row(LONG_NAME, "aa:bb")
        assert LONG_NAME not in _drawn_text(table), (
            "DataTable now sizes rows as they are added; RedrawnTable is not needed"
        )
        for _ in range(5):
            await pilot.pause()
            if not table._require_update_dimensions:
                break

        assert LONG_NAME in _drawn_text(table)


@pytest.mark.asyncio
async def test_missing_cache_hook_does_not_crash() -> None:
    app = _Host()
    async with app.run_test(size=(120, 12)) as pilot:
        table = app.query_one(PlannedTable)
        table._clear_caches = None  # type: ignore[assignment]
        table.add_columns("Name")
        table.add_row(LONG_NAME)
        for _ in range(3):
            await pilot.pause()


def test_tables_inherit_the_redraw() -> None:
    assert issubclass(PlannedTable, RedrawnTable)
    assert issubclass(_ProjectKeysTable, RedrawnTable)
