"""The selected snapshot stays selected when the list is drawn again."""
from __future__ import annotations

import pytest
from textual.widgets import DataTable

from servonaut.screens.snapshot_manager import SnapshotManagerScreen
from tests._async_bounds import wait_until
from tests.test_snapshot_label_literal import _host, _Sync

pytestmark = pytest.mark.asyncio


def _rows() -> list[dict]:
    return [{"id": f"snapshot-{n}", "label": f"Label {n}", "version": n} for n in (4, 3, 2, 1)]


async def _drawn_again(sync: _Sync, chosen: int) -> str:
    """Select row *chosen*, change the service's rows through *sync.then*, reload; the selected label."""
    app = _host(sync)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = SnapshotManagerScreen()
        app.push_screen(screen)
        await wait_until(lambda: app.screen is screen and len(screen._snapshots) == 4 and not screen._loading)
        table = screen.query_one("#snapshots_table", DataTable)
        table.move_cursor(row=chosen)
        await wait_until(lambda: table.cursor_row == chosen)
        sync.rows = sync.then(sync.rows)  # type: ignore[attr-defined]
        await screen._load_snapshots()
        await pilot.pause()
        assert len(screen._snapshots) == len(sync.rows)
        selected = screen._selected()
        return str(selected["label"]) if selected else ""


@pytest.mark.parametrize("then, chosen, label", [
    (lambda rows: rows, 2, "Label 2"),
    (lambda rows: [{"id": "new", "label": "New", "version": 5}, *rows], 2, "Label 2"),
    (lambda rows: rows[:2] + rows[3:], 2, "Label 1"),
    (lambda rows: rows[:3], 3, "Label 2"),
    (lambda rows: [], 1, ""),
], ids=["refresh", "a-new-one-on-top", "deleted", "the-last-deleted", "none-left"])
async def test_the_same_snapshot_stays_selected(then, chosen: int, label: str) -> None:
    sync = _Sync(_rows())
    sync.then = then  # type: ignore[attr-defined]
    assert await _drawn_again(sync, chosen) == label
