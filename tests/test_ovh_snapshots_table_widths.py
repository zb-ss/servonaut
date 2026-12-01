"""The snapshots table shows a refilled row at its full width once measured."""

from __future__ import annotations

import pytest
from textual.widgets import DataTable

from servonaut.screens.instance_list import InstanceListScreen
from servonaut.screens.ovh_snapshots import OVHSnapshotsScreen
from servonaut.widgets.chat_panel import ChatPanel
from servonaut.widgets.redrawn_table import RedrawnTable
from tests._async_bounds import wait_until
from tests.test_workspace_ovh_resources import _ResourceApp

pytestmark = pytest.mark.usefixtures("navigation_open")

LONG_NAME = "snapshot-before-upgrade-2026"


def _drawn_text(table: DataTable) -> str:
    return "\n".join(table.render_line(y).text for y in range(table.size.height))


@pytest.mark.asyncio
async def test_refilled_snapshot_rows_are_redrawn_at_full_width(monkeypatch) -> None:
    monkeypatch.setattr(ChatPanel, "on_mount", lambda self: None)
    app = _ResourceApp(True)
    app.bundles["ovh"].snapshot.list_vps_snapshots.return_value = []

    async with app.run_test(size=(140, 40)) as pilot:
        await wait_until(lambda: isinstance(app.screen, InstanceListScreen))
        screen = OVHSnapshotsScreen({
            "id": "vps-example", "name": "web-1",
            "provider_type": "vps", "account": "ovh",
        })
        await app.push_screen(screen)
        table = screen.query_one("#snapshots_table", DataTable)
        assert isinstance(table, RedrawnTable)
        await wait_until(lambda: not screen._read_loading.is_busy)
        # A fixed height: a resized table drops its stale lines, hiding the bug.
        table.styles.height = 8
        table.display = True
        await pilot.pause()

        table.clear(columns=True)
        table.add_columns("Name / ID", "Date", "Description / status")
        table.add_row(LONG_NAME, "2026-01-01", "ready")
        # A frame drawn before the idle width pass caches header-wide lines.
        assert LONG_NAME not in _drawn_text(table), (
            "DataTable now sizes rows as they are added; RedrawnTable is not needed"
        )
        for _ in range(5):
            await pilot.pause()
            if not table._require_update_dimensions:
                break

        assert LONG_NAME in _drawn_text(table)
