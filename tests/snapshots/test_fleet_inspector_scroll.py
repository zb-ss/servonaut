"""The server panel when it has to scroll: every button still says its key."""

from __future__ import annotations

from typing import Any

from . import _harness

# Wide enough for the panel, too short for everything in it.
_SIZE = (160, 36)


def test_fleet_inspector_with_a_scrollbar(screen_snapshot) -> None:
    async def run_before(pilot: Any) -> None:
        await _harness.wait_for_fleet(pilot)
        await pilot.pause()
        inspector = pilot.app.screen.query_one("#fleet_inspector")
        assert inspector.show_vertical_scrollbar
        # Label, a space and the key in its cap, inside the button's border.
        button = pilot.app.screen.query_one("#fleet_btn_logs")
        assert button.content_region.width >= button.label.cell_length
        _harness.freeze_cursors(pilot.app)

    screen_snapshot(_harness.SnapshotApp(), _SIZE, run_before)
