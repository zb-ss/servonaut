"""Mounted MemoryScreen shows list values as text and escapes record details.

These reuse the screenshot harness to build the screen but compare no
snapshot, so they must not skip when the installed Textual differs from the
version the SVGs were recorded with.
"""
from __future__ import annotations

from typing import Any

import pytest
from textual.widgets import DataTable

from tests.snapshots import _geometry, test_screens as screens
from tests.snapshots.conftest import (  # noqa: F401  (fixtures that keep the screen offline)
    clean_environment,
    empty_home,
    frozen_clock,
    offline_services,
    snapshot_state,
    theme_coloured_markup,
)


@pytest.fixture
def snapshot_mode() -> None:
    """Shadow the snapshot fixture: no comparison here, so never skip on a Textual mismatch."""
    return None


def test_record_detail_does_not_pass_control_sequences_through() -> None:
    async def scenario(pilot: Any) -> None:
        await screens._memory(pilot)
        screen = pilot.app.screen
        service = pilot.app.memory_service
        original = service.get_all_modules

        def with_escape(instance_id: str, provider: str) -> dict:
            modules = original(instance_id, provider)
            return {
                name: {**data, "observed": {**data.get("observed", {}),
                                            "units": ["web\x1b[8m", "\x1b]52;c;eA==\x07"],
                                            "banner": "hi\x1b[2J"}}
                for name, data in modules.items()
            }

        service.get_all_modules = with_escape
        screen._render_table()
        await pilot.pause()

    def check(pilot: Any) -> None:
        details = [d for key, d in pilot.app.screen._record_details.items()
                   if key.endswith(("::units", "::banner"))]
        assert len(details) >= 2
        for detail in details:
            assert "\x1b" not in detail and "\x07" not in detail
        assert any("web\\x1b[8m" in d for d in details)

    _geometry.run(scenario, (160, 50), check, name="memory-escape-value")


def test_memory_screen_shows_a_list_value_as_text() -> None:
    async def scenario(pilot: Any) -> None:
        await screens._memory(pilot)
        screen = pilot.app.screen
        service = pilot.app.memory_service
        original = service.get_all_modules

        def with_list(instance_id: str, provider: str) -> dict:
            modules = original(instance_id, provider)
            return {
                name: {**data, "observed": {**data.get("observed", {}), "units": ["nginx", "ssh"]}}
                for name, data in modules.items()
            }

        service.get_all_modules = with_list
        screen._render_table()
        await pilot.pause()

    def check(pilot: Any) -> None:
        screen = pilot.app.screen
        table = screen.query_one("#memory-table", DataTable)
        column = table.get_column_index("observed")
        keys = [str(table.get_row_at(i)[table.get_column_index("key")]) for i in range(table.row_count)]
        cell = str(table.get_row_at(keys.index("units"))[column])
        assert "['nginx'" not in cell
        details = [d for d in screen._record_details.values() if "nginx, ssh" in d]
        assert details
        assert all("['nginx'" not in d for d in screen._record_details.values())

    _geometry.run(scenario, (160, 50), check, name="memory-list-value")


def test_record_detail_shows_last_probed_without_microseconds() -> None:
    probed_at = "2026-12-01T19:58:06.363326+00:00"

    async def scenario(pilot: Any) -> None:
        await screens._memory(pilot)
        screen = pilot.app.screen
        service = pilot.app.memory_service
        original = service.get_all_modules

        def with_probe_time(instance_id: str, provider: str) -> dict:
            return {
                name: {**data, "probed_at": probed_at}
                for name, data in original(instance_id, provider).items()
            }

        service.get_all_modules = with_probe_time
        screen._render_table()
        await pilot.pause()

    def check(pilot: Any) -> None:
        details = list(pilot.app.screen._record_details.values())
        assert details
        for detail in details:
            assert "Last probed\n2026-12-01 19:58:06 UTC" in detail
            assert "363326" not in detail

    _geometry.run(scenario, (160, 50), check, name="memory-last-probed")
