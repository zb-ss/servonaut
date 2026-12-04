"""The Console logs panel's colours switch: load, dirty marker and persist."""

from __future__ import annotations

import pytest
from textual.widgets import Switch

from servonaut.config.manager import ConfigManager
from servonaut.config.schema import AppConfig
from servonaut.screens.settings.panels.log_viewer import LogViewerPanel

from tests.test_settings_panels_roundtrip import _PanelHost, _temp_config_manager


def _reread(tmp_path) -> AppConfig:
    manager = ConfigManager()
    manager._config_path = tmp_path / "config.json"  # type: ignore[attr-defined]
    return manager.load()


@pytest.mark.asyncio
@pytest.mark.parametrize("saved", [True, False])
async def test_switch_loads_the_saved_value(tmp_path, saved):
    manager = _temp_config_manager(tmp_path, AppConfig(console_colours=saved))
    app = _PanelHost(LogViewerPanel, manager)
    async with app.run_test() as pilot:
        await pilot.pause()
        assert app.panel.query_one("#lv_console_colours", Switch).value is saved
        assert not app.panel.is_dirty()


@pytest.mark.asyncio
async def test_toggle_marks_dirty_and_persist_writes_it(tmp_path):
    manager = _temp_config_manager(tmp_path, AppConfig())
    app = _PanelHost(LogViewerPanel, manager)
    async with app.run_test() as pilot:
        await pilot.pause()
        panel = app.panel
        panel.query_one("#lv_console_colours", Switch).value = False
        await pilot.pause()
        assert panel.is_dirty()
        assert panel.collect()["console_colours"] is False
        panel.persist()
        await pilot.pause()
    assert _reread(tmp_path).console_colours is False
