"""The hidden hand-added servers on a connector's settings page."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock

import pytest
from textual.widgets import Button, Static

from servonaut.config.schema import HiddenCustomServer
from servonaut.screens.settings.connector_hidden import HiddenServersSection
from servonaut.services.custom_server_service import CustomServerService
from servonaut.utils.lasting_notes import LastingNotes

from .test_settings_connector_panel import (  # noqa: F401
    Host,
    _clean,
    _install,
    _manager,
    _ready,
)

pytestmark = pytest.mark.asyncio


def _host(tmp_path: Path, *, hidden: bool, demo: bool = False) -> Host:
    _install(tmp_path)
    manager = _manager(tmp_path)
    if hidden:
        manager.update_connectors(lambda section: section.hidden_custom_servers.append(
            HiddenCustomServer("secret-box", "hostile", "hostile:1")))
    app = Host(manager, demo=demo)
    app.custom_server_service = CustomServerService(manager)
    app.lasting_notes = LastingNotes()
    app.instances = []
    return app


def _text(section: HiddenServersSection) -> str:
    return " ".join(str(item.render()) for item in section.query(Static))


async def test_nothing_hidden_shows_no_section(tmp_path: Path) -> None:
    app = _host(tmp_path, hidden=False)
    async with app.run_test(size=(100, 30)) as pilot:
        panel = await _ready(app, pilot)
        assert not panel.query_one(HiddenServersSection).display


async def test_show_again_lists_the_server_and_takes_the_section_away(tmp_path: Path) -> None:
    app = _host(tmp_path, hidden=True)
    async with app.run_test(size=(100, 30)) as pilot:
        panel = await _ready(app, pilot)
        section = panel.query_one(HiddenServersSection)
        assert section.display and "secret-box" in _text(section)
        section.query_one(".hidden-show", Button).press()
        await pilot.pause()
        assert not section.display
        assert app.config_manager.get().connectors.hidden_custom_servers == []
        assert "secret-box is in the list again." in app.notes


async def test_demo_mode_hides_the_name(tmp_path: Path) -> None:
    app = _host(tmp_path, hidden=True, demo=True)
    async with app.run_test(size=(100, 30)) as pilot:
        panel = await _ready(app, pilot)
        assert "secret-box" not in _text(panel.query_one(HiddenServersSection))


async def test_a_failed_save_keeps_the_entry(tmp_path: Path) -> None:
    app = _host(tmp_path, hidden=True)
    async with app.run_test(size=(100, 30)) as pilot:
        panel = await _ready(app, pilot)
        section = panel.query_one(HiddenServersSection)
        app.custom_server_service = MagicMock()
        app.custom_server_service.show_again.side_effect = OSError("read-only")
        section.query_one(".hidden-show", Button).press()
        await pilot.pause()
        assert section.display
        assert "Couldn't save your choice. Nothing was changed." in app.notes
