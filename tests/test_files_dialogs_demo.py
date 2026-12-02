"""Demo mode masks the editable name and path of the Files dialogs."""

from __future__ import annotations

import pytest
from textual.widgets import Input, Static

from servonaut.screens.files_dialogs import NameInputModal
from tests.test_tool_dialogs import DialogHost, _open, _text


pytestmark = pytest.mark.asyncio


def _demo_app() -> DialogHost:
    app = DialogHost()
    # The stand-in for ServonautApp.redact_display_text in demo mode.
    app.redact_display_text = lambda text: text.replace("real-host", "demo-host")
    return app


async def test_path_input_starts_empty_and_shows_the_redacted_current_path() -> None:
    app = _demo_app()
    async with app.run_test(size=(160, 50)) as pilot:
        await _open(pilot, NameInputModal("Go to folder", initial="/srv/real-host/www", mode="path"))
        screen = app.screen
        assert screen.query_one("#name_input", Input).value == ""
        current = _text(screen.query_one("#name_current", Static))
        assert "demo-host" in current and "real-host" not in current


async def test_rename_input_is_masked_in_demo_mode() -> None:
    app = _demo_app()
    async with app.run_test(size=(160, 50)) as pilot:
        await _open(pilot, NameInputModal("Rename", initial="real-host.log", parent="/srv"))
        assert app.screen.query_one("#name_input", Input).value == ""
        assert "real-host" not in _text(app.screen.query_one("#name_current", Static))


async def test_outside_demo_mode_the_current_value_is_editable() -> None:
    app = DialogHost()
    async with app.run_test(size=(160, 50)) as pilot:
        await _open(pilot, NameInputModal("Rename", initial="real-host.log", parent="/srv"))
        assert app.screen.query_one("#name_input", Input).value == "real-host.log"
