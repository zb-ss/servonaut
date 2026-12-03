"""The Console Run tab with coloured output, at both sizes."""

from __future__ import annotations

from typing import Any

import pytest
from textual.widgets import Input

from . import _harness
from .test_screens import _capture, _pin_time_zone, _server_row

ESC = "\x1b"
_COMMAND = "show colours"
_OUTPUT = {
    "lines": [
        f"{ESC}[32mgreen line{ESC}[0m after",
        f"{ESC}[1;38;5;208mbold orange 256{ESC}[0m",
        f"{ESC}[48;2;20;60;120m{ESC}[97m rgb background {ESC}[0m",
        "a plain line",
    ],
    "stderr": f"{ESC}[31merror: red failure{ESC}[0m",
}


def _script(command: str) -> dict:
    return _OUTPUT if _COMMAND in command else {}


async def _scenario(pilot: Any) -> None:
    from servonaut.screens.console import RUN_TAB_ID, ConsoleScreen
    from tests.test_console_screen import Factory, FakeHistory, FakeLogs

    app = pilot.app
    app.log_viewer_service = FakeLogs()
    app.command_history = FakeHistory()
    app.vault_command_service = None
    app.vault_lease_cache = None
    app.bw_ssh_keys = None
    screen = ConsoleScreen(_server_row(pilot), stream_factory=Factory(_script))
    await app.push_screen(screen)
    await _harness.wait_for_screen(pilot, "ConsoleScreen")
    await _harness.wait_until(pilot, lambda: screen.query("#console_input"), "the command input")
    run = screen._panes[RUN_TAB_ID]
    field = screen.query_one("#console_input", Input)
    field.focus()
    field.value = _COMMAND
    await pilot.press("enter")
    await _harness.wait_until(
        pilot, lambda: "a plain line" in run.lines and not screen._run_busy, "the coloured output",
    )
    await pilot.pause()


@pytest.mark.parametrize("size", list(_harness.SIZES))
def test_console_colours(
    screen_snapshot: Any, monkeypatch: pytest.MonkeyPatch, empty_home: Any, size: str,
) -> None:
    """Green, bold 256-colour, RGB background, red error and plain lines."""
    del empty_home
    _pin_time_zone(monkeypatch)
    _capture(screen_snapshot, size, _scenario)
