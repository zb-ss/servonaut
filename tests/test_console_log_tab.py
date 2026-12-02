"""A Console log tab shows its bracketed text literally, and SSH errors read plainly.

Textual's markup reads ``[PAUSED]`` as a tag and drops it, so the tab label,
the status line and the output are written as text; the queued SSH error is
one plain line with no markup at all.
"""

from __future__ import annotations

from typing import Any, Dict

import pytest
from textual.widgets import Label, Tab, Tabs

from servonaut.screens.console import ConsoleScreen
from servonaut.widgets.console_tab import PAUSE_MARK
from tests._async_bounds import wait_until
from tests.test_console_screen import Factory, FakeLogs, Host, follow, open_console, tab_ids


def _tab_label(screen: ConsoleScreen, tab_id: str) -> str:
    tab = screen.query_one("#console_tabs", Tabs).get_tab(tab_id)
    assert isinstance(tab, Tab)
    return tab.label.plain


def _status(screen: ConsoleScreen, tab_id: str) -> str:
    return str(screen._panes[tab_id].query_one(".console-status", Label).render())


@pytest.mark.asyncio
async def test_paused_marker_is_shown_on_the_tab_and_in_the_status() -> None:
    factory = Factory(lambda command: {"ended": False, "lines": ["boot"]})
    app = Host(factory)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_console(app, pilot)
        tab_id = await follow(screen, "/var/log/syslog")
        await wait_until(lambda: screen._panes[tab_id].lines == ["boot"])
        assert PAUSE_MARK not in _tab_label(screen, tab_id)
        screen._panes[tab_id].output.focus()
        await pilot.press("p")
        await wait_until(lambda: screen._panes[tab_id].paused)
        assert PAUSE_MARK in _tab_label(screen, tab_id)
        assert f"{PAUSE_MARK} paused" in _status(screen, tab_id)


@pytest.mark.asyncio
async def test_a_rotated_log_ends_with_a_marker_and_no_empty_hint() -> None:
    class _Rotated(FakeLogs):
        def classify_log_file(self, path: str) -> str:
            return "rotated"

    factory = Factory(lambda command: {"lines": ["old entry"]})
    app = Host(factory)
    app.log_viewer_service = _Rotated()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_console(app, pilot)
        tab_id = await follow(screen, "/var/log/app.log.1")
        pane = screen._panes[tab_id]
        await wait_until(lambda: "--- End of file ---" in pane.lines)
        assert pane.lines[0] == "old entry"
        assert not any("No output received" in line for line in pane.lines)


@pytest.mark.asyncio
async def test_names_and_paths_with_brackets_are_shown_as_written() -> None:
    path = "/var/log/[app].log"
    factory = Factory(lambda command: {"ended": False, "lines": ["[bold]x[/bold]"]})
    app = Host(factory)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_console(app, pilot)
        tab_id = await follow(screen, path)
        await wait_until(lambda: screen._panes[tab_id].lines == ["[bold]x[/bold]"])
        assert _tab_label(screen, tab_id) == "[app].log"
        assert path in _status(screen, tab_id)
        rendered = "\n".join(strip.text for strip in screen._panes[tab_id].output.lines)
        assert "[bold]x[/bold]" in rendered
        assert tab_ids(screen)[-1] == tab_id


@pytest.mark.asyncio
async def test_ssh_error_line_has_no_markup() -> None:
    def script(command: str) -> Dict[str, Any]:
        return {"returncode": 255, "stderr": "Permission denied (publickey)."}

    app = Host(Factory(script))
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_console(app, pilot)
        tab_id = await follow(screen, "/var/log/syslog")
        await wait_until(
            lambda: "SSH error: Permission denied (publickey)." in screen._panes[tab_id].lines
        )


@pytest.mark.asyncio
async def test_status_names_the_stop_key_only_while_the_stream_runs() -> None:
    factory = Factory(lambda command: {"ended": False, "lines": ["boot"]})
    app = Host(factory)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_console(app, pilot)
        tab_id = await follow(screen, "/var/log/syslog")
        await wait_until(lambda: screen._panes[tab_id].lines == ["boot"])
        assert "● streaming /var/log/syslog · Ctrl+C stops" in _status(screen, tab_id)
        screen._panes[tab_id].output.focus()
        await pilot.press("ctrl+c")
        await wait_until(lambda: "Ctrl+C stops" not in _status(screen, tab_id))
