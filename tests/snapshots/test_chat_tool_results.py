"""Screenshot tests: tool results in the AI chat, short and folded.

A short result shows in full under the tool's name; a long one (a server's
memory) folds to one row with its first line and how many lines are hidden,
and unfolds below it. The notice meant for the AI model is not on screen.
Drawn by the real app and stylesheet at both terminal sizes (see
``test_screens.py``), over the Settings screen. Fixed neutral data only.
"""

from __future__ import annotations

from typing import Any, Awaitable, Callable

import pytest

from servonaut.services.memory.trust_notices import MEMORY_TRUST_NOTICE

from . import _harness

Scenario = Callable[[Any], Awaitable[None]]

sizes = pytest.mark.parametrize("size", list(_harness.SIZES))

_MEMORY = (
    f"{MEMORY_TRUST_NOTICE}\n\n"
    "# Memory — web-1 (i-0000000000000001) @ AWS\n\n"
    "## Identity\n"
    "pretty_name: Ubuntu 24.04.1 LTS\n"
    "version: 24.04\n"
    "kernel: 6.8.0-49-generic\n\n"
    "## Services\n"
    "nginx: active (running)\n"
    "php8.3-fpm: active (running)\n"
)


async def _rows(pilot: Any, *, unfold: bool) -> None:
    from textual.widgets import Button
    from textual.widgets._collapsible import CollapsibleTitle

    from servonaut.widgets.chat_panel import ChatPanel
    from servonaut.widgets.chat_tool_result import FoldedToolResult

    # Over a screen that lists no servers, so the capture holds the chat alone.
    pilot.app.screen.query_one("#nav_settings", Button).press()
    await _harness.wait_for_screen(pilot, "SettingsScreen")
    await pilot.press("f2")
    await _harness.wait_until(pilot, lambda: pilot.app.screen.query_one("#chat-input").is_mounted, "the chat")
    await pilot.pause()
    panel = pilot.app.screen.query_one(ChatPanel)
    panel._remember_tool_name("tc_1", "check_status")
    panel._render_tool_result_row({"tool_call_id": "tc_1", "status": "ok", "result_summary": "web-1 is running"})
    panel._remember_tool_name("tc_2", "get_server_memory")
    panel._render_tool_result_row({"tool_call_id": "tc_2", "status": "ok", "result_summary": _MEMORY})
    folded = await _harness.wait_until(
        pilot, lambda: pilot.app.screen.query(FoldedToolResult).first(), "the folded row",
    )
    await _harness.wait_until(pilot, lambda: folded.query(CollapsibleTitle), "its title")
    if unfold:
        folded.collapsed = False
        await _harness.wait_until(pilot, lambda: _shown_in_full(folded), "unfolded and scrolled into view")
    await pilot.pause()


def _shown_in_full(row: Any) -> bool:
    """The unfolded row is laid out and the chat has scrolled it into view.

    Unfolding scrolls the row into view after the next refresh; a capture
    taken before that shows the chat still at its old position.
    """
    if row.has_class("-collapsed") or row.virtual_region.height <= 3:
        return False
    scroll = row.parent
    top, bottom = row.virtual_region.y, row.virtual_region.bottom
    view_top = scroll.scroll_offset.y
    view_bottom = view_top + scroll.scrollable_content_region.height
    return view_top <= top and (bottom <= view_bottom or view_top == top)


def _capture(screen_snapshot: Any, size: str, scenario: Scenario) -> None:
    async def run_before(pilot: Any) -> None:
        await _harness.wait_for_fleet(pilot)
        await scenario(pilot)
        await pilot.pause()
        _harness.freeze_cursors(pilot.app)

    screen_snapshot(_harness.SnapshotApp(), _harness.SIZES[size], run_before)


async def _folded(pilot: Any) -> None:
    await _rows(pilot, unfold=False)


async def _unfolded(pilot: Any) -> None:
    await _rows(pilot, unfold=True)


@sizes
def test_a_long_tool_result_folds_to_one_row(screen_snapshot, size: str) -> None:
    """The memory result as one row: tool, status, first line, "+N lines"."""
    _capture(screen_snapshot, size, _folded)


@sizes
def test_a_folded_tool_result_unfolds_below_its_row(screen_snapshot, size: str) -> None:
    """Unfolded: headings in bold without "#", no notice for the AI model."""
    _capture(screen_snapshot, size, _unfolded)
