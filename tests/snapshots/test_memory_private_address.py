"""Screenshot tests: a team's server matched to the user's own by a private address.

The Memory screen with the notice and the suffixes, the question, and the chat
banner, drawn by the real app and stylesheet at both terminal sizes (see
``test_screens.py``). Fixed neutral data only.
"""

from __future__ import annotations

from typing import Any, Awaitable, Callable, Dict
from unittest.mock import AsyncMock, MagicMock

import pytest

from servonaut.services.memory.shared_view import AuthoredCopy, SharedMemory

from . import _harness

Scenario = Callable[[Any], Awaitable[None]]

sizes = pytest.mark.parametrize("size", list(_harness.SIZES))

# The seeded custom server web-1 is 10.0.0.11:2222; the team lists the same address.
_TEAM_ROW: Dict[str, Any] = {
    "id": "share-9", "name": "web", "provider": "Team Ops", "is_shared": True,
    "team_slug": "ops", "team_name": "Ops", "instance_id": "ops-web",
    "public_ip": "10.0.0.11", "port": 2222, "state": "shared",
}

_SHARED = SharedMemory(
    "ops", "Ops",
    {"os": {"observed": {"distro": "Ubuntu", "version": "24.04"}, "declared": {},
            "probed_at": "2026-02-27T09:12:00+00:00"}},
    authored=(
        AuthoredCopy(
            "annotations", "Ops",
            {"content": "Backups run at 02:00; restart pgbouncer after deploys."}, team_slug="ops",
        ),
        AuthoredCopy("findings", "Ops", {"findings": [{
            "id": "f-1", "title": "Nightly export spikes IO", "body": "Seen on two nights.",
            "tags": [], "confidence": 0.9, "source": "teammate",
            "created_at": "2026-02-20T00:00:00+00:00",
        }]}, team_slug="ops"),
    ),
)


async def _memory_screen(pilot: Any) -> Any:
    from servonaut.screens.memory import MemoryScreen
    from servonaut.widgets.same_server_notices import SameServerNotices

    app = pilot.app
    own = next(row for row in app.instances if row.get("name") == "web-1")
    reader = MagicMock()
    reader.read = AsyncMock(return_value=_SHARED)
    app.shared_memory_reader = reader
    app.instances = [*app.instances, dict(_TEAM_ROW)]
    app.push_screen(MemoryScreen(dict(own)))
    screen = await _harness.wait_for_screen(pilot, "MemoryScreen")
    await _harness.wait_until(
        pilot, lambda: "restart pgbouncer" in str(screen.query_one("#memory-notes").render()),
        "the team's notes",
    )
    await _harness.wait_until(pilot, lambda: screen.query(SameServerNotices).first().display, "the notice")
    screen.query_one(SameServerNotices).scroll_visible(top=True, animate=False)
    return screen


async def _question(pilot: Any) -> None:
    from textual.widgets import Button

    screen = await _memory_screen(pilot)
    next(b for b in screen.query(Button) if "Same server?" in b.label.plain).press()
    await _harness.wait_for_screen(pilot, "SameServerModal")


async def _chat_banner(pilot: Any) -> None:
    from servonaut.services.memory.private_address import resolve_shares
    from servonaut.services.memory.shared_lookup import SharedLookup, SharedState
    from servonaut.widgets.chat_panel import ChatPanel

    screen = await _memory_screen(pilot)
    await pilot.press("f2")
    await pilot.pause()
    panel = await _harness.wait_until(pilot, lambda: screen.query(ChatPanel).first(), "the chat")
    found = resolve_shares(screen._target, pilot.app.instances)
    lookup = SharedLookup(
        _SHARED, SharedState.AVAILABLE, None, ("Ops",), found.private, found.withheld,
    )
    panel._team_lookups = {str(screen._target["id"]): lookup}
    panel._update_memory_banner()
    await pilot.pause()


def _capture(screen_snapshot: Any, size: str, scenario: Scenario) -> None:
    async def run_before(pilot: Any) -> None:
        await _harness.wait_for_fleet(pilot)
        await scenario(pilot)
        await pilot.pause()
        _harness.freeze_cursors(pilot.app)

    screen_snapshot(_harness.SnapshotApp(), _harness.SIZES[size], run_before)


@sizes
def test_memory_screen_with_the_private_address_marker(screen_snapshot, size: str) -> None:
    """The amber notice with its button, and the suffix on the team's notes and findings."""
    _capture(screen_snapshot, size, _memory_screen)


@sizes
def test_same_server_question(screen_snapshot, size: str) -> None:
    """Both servers side by side and the three answers."""
    _capture(screen_snapshot, size, _question)


@sizes
def test_chat_banner_with_the_private_address_link(screen_snapshot, size: str) -> None:
    """"Using memory shared by Ops" with the amber "same server?" link."""
    _capture(screen_snapshot, size, _chat_banner)
