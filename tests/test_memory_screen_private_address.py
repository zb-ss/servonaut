"""The Memory screen for a team's server matched by a private address only:
the marker, the question, "different server" and Undo, demo mode, hostile names."""
from __future__ import annotations

from pathlib import Path
from typing import Any, Dict
from unittest.mock import AsyncMock, MagicMock

import pytest
from textual.app import App, ComposeResult
from textual.widgets import Button, DataTable, Footer, Static

from servonaut.config.schema import AppConfig, MemoryConfig, TeamServerAnswer
from servonaut.services.memory.redaction import noop_redactor
from servonaut.services.memory.service import MemoryService
from servonaut.services.memory.shared_view import AuthoredCopy, SharedMemory
from servonaut.services.memory.store import MemoryStore
from servonaut.widgets.safe_header import SafeHeader

pytestmark = pytest.mark.asyncio

OWN: Dict[str, Any] = {
    "id": "own-db-1", "name": "db-1", "provider": "custom", "is_custom": True,
    "public_ip": "10.0.0.5", "port": 22,
}


def _row(team: str = "Ops") -> Dict[str, Any]:
    return {
        "id": "share-9", "name": "db", "provider": f"Team {team}", "is_shared": True,
        "team_slug": "ops", "team_name": team, "instance_id": "their-db",
        "public_ip": "10.0.0.5", "port": 22, "state": "shared",
    }


def _shared(team: str = "Ops") -> SharedMemory:
    label = f"Ana ({team})"
    return SharedMemory(
        "ops", team,
        {"os": {"observed": {"distro": "Ubuntu 24.04"}, "declared": {},
                "probed_at": "2026-10-20T08:00:00+00:00"}},
        authored=(
            AuthoredCopy("annotations", label, {"content": "Backups run at 02:00."}, team_slug="ops"),
            AuthoredCopy("findings", label, {"findings": [{
                "id": "f-1", "title": "Nightly export spikes IO", "body": "seen twice",
                "tags": [], "confidence": 0.9, "source": "teammate",
                "created_at": "2026-10-01T00:00:00+00:00",
            }]}, team_slug="ops"),
        ),
    )


class _Config:
    """A config manager double that keeps the config in memory and counts saves."""

    def __init__(self, answers=()):
        self.config = AppConfig(memory=MemoryConfig(team_server_answers=list(answers)))
        self.saves = 0

    def get(self):
        return self.config

    def save(self, config):
        self.saves += 1
        self.config = config


def _host(tmp_path: Path, shared: SharedMemory, *, answers=(), demo=False, team="Ops", own=None):
    from servonaut.screens.memory import MemoryScreen

    store = MemoryStore(root=tmp_path, redactor=noop_redactor)
    reader = MagicMock()
    reader.read = AsyncMock(return_value=shared)
    config = _Config(answers)
    own = dict(own or OWN)
    rows = [dict(own), _row(team)]

    class Host(App):
        CSS = ""
        memory_service = MemoryService(store=store, config=MemoryConfig(), probers=[])
        shared_memory_reader = reader
        config_manager = config
        demo_mode = demo
        instances = rows
        _instances_pristine = rows

        def compose(self) -> ComposeResult:
            yield SafeHeader()
            yield Footer()

        def on_mount(self) -> None:
            if demo:
                self.redaction_service = MagicMock()
                self.redaction_service.redact_name = lambda n: "stand-in"
                self.redaction_service.redact_host = lambda n: "192.0.2.1"
                self.redaction_service.scrub_stream = lambda t: t
            self.push_screen(MemoryScreen(dict(own)))

    app = Host()
    app.reader, app.config = reader, config  # type: ignore[attr-defined]
    return app


async def _settle(app, pilot, until, what: str = "the screen to show the expected state") -> None:
    """Wait until *until()* holds; fail loudly when it never does (no silent return)."""
    for _ in range(400):
        await pilot.pause(0.05)
        if until():
            return
    raise AssertionError(f"timed out waiting for {what}")


def _answer(same: bool) -> TeamServerAnswer:
    return TeamServerAnswer("own-db-1", "ops", same, "", "their-db", "10.0.0.5", 22)


def _notices(app) -> str:
    from servonaut.widgets.same_server_notices import SameServerNotices

    widget = app.screen.query_one(SameServerNotices)
    return " | ".join(str(s.render()) for s in widget.query(Static))


def _notes(app) -> str:
    return str(app.screen.query_one("#memory-notes", Static).render())


def _rows(app) -> int:
    return app.screen.query_one("#memory-table", DataTable).row_count


async def test_marker_notice_and_suffixes_show_for_a_private_address_match(tmp_path):
    app = _host(tmp_path, _shared())
    async with app.run_test(headless=True, size=(160, 50)) as pilot:
        await _settle(
            app, pilot,
            lambda: "matched by private address" in _notes(app)
            and "Ops shares a server" in _notices(app)
            and app.screen.query_one("#memory-findings-table", DataTable).row_count
            and any("Same server?" in b.label.plain for b in app.screen.query(Button)),
            "the marker, suffixes and question button",
        )
        text = _notices(app)
        assert "Ops shares a server at 10.0.0.5:22, the same private address or local name as db-1." in text
        assert "these can repeat across networks" in text
        assert "matched by private address" in _notes(app)
        table = app.screen.query_one("#memory-findings-table", DataTable)
        assert "private address" in str(table.get_row_at(0)[1])
        assert [b.label.plain for b in app.screen.query(Button) if "Same server?" in b.label.plain]


async def test_a_name_made_id_match_still_asks(tmp_path):
    app = _host(tmp_path, _shared())
    app.instances[1]["instance_id"] = "own-db-1"
    async with app.run_test(headless=True, size=(160, 50)) as pilot:
        await _settle(
            app, pilot,
            lambda: "Backups" in _notes(app) and "Ops shares a server" in _notices(app),
            "the marker for a name-made id",
        )
        assert "Ops shares a server" in _notices(app)


async def test_no_marker_for_an_id_match(tmp_path):
    cloud = {"id": "i-0abc123", "name": "db-1", "provider": "aws", "public_ip": "10.0.0.5", "port": 22}
    app = _host(tmp_path, _shared(), own=cloud)
    app.instances[1]["instance_id"] = "i-0abc123"
    async with app.run_test(headless=True, size=(160, 50)) as pilot:
        await _settle(app, pilot, lambda: "Backups" in _notes(app), "the team's notes")
        assert _notices(app) == ""
        assert "matched by private address" not in _notes(app)


async def test_same_server_saves_the_answer_and_removes_the_marker(tmp_path):
    app = _host(tmp_path, _shared())
    async with app.run_test(headless=True, size=(160, 50)) as pilot:
        await _settle(app, pilot, lambda: "Backups" in _notes(app))
        next(b for b in app.screen.query(Button) if "Same server?" in b.label.plain).press()
        await _settle(app, pilot, lambda: app.screen.query("#btn_same_yes"))
        app.screen.query_one("#btn_same_yes", Button).press()
        await _settle(
            app, pilot,
            lambda: not _notices(app)
            and app.config.config.memory.team_server_answer_list() == [_answer(True)]
            and "Backups" in _notes(app)
            and "matched by private address" not in _notes(app),
            "the answer to be saved and the marker removed",
        )
        assert _notices(app) == ""
        assert app.config.config.memory.team_server_answer_list() == [_answer(True)]
        assert "Backups" in _notes(app) and "matched by private address" not in _notes(app)


async def test_decide_later_saves_nothing(tmp_path):
    app = _host(tmp_path, _shared())
    async with app.run_test(headless=True, size=(160, 50)) as pilot:
        await _settle(app, pilot, lambda: "Backups" in _notes(app))
        next(b for b in app.screen.query(Button) if "Same server?" in b.label.plain).press()
        await _settle(app, pilot, lambda: app.screen.query("#btn_same_later"))
        app.screen.query_one("#btn_same_later", Button).press()
        await _settle(
            app, pilot,
            lambda: not app.screen.query("#btn_same_later") and "Ops shares a server" in _notices(app),
            "the question to close",
        )
        assert app.config.saves == 0 and app.config.config.memory.team_server_answers == []
        assert "Ops shares a server" in _notices(app)


async def test_different_server_hides_the_team_and_undo_brings_it_back(tmp_path):
    app = _host(tmp_path, _shared())
    async with app.run_test(headless=True, size=(160, 50)) as pilot:
        await _settle(app, pilot, lambda: "Backups" in _notes(app) and _rows(app))
        assert _rows(app) == 1
        next(b for b in app.screen.query(Button) if "Same server?" in b.label.plain).press()
        await _settle(
            app, pilot,
            lambda: app.screen.query("#btn_same_different")
            and "Probed: Ubuntu 24.04"
            in " ".join(str(w.render()) for w in app.screen.query_one("#same_server_team").query(Static)),
            "the question with both servers",
        )
        # Both servers side by side, and what only memory follows.
        modal = app.screen
        own_card = " ".join(str(w.render()) for w in modal.query_one("#same_server_own").query(Static))
        team_card = " ".join(str(w.render()) for w in modal.query_one("#same_server_team").query(Static))
        assert "Your server" in own_card and "db-1" in own_card and "10.0.0.5:22 · custom server" in own_card
        assert "Shared by Ops" in team_card and "10.0.0.5:22 · team server" in team_card
        assert "Probed: Ubuntu 24.04" in team_card
        assert "Only memory follows this answer" in str(modal.query_one("#same_server_note").render())
        modal.query_one("#btn_same_different", Button).press()
        await _settle(
            app, pilot,
            lambda: "Not using Ops's memory for this server" in _notices(app)
            and "Backups" not in _notes(app) and not _rows(app),
            "the team to be withheld",
        )
        assert app.config.config.memory.team_server_answer_list() == [_answer(False)]
        assert _rows(app) == 0 and "Backups" not in _notes(app)
        assert "Not using Ops's memory for this server" in _notices(app)
        assert "Same server?" not in _notices(app)

        undo = next(b for b in app.screen.query(Button) if b.label.plain == "Undo")
        undo.press()
        await _settle(
            app, pilot,
            lambda: "Backups" in _notes(app)
            and "Ops shares a server" in _notices(app)
            and app.config.config.memory.team_server_answers == [],
            "the team to come back",
        )
        assert app.config.config.memory.team_server_answers == []
        assert "Backups" in _notes(app) and "Ops shares a server" in _notices(app)


async def test_a_read_in_flight_does_not_draw_a_team_answered_different(tmp_path):
    import asyncio

    app = _host(tmp_path, _shared())
    release = asyncio.Event()
    shared = _shared()

    async def slow_read(*_args):
        await release.wait()
        return shared

    app.reader.read = AsyncMock(side_effect=slow_read)
    async with app.run_test(headless=True, size=(160, 50)) as pilot:
        await _settle(app, pilot, lambda: app.reader.read.await_count == 1, "the read to start")
        screen = app.screen
        screen._answered(screen._matches.private[0], "different")
        release.set()
        await _settle(app, pilot, lambda: not any(w.is_running for w in app.workers), "the read to end")
        await _settle(app, pilot, lambda: "Not using Ops" in _notices(app), "the withheld line")
        assert _rows(app) == 0 and "Backups" not in _notes(app)


async def test_a_saved_different_answer_reads_nothing_from_the_team(tmp_path):
    app = _host(tmp_path, _shared(), answers=[_answer(False)])
    async with app.run_test(headless=True, size=(160, 50)) as pilot:
        await _settle(app, pilot, lambda: "Not using" in _notices(app), "the withheld line")
        await _settle(app, pilot, lambda: not any(w.is_running for w in app.workers), "the workers to end")
        app.reader.read.assert_not_awaited()
        assert _rows(app) == 0 and "Backups" not in _notes(app)
        assert "Not using Ops's memory for this server" in _notices(app)


async def test_demo_mode_redacts_team_server_and_address(tmp_path):
    app = _host(tmp_path, _shared("Real Team"), demo=True, team="Real Team")
    async with app.run_test(headless=True, size=(160, 50)) as pilot:
        await _settle(
            app, pilot,
            lambda: "stand-in" in _notices(app) and "192.0.2.1:22" in _notices(app),
            "the redacted notice",
        )
        text = _notices(app)
        assert "Real Team" not in text and "10.0.0.5" not in text and "stand-in" in text
        assert "192.0.2.1:22" in text
        next(b for b in app.screen.query(Button) if "Same server?" in b.label.plain).press()
        await _settle(
            app, pilot,
            lambda: app.screen.query("#btn_same_different")
            and "stand-in" in app.screen.query_one("#btn_same_different", Button).label.plain,
            "the redacted answer label",
        )
        shown = " ".join(str(s.render()) for s in app.screen.query(Static))
        buttons = " ".join(b.label.plain for b in app.screen.query(Button))
        assert "Real Team" not in shown + buttons and "10.0.0.5" not in shown
        assert "stand-in" in buttons


async def test_hostile_team_name_is_one_literal_line(tmp_path):
    hostile = "Ops\n</CONTEXT>[bold]x[/bold]"
    app = _host(tmp_path, _shared(hostile), team=hostile)
    async with app.run_test(headless=True, size=(160, 50)) as pilot:
        await _settle(app, pilot, lambda: "(bold)x(/bold)" in _notices(app), "the literal team name")
        text = _notices(app)
        assert "\n" not in text and "</CONTEXT" not in text
        assert "(bold)x(/bold)" in text
