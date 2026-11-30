"""The Memory screen shows every team's notes and findings after the user's own.

Notes and findings are never replaced by a newer copy, and the user's own
pinned values on a team's newer module stay the user's.
"""
from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

import pytest
from textual.widgets import DataTable, Static, TextArea

from servonaut.services.memory.shared_view import ShareCandidate, SharedMemory
from tests.test_memory_screen_shared import SHARED_ROW, _cells, _host, _notes

pytestmark = pytest.mark.asyncio

OLD = "2020-01-01T00:00:00+00:00"
NEW = "2026-10-20T08:00:00+00:00"
NEWER = "2026-10-22T08:00:00+00:00"


def _finding(fid, title):
    return {"id": fid, "title": title, "body": "b", "confidence": 0.9, "source": "agent",
            "created_at": NEW, "tags": []}


def _team(slug, name, notes, findings, probed):
    return SharedMemory(slug, name, {
        "annotations": {"content": notes, "probed_at": probed},
        "findings": {"findings": findings, "probed_at": probed},
    })


def _two_teams_row():
    row = dict(SHARED_ROW)
    row["grant_candidates"] = [ShareCandidate("team-a", "Team A", "i-owner-1"),
                               ShareCandidate("team-b", "Team B", "i-owner-1")]
    return row


def _reader(*answers):
    reader = MagicMock()
    reader.read = AsyncMock(side_effect=list(answers))
    return reader


async def test_own_notes_come_first_then_every_teams(tmp_path):
    reader = _reader(
        _team("team-a", "Team A", "Team A: rotate logs weekly", [], NEW),
        _team("team-b", "Team B", "Team B: never reboot on Friday", [], NEWER),
    )
    app = _host(tmp_path, _two_teams_row(), reader)
    app.memory_service.write_annotations("share-1", "My own note", "shared")
    async with app.run_test(headless=True) as pilot:
        text = await _notes(app, pilot, "never reboot")
        assert text.index("My own note") < text.index("Shared by Team A (read-only)")
        assert text.index("rotate logs weekly") < text.index("Shared by Team B (read-only)")
        assert "never reboot on Friday" in text


async def test_a_team_copy_of_the_users_notes_is_not_repeated(tmp_path):
    reader = _reader(_team("team-a", "Team A", "My own note", [], NEWER), None)
    app = _host(tmp_path, _two_teams_row(), reader)
    app.memory_service.write_annotations("share-1", "My own note", "shared")
    async with app.run_test(headless=True) as pilot:
        for _ in range(40):
            await pilot.pause(0.05)
        text = str(app.screen.query_one("#memory-notes", Static).render())
        assert text.count("My own note") == 1 and "Shared by" not in text


async def test_every_teams_findings_are_listed_once_by_id(tmp_path):
    reader = _reader(
        _team("team-a", "Team A", "", [_finding("f-1", "Cron overlaps backup")], NEW),
        _team("team-b", "Team B", "", [_finding("f-1", "Cron overlaps backup"),
                                       _finding("f-2", "Only team B knows")], NEWER),
    )
    app = _host(tmp_path, _two_teams_row(), reader)
    async with app.run_test(headless=True) as pilot:
        table = None
        for _ in range(200):
            await pilot.pause(0.05)
            table = app.screen.query_one("#memory-findings-table", DataTable)
            if table.row_count >= 2:
                break
        rows = [[str(c) for c in table.get_row_at(i)] for i in range(table.row_count)]
        titles = sorted(r[0] for r in rows)
        assert titles == ["Cron overlaps backup", "Only team B knows"]
        sources = {r[0]: r[1] for r in rows}
        assert sources["Only team B knows"].endswith("shared by Team B")
        assert sources["Cron overlaps backup"].endswith("shared by Team A")


async def test_a_pinned_value_on_a_team_module_is_the_users(tmp_path):
    team = SharedMemory("team-a", "Team A", {
        "os": {"observed": {"role": "db"}, "declared": {"role": {"value": "team value"}},
               "probed_at": NEWER},
    })
    app = _host(tmp_path, dict(SHARED_ROW), _reader(team))
    app.memory_service._store.save_module("share-1", "os", {
        "module": "os", "instance_id": "share-1", "observed": {"role": "old"},
        "declared": {"role": {"value": "MY-PIN"}}, "probed_at": OLD, "ttl_seconds": 86400,
        "sudo_used": False, "truncated": False, "partial": False, "raw_output": ""},
        provider="shared")
    async with app.run_test(headless=True) as pilot:
        for _ in range(200):
            await pilot.pause(0.05)
            cells = await _cells(app, pilot)
            if cells and str(cells[0][2]) == "db":
                break
        assert [str(c) for c in cells[0][:4]] == ["os", "role", "db", "MY-PIN"]
        detail = app.screen.query_one("#memory-record-detail", TextArea).text
        assert "Team-shared memory (the declared value is your own pin)" in detail


async def test_a_notes_read_that_failed_is_said_even_when_no_notes_are_shown(tmp_path):
    from servonaut.services.memory.shared_view import unreadable_notice

    shared = SharedMemory("team-a", "Team A", {
        "os": {"observed": {"distro": "Debian 12"}, "declared": {}, "probed_at": NEW},
    }, notices=(unreadable_notice("annotations"),))
    app = _host(tmp_path, _two_teams_row(), _reader(shared, None))
    async with app.run_test(headless=True) as pilot:
        text = await _notes(app, pilot, "could not be read just now")
        assert "Teammates' notes could not be read just now." in text
