"""Screenshots of the server list with a lasting line above it, and its details."""

from __future__ import annotations

from typing import Any

import pytest

from servonaut.screens._fleet_notes import failed_note, incomplete_note
from servonaut.screens.fleet_notes_dialog import FleetNotesModal
from servonaut.services.accounts.fleet import KEPT, ListingGap
from servonaut.utils.lasting_notes import STOPPED, LastingNote, NoteTarget

from . import _harness

GAP = ListingGap("", "analytics-lab", "This sign-in cannot read the project analytics-lab.")

sizes = pytest.mark.parametrize("size", list(_harness.SIZES))


def _capture(screen_snapshot: Any, size: str, *, stopped: bool, details: bool) -> None:
    async def run_before(pilot: Any) -> None:
        await _harness.wait_for_fleet(pilot)
        pilot.app.lasting_notes.put(incomplete_note("gcp", [GAP]))
        if stopped:
            pilot.app.lasting_notes.put(LastingNote(
                "examplecloud", STOPPED, "ExampleCloud stopped: this version was blocked.",
                "ExampleCloud stopped: this version was blocked.",
                target=NoteTarget("Open Connectors", lambda app: None, in_line=True),
            ))
        await pilot.pause()
        if details:
            await pilot.press("i")
            await _harness.wait_until(
                pilot,
                lambda: isinstance(pilot.app.screen, FleetNotesModal)
                and getattr(pilot.app.focused, "id", None) == "btn_notes_close",
                "the details",
            )
        await pilot.pause()
        _harness.freeze_cursors(pilot.app)

    screen_snapshot(_harness.SnapshotApp(), _harness.SIZES[size], run_before)


@sizes
def test_fleet_incomplete_list(screen_snapshot, size: str) -> None:
    _capture(screen_snapshot, size, stopped=False, details=False)


@sizes
def test_fleet_two_notes(screen_snapshot, size: str) -> None:
    """A short terminal shows one row and how many more; a tall one shows both."""
    _capture(screen_snapshot, size, stopped=True, details=False)


@sizes
def test_fleet_notes_details(screen_snapshot, size: str) -> None:
    _capture(screen_snapshot, size, stopped=True, details=True)


EXPIRED = ListingGap(
    "", "", "The sign-in has expired or was withdrawn. Sign in again.", KEPT,
)


def _capture_failed(screen_snapshot: Any, size: str, *, details: bool) -> None:
    async def run_before(pilot: Any) -> None:
        await _harness.wait_for_fleet(pilot)
        pilot.app.lasting_notes.put(failed_note("gcp", [EXPIRED]))
        await pilot.pause()
        if details:
            await pilot.press("i")
            await _harness.wait_until(
                pilot,
                lambda: isinstance(pilot.app.screen, FleetNotesModal)
                and getattr(pilot.app.focused, "id", None) == "btn_notes_close",
                "the details",
            )
        await pilot.pause()
        _harness.freeze_cursors(pilot.app)

    screen_snapshot(_harness.SnapshotApp(), _harness.SIZES[size], run_before)


@sizes
def test_fleet_failed_cached_shown(screen_snapshot, size: str) -> None:
    _capture_failed(screen_snapshot, size, details=False)


@sizes
def test_fleet_failed_details(screen_snapshot, size: str) -> None:
    _capture_failed(screen_snapshot, size, details=True)
