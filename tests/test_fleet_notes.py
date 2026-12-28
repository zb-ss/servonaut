"""The line above the server list that says what lasts.

A real app and account registry over in-memory backends (see
``contract_fakes``); nothing here reaches a cloud.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest
from textual.widgets import Button, Static

from servonaut.config.schema import AppConfig
from servonaut.providers.contract import ErrorCode, ListingProblem, ProviderError
from servonaut.screens._fleet_notes import failed_note
from servonaut.screens.fleet_notes_dialog import FleetNotesModal
from servonaut.screens.instance_list import InstanceListScreen
from servonaut.services.accounts import AccountRegistry
from servonaut.services.accounts.fleet import KEPT, UNREAD, ListingGap
from servonaut.utils.lasting_notes import (
    INCOMPLETE,
    LISTED_TWICE,
    STOPPED,
    LastingNote,
    LastingNotes,
    NoteTarget,
)
from servonaut.widgets.fleet_notes import FleetNotes
from servonaut.widgets.instance_table import InstanceTable

from .contract_fakes import (
    FAMILY,
    TITLE,
    record,
    registered_fake,  # noqa: F401
    use_private_caches,
)
from .test_instance_list_contract_providers import (
    BOTH,
    FakeAws,
    _app,
    _idle,
    _names,
    _running,
    _status,
    _until,
)

pytestmark = pytest.mark.asyncio

SHORT, TALL = (100, 30), (160, 50)
REFUSED = "This sign-in cannot read the project analytics."
PROBLEM = ListingProblem("analytics", ErrorCode.PERMISSION_DENIED, REFUSED)


@pytest.fixture(autouse=True)
def _private_caches(tmp_path, monkeypatch) -> None:
    use_private_caches(monkeypatch, tmp_path)


def _line(app) -> str:
    notes = app.screen.query_one(FleetNotes)
    return str(notes.render()) if notes.display else ""


def _save_lists() -> None:
    """List both accounts once, so their saved lists are on disk and fresh."""
    fleet = AccountRegistry(AppConfig()).fleet(FAMILY)
    asyncio.run(fleet.fetch_instances_cached(force_refresh=True))


async def _save_lists_async() -> None:
    fleet = AccountRegistry(AppConfig()).fleet(FAMILY)
    await fleet.fetch_instances_cached(force_refresh=True)


def _calls(registered) -> int:
    return sum(backend.list_calls for backend in registered.backends.values())


def _stopped(target=None) -> LastingNote:
    return LastingNote(
        "other", STOPPED, "Other stopped: this version was blocked.",
        "Other stopped: this version was blocked. Its servers aren't refreshed.",
        target=target,
    )


@pytest.mark.parametrize("size", [SHORT, TALL])
async def test_a_saved_incomplete_list_says_so_from_the_start(
    tmp_path: Path, registered_fake, size,  # noqa: F811
) -> None:
    registered_fake.backends["lab"].problems = [PROBLEM]
    await _save_lists_async()
    asked = _calls(registered_fake)
    app = _app(tmp_path)
    async with _running(app, size):
        assert f"{TITLE} · incomplete (lab, analytics): This sign-in" in _line(app)
        assert "Details" in _line(app)
        assert app.screen.query_one(FleetNotes).size.height == 1
        assert not any("incomplete" in toast for toast in app.toasts)
        assert _calls(registered_fake) == asked


async def test_a_complete_saved_list_draws_no_line(
    tmp_path: Path, registered_fake,  # noqa: F811
) -> None:
    await _save_lists_async()
    app = _app(tmp_path)
    async with _running(app, SHORT) as pilot:
        assert not app.screen.query_one(FleetNotes).display
        await pilot.press("i")
        assert not isinstance(app.screen, FleetNotesModal)


async def test_the_line_comes_and_goes_and_the_table_keeps_its_place(
    tmp_path: Path, registered_fake,  # noqa: F811
) -> None:
    app = _app(tmp_path)
    async with _running(app, SHORT) as pilot:
        table = app.screen.query_one(InstanceTable)
        table.move_cursor(row=1)
        assert not app.screen.query_one(FleetNotes).display

        registered_fake.backends["lab"].problems = [PROBLEM]
        app.screen.action_refresh()
        await _until(pilot, lambda: _idle(app) and bool(_line(app)))
        assert table.cursor_row == 1
        assert _status(app) == ""  # one problem, one place
        assert "failed" not in str(app.screen.query_one("#fleet_updated", Static).render())

        registered_fake.backends["lab"].problems = []
        app.screen.action_refresh()
        await _until(pilot, lambda: _idle(app) and not _line(app))
        assert table.cursor_row == 1


async def test_a_fixed_problem_takes_the_line_away_as_the_new_list_shows(
    tmp_path: Path, registered_fake,  # noqa: F811
) -> None:
    lab = registered_fake.backends["lab"]
    lab.problems = [PROBLEM]
    app = _app(tmp_path)
    async with _running(app, SHORT) as pilot:
        assert "incomplete" in _line(app)
        lab.problems = []
        lab.servers = [*lab.servers, record("303", "api-9")]
        app.screen.action_refresh()
        await _until(pilot, lambda: "api-9" in [name for name, _ in _names(app)])
        # No pause in between: the list and the line change together.
        assert _line(app) == ""


async def test_several_accounts_are_counted_on_one_row_and_listed_in_details(
    tmp_path: Path, registered_fake,  # noqa: F811
) -> None:
    for backend in registered_fake.backends.values():
        backend.problems = [PROBLEM]
    app = _app(tmp_path)
    async with _running(app, SHORT) as pilot:
        assert f"{TITLE} · incomplete: 2 of 2 accounts could not be fully read" in _line(app)
        assert app.screen.query_one(FleetNotes).size.height == 1
        await pilot.press("i")
        await _until(pilot, lambda: isinstance(app.screen, FleetNotesModal))
        text = str(app.screen.query_one(".fleet_note", Static).render())
        assert f"• prod, analytics: {REFUSED}" in text
        assert f"• lab, analytics: {REFUSED}" in text


async def test_many_problems_scroll_in_details_and_keep_the_buttons(
    tmp_path: Path, registered_fake,  # noqa: F811
) -> None:
    registered_fake.backends["lab"].problems = [
        ListingProblem(f"project-{number:02d}", ErrorCode.PERMISSION_DENIED, REFUSED)
        for number in range(20)
    ]
    app = _app(tmp_path)
    async with _running(app, SHORT) as pilot:
        assert f"{TITLE} · incomplete: 20 problems" in _line(app)
        await pilot.press("i")
        await _until(pilot, lambda: isinstance(app.screen, FleetNotesModal))
        body = app.screen.query_one("#fleet_notes_body")
        await _until(pilot, lambda: body.max_scroll_y > 0)
        for button in ("#btn_notes_refresh", "#btn_notes_close"):
            region = app.screen.query_one(button).region
            assert region.height and app.screen.region.contains_region(region)


def _refused() -> ProviderError:
    return ProviderError(ErrorCode.AUTH_FAILED, "The key was refused.")


def _updated(app) -> str:
    return str(app.screen.query_one("#fleet_updated", Static).render())


async def _details(pilot, app) -> str:
    await pilot.press("i")
    await _until(pilot, lambda: isinstance(app.screen, FleetNotesModal))
    text = str(app.screen.query_one(".fleet_note", Static).render())
    await pilot.press("escape")
    await _until(pilot, lambda: not isinstance(app.screen, FleetNotesModal))
    return text


@pytest.mark.parametrize("size", [SHORT, TALL])
async def test_a_failed_refresh_keeps_the_rows_and_says_so_on_one_line(
    tmp_path: Path, registered_fake, size,  # noqa: F811
) -> None:
    app = _app(tmp_path)
    async with _running(app, size) as pilot:
        table = app.screen.query_one(InstanceTable)
        table.move_cursor(row=1)
        for backend in registered_fake.backends.values():
            backend.fail_with = _refused()
        app.screen.action_refresh()
        await _until(pilot, lambda: _idle(app) and bool(_line(app)))
        assert f"{TITLE} · not refreshed: 2 of 2 accounts" in _line(app)
        assert app.screen.query_one(FleetNotes).size.height == 1
        assert _status(app) == ""
        assert _names(app) == BOTH and table.cursor_row == 1
        assert any("Showing cached instances." in toast for toast in app.toasts)
        text = await _details(pilot, app)
        for account in ("prod", "lab"):
            assert f"• {account}: The key was refused; its servers are shown as they" in text
        target = app.lasting_notes.all()[0].target
        assert target is None or target.label

        for backend in registered_fake.backends.values():
            backend.fail_with = None
        app.screen.action_refresh()
        await _until(pilot, lambda: _idle(app) and not _line(app))


async def test_a_failed_account_and_a_gap_in_another_are_both_in_details(
    tmp_path: Path, registered_fake,  # noqa: F811
) -> None:
    await _save_lists_async()
    registered_fake.backends["prod"].fail_with = _refused()
    registered_fake.backends["lab"].problems = [PROBLEM]
    app = _app(tmp_path)
    async with _running(app, SHORT) as pilot:
        app.screen.action_refresh()
        await _until(pilot, lambda: _idle(app) and "not refreshed" in _line(app))
        assert "2 of 2 accounts" in _line(app)
        text = await _details(pilot, app)
        assert "• prod: The key was refused; its servers are shown as they were last seen" in text
        assert f"• lab, analytics: {REFUSED[:-1]}; left out of the list" in text
        # The other account was read, so the list was updated.
        assert "Refresh failed" not in _updated(app)


async def test_the_line_is_replaced_when_the_problem_changes(
    tmp_path: Path, registered_fake,  # noqa: F811
) -> None:
    lab = registered_fake.backends["lab"]
    lab.problems = [PROBLEM]
    app = _app(tmp_path)
    async with _running(app, SHORT) as pilot:
        assert f"{TITLE} · incomplete (lab, analytics)" in _line(app)
        lab.problems, lab.fail_with = [], _refused()
        app.screen.action_refresh()
        await _until(pilot, lambda: _idle(app) and "not refreshed" in _line(app))
        assert "incomplete" not in _line(app) and "\n" not in _line(app)
        assert len(app.lasting_notes.all()) == 1


@pytest.mark.parametrize("size", [SHORT, TALL])
async def test_a_provider_with_nothing_to_show_says_so_on_the_line(
    tmp_path: Path, registered_fake, size,  # noqa: F811
) -> None:
    for backend in registered_fake.backends.values():
        backend.fail_with = _refused()
    app = _app(tmp_path)
    async with _running(app, size) as pilot:
        assert f"{TITLE} · could not be listed: 2 of 2 accounts failed" in _line(app)
        assert _status(app) == ""
        assert app.toasts == []
        assert "Updated" not in _updated(app)
        text = await _details(pilot, app)
        assert "• lab: The key was refused; none of its servers are listed" in text


async def test_the_line_survives_a_new_server_list(
    tmp_path: Path, registered_fake,  # noqa: F811
) -> None:
    for backend in registered_fake.backends.values():
        backend.fail_with = _refused()
    app = _app(tmp_path)
    async with _running(app, SHORT) as pilot:
        app.switch_screen(InstanceListScreen())
        await pilot.pause()
        await _until(pilot, lambda: _idle(app))
        assert "could not be listed" in _line(app)


async def test_nothing_read_keeps_the_time_of_the_last_answer(
    tmp_path: Path, registered_fake,  # noqa: F811
) -> None:
    app = _app(tmp_path)
    async with _running(app, TALL) as pilot:
        answered = app.screen._last_updated
        assert answered is not None
        for backend in registered_fake.backends.values():
            backend.fail_with = _refused()
        app.screen.action_refresh()
        await _until(pilot, lambda: _idle(app) and bool(_line(app)))
        assert app.screen._last_updated == answered
        assert "Updated" not in _updated(app)


async def test_a_provider_without_credentials_does_not_count_as_read(
    tmp_path: Path, registered_fake,  # noqa: F811
) -> None:
    aws = FakeAws()
    aws.credentials_missing = True
    for backend in registered_fake.backends.values():
        backend.fail_with = _refused()
    app = _app(tmp_path, aws=aws)
    async with _running(app, TALL) as pilot:
        app.screen.action_refresh()
        await _until(pilot, lambda: aws.calls and _idle(app))
        assert app.screen._last_updated is None


async def test_demo_mode_hides_why_a_refresh_failed(
    tmp_path: Path, registered_fake,  # noqa: F811
) -> None:
    for backend in registered_fake.backends.values():
        backend.fail_with = _refused()
    app = _app(tmp_path)
    async with _running(app, TALL) as pilot:
        await app.run_action("toggle_demo")
        await _until(pilot, lambda: "hidden in demo mode" in _line(app))
        assert "refused" not in _line(app) and "lab" not in _line(app)
        text = await _details(pilot, app)
        assert "refused" not in text and "lab" not in text


async def test_an_account_that_cannot_connect_is_on_the_line_without_a_notice(
    tmp_path: Path, registered_fake, monkeypatch,  # noqa: F811
) -> None:
    app = _app(tmp_path)
    async with _running(app, SHORT) as pilot:
        refs = app.accounts.configured_accounts(FAMILY)
        monkeypatch.setattr(app.accounts, "fleet", lambda provider: None)
        monkeypatch.setattr(
            app.accounts, "unavailable_reason",
            lambda ref: "No key is set" if ref.provider == FAMILY else None,
        )
        app.toasts.clear()
        app.switch_screen(InstanceListScreen())
        await pilot.pause()
        await _until(pilot, lambda: _idle(app) and bool(_line(app)))
        assert f"{TITLE} · could not be listed: {len(refs)} of {len(refs)}" in _line(app)
        assert not any("not available" in toast for toast in app.toasts)
        app.screen.action_refresh()
        await _until(pilot, lambda: any("not available" in toast for toast in app.toasts))


async def test_a_short_terminal_has_one_row_and_the_tip_gives_way(
    tmp_path: Path, registered_fake,  # noqa: F811
) -> None:
    app = _app(tmp_path)
    async with _running(app, SHORT) as pilot:
        # The offline app has no memory service: stand in the tip being due.
        app.screen._memory_tip_due = True
        app.screen._place_memory_tip()
        banner = app.screen.query_one("#memory_discover_banner")
        assert banner.display

        app.lasting_notes.put(_stopped())
        app.lasting_notes.put(LastingNote("x", LISTED_TWICE, "Listed twice.", "Listed twice."))
        await pilot.pause()
        assert not banner.display
        assert app.screen.query_one(FleetNotes).size.height == 1
        assert _line(app).startswith("⚠ Other stopped")
        assert "+1 more" in _line(app)

        app.lasting_notes.discard("other", STOPPED)
        app.lasting_notes.discard("x", LISTED_TWICE)
        await pilot.pause()
        assert banner.display


async def test_with_room_each_note_has_its_row_and_the_tip_stays(
    tmp_path: Path, registered_fake,  # noqa: F811
) -> None:
    app = _app(tmp_path)
    async with _running(app, TALL) as pilot:
        app.screen._memory_tip_due = True
        app.lasting_notes.put(_stopped())
        app.lasting_notes.put(LastingNote("x", LISTED_TWICE, "Listed twice.", "Listed twice."))
        await pilot.pause()
        assert app.screen.query_one("#memory_discover_banner").display
        assert app.screen.query_one(FleetNotes).size.height == 2
        assert "more" not in _line(app)
        # Every row opens the same Details, which only the last one says.
        first, last = _line(app).split("\n")
        assert "Details" not in first and "Details" in last


async def test_a_long_note_is_cut_before_its_details_key(
    tmp_path: Path, registered_fake,  # noqa: F811
) -> None:
    app = _app(tmp_path)
    async with _running(app, SHORT) as pilot:
        app.lasting_notes.put(LastingNote("x", STOPPED, "word " * 60, "word " * 60))
        await pilot.pause()
        notes = app.screen.query_one(FleetNotes)
        assert notes.size.height == 1
        assert "…" in _line(app) and _line(app).endswith("Details ▐i▌")
        assert len(_line(app)) <= notes.content_region.width


@pytest.mark.parametrize("size", [SHORT, TALL])
async def test_details_opens_with_the_key_and_refreshes_from_there(
    tmp_path: Path, registered_fake, size,  # noqa: F811
) -> None:
    registered_fake.backends["lab"].problems = [PROBLEM]
    await _save_lists_async()
    app = _app(tmp_path)
    async with _running(app, size) as pilot:
        await pilot.press("i")
        await _until(pilot, lambda: isinstance(app.screen, FleetNotesModal))
        await _until(pilot, lambda: getattr(app.focused, "id", "") == "btn_notes_close")
        text = " ".join(str(part.render()) for part in app.screen.query(".fleet_note"))
        assert text.startswith(f"The {TITLE} server list is incomplete (lab, analytics).")
        assert REFUSED in text
        buttons = app.screen.query(Button)
        assert all(app.screen.region.contains_region(button.region) for button in buttons)

        registered_fake.backends["lab"].problems = []
        await pilot.click("#btn_notes_refresh")
        await _until(pilot, lambda: _idle(app) and not _line(app))


async def test_a_click_opens_details_and_the_link_goes_where_it_says(
    tmp_path: Path, registered_fake,  # noqa: F811
) -> None:
    opened: list = []
    app = _app(tmp_path)
    async with _running(app, SHORT) as pilot:
        app.lasting_notes.put(_stopped(NoteTarget("Open Elsewhere", opened.append, in_line=True)))
        await pilot.pause()
        link = _line(app).index("Open Elsewhere")
        await pilot.click(FleetNotes, offset=(link + 2, 0))
        await _until(pilot, lambda: opened == [app])

        await pilot.click(FleetNotes, offset=(4, 0))
        await _until(pilot, lambda: isinstance(app.screen, FleetNotesModal))
        await pilot.press("escape")
        await _until(pilot, lambda: not isinstance(app.screen, FleetNotesModal))

        await pilot.press("i")
        await _until(pilot, lambda: isinstance(app.screen, FleetNotesModal))
        app.screen.query_one("#note_open_0", Button).press()
        await _until(pilot, lambda: opened == [app, app])


async def test_demo_mode_names_no_account_or_project(
    tmp_path: Path, registered_fake,  # noqa: F811
) -> None:
    registered_fake.backends["lab"].problems = [PROBLEM]
    await _save_lists_async()
    app = _app(tmp_path)
    async with _running(app, TALL) as pilot:
        assert "analytics" in _line(app)
        await app.run_action("toggle_demo")
        await _until(pilot, lambda: "hidden in demo mode" in _line(app))
        assert "analytics" not in _line(app) and "lab" not in _line(app)
        await pilot.press("i")
        await _until(pilot, lambda: isinstance(app.screen, FleetNotesModal))
        text = " ".join(str(part.render()) for part in app.screen.query(".fleet_note"))
        assert "analytics" not in text and "lab" not in text


@pytest.mark.parametrize(
    ("kinds", "read", "word"),
    [
        ((KEPT,), False, "not refreshed"),
        ((UNREAD,), False, "could not be listed"),
        ((UNREAD,), True, "incomplete"),
        ((KEPT, UNREAD), True, "not refreshed"),
    ],
)
def test_demo_mode_says_the_same_about_the_list(kinds, read, word) -> None:
    gaps = [ListingGap(f"acme-{n}", "", REFUSED, kind) for n, kind in enumerate(kinds)]
    note = failed_note(FAMILY, gaps, 2, read=read)
    assert f" · {word}" in note.short
    assert note.demo_short.endswith(f" · {word} (details hidden in demo mode)")
    assert note.full.split("\n")[0] in note.demo_full
    assert "acme" not in note.demo_short + note.demo_full


def test_notes_are_ordered_by_urgency_and_told_only_when_they_change() -> None:
    notes, told = LastingNotes(), []
    notes.subscribe(lambda: told.append(len(notes.all())))
    twice = LastingNote("a", LISTED_TWICE, "t", "t")
    gap = LastingNote("b", INCOMPLETE, "g", "g")
    notes.put(twice)
    notes.put(gap)
    notes.put(gap)
    notes.put(_stopped())
    assert [note.kind for note in notes.all()] == [STOPPED, INCOMPLETE, LISTED_TWICE]
    assert told == [1, 2, 3]

    notes.replace_kind(INCOMPLETE, [gap])
    assert told == [1, 2, 3]
    notes.replace_kind(INCOMPLETE, [])
    notes.discard("nobody", STOPPED)
    assert told == [1, 2, 3, 2]


async def test_the_saved_problem_is_read_without_asking_the_provider(
    registered_fake,  # noqa: F811
) -> None:
    registered_fake.backends["lab"].problems = [PROBLEM]
    await _save_lists_async()
    asked = _calls(registered_fake)
    fleet = AccountRegistry(AppConfig()).fleet(FAMILY)
    assert fleet.saved_problem() == f"lab: analytics: {REFUSED}"
    assert _calls(registered_fake) == asked
    stale = AccountRegistry(AppConfig(cache_ttl_seconds=0)).fleet(FAMILY)
    assert stale.saved_problem() is None
