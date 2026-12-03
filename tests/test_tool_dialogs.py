"""Dialogs shared by the Files and Console screens."""

from __future__ import annotations

from typing import Any, List

import pytest
from textual.screen import ModalScreen
from textual.widgets import Button, Checkbox, Input, OptionList, Static

from servonaut.screens.choice_menu import ChoiceMenuModal
from servonaut.screens.files_dialogs import (
    CompareRow,
    CopyConflictModal,
    DeleteConfirmModal,
    DeleteRow,
    NameInputModal,
    TransferDetailsModal,
)
from servonaut.screens.server_picker import ServerPickerModal
from tests._async_bounds import wait_for_screen_ready, wait_until
from tests.test_dialog_frame import DialogHost

pytestmark = pytest.mark.asyncio

HOSTILE = "[red]x[/red]"


def _text(widget: Static) -> str:
    return str(widget.render())


async def _open(pilot: Any, modal: ModalScreen) -> List[Any]:
    results: List[Any] = []
    pilot.app.push_screen(modal, results.append)
    await wait_for_screen_ready(pilot.app, type(modal))
    await pilot.pause()
    return results


def _conflict() -> CopyConflictModal:
    rows = [
        CompareRow("a.txt", "418 B · 01 Dec 18:22", "300 B · 01 Dec 10:00", "here"),
        CompareRow("[red]x[/red]", "1 B · 01 Dec 09:00", "1 B · 02 Dec 09:00", "there", is_dir=True),
    ]
    return CopyConflictModal("Copy 3 items to web-1:/var/www/", rows, ["robots.txt"],
                             there_heading="On web-1")


def _files_only_conflict() -> CopyConflictModal:
    rows = [CompareRow("a.txt", "418 B · 01 Dec 18:22", "300 B · 01 Dec 10:00", "here")]
    return CopyConflictModal("Copy 1 item", rows, [], there_heading="On web-1")


async def test_conflict_with_a_folder_does_not_offer_if_newer() -> None:
    app = DialogHost()
    async with app.run_test(size=(160, 50)) as pilot:
        await _open(pilot, _conflict())
        assert [b.id for b in app.screen.query(Button)] == [
            "conflict_cancel", "conflict_skip_existing", "conflict_overwrite_all",
        ]
        assert app.screen.focused.id == "conflict_skip_existing"
        assert "overwritten" in _text(app.screen.query_one("#conflict_merge_line", Static))


async def test_conflict_default_focus_and_result() -> None:
    app = DialogHost()
    async with app.run_test(size=(160, 50)) as pilot:
        results = await _open(pilot, _files_only_conflict())
        assert app.screen.focused.id == "conflict_overwrite_if_newer"
        buttons = [b.id for b in app.screen.query(Button)]
        assert buttons == ["conflict_cancel", "conflict_skip_existing",
                           "conflict_overwrite_all", "conflict_overwrite_if_newer"]
        await pilot.press("enter")
        await wait_until(lambda: bool(results))
        assert results == [("overwrite_if_newer", False)]


async def test_conflict_each_button_and_remember() -> None:
    expected = {
        "conflict_skip_existing": "skip_existing",
        "conflict_overwrite_all": "overwrite_all",
        "conflict_cancel": "cancel",
    }
    for button_id, answer in expected.items():
        app = DialogHost()
        async with app.run_test(size=(160, 50)) as pilot:
            results = await _open(pilot, _conflict())
            app.screen.query_one("#conflict_remember", Checkbox).value = True
            app.screen.query_one(f"#{button_id}", Button).press()
            await wait_until(lambda: bool(results))
            # Cancel never remembers an answer.
            assert results == [(answer, answer != "cancel")]


async def test_conflict_escape_and_text() -> None:
    app = DialogHost()
    async with app.run_test(size=(160, 50)) as pilot:
        results = await _open(pilot, _conflict())
        screen = app.screen
        assert "2 of them already exist there:" in _text(screen.query_one("#conflict_intro", Static))
        assert "robots.txt is new" in _text(screen.query_one("#conflict_new_line", Static))
        assert screen.query("#conflict_merge_line")
        # the hostile name shows literally, not as markup
        assert any(HOSTILE in _text(s) for s in screen.query(".conflict-name"))
        assert any("newer" in _text(s) for s in screen.query(".conflict-here"))
        await pilot.press("escape")
        await wait_until(lambda: bool(results))
        assert results == [("cancel", False)]


def _one_file_conflict() -> CopyConflictModal:
    rows = [CompareRow("release-notes.txt", "12 B · 2026-12-02 15:41:07",
                       "12 B · 2026-12-02 15:41:12", "there")]
    return CopyConflictModal("Copy 1 item to web-1:/var/www/", rows, [],
                             there_heading="On web-1")


def _cells(screen: ModalScreen, selector: str) -> List[Static]:
    return list(screen.query(f"#conflict_table > {selector}"))


async def test_conflict_rows_fit_one_line_each_and_the_dialog_fits_them() -> None:
    """At 100x30 a name and its dates stay on one row, with no empty rows below."""
    app = DialogHost()
    async with app.run_test(size=(100, 30)) as pilot:
        await _open(pilot, _one_file_conflict())
        screen = app.screen
        name = _cells(screen, ".conflict-name")[1]
        there = _cells(screen, ".conflict-there")[1]
        await wait_until(lambda: name.region.height > 0 and there.region.height > 0)
        assert name.region.height == 1 and "release-notes.txt" in _text(name)
        # The marker stays beside the date it marks.
        assert there.region.height == 1 and "newer" in _text(there)
        # The columns line up: each side starts at the same column on every row.
        assert _cells(screen, ".conflict-there")[0].region.x == there.region.x
        # The dialog is as tall as its rows: the remember box follows the table.
        remember = screen.query_one("#conflict_remember", Checkbox)
        assert remember.region.y - there.region.bottom <= 2


async def test_conflict_with_many_rows_scrolls_and_keeps_its_actions() -> None:
    rows = [
        CompareRow(f"page-{i:02d}.html", "2.0 KB · 2026-12-02 10:00",
                   "1.9 KB · 2026-12-01 10:00", "here")
        for i in range(25)
    ]
    app = DialogHost()
    async with app.run_test(size=(100, 30)) as pilot:
        await _open(pilot, CopyConflictModal("Copy 25 items", rows, [], there_heading="On web-1"))
        screen = app.screen
        body = screen.query_one("#conflict_body")
        await wait_until(lambda: body.max_scroll_y > 0)
        screen_region = screen.region
        for widget in [*screen.query(Button), screen.query_one("#conflict_remember", Checkbox)]:
            assert screen_region.contains_region(widget.region), widget.id


async def test_delete_defaults_to_cancel() -> None:
    rows = [DeleteRow("/var/www/a b", "folder · 41 files · 212 MB"), DeleteRow("/tmp/x", "88 MB")]
    app = DialogHost()
    async with app.run_test(size=(160, 50)) as pilot:
        results = await _open(pilot, DeleteConfirmModal(rows, "web-1"))
        assert app.screen.focused.id == "delete_cancel"
        assert "Delete 2 items on web-1?" in _text(app.screen.query_one("#delete_title", Static))
        assert "the server has no trash" in _text(app.screen.query_one("#delete_warning", Static))
        assert str(app.screen.query_one("#delete_confirm", Button).label) == "Delete 2 items"
        await pilot.press("enter")
        await wait_until(lambda: bool(results))
        assert results == [False]


async def test_delete_confirm_and_escape_and_local() -> None:
    rows = [DeleteRow("/home/user/a", "1 KB")]
    app = DialogHost()
    async with app.run_test(size=(160, 50)) as pilot:
        results = await _open(pilot, DeleteConfirmModal(rows, "", is_local=True))
        assert "on this computer" in _text(app.screen.query_one("#delete_title", Static))
        assert "not moved to the trash" in _text(app.screen.query_one("#delete_warning", Static))
        app.screen.query_one("#delete_confirm", Button).press()
        await wait_until(lambda: bool(results))
        assert results == [True]
    app = DialogHost()
    async with app.run_test(size=(160, 50)) as pilot:
        results = await _open(pilot, DeleteConfirmModal(rows, "web-1"))
        await pilot.press("escape")
        await wait_until(lambda: bool(results))
        assert results == [False]


async def test_delete_hostile_path_is_literal() -> None:
    rows = [DeleteRow("/srv/[red]x[/red]\nsecond", "1 B")]
    app = DialogHost()
    async with app.run_test(size=(160, 50)) as pilot:
        await _open(pilot, DeleteConfirmModal(rows, "web-1"))
        text = _text(app.screen.query_one(".delete-path", Static))
        assert "[red]x[/red]" in text and "\\nsecond" in text


async def test_name_input_live_path_and_submit() -> None:
    app = DialogHost()
    async with app.run_test(size=(160, 50)) as pilot:
        results = await _open(pilot, NameInputModal("New folder", parent="/var/www/"))
        assert app.screen.focused.id == "name_input"
        await pilot.press(*"logs")
        await pilot.pause()
        assert _text(app.screen.query_one("#name_full_path", Static)) == "/var/www/logs"
        await pilot.press("enter")
        await wait_until(lambda: bool(results))
        assert results == ["logs"]


async def test_name_input_rejects_slash_empty_and_escape() -> None:
    app = DialogHost()
    async with app.run_test(size=(160, 50)) as pilot:
        results = await _open(pilot, NameInputModal("Rename", initial="a", parent="/srv"))
        await pilot.press("slash", "enter")
        await pilot.pause()
        assert "cannot contain '/'" in _text(app.screen.query_one("#name_error", Static))
        assert results == []
        await pilot.press("escape")
        await wait_until(lambda: bool(results))
        assert results == [None]
    app = DialogHost()
    async with app.run_test(size=(160, 50)) as pilot:
        results = await _open(pilot, NameInputModal("Rename", parent="/srv"))
        await pilot.press("enter")
        await pilot.pause()
        assert results == []


async def test_name_input_path_mode_and_hostile_value() -> None:
    app = DialogHost()
    async with app.run_test(size=(160, 50)) as pilot:
        results = await _open(pilot, NameInputModal("Go to folder", initial="/etc/[red]x[/red]", mode="path"))
        assert _text(app.screen.query_one("#name_full_path", Static)) == "/etc/[red]x[/red]"
        await pilot.press("enter")
        await wait_until(lambda: bool(results))
        assert results == ["/etc/[red]x[/red]"]


async def test_details_modal_shows_error_and_closes() -> None:
    app = DialogHost()
    async with app.run_test(size=(160, 50)) as pilot:
        results = await _open(pilot, TransferDetailsModal("a.txt", "Upload", "web-1:/srv", f"boom {HOSTILE}"))
        assert HOSTILE in app.screen.query_one("#details_text").text
        await pilot.press("enter")
        await wait_until(lambda: results == [None])


async def test_choice_menu_pick_and_escape() -> None:
    options = [("open", "Open"), ("follow", HOSTILE)]
    app = DialogHost()
    async with app.run_test(size=(160, 50)) as pilot:
        results = await _open(pilot, ChoiceMenuModal("a.log", options))
        await pilot.press("down", "enter")
        await wait_until(lambda: bool(results))
        assert results == ["follow"]
    app = DialogHost()
    async with app.run_test(size=(160, 50)) as pilot:
        results = await _open(pilot, ChoiceMenuModal("a.log", options))
        await pilot.press("escape")
        await wait_until(lambda: bool(results))
        assert results == [None]


ROWS = [
    {"id": "i-1", "name": "web-1", "provider": "aws", "state": "running"},
    {"id": "i-2", "name": "db-1", "provider": "hetzner", "state": "stopped"},
    {"id": "i-3", "name": HOSTILE, "provider": "custom", "state": ""},
]


async def test_server_picker_filter_pick_and_current() -> None:
    app = DialogHost()
    async with app.run_test(size=(160, 50)) as pilot:
        results = await _open(pilot, ServerPickerModal(ROWS, "i-1"))
        option_list = app.screen.query_one("#server_picker_list", OptionList)
        assert option_list.option_count == 3
        assert "(current)" in str(option_list.get_option_at_index(0).prompt)
        assert HOSTILE in str(option_list.get_option_at_index(2).prompt)
        await pilot.press(*"db")
        await pilot.pause()
        assert option_list.option_count == 1
        await pilot.press("enter")
        await wait_until(lambda: bool(results))
        assert results == [ROWS[1]]


async def test_server_picker_arrows_and_escape() -> None:
    app = DialogHost()
    async with app.run_test(size=(160, 50)) as pilot:
        results = await _open(pilot, ServerPickerModal(ROWS, None))
        await pilot.press("down", "enter")
        await wait_until(lambda: bool(results))
        assert results == [ROWS[1]]
    app = DialogHost()
    async with app.run_test(size=(160, 50)) as pilot:
        results = await _open(pilot, ServerPickerModal(ROWS, None))
        await pilot.press("escape")
        await wait_until(lambda: bool(results))
        assert results == [None]
