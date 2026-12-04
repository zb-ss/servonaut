"""FilesScreen with a server on either side: source menus, title, copy and move kinds.

Runs inside the real app with the fake pool, manager and remote operations of
``tests.test_files_screen``; nothing touches SSH.
"""

from __future__ import annotations

import asyncio
from typing import Any, Dict, List

import pytest
from textual.widgets import Button, Static

import servonaut.screens.files as files_module
from servonaut.screens.files import FilesScreen
from servonaut.screens.files_dialogs import CopyConflictModal, MoveConfirmModal
from servonaut.screens.server_picker import ServerPickerModal
from servonaut.services import remote_file_ops
from servonaut.services.remote_file_ops import RemoteStat
from servonaut.widgets.file_pane import FilePane, LocalSource
from tests._async_bounds import wait_until
from tests.test_files_screen import (  # noqa: F401 - fixtures
    OTHER,
    SERVER,
    FilesApp,
    home,
    label_of,
    make_item,
    mark_names,
    names,
    open_files,
    ops,
    opened,
    pause,
    settled,
    wait_modal,
    wait_note,
)

pytestmark = [pytest.mark.usefixtures("navigation_open"), pytest.mark.asyncio]

APP_1 = dict(SERVER, id="id-app-1", name="app-1")  # same address as web-1, other fleet entry


async def show_server(screen: FilesScreen, side: str, row: dict) -> None:
    """Switch a pane to *row* and wait until it lists."""
    await screen._show_server(side, row)
    pane = screen._pane(side)
    await wait_until(lambda: screen._ends[side].conn is not None and pane.entries != [])


async def open_both(app: FilesApp, pilot, left: dict = OTHER) -> FilesScreen:
    """Files with *left* (default db-1) on the left and web-1 on the right."""
    screen = await open_files(app, pilot)
    await show_server(screen, "local", left)
    await pilot.pause()
    return screen


async def open_same_server(app: FilesApp, pilot) -> FilesScreen:
    """web-1 on both sides; the right pane in /srv/site so the folders differ."""
    screen = await open_both(app, pilot, left=SERVER)
    await screen._pane("remote").go("/srv/site")
    await wait_until(lambda: not screen._pane("remote").is_loading)
    return screen


async def source_menu(app: FilesApp, screen: FilesScreen, side: str) -> ServerPickerModal:
    screen._pane(side).query_one(".pane-source", Button).press()
    modal = await wait_modal(app, ServerPickerModal)
    await wait_until(lambda: modal.query_one("#server_picker_list").option_count > 0)
    return modal


async def close_menu(app: FilesApp, pilot) -> None:
    await pilot.press("escape")
    await wait_until(lambda: isinstance(app.screen, FilesScreen))


# ------------------------------------------------------------------ menu rules


async def test_this_computer_is_offered_only_while_the_other_pane_shows_a_server(home, ops, opened):
    app = FilesApp()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_files(app, pilot)
        modal = await source_menu(app, screen, "remote")
        assert modal._places == []
        assert [row["name"] for row in modal._rows] == ["web-1", "db-1"]
        await close_menu(app, pilot)
        modal = await source_menu(app, screen, "local")
        assert modal._places != []
        await close_menu(app, pilot)

        await show_server(screen, "local", OTHER)
        assert (await source_menu(app, screen, "local"))._places != []
        await close_menu(app, pilot)
        assert (await source_menu(app, screen, "remote"))._places != []
        await close_menu(app, pilot)

        await screen._show_local("remote", str(home))
        assert isinstance(screen._pane("remote").source, LocalSource)
        assert (await source_menu(app, screen, "local"))._places == []
        await close_menu(app, pilot)


async def test_a_place_picked_in_the_menu_makes_that_pane_local(home, ops, opened):
    app = FilesApp()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_both(app, pilot)
        modal = await source_menu(app, screen, "remote")
        options = modal.query_one("#server_picker_list")
        options.highlighted = 0  # the first place
        options.action_select()
        await wait_until(lambda: screen._ends["remote"].is_local)
        assert not screen._pane("remote").query_one(".pane-places", Button).display
        assert screen._ends["local"].instance is OTHER


async def test_the_same_server_can_be_shown_on_both_sides(home, ops, opened):
    app = FilesApp()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_both(app, pilot, left=SERVER)
        assert app.pool.acquired == ["id-web-1", "id-web-1"]
        assert screen._ends["local"].conn is not screen._ends["remote"].conn
        await screen._show_local("local", str(home))
        assert app.pool.released == ["id-web-1"]


# ----------------------------------------------------------------- title, link


async def test_title_and_context_name_both_ends(home, ops, opened):
    app = FilesApp()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_files(app, pilot)
        title = screen.query_one("#files_title", Static)
        context = screen.query_one("#workspace_context", Static)
        assert title.render().plain == "Files · This computer ⇄ web-1 · connected"
        assert context.render().plain == "Files · web-1"
        await show_server(screen, "local", OTHER)
        await wait_until(lambda: title.render().plain == "Files · db-1 ⇄ web-1 · connected")
        assert context.render().plain == "Files · db-1 ⇄ web-1"


async def test_title_says_connecting_while_one_end_connects(home, ops, opened):
    app = FilesApp()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_files(app, pilot)
        gate = asyncio.Event()
        original = app.pool.acquire

        async def slow(instance: dict):
            if instance["id"] == "id-db-1":
                await gate.wait()
            return await original(instance)

        app.pool.acquire = slow
        switching = asyncio.ensure_future(screen._show_server("local", OTHER))
        title = screen.query_one("#files_title", Static)
        await wait_until(lambda: title.render().plain == "Files · db-1 ⇄ web-1 · connecting…")
        gate.set()
        await switching
        await wait_until(lambda: title.render().plain == "Files · db-1 ⇄ web-1 · connected")


async def test_c_opens_the_console_on_the_context_server(home, ops, opened):
    app = FilesApp()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_both(app, pilot)
        await pilot.press("c")
        await wait_until(lambda: len(opened) == 1)
        assert opened[-1]["instance"] is OTHER  # the active (left) pane's server
        await pilot.press("tab")
        await pilot.press("c")
        await wait_until(lambda: len(opened) == 2)
        assert opened[-1]["instance"] is SERVER
        await screen._show_local("local", str(home))
        screen._set_active("local", focus=True)
        await pilot.press("c")
        await wait_until(lambda: len(opened) == 3)
        assert opened[-1]["instance"] is SERVER  # this computer is active: the other pane's server
        assert opened[-1]["working_folder"] == "/srv"


async def test_console_link_names_the_server_it_opens_with_two_servers(home, ops, opened):
    app = FilesApp()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_files(app, pilot)
        assert label_of(screen, "files_console_here").startswith("Console here")
        await show_server(screen, "local", OTHER)
        screen._set_active("local")
        await pilot.pause()
        assert label_of(screen, "files_console_here").startswith("Console on db-1")
        assert "Console here" not in label_of(screen, "files_console_here")
        screen._set_active("remote")
        await pilot.pause()
        assert label_of(screen, "files_console_here").startswith("Console on web-1")
        await screen._show_local("local", str(home))
        await pilot.pause()
        assert label_of(screen, "files_console_here").startswith("Console here")


async def test_console_link_name_goes_through_demo_redaction(home, ops, opened):
    app = FilesApp()
    app.redact_display_text = lambda text: text.replace("web-1", "demo-a").replace("db-1", "demo-b")
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_both(app, pilot)
        screen.refresh_after_demo_toggle()
        await pilot.pause()
        label = label_of(screen, "files_console_here")
        assert label.startswith("Console on demo-b")
        assert "db-1" not in label and "web-1" not in label


# ----------------------------------------------------------------- button text


async def test_button_labels_name_the_target_in_every_direction(home, ops, opened):
    app = FilesApp()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_files(app, pilot)
        mark_names(screen._pane("local"), "report.txt", "data.bin")
        await pause(pilot)
        assert label_of(screen, "files_copy").startswith("Copy 2 → web-1")
        assert label_of(screen, "files_move").startswith("Move 2 → web-1")
        await show_server(screen, "local", OTHER)
        mark_names(screen._pane("local"), "app.log", "notes.txt")
        await pause(pilot)
        assert label_of(screen, "files_copy").startswith("Copy 2 → web-1")
        assert label_of(screen, "files_move").startswith("Move 2 → web-1")
        await pilot.press("tab")
        mark_names(screen._pane("remote"), "app.log", "notes.txt")
        await pause(pilot)
        assert label_of(screen, "files_copy").startswith("Copy 2 ← db-1")
        assert label_of(screen, "files_move").startswith("Move 2 ← db-1")
        await screen._show_local("local", str(home))
        await pause(pilot)
        assert label_of(screen, "files_copy").startswith("Copy 2 ← this computer")
        assert label_of(screen, "files_move").startswith("Move 2 ← this computer")


# ------------------------------------------------------------ kinds, requests


async def test_upload_and_download_requests_keep_their_shape(home, ops, opened):
    app = FilesApp()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_files(app, pilot)
        mark_names(screen._pane("local"), "report.txt")
        await pilot.press("f5")
        await wait_until(lambda: len(app.manager.requests) == 1)
        up = app.manager.requests[0]
        assert (up.direction, up.instance["id"], up.source_instance) == ("upload", "id-web-1", None)
        await pilot.press("tab")
        mark_names(screen._pane("remote"), "notes.txt")
        await pilot.press("f5")
        await wait_until(lambda: len(app.manager.requests) == 2)
        down = app.manager.requests[1]
        assert (down.direction, down.instance["id"], down.source_instance) == ("download", "id-web-1", None)
        assert down.destination_dir == str(home)


async def test_two_fleet_entries_relay_with_destination_as_instance(home, ops, opened):
    app = FilesApp()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_both(app, pilot)
        mark_names(screen._pane("local"), "notes.txt")
        await pilot.press("f5")
        await wait_until(lambda: len(app.manager.requests) == 1)
        request = app.manager.requests[0]
        assert request.direction == "relay"
        assert request.instance["id"] == "id-web-1" and request.server_name == "web-1"
        assert request.source_instance["id"] == "id-db-1" and request.source_server_name == "db-1"
        assert (request.source, request.destination_dir) == ("/srv/notes.txt", "/srv")
        assert not request.delete_source_after


async def test_the_same_entry_in_both_panes_copies_in_place(home, ops, opened):
    app = FilesApp()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_same_server(app, pilot)
        mark_names(screen._pane("local"), "notes.txt")
        await pilot.press("f5")
        await wait_until(lambda: len(app.manager.requests) == 1)
        request = app.manager.requests[0]
        assert request.direction == "in_place"
        assert request.source_instance["id"] == request.instance["id"] == "id-web-1"
        assert request.destination_dir == "/srv/site"


async def test_same_host_under_two_ids_still_relays(home, ops, opened):
    app = FilesApp()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_both(app, pilot, left=APP_1)
        assert APP_1["public_ip"] == SERVER["public_ip"]
        mark_names(screen._pane("local"), "notes.txt")
        await pilot.press("f5")
        await wait_until(lambda: len(app.manager.requests) == 1)
        assert app.manager.requests[0].direction == "relay"


# ------------------------------------------------------------------- conflicts


def stat_per_server(monkeypatch, found: Dict[tuple, RemoteStat]) -> None:
    async def stat_many(conn, paths):
        name = conn.session.instance["name"]
        return {p: found[(name, p)] for p in paths if (name, p) in found}

    monkeypatch.setattr(remote_file_ops, "stat_many", stat_many)


async def test_relay_conflict_dialog_names_both_servers_and_dates(home, ops, opened, monkeypatch):
    stat_per_server(monkeypatch, {
        ("db-1", "/srv/notes.txt"): RemoteStat(size=12, mtime=1_000_000, is_dir=False),
        ("web-1", "/srv/notes.txt"): RemoteStat(size=99, mtime=2_000_000, is_dir=False),
    })
    app = FilesApp()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_both(app, pilot)
        mark_names(screen._pane("local"), "notes.txt")
        await pilot.press("f5")
        modal = await wait_modal(app, CopyConflictModal)
        assert (modal._here_heading, modal._there_heading) == ("On db-1", "On web-1")
        row = modal._rows[0]
        assert row.here.endswith(files_module._format_time(1_000_000))
        assert row.there.endswith(files_module._format_time(2_000_000))
        assert row.newer == "there"
        modal.query_one("#conflict_cancel", Button).press()
        await settled(app, screen)
        assert app.manager.requests == []


async def test_in_place_conflict_dialog_names_the_two_folders(home, ops, opened, monkeypatch):
    stat_per_server(monkeypatch, {
        ("web-1", "/srv/notes.txt"): RemoteStat(size=12, mtime=1_000_000, is_dir=False),
        ("web-1", "/srv/site/notes.txt"): RemoteStat(size=5, mtime=900_000, is_dir=False),
    })
    app = FilesApp()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_same_server(app, pilot)
        mark_names(screen._pane("local"), "notes.txt")
        await pilot.press("f5")
        modal = await wait_modal(app, CopyConflictModal)
        assert (modal._here_heading, modal._there_heading) == ("In /srv", "In /srv/site")
        modal.query_one("#conflict_cancel", Button).press()
        await settled(app, screen)


# ------------------------------------------------------------ move confirmation


async def test_server_to_server_move_asks_with_paths_items_and_crossing_bytes(home, ops, opened):
    app = FilesApp()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_both(app, pilot)
        mark_names(screen._pane("local"), "notes.txt", "site")
        await pilot.press("f6")
        modal = await wait_modal(app, MoveConfirmModal)
        assert modal._source == "db-1:/srv" and modal._target == "web-1:/srv"
        assert sorted(row.path for row in modal._rows) == ["/srv/notes.txt", "/srv/site"]
        assert {row.path: row.detail for row in modal._rows}["/srv/notes.txt"] == "12 B"
        assert {r.path: r.detail for r in modal._rows}["/srv/site"].startswith("folder · 41 files")
        assert "down" in modal._crossing and "up" in modal._crossing
        assert modal.query_one("#move_cancel", Button).has_focus
        modal.query_one("#move_cancel", Button).press()
        await settled(app, screen)
        assert app.manager.requests == []


async def test_confirming_the_move_queues_it_with_delete_after(home, ops, opened):
    app = FilesApp()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_both(app, pilot)
        mark_names(screen._pane("local"), "notes.txt")
        await pilot.press("f6")
        modal = await wait_modal(app, MoveConfirmModal)
        modal.query_one("#move_confirm", Button).press()
        await wait_until(lambda: len(app.manager.requests) == 1)
        assert app.manager.requests[0].direction == "relay"
        assert app.manager.requests[0].delete_source_after is True


async def test_same_server_move_says_nothing_crosses_this_computer(home, ops, opened):
    app = FilesApp()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_same_server(app, pilot)
        mark_names(screen._pane("local"), "notes.txt")
        await pilot.press("f6")
        modal = await wait_modal(app, MoveConfirmModal)
        assert "nothing crosses" in modal._crossing
        modal.query_one("#move_cancel", Button).press()
        await settled(app, screen)


async def test_a_local_to_server_move_queues_without_a_dialog(home, ops, opened):
    app = FilesApp()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_files(app, pilot)
        mark_names(screen._pane("local"), "data.bin")
        await pilot.press("f6")
        await wait_until(lambda: len(app.manager.requests) == 1)
        assert not isinstance(app.screen, MoveConfirmModal)
        assert app.manager.requests[0].delete_source_after is True


# ---------------------------------------------------------------------- refusals


@pytest.mark.parametrize("name", ["..", "a/b", "a\0b", ""])
async def test_bad_names_are_refused_for_a_relay(home, ops, opened, name):
    app = FilesApp()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_both(app, pilot)
        entry = {"name": name, "path": f"/srv/{name}", "type": "file", "size": "1"}
        await screen._transfer_flow(move=False, source_pane=screen._pane("local"), entries=[entry])
        await wait_until(lambda: any(n.severity == "error" for n in app._notifications))
        assert app.manager.requests == []


async def test_the_same_folder_is_refused_for_an_in_place_copy(home, ops, opened):
    app = FilesApp()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_both(app, pilot, left=SERVER)  # both panes in /srv
        mark_names(screen._pane("local"), "notes.txt")
        await pilot.press("f5")
        await wait_note(app, "same folder")
        assert app.manager.requests == []


# --------------------------------------------------------------- refresh, release


class _Spy:
    def __init__(self, pane: FilePane) -> None:
        self.calls: List[str] = []
        original = pane.start_listing
        pane.start_listing = lambda path, **kw: (self.calls.append(path), original(path, **kw))[1]


def relay_item(**kw: Any):
    data = dict(
        direction="relay", instance=SERVER, server_name="web-1", source="/srv/notes.txt",
        destination_dir="/srv", name="notes.txt", is_dir=False,
        server_key="id-web-1", source_server_key="id-db-1",
    )
    data.update(kw)
    return make_item(5, "done", **data)


async def test_a_finished_relay_refreshes_the_destination_and_a_move_the_source(home, ops, opened):
    app = FilesApp()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_both(app, pilot)
        left, right = _Spy(screen._pane("local")), _Spy(screen._pane("remote"))
        screen._refresh_after([relay_item()])
        await wait_until(lambda: right.calls == ["/srv"])
        await pause(pilot)
        assert left.calls == []
        screen._refresh_after([relay_item(delete_source_after=True)])
        await wait_until(lambda: left.calls == ["/srv"])


async def test_leaving_releases_both_connections(home, ops, opened):
    app = FilesApp()
    async with app.run_test(size=(160, 50)) as pilot:
        await open_both(app, pilot)
        app.pop_screen()
        await wait_until(lambda: sorted(app.pool.released) == ["id-db-1", "id-web-1"])


async def test_switching_a_pane_to_this_computer_releases_only_that_pane(home, ops, opened):
    app = FilesApp()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_both(app, pilot)
        await screen._show_local("local", str(home))
        assert app.pool.released == ["id-db-1"]
        assert screen._ends["remote"].conn is not None
        await wait_until(lambda: names(screen._pane("local"))[1:] == ["▸ photos/", "data.bin", "report.txt"])


# --------------------------------------------------------------------- demo mode


async def test_demo_mode_hides_names_and_paths_in_every_new_surface(home, ops, opened, monkeypatch):
    app = FilesApp()
    app.redact_display_text = lambda text: (
        text.replace("web-1", "demo-a").replace("db-1", "demo-b").replace("/srv", "/demo")
    )
    found: Dict[tuple, RemoteStat] = {}
    stat_per_server(monkeypatch, found)
    real = ("web-1", "db-1", "/srv")
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_both(app, pilot)
        screen.refresh_after_demo_toggle()
        title = screen.query_one("#files_title", Static).render().plain
        assert title == "Files · demo-b ⇄ demo-a · connected"
        assert "demo-a" in label_of(screen, "files_copy")
        assert "demo-b" in screen.query_one("#workspace_context", Static).render().plain
        mark_names(screen._pane("local"), "notes.txt")
        await pilot.press("f6")
        move = await wait_modal(app, MoveConfirmModal)
        shown = " ".join(
            move.query_one(f"#{widget}", Static).render().plain
            for widget in ("move_from", "move_to")
        )
        assert "demo-b" in shown and not any(word in shown for word in real)
        move.query_one("#move_cancel", Button).press()
        await settled(app, screen)
        found[("db-1", "/srv/notes.txt")] = RemoteStat(size=12, mtime=1_000_000, is_dir=False)
        found[("web-1", "/srv/notes.txt")] = RemoteStat(size=99, mtime=2_000_000, is_dir=False)
        await pilot.press("f5")
        conflict = await wait_modal(app, CopyConflictModal)
        for heading in (conflict._here_heading, conflict._there_heading):
            assert not any(word in heading for word in real)
        conflict.query_one("#conflict_cancel", Button).press()
        await settled(app, screen)
        menu = await source_menu(app, screen, "local")
        labels = [entry[0] for entry in menu._entries()]
        assert not any(word in label for label in labels for word in ("web-1", "db-1"))


# ------------------------------------------------------------------------ narrow


async def test_narrow_layout_keeps_name_and_size_with_two_servers(home, ops, opened):
    app = FilesApp()
    async with app.run_test(size=(100, 30)) as pilot:
        screen = await open_both(app, pilot)
        await wait_until(lambda: screen.has_class("-content-narrow") and screen._pane("local").narrow)
        for side in ("local", "remote"):
            columns = screen._pane(side).table.columns.values()
            assert [c.label.plain for c in columns] == ["", "Name ▲", "Size"]
        assert screen.query_one("#files_title", Static).render().plain.startswith(
            "Files · db-1 ⇄ web-1"
        )
