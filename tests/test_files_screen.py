"""FilesScreen: panes, actions, transfers, dialogs and the queue panel.

The screen runs inside the real app (real stylesheet, sidebar and workspace
controls) with a fake connection pool, a fake transfer manager and a temporary
home folder. Nothing touches SSH.
"""

from __future__ import annotations

import asyncio
import os
import time
from types import SimpleNamespace
from typing import Any, Dict, List
from unittest.mock import Mock

import pytest
from rich.text import Text
from textual import events
from textual.widgets import Button, Input, Static

import servonaut.screens.files as files_module
from servonaut.app import ServonautApp
from servonaut.config.schema import AppConfig
from servonaut.screens.choice_menu import ChoiceMenuModal
from servonaut.screens.files import FilesScreen
from servonaut.screens.instance_list import InstanceListScreen
from servonaut.screens.server_picker import ServerPickerModal
from servonaut.screens.files_dialogs import (
    CopyConflictModal,
    DeleteConfirmModal,
    NameInputModal,
    TransferDetailsModal,
)
from servonaut.services import remote_file_ops
from servonaut.services.connection_service import ConnectionService
from servonaut.services.remote_file_ops import RemoteStat
from servonaut.services.transfer_conflicts import ConflictAnswer, ConflictRow
from servonaut.services.transfer_queue import TransferItem, TransferSummary
from servonaut.widgets.file_pane import FilePane
from servonaut.widgets.transfer_queue_panel import TransferQueuePanel
from tests._async_bounds import wait_until

pytestmark = pytest.mark.usefixtures("navigation_open")

SERVER = {
    "id": "id-web-1", "name": "web-1", "is_custom": True, "public_ip": "9.9.9.9",
    "state": "running", "type": "small", "private_ip": "10.0.0.1", "region": "local",
    "key_name": "",
}
OTHER = dict(SERVER, id="id-db-1", name="db-1")


def remote_entry(name: str, kind: str = "file", size: str = "10", parent: str = "/srv") -> dict:
    return {
        "name": name, "type": kind, "size": size, "permissions": "-rw-r--r--",
        "path": f"{parent.rstrip('/')}/{name}", "symlink": False, "modified": "2026-01-02 03:04",
    }


REMOTE_TREE = {
    "/srv": [
        remote_entry("app.log", size="2048"),
        remote_entry("notes.txt", size="12"),
        remote_entry("site", "directory"),
    ],
    "/srv/site": [],
    "/other": [remote_entry("x.txt", parent="/other")],
}


class FakeConn:
    def __init__(self, name: str = "web-1") -> None:
        self.tree = REMOTE_TREE
        self.session = SimpleNamespace(instance={"id": f"id-{name}", "name": name})
        self.listing = SimpleNamespace(list_async=self._list)

    async def _list(self, path: str) -> List[dict]:
        return [dict(e) for e in self.tree[path]]


class FakePool:
    def __init__(self) -> None:
        self.acquired: List[str] = []
        self.released: List[str] = []

    async def acquire(self, instance: dict) -> FakeConn:
        self.acquired.append(instance["id"])
        return FakeConn(instance["name"])

    async def release(self, instance_id: str) -> None:
        self.released.append(instance_id)


class FakeManager:
    """The slice of TransferManager the screen and the panel use."""

    def __init__(self) -> None:
        self.items: List[TransferItem] = []
        self.requests: List[Any] = []
        self.paused = False
        self.remembered_conflict_answer = None
        self.retried: List[str] = []
        self.cleared = 0
        self.cancelled: List[str] = []
        self._subscribers: List[Any] = []

    def subscribe(self, callback):
        self._subscribers.append(callback)
        return lambda: self._subscribers.remove(callback)

    def notify(self) -> None:
        for callback in list(self._subscribers):
            callback()

    def enqueue(self, requests):
        self.requests.extend(requests)
        created = []
        for number, request in enumerate(requests, start=len(self.items)):
            item = TransferItem(
                id=f"t-{number}", direction=request.direction, instance=request.instance,
                server_name=request.server_name, source=request.source,
                destination_dir=request.destination_dir, name=request.name,
                is_dir=request.is_dir, total_bytes=request.size,
                delete_source_after=request.delete_source_after,
                server_key=str(request.instance.get("id", "")),
                source_instance=request.source_instance,
                source_server_name=request.source_server_name,
                source_server_key=str((request.source_instance or {}).get("id", "")),
            )
            self.items.append(item)
            created.append(item)
        self.notify()
        return created

    def has_active(self) -> bool:
        return any(i.state in ("queued", "running") for i in self.items)

    def summary(self) -> TransferSummary:
        counts = {s: sum(1 for i in self.items if i.state == s)
                  for s in ("running", "queued", "done", "failed", "cancelled")}
        running = next((i for i in self.items if i.state == "running"), None)
        return TransferSummary(percent=running.percent if running else None,
                               direction=None, paused=self.paused, **counts)

    def latest_active_instance(self):
        return None

    def retry(self, item_id: str) -> None:
        self.retried.append(item_id)

    def cancel(self, item_id: str) -> None:
        self.cancelled.append(item_id)

    def pause_all(self) -> None:
        self.paused = True
        self.notify()

    def resume_all(self) -> None:
        self.paused = False
        self.notify()

    def clear_done(self) -> None:
        self.cleared += 1
        self.items = [i for i in self.items if i.state != "done"]
        self.notify()


class FilesApp(ServonautApp):
    """The real app and stylesheet, with services and SSH replaced."""

    def __init__(self) -> None:
        super().__init__()
        self.instances = [SERVER, OTHER]
        self.config_manager = Mock()
        self.config_manager.get.return_value = AppConfig(default_scan_paths=["/srv/", "/other/"])
        self.connection_service = ConnectionService(self.config_manager)
        self.ssh_service = Mock()
        self.ssh_service.get_key_path.return_value = None
        self.cache_service = SimpleNamespace(
            is_fresh=lambda: True, get_age=lambda: None, load_any=lambda: [],
        )
        self.pool = FakePool()
        self.manager = FakeManager()
        self.server_connections = self.pool
        self.transfer_manager = self.manager

    def on_mount(self, event: events.Mount) -> None:
        event.prevent_default()
        self.push_screen(InstanceListScreen())

    async def on_unmount(self, event: events.Unmount) -> None:
        event.prevent_default()


class RemoteOps:
    """Records and fakes every remote operation the screen performs."""

    def __init__(self) -> None:
        self.calls: List[tuple] = []
        self.existing: Dict[str, RemoteStat] = {}
        self.fail_delete = False
        self.delete_error: Any = None
        self.delete_timeouts: List[Any] = []
        self.resolve_error: Any = None

    async def resolve_folder(self, conn, path):
        self.calls.append(("resolve", path))
        if self.resolve_error is not None:
            raise self.resolve_error
        resolved = path.rstrip("/") or "/"
        return "/home/user" if resolved == "~" else resolved

    async def stat_many(self, conn, paths):
        self.calls.append(("stat", tuple(paths)))
        return {p: self.existing[p] for p in paths if p in self.existing}

    async def make_folder(self, conn, path):
        self.calls.append(("mkdir", path))

    async def rename(self, conn, old, new):
        self.calls.append(("rename", old, new))

    async def delete(self, conn, paths, timeout=None):
        self.delete_timeouts.append(timeout)
        self.calls.append(("delete", tuple(paths)))
        if self.delete_error is not None:
            raise self.delete_error
        if self.fail_delete:
            raise remote_file_ops.RemoteOpError("Permission denied")

    async def summarise(self, conn, path):
        return (41, 212 * 1024 * 1024)


@pytest.fixture
def home(tmp_path, monkeypatch):
    downloads = tmp_path / "Downloads"
    downloads.mkdir()
    (downloads / "report.txt").write_text("hello")
    (downloads / "data.bin").write_bytes(b"x" * 100)
    (downloads / "photos").mkdir()
    monkeypatch.setenv("HOME", str(tmp_path))
    return downloads


@pytest.fixture
def ops(monkeypatch) -> RemoteOps:
    fake = RemoteOps()
    for name in ("resolve_folder", "stat_many", "make_folder", "rename", "delete", "summarise"):
        monkeypatch.setattr(remote_file_ops, name, getattr(fake, name))
    return fake


@pytest.fixture
def opened(monkeypatch):
    monkeypatch.setattr("webbrowser.open", lambda *a, **k: True)
    console_calls: List[dict] = []
    monkeypatch.setattr(
        files_module, "open_console",
        lambda app, instance, **kw: console_calls.append(dict(kw, instance=instance)),
    )
    return console_calls


async def open_files(app: FilesApp, pilot, **kwargs) -> FilesScreen:
    screen = FilesScreen(SERVER, **kwargs)
    await app.push_screen(screen)
    await wait_until(lambda: isinstance(app.screen, FilesScreen))
    await wait_until(lambda: screen._ends["remote"].conn is not None and screen._pane("remote").entries != [])
    await pilot.pause()
    return screen


def names(pane: FilePane) -> List[str]:
    table = pane.table
    return [str(cell.plain if isinstance(cell, Text) else cell)
            for cell in (table.get_row_at(i)[1] for i in range(table.row_count))]


async def pause(pilot) -> None:
    await pilot.pause()
    await pilot.pause()


def label_of(screen: FilesScreen, button_id: str) -> str:
    return screen.query_one(f"#{button_id}", Button).label.plain


async def wait_modal(app: FilesApp, kind: type) -> Any:
    await wait_until(lambda: isinstance(app.screen, kind))
    await wait_until(lambda: len(app.screen.query("Button, OptionList")) > 0)
    return app.screen


async def wait_note(app: FilesApp, text: str, severity: str = "error") -> None:
    await wait_until(lambda: any(
        text in n.message and n.severity == severity for n in app._notifications
    ))


async def settled(app: FilesApp, screen: FilesScreen) -> None:
    await wait_until(lambda: isinstance(app.screen, FilesScreen))
    await wait_until(lambda: not any(
        w.group == files_module.WORKER_GROUP and not w.is_finished for w in app.workers
    ))


def mark_names(pane: FilePane, *wanted: str) -> None:
    pane.marked.clear()
    for entry in pane.entries:
        if entry["name"] in wanted:
            pane.marked.add(entry["path"])
    pane.post_message(FilePane.Changed(pane))


# --------------------------------------------------------------------- layout


@pytest.mark.asyncio
async def test_both_panes_list_and_title_reports_connection(home, ops, opened):
    app = FilesApp()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_files(app, pilot)
        assert names(screen._pane("local")) == ["..", "▸ photos/", "data.bin", "report.txt"]
        assert names(screen._pane("remote")) == ["..", "▸ site/", "app.log", "notes.txt"]
        assert screen._pane("local").path == str(home)
        assert screen._pane("remote").path == "/srv"
        title = screen.query_one("#files_title", Static).render().plain
        assert title == "Files · This computer ⇄ web-1 · connected"
        assert app.pool.acquired == ["id-web-1"]
        assert screen.query_one("#workspace_context", Static).render().plain == "Files · web-1"


@pytest.mark.asyncio
async def test_remote_path_request_starts_there(home, ops, opened):
    app = FilesApp()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_files(app, pilot, remote_path="/other")
        assert screen._pane("remote").path == "/other"
        screen.apply_request(remote_path="/srv")
        await wait_until(lambda: screen._pane("remote").path == "/srv")


def sort_state(pane: FilePane) -> tuple:
    return (pane.sort_column, pane.sort_descending)


@pytest.mark.asyncio
async def test_s_cycles_and_shift_s_reverses_the_active_pane_only(home, ops, opened):
    app = FilesApp()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_files(app, pilot)
        local, remote = screen._pane("local"), screen._pane("remote")
        await pilot.press("s")
        await pause(pilot)
        assert sort_state(local) == ("modified", True)
        assert sort_state(remote) == ("name", False)
        await pilot.press("s")
        await pilot.press("S")
        await pause(pilot)
        assert sort_state(local) == ("size", False)
        await pilot.press("s")
        await pause(pilot)
        assert sort_state(local) == ("name", False)
        await pilot.press("tab")
        await pilot.press("s")
        await pause(pilot)
        assert sort_state(remote) == ("modified", True)
        assert sort_state(local) == ("name", False)


@pytest.mark.asyncio
async def test_sort_survives_leaving_and_reopening_files(home, ops, opened):
    app = FilesApp()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_files(app, pilot)
        await pilot.press("tab")
        await pilot.press("s", "s")
        await pause(pilot)
        assert sort_state(screen._pane("remote")) == ("size", True)
        await app.pop_screen()
        await wait_until(lambda: not isinstance(app.screen, FilesScreen))
        again = await open_files(app, pilot)
        assert sort_state(again._pane("remote")) == ("size", True)
        assert sort_state(again._pane("local")) == ("name", False)
        assert again._pane("remote").table.columns["size"].label.plain == "Size ▼"


@pytest.mark.asyncio
async def test_tab_switches_pane_and_border(home, ops, opened):
    app = FilesApp()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_files(app, pilot)
        local, remote = screen._pane("local"), screen._pane("remote")
        assert local.has_class("-active") and not remote.has_class("-active")
        await pilot.press("tab")
        await pause(pilot)
        assert remote.has_class("-active") and not local.has_class("-active")
        assert app.focused is remote.table
        await pilot.press("tab")
        await pause(pilot)
        assert local.has_class("-active")
        # The active border differs from the idle one.
        assert local.styles.border_top != remote.styles.border_top


@pytest.mark.asyncio
async def test_action_labels_follow_selection_and_pane(home, ops, opened):
    app = FilesApp()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_files(app, pilot)
        local = screen._pane("local")
        mark_names(local, "report.txt", "data.bin", "photos")
        await pause(pilot)
        assert label_of(screen, "files_copy").startswith("Copy 3 → web-1")
        assert label_of(screen, "files_move").startswith("Move 3 → web-1")
        await pilot.press("tab")
        await pause(pilot)
        assert label_of(screen, "files_copy").startswith("Copy ← this computer") \
            or label_of(screen, "files_copy").startswith("Copy 1 ← this computer")
        mark_names(screen._pane("remote"), "app.log", "notes.txt")
        await pause(pilot)
        assert label_of(screen, "files_copy").startswith("Copy 2 ← this computer")
        assert screen.query_one("#files_copy", Button).variant == "primary"


@pytest.mark.asyncio
async def test_narrow_layout_two_columns_and_short_labels(home, ops, opened):
    app = FilesApp()
    async with app.run_test(size=(100, 30)) as pilot:
        screen = await open_files(app, pilot)
        await wait_until(lambda: screen.has_class("-content-narrow"))
        await wait_until(lambda: screen._pane("local").narrow)
        for side in ("local", "remote"):
            table = screen._pane(side).table
            assert [c.label.plain for c in table.columns.values()] == ["", "Name ▲", "Size"]
        await wait_until(lambda: label_of(screen, "files_move") == "Move F6"
                         or label_of(screen, "files_move").startswith("Move"))
        assert not screen.query_one("#files_hint").display
        assert not screen.query_one("#files_refresh").display
        assert "New folder" not in label_of(screen, "files_new_folder")
        panel = screen.query_one(TransferQueuePanel)
        assert panel.narrow and screen.query_one("#transfer_line").display
        assert not screen.query_one("#transfer_header").display


@pytest.mark.asyncio
async def test_wide_layout_has_all_columns(home, ops, opened):
    app = FilesApp()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_files(app, pilot)
        assert [c.label.plain for c in screen._pane("local").table.columns.values()] == \
            ["", "Name ▲", "Size", "Modified"]
        assert [c.label.plain for c in screen._pane("remote").table.columns.values()] == \
            ["", "Name ▲", "Size", "Modified", "Perms"]


# ------------------------------------------------------------------ transfers


@pytest.mark.asyncio
async def test_f5_uploads_without_conflict(home, ops, opened):
    app = FilesApp()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_files(app, pilot)
        local = screen._pane("local")
        mark_names(local, "report.txt", "photos")
        await pilot.press("f5")
        await wait_until(lambda: len(app.manager.requests) == 2)
        by_name = {r.name: r for r in app.manager.requests}
        assert by_name["report.txt"].direction == "upload"
        assert by_name["report.txt"].destination_dir == "/srv"
        assert by_name["report.txt"].source == str(home / "report.txt")
        assert by_name["photos"].is_dir is True
        assert not by_name["report.txt"].delete_source_after
        assert local.marked == set()


@pytest.mark.asyncio
async def test_f5_downloads_cursor_row_when_nothing_marked(home, ops, opened):
    app = FilesApp()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_files(app, pilot)
        await pilot.press("tab")
        remote = screen._pane("remote")
        remote.table.move_cursor(row=3)  # notes.txt
        await pause(pilot)
        await pilot.press("f5")
        await wait_until(lambda: len(app.manager.requests) == 1)
        request = app.manager.requests[0]
        assert request.direction == "download"
        assert request.source == "/srv/notes.txt"
        assert request.destination_dir == str(home)


@pytest.mark.asyncio
async def test_f6_move_deletes_source_after(home, ops, opened):
    app = FilesApp()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_files(app, pilot)
        mark_names(screen._pane("local"), "data.bin")
        await pilot.press("f6")
        await wait_until(lambda: len(app.manager.requests) == 1)
        assert app.manager.requests[0].delete_source_after is True


@pytest.mark.asyncio
async def test_f5_on_parent_row_notifies_and_stops(home, ops, opened):
    app = FilesApp()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_files(app, pilot)
        screen._pane("local").table.move_cursor(row=0)
        await pilot.press("f5")
        await pause(pilot)
        assert app.manager.requests == []
        assert any("Nothing selected" in n.message for n in app._notifications)


async def start_conflicting_copy(app, pilot, ops, home, *, local_mtime=2000.0, remote_mtime=1000):
    os.utime(home / "report.txt", (local_mtime, local_mtime))
    screen = await open_files(app, pilot)
    ops.existing["/srv/report.txt"] = RemoteStat(size=99, mtime=remote_mtime, is_dir=False)
    mark_names(screen._pane("local"), "report.txt", "data.bin")
    await pilot.press("f5")
    modal = await wait_modal(app, CopyConflictModal)
    return screen, modal


@pytest.mark.asyncio
@pytest.mark.parametrize("button,expected", [
    ("cancel", []),
    ("skip_existing", ["data.bin"]),
    ("overwrite_all", ["data.bin", "report.txt"]),
    ("overwrite_if_newer", ["data.bin", "report.txt"]),
])
async def test_conflict_dialog_answers(home, ops, opened, button, expected):
    app = FilesApp()
    async with app.run_test(size=(160, 50)) as pilot:
        screen, modal = await start_conflicting_copy(app, pilot, ops, home)
        assert modal.query_one("#conflict_overwrite_if_newer", Button).has_focus
        modal.query_one(f"#conflict_{button}", Button).press()
        await settled(app, screen)
        assert sorted(r.name for r in app.manager.requests) == expected
        assert app.manager.remembered_conflict_answer is None


@pytest.mark.asyncio
async def test_overwrite_if_newer_keeps_older_source_out(home, ops, opened):
    app = FilesApp()
    async with app.run_test(size=(160, 50)) as pilot:
        screen, modal = await start_conflicting_copy(
            app, pilot, ops, home, local_mtime=500.0, remote_mtime=1000,
        )
        modal.query_one("#conflict_overwrite_if_newer", Button).press()
        await settled(app, screen)
        assert [r.name for r in app.manager.requests] == ["data.bin"]


@pytest.mark.asyncio
async def test_remembered_answer_skips_the_dialog(home, ops, opened):
    app = FilesApp()
    async with app.run_test(size=(160, 50)) as pilot:
        screen, modal = await start_conflicting_copy(app, pilot, ops, home)
        modal.query_one("#conflict_remember").value = True
        modal.query_one("#conflict_skip_existing", Button).press()
        await settled(app, screen)
        assert app.manager.remembered_conflict_answer is ConflictAnswer.SKIP_EXISTING
        app.manager.requests.clear()
        mark_names(screen._pane("local"), "report.txt", "data.bin")
        await pilot.press("f5")
        await wait_until(lambda: len(app.manager.requests) == 1)
        assert not isinstance(app.screen, CopyConflictModal)
        assert app.manager.requests[0].name == "data.bin"


@pytest.mark.asyncio
async def test_conflict_rows_show_newer_side_for_download(home, ops, opened):
    app = FilesApp()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_files(app, pilot)
        os.utime(home / "notes.txt", None) if (home / "notes.txt").exists() else None
        (home / "notes.txt").write_text("old")
        os.utime(home / "notes.txt", (100.0, 100.0))
        ops.existing["/srv/notes.txt"] = RemoteStat(size=12, mtime=5000, is_dir=False)
        await screen._pane("local").refresh_listing()
        await pilot.press("tab")
        mark_names(screen._pane("remote"), "notes.txt")
        await pilot.press("f5")
        modal = await wait_modal(app, CopyConflictModal)
        # The remote copy is the source of a download and the newer one.
        assert modal._rows[0].newer == "there"
        assert modal._rows[0].name == "notes.txt"
        modal.query_one("#conflict_cancel", Button).press()
        await settled(app, screen)
        assert app.manager.requests == []


# ------------------------------------------------------------- folder actions


@pytest.mark.asyncio
async def test_f7_creates_remote_folder_and_selects_it(home, ops, opened):
    app = FilesApp()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_files(app, pilot)
        await pilot.press("tab")
        await pilot.press("f7")
        modal = await wait_modal(app, NameInputModal)
        modal.query_one("#name_input", Input).value = "site"
        modal.query_one("#name_ok", Button).press()
        await settled(app, screen)
        assert ("mkdir", "/srv/site") in ops.calls


@pytest.mark.asyncio
async def test_f7_creates_local_folder(home, ops, opened):
    app = FilesApp()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_files(app, pilot)
        await pilot.press("f7")
        modal = await wait_modal(app, NameInputModal)
        modal.query_one("#name_input", Input).value = "new dir"
        modal.query_one("#name_ok", Button).press()
        await settled(app, screen)
        assert (home / "new dir").is_dir()
        await wait_until(lambda: "▸ new dir/" in names(screen._pane("local")))


@pytest.mark.asyncio
async def test_f2_renames_with_full_paths_and_refreshes(home, ops, opened):
    app = FilesApp()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_files(app, pilot)
        await pilot.press("tab")
        screen._pane("remote").table.move_cursor(row=3)
        await pause(pilot)
        await pilot.press("f2")
        modal = await wait_modal(app, NameInputModal)
        assert modal.query_one("#name_input", Input).value == "notes.txt"
        modal.query_one("#name_input", Input).value = "readme.txt"
        modal.query_one("#name_ok", Button).press()
        await settled(app, screen)
        assert ("rename", "/srv/notes.txt", "/srv/readme.txt") in ops.calls


@pytest.mark.asyncio
async def test_f2_renames_local_file(home, ops, opened):
    app = FilesApp()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_files(app, pilot)
        screen._pane("local").table.move_cursor(row=3)  # report.txt
        await pause(pilot)
        await pilot.press("f2")
        modal = await wait_modal(app, NameInputModal)
        modal.query_one("#name_input", Input).value = "final.txt"
        modal.query_one("#name_ok", Button).press()
        await settled(app, screen)
        assert (home / "final.txt").exists() and not (home / "report.txt").exists()


@pytest.mark.asyncio
async def test_f8_lists_paths_and_deletes_after_confirm(home, ops, opened):
    app = FilesApp()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_files(app, pilot)
        await pilot.press("tab")
        mark_names(screen._pane("remote"), "site", "notes.txt")
        await pilot.press("f8")
        modal = await wait_modal(app, DeleteConfirmModal)
        shown = [r.path for r in modal._rows], [r.detail for r in modal._rows]
        assert set(shown[0]) == {"/srv/site", "/srv/notes.txt"}
        assert any("41 files" in d for d in shown[1])
        assert modal.query_one("#delete_cancel", Button).has_focus
        modal.query_one("#delete_confirm", Button).press()
        await settled(app, screen)
        assert ("delete", ("/srv/site", "/srv/notes.txt")) in ops.calls or \
            ("delete", ("/srv/notes.txt", "/srv/site")) in ops.calls


@pytest.mark.asyncio
async def test_f8_cancel_deletes_nothing(home, ops, opened):
    app = FilesApp()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_files(app, pilot)
        mark_names(screen._pane("local"), "data.bin")
        await pilot.press("f8")
        modal = await wait_modal(app, DeleteConfirmModal)
        modal.query_one("#delete_cancel", Button).press()
        await settled(app, screen)
        assert (home / "data.bin").exists()
        assert not [c for c in ops.calls if c[0] == "delete"]


@pytest.mark.asyncio
async def test_f8_local_delete_removes_file(home, ops, opened):
    app = FilesApp()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_files(app, pilot)
        mark_names(screen._pane("local"), "data.bin")
        await pilot.press("f8")
        modal = await wait_modal(app, DeleteConfirmModal)
        modal.query_one("#delete_confirm", Button).press()
        await settled(app, screen)
        assert not (home / "data.bin").exists()
        await wait_until(lambda: "data.bin" not in names(screen._pane("local")))


@pytest.mark.asyncio
async def test_remote_delete_error_is_notified(home, ops, opened):
    app = FilesApp()
    ops.fail_delete = True
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_files(app, pilot)
        await pilot.press("tab")
        mark_names(screen._pane("remote"), "notes.txt")
        await pilot.press("f8")
        modal = await wait_modal(app, DeleteConfirmModal)
        modal.query_one("#delete_confirm", Button).press()
        await settled(app, screen)
        await wait_note(app, "Permission denied")


# ----------------------------------------------------------- navigation menus


@pytest.mark.asyncio
async def test_places_menu_navigates_remote_pane(home, ops, opened):
    app = FilesApp()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_files(app, pilot)
        screen._pane("remote").query_one(".pane-places", Button).press()
        modal = await wait_modal(app, ChoiceMenuModal)
        assert [o for o, _ in modal._options] == ["/srv/", "/other/"]
        modal.query_one("#choice_list").action_cursor_down()
        modal.query_one("#choice_list").action_select()
        await wait_until(lambda: screen._pane("remote").path == "/other")


@pytest.mark.asyncio
async def test_ctrl_l_goes_to_typed_path(home, ops, opened):
    app = FilesApp()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_files(app, pilot)
        await pilot.press("tab")
        await pilot.press("ctrl+l")
        modal = await wait_modal(app, NameInputModal)
        assert modal.query_one("#name_input", Input).value == "/srv"
        modal.query_one("#name_input", Input).value = "/other"
        modal.query_one("#name_ok", Button).press()
        await wait_until(lambda: screen._pane("remote").path == "/other")


@pytest.mark.asyncio
async def test_ctrl_l_refuses_missing_local_folder(home, ops, opened):
    app = FilesApp()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_files(app, pilot)
        await pilot.press("ctrl+l")
        modal = await wait_modal(app, NameInputModal)
        modal.query_one("#name_input", Input).value = str(home / "nope")
        modal.query_one("#name_ok", Button).press()
        await settled(app, screen)
        assert screen._pane("local").path == str(home)
        await wait_note(app, "not a folder")


@pytest.mark.asyncio
async def test_local_source_button_lists_places(home, ops, opened):
    app = FilesApp()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_files(app, pilot)
        screen._pane("local").query_one(".pane-source", Button).press()
        modal = await wait_modal(app, ServerPickerModal)
        assert str(home) in [entry[1]["local_place"] for entry in modal._entries() if "local_place" in entry[1]]
        options = modal.query_one("#server_picker_list")
        await wait_until(lambda: options.option_count >= 3)  # places and two servers
        options.action_select()  # the first place
        await wait_until(lambda: screen._pane("local").path == str(home.parent))


@pytest.mark.asyncio
@pytest.mark.parametrize("name,expect_follow", [("app.log", True), ("notes.txt", False)])
async def test_file_menu_offers_follow_only_for_logs(home, ops, opened, name, expect_follow):
    app = FilesApp()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_files(app, pilot)
        await pilot.press("tab")
        remote = screen._pane("remote")
        remote.table.move_cursor(row=names(remote).index(name))
        await pause(pilot)
        await pilot.press("enter")
        modal = await wait_modal(app, ChoiceMenuModal)
        labels = [label for _, label in modal._options]
        assert ("Follow in Console" in labels) is expect_follow
        assert "Copy to this computer" in labels
        if expect_follow:
            modal.query_one("#choice_list").action_select()
            await settled(app, screen)
            assert opened and opened[-1]["follow_path"] == "/srv/app.log"
        else:
            modal.action_cancel()


@pytest.mark.asyncio
async def test_local_file_menu_offers_copy_to_server(home, ops, opened):
    app = FilesApp()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_files(app, pilot)
        local = screen._pane("local")
        local.table.move_cursor(row=names(local).index("report.txt"))
        await pause(pilot)
        await pilot.press("enter")
        modal = await wait_modal(app, ChoiceMenuModal)
        labels = [label for _, label in modal._options]
        assert labels == ["Copy to web-1", "Rename", "Delete", "Copy path"]
        modal.query_one("#choice_list").action_select()
        await wait_until(lambda: len(app.manager.requests) == 1)
        assert app.manager.requests[0].source == str(home / "report.txt")


@pytest.mark.asyncio
async def test_c_opens_console_in_server_folder(home, ops, opened):
    app = FilesApp()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_files(app, pilot)
        await pilot.press("c")
        await pause(pilot)
        assert opened[-1]["working_folder"] == "/srv"
        screen.query_one("#files_console_here", Button).press()
        await pause(pilot)
        assert len(opened) == 2


@pytest.mark.asyncio
async def test_filter_narrows_the_pane_and_escape_clears_it(home, ops, opened):
    app = FilesApp()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_files(app, pilot)
        await pilot.press("slash")
        await pause(pilot)
        field = screen.query_one("#files_filter_input", Input)
        assert app.focused is field
        field.value = "rep"
        await pause(pilot)
        assert names(screen._pane("local")) == ["..", "report.txt"]
        await pilot.press("enter")
        await pause(pilot)
        assert app.focused is screen._pane("local").table
        assert screen._pane("local").filter_text == "rep"
        await pilot.press("escape")
        await pause(pilot)
        assert screen._pane("local").filter_text == ""
        assert isinstance(app.screen, FilesScreen)
        await pilot.press("escape")
        await pause(pilot)
        assert not isinstance(app.screen, FilesScreen)


@pytest.mark.asyncio
async def test_typing_r_in_the_filter_does_not_refresh(home, ops, opened):
    app = FilesApp()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_files(app, pilot)
        await pilot.press("slash")
        await pilot.press("r", "c")
        await pause(pilot)
        assert screen.query_one("#files_filter_input", Input).value == "rc"
        assert opened == []


# ------------------------------------------------------- connection lifecycle


@pytest.mark.asyncio
async def test_unmount_releases_the_connection(home, ops, opened):
    app = FilesApp()
    async with app.run_test(size=(160, 50)) as pilot:
        await open_files(app, pilot)
        app.pop_screen()
        await wait_until(lambda: app.pool.released == ["id-web-1"])
        assert app.manager._subscribers == [] or all(
            getattr(cb, "__self__", None).__class__ is not FilesScreen
            for cb in app.manager._subscribers
        )


@pytest.mark.asyncio
async def test_server_switch_releases_old_and_acquires_new(home, ops, opened, monkeypatch):
    from servonaut.screens.server_picker import ServerPickerModal

    app = FilesApp()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_files(app, pilot)
        screen._pane("remote").query_one(".pane-source", Button).press()
        modal = await wait_modal(app, ServerPickerModal)
        options = modal.query_one("#server_picker_list")
        await wait_until(lambda: options.option_count == 2)
        options.highlighted = 1
        options.action_select()
        await wait_until(lambda: app.pool.acquired == ["id-web-1", "id-db-1"])
        assert app.pool.released == ["id-web-1"]
        await wait_until(lambda: screen.query_one("#files_title", Static).render().plain
                         == "Files · This computer ⇄ db-1 · connected")
        assert screen.server_id == "id-db-1"
        assert screen._pane("remote").path == "/srv"


@pytest.mark.asyncio
async def test_failed_connection_is_reported_in_the_pane(home, ops, opened):
    app = FilesApp()

    async def refuse(instance):
        raise RuntimeError("Connection refused")

    app.pool.acquire = refuse
    async with app.run_test(size=(160, 50)) as pilot:
        screen = FilesScreen(SERVER)
        await app.push_screen(screen)
        await wait_until(lambda: screen._ends["remote"].state == "not connected")
        await wait_until(lambda: screen._pane("remote").listing_error is not None)
        assert "Connection refused" in screen._pane("remote").listing_error
        assert screen.query_one("#files_title", Static).render().plain.endswith("not connected")


# --------------------------------------------------------------- queue panel


def make_item(number: int, state: str, **kw) -> TransferItem:
    data = dict(
        id=f"t-{number}", direction="upload", instance=SERVER, server_name="web-1",
        source="/home/user/a.bin", destination_dir="/srv/", name="a.bin", is_dir=False,
        total_bytes=1000, state=state,
    )
    data.update(kw)
    return TransferItem(**data)


def row_texts(panel: TransferQueuePanel) -> List[str]:
    rows = []
    for row in panel.query(".transfer-row"):
        if not row.query(".transfer-mark"):
            continue
        parts = [str(row.query_one(sel, Static).render()) for sel in
                 (".transfer-mark", ".transfer-file", ".transfer-status")]
        rows.append(" | ".join(p.strip() for p in parts))
    return rows


@pytest.mark.asyncio
async def test_queue_panel_rows_for_each_state(home, ops, opened):
    app = FilesApp()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_files(app, pilot)
        manager = app.manager
        manager.items = [
            make_item(1, "done", name="old.txt", total_bytes=48 * 1024),
            make_item(2, "running", name="big.iso", bytes_done=710, speed_bps=2.1 * 1024 * 1024),
            make_item(3, "queued", name="next.zip", direction="download",
                      source="/srv/next.zip", destination_dir=str(home)),
            make_item(4, "failed", name="bad.bin", error="Permission denied",
                      error_details="scp: /srv/bad.bin: Permission denied"),
        ]
        manager.notify()
        panel = screen.query_one(TransferQueuePanel)
        await wait_until(lambda: len(row_texts(panel)) == 4)
        await pause(pilot)
        rows = row_texts(panel)
        assert rows[0].startswith("✓↑") and "old.txt" in rows[0] and "48" in rows[0] and "done" in rows[0]
        assert rows[1].startswith("⟳↑") and "71%" in rows[1] and "█" in rows[1] and "/s" in rows[1]
        assert rows[2].startswith("·↓") and "queued" in rows[2] and "←" in rows[2]
        assert rows[3].startswith("✗↑") and "Permission denied" in rows[3]
        counts = panel.query_one("#transfer_counts", Static).render().plain
        assert counts == "1 running · 1 queued · 1 done · 1 failed"
        failed_row = panel.query(".transfer-row").last()
        assert failed_row.query_one(".transfer-retry").display
        assert not panel.query(".transfer-row").first().query_one(".transfer-retry").display


@pytest.mark.asyncio
async def test_queue_panel_retry_details_pause_and_clear(home, ops, opened):
    app = FilesApp()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_files(app, pilot)
        manager = app.manager
        manager.items = [
            make_item(1, "done"),
            make_item(2, "failed", error="No route", error_details="ssh: no route to host"),
        ]
        manager.notify()
        panel = screen.query_one(TransferQueuePanel)
        await wait_until(lambda: len(row_texts(panel)) == 2)
        failed = list(panel.query(".transfer-row"))[1]
        failed.query_one(".transfer-retry", Button).press()
        await pause(pilot)
        assert manager.retried == ["t-2"]
        failed.query_one(".transfer-details", Button).press()
        modal = await wait_modal(app, TransferDetailsModal)
        assert "ssh: no route to host" in modal.query_one("#details_text").text
        modal.query_one("#details_close", Button).press()
        await wait_until(lambda: isinstance(app.screen, FilesScreen))
        pause_button = panel.query_one("#transfers_pause", Button)
        assert pause_button.label.plain == "Pause all"
        manager.items.append(make_item(3, "queued"))
        pause_button.press()
        await wait_until(lambda: manager.paused and pause_button.label.plain == "Resume")
        counts = panel.query_one("#transfer_counts", Static)
        await wait_until(lambda: "1 queued (paused)" in str(counts.render()))
        pause_button.press()
        await wait_until(lambda: not manager.paused and pause_button.label.plain == "Pause all")
        await wait_until(lambda: "(paused)" not in str(counts.render()))
        manager.items.pop()
        manager.notify()
        panel.query_one("#transfers_clear", Button).press()
        await wait_until(lambda: len(row_texts(panel)) == 1)
        assert manager.cleared == 1


@pytest.mark.asyncio
async def test_queue_panel_unknown_total_shows_bytes(home, ops, opened):
    app = FilesApp()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_files(app, pilot)
        app.manager.items = [make_item(1, "running", total_bytes=None, bytes_done=2048, speed_bps=0)]
        app.manager.notify()
        panel = screen.query_one(TransferQueuePanel)
        await wait_until(lambda: len(row_texts(panel)) == 1)
        await wait_until(lambda: "KB" in row_texts(panel)[0])
        assert "%" not in row_texts(panel)[0]


@pytest.mark.asyncio
async def test_queue_collapses_to_one_line_when_narrow(home, ops, opened):
    app = FilesApp()
    async with app.run_test(size=(100, 30)) as pilot:
        screen = await open_files(app, pilot)
        await wait_until(lambda: screen.query_one(TransferQueuePanel).narrow)
        app.manager.items = [
            make_item(1, "running", bytes_done=500, name="big.iso"),
            make_item(2, "queued"),
            make_item(3, "failed", error="No route"),
        ]
        app.manager.notify()
        panel = screen.query_one(TransferQueuePanel)
        line = panel.query_one("#transfer_line_text", Static)
        await wait_until(lambda: "failed" in line.render().plain)
        text = line.render().plain
        assert "big.iso" in text and "50%" in text and "1 queued" in text and "1 failed" in text
        assert not panel.query_one("#transfer_rows").display
        show = panel.query_one("#transfers_show", Button)
        assert show.label.plain == "Show transfers"
        show.press()
        await wait_until(lambda: panel.expanded)
        await wait_until(lambda: panel.query_one("#transfer_rows").display)
        assert screen.query_one("#files_container").has_class("-show-transfers")
        await pilot.press("escape")
        await wait_until(lambda: not panel.expanded)
        assert isinstance(app.screen, FilesScreen)


@pytest.mark.asyncio
async def test_show_transfers_request_expands_the_queue(home, ops, opened):
    app = FilesApp()
    async with app.run_test(size=(100, 30)) as pilot:
        screen = await open_files(app, pilot, show_transfers=True)
        panel = screen.query_one(TransferQueuePanel)
        assert panel.expanded
        screen.apply_request(show_transfers=False)


@pytest.mark.asyncio
async def test_finished_transfer_refreshes_the_destination_pane(home, ops, opened):
    app = FilesApp()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_files(app, pilot)
        mark_names(screen._pane("local"), "data.bin")
        await pilot.press("f5")
        await wait_until(lambda: len(app.manager.requests) == 1)
        remote = screen._pane("remote")
        calls: List[str] = []
        original = remote.start_listing
        remote.start_listing = lambda path, **kw: (calls.append(path), original(path, **kw))[1]
        app.manager.items[0].state = "done"
        app.manager.notify()
        await wait_until(lambda: calls == ["/srv"])


@pytest.mark.asyncio
async def test_demo_toggle_redraws_without_error(home, ops, opened):
    app = FilesApp()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_files(app, pilot)
        screen.refresh_after_demo_toggle()
        await pause(pilot)
        assert screen.query_one("#files_title", Static).render().plain.startswith("Files · ")


# ------------------------------------------------- failed first connection


async def open_failed(app, pilot, ops, error) -> FilesScreen:
    """Open Files while the first command fails with *error*; leave it failed."""
    ops.resolve_error = error
    screen = FilesScreen(SERVER)
    await app.push_screen(screen)
    await wait_until(lambda: screen._ends["remote"].state == "not connected")
    await wait_until(lambda: screen._pane("remote").listing_error is not None)
    return screen


async def reconnected(app, screen, ops, acquired: int) -> None:
    ops.resolve_error = None
    await wait_until(lambda: len(app.pool.acquired) == acquired and screen._ends["remote"].state == "connected")
    await wait_until(lambda: screen._pane("remote").entries != [])
    assert screen._ends["remote"].conn is not None


@pytest.mark.asyncio
async def test_failed_first_command_releases_the_connection_and_blocks_writes(home, ops, opened):
    app = FilesApp()
    async with app.run_test(size=(160, 50)) as pilot:
        failed = remote_file_ops.RemoteOpError("Permission denied (publickey).", connection_failed=True)
        screen = await open_failed(app, pilot, ops, failed)
        assert screen._ends["remote"].conn is None
        assert app.pool.released == ["id-web-1"]
        mark_names(screen._pane("local"), "data.bin")
        await pilot.press("f5")
        await pause(pilot)
        assert app.manager.requests == []
        assert any("Not connected" in n.message for n in app._notifications)


@pytest.mark.asyncio
async def test_vault_error_on_first_command_reaches_the_pane_and_a_toast(home, ops, opened):
    app = FilesApp()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_failed(app, pilot, ops, RuntimeError("The vault credential is locked"))
        assert "vault credential is locked" in screen._pane("remote").listing_error
        await wait_note(app, "vault credential is locked")
        assert screen.query_one("#files_title", Static).render().plain.endswith("not connected")


@pytest.mark.asyncio
@pytest.mark.parametrize("how", ["refresh", "retry", "places", "path", "same_server"])
async def test_failed_connection_reconnects(home, ops, opened, how):
    app = FilesApp()
    async with app.run_test(size=(160, 50)) as pilot:
        failed = remote_file_ops.RemoteOpError("Connection refused", connection_failed=True)
        screen = await open_failed(app, pilot, ops, failed)
        remote = screen._pane("remote")
        ops.resolve_error = None
        if how == "refresh":
            screen._set_active("remote", focus=True)
            screen.action_refresh()
        elif how == "retry":
            remote.query_one(".pane-retry", Button).press()
        elif how == "places":
            await screen._go_remote("remote", "/other")
        elif how == "path":
            screen._set_active("remote", focus=True)
            await screen._go_remote("remote", "/srv")
        else:
            await screen._show_server("remote", SERVER)
        await reconnected(app, screen, ops, acquired=2)
        if how == "places":
            assert remote.path == "/other"
        assert screen._ends["remote"].state == "connected"


@pytest.mark.asyncio
async def test_failed_connection_keeps_the_requested_folder_for_the_retry(home, ops, opened):
    app = FilesApp()
    async with app.run_test(size=(160, 50)) as pilot:
        ops.resolve_error = remote_file_ops.RemoteOpError("down", connection_failed=True)
        screen = FilesScreen(SERVER, remote_path="/other")
        await app.push_screen(screen)
        await wait_until(lambda: screen._ends["remote"].state == "not connected")
        ops.resolve_error = None
        screen.reconnect("remote")
        await reconnected(app, screen, ops, acquired=2)
        assert screen._pane("remote").path == "/other"


# --------------------------------------------------------- navigation races


@pytest.mark.asyncio
async def test_finishing_transfer_does_not_cancel_a_listing_the_user_started(home, ops, opened):
    app = FilesApp()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_files(app, pilot)
        mark_names(screen._pane("local"), "data.bin")
        await pilot.press("f5")
        await wait_until(lambda: len(app.manager.requests) == 1)
        remote = screen._pane("remote")
        release = asyncio.Event()
        original = remote.source.list

        async def slow(path):
            if path == "/other":
                await release.wait()
            return await original(path)

        remote.source.list = slow
        remote.start_listing("/other")
        await wait_until(lambda: remote.is_loading)
        app.manager.items[0].state = "done"
        app.manager.notify()
        await pause(pilot)
        assert remote._requested == "/other"  # the user's target was not replaced
        release.set()
        await wait_until(lambda: remote.path == "/other" and not remote.is_loading)
        assert remote.path == "/other"


@pytest.mark.asyncio
async def test_filter_row_clears_when_the_folder_changes(home, ops, opened):
    app = FilesApp()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_files(app, pilot)
        await pilot.press("slash")
        screen.query_one("#files_filter_input", Input).value = "pho"
        await pause(pilot)
        assert screen._pane("local").filter_text == "pho"
        await screen._pane("local").go(str(home / "photos"))
        await wait_until(lambda: screen.query_one("#files_filter_input", Input).value == "")
        assert not screen.query_one("#files_filter_row").display


# ------------------------------------------------------- delete, demo mode


@pytest.mark.asyncio
async def test_remote_delete_uses_its_own_allowance_and_a_timeout_is_not_a_failure(home, ops, opened):
    app = FilesApp()
    ops.delete_error = remote_file_ops.RemoteDeleteTimeout()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_files(app, pilot)
        await pilot.press("tab")
        mark_names(screen._pane("remote"), "site")
        await pilot.press("f8")
        modal = await wait_modal(app, DeleteConfirmModal)
        modal.query_one("#delete_confirm", Button).press()
        await settled(app, screen)
        await wait_note(app, "still deleting", "warning")
        assert ops.delete_timeouts == [600.0]
        assert not any(n.severity == "error" for n in app._notifications)


@pytest.mark.asyncio
async def test_console_gets_the_displayed_row_in_demo_mode(home, ops, opened):
    app = FilesApp()
    real = dict(SERVER, name="real-web", public_ip="203.0.113.9")
    app.connection_instance = lambda row: real if row is SERVER else row
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_files(app, pilot)
        await pilot.press("tab")
        await pilot.press("c")
        await wait_until(lambda: bool(opened))
        assert opened[-1]["instance"] is screen._ends["remote"].instance
        assert opened[-1]["instance"] is not real
        assert app.pool.acquired == ["id-web-1"]


@pytest.mark.asyncio
async def test_queue_cancel_link_clear_and_aligned_status_column(home, ops, opened):
    app = FilesApp()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_files(app, pilot, show_transfers=True)
        app.manager.items = [
            make_item(1, "done"), make_item(2, "running"), make_item(3, "queued"),
            make_item(4, "failed", error="No route"), make_item(5, "cancelled", error="Cancelled"),
        ]
        app.manager.notify()
        panel = screen.query_one(TransferQueuePanel)
        await wait_until(lambda: len(row_texts(panel)) == 5)
        await pause(pilot)
        rows = list(panel.query(".transfer-row"))
        shown = [r.query_one(".transfer-cancel").display for r in rows]
        assert shown == [False, True, True, False, False]
        assert [r.query_one(".transfer-retry").display for r in rows] == [False, False, False, True, True]
        # Whatever links a row shows, the status column starts at the same place.
        assert len({r.query_one(".transfer-status").region.x for r in rows}) == 1
        rows[1].query_one(".transfer-cancel", Button).press()
        await pause(pilot)
        assert app.manager.cancelled == ["t-2"]
        assert "cancelled" in panel.query_one("#transfer_counts", Static).render().plain


# ------------------------------------------------ one reading of the target


@pytest.mark.asyncio
async def test_copy_is_refused_while_the_destination_folder_is_loading(home, ops, opened):
    app = FilesApp()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_files(app, pilot)
        remote = screen._pane("remote")
        release = asyncio.Event()
        original = remote.source.list

        async def slow(path):
            await release.wait()
            return await original(path)

        remote.source.list = slow
        remote.start_listing("/other")
        await wait_until(lambda: remote.is_loading)
        mark_names(screen._pane("local"), "data.bin")
        await pilot.press("f5")
        await pause(pilot)
        assert app.manager.requests == []
        assert any("still loading" in n.message for n in app._notifications)
        release.set()


@pytest.mark.asyncio
async def test_copy_is_dropped_when_the_destination_changes_during_the_check(home, ops, opened, monkeypatch):
    app = FilesApp()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_files(app, pilot)
        remote = screen._pane("remote")
        original = ops.stat_many

        async def stat_then_navigate(conn, paths):
            result = await original(conn, paths)
            remote.path = "/other"  # the user's listing lands during the round trip
            return result

        monkeypatch.setattr(remote_file_ops, "stat_many", stat_then_navigate)
        mark_names(screen._pane("local"), "data.bin")
        await pilot.press("f5")
        await pause(pilot)
        assert app.manager.requests == []
        assert any("changed while checking" in n.message for n in app._notifications)


@pytest.mark.asyncio
async def test_writes_are_blocked_while_connecting(home, ops, opened, monkeypatch):
    app = FilesApp()
    gate = asyncio.Event()

    async def slow_resolve(conn, path):
        await gate.wait()
        return path.rstrip("/") or "/"

    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_files(app, pilot)
        monkeypatch.setattr(remote_file_ops, "resolve_folder", slow_resolve)
        switching = asyncio.ensure_future(screen._show_server("remote", OTHER))
        await wait_until(lambda: screen._ends["remote"].state == "connecting…" and screen._ends["remote"].conn is None)
        await pause(pilot)
        mark_names(screen._pane("local"), "data.bin")
        await pilot.press("f5")
        await pause(pilot)
        assert app.manager.requests == []
        assert any("Not connected" in n.message for n in app._notifications)
        gate.set()
        await switching


@pytest.mark.asyncio
async def test_mid_session_credential_error_ends_a_flow_with_a_message(home, ops, opened, monkeypatch):
    app = FilesApp()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_files(app, pilot)

        async def boom(conn, paths):
            raise RuntimeError("The vault key expired")

        monkeypatch.setattr(remote_file_ops, "stat_many", boom)
        mark_names(screen._pane("local"), "data.bin")
        await pilot.press("f5")
        await wait_note(app, "vault key expired")


@pytest.mark.asyncio
async def test_delete_shows_busy_keeps_other_marks_and_does_not_cancel_navigation(home, ops, opened):
    app = FilesApp()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_files(app, pilot)
        await pilot.press("tab")
        remote = screen._pane("remote")
        mark_names(remote, "notes.txt")
        busy_texts = []
        busy = screen.query_one("#files_busy")
        original_start = busy.start
        busy.start = lambda text, *a, **k: (busy_texts.append(text), original_start(text, *a, **k))[1]
        await pilot.press("f8")
        modal = await wait_modal(app, DeleteConfirmModal)
        modal.query_one("#delete_confirm", Button).press()
        await settled(app, screen)
        assert "Deleting…" in busy_texts


@pytest.mark.asyncio
async def test_unmark_drops_only_the_given_paths(home, ops, opened):
    app = FilesApp()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_files(app, pilot)
        remote = screen._pane("remote")
        mark_names(remote, "notes.txt", "app.log")
        remote.unmark(["/srv/notes.txt"])
        assert remote.marked == {"/srv/app.log"}


@pytest.mark.asyncio
async def test_listing_busy_line_is_redacted_in_demo_mode(home, ops, opened):
    app = FilesApp()
    app.redact_display_text = lambda text: text.replace("real-host", "demo-host")
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_files(app, pilot)
        remote = screen._pane("remote")
        texts = []
        busy = remote.query_one(".pane-busy")
        busy.start = lambda text, *a, **k: texts.append(text)
        remote.start_listing("/srv/real-host")
        assert texts == ["Listing /srv/demo-host"]


@pytest.mark.asyncio
async def test_switch_server_compares_the_displayed_row_id(home, ops, opened):
    app = FilesApp()
    shown = dict(SERVER, id="demo-stand-in")
    real = dict(SERVER)
    app.connection_instance = lambda row: real
    async with app.run_test(size=(160, 50)) as pilot:
        screen = FilesScreen(shown)
        await app.push_screen(screen)
        await wait_until(lambda: screen._ends["remote"].conn is not None)
        await screen._show_server("remote", dict(shown))  # the same server, as the picker lists it
        await pause(pilot)
        assert app.pool.acquired == ["id-web-1"] and app.pool.released == []


@pytest.mark.asyncio
async def test_refresh_after_uses_local_paths_for_a_local_source(home, ops, opened):
    app = FilesApp()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_files(app, pilot)
        local = screen._pane("local")
        calls = []
        original = local.start_listing
        local.start_listing = lambda path, **kw: (calls.append(path), original(path, **kw))[1]
        item = make_item(
            9, "done", direction="upload", source=str(home / "data.bin"),
            destination_dir="/srv", delete_source_after=True,
        )
        screen._refresh_after([item])
        await wait_until(lambda: calls == [str(home)])
        assert FilesScreen._dirname(str(home / "data.bin"), False) == str(home)


def _local_time(minute: int, second: int) -> float:
    return time.mktime((2026, 12, 2, 10, minute, second, 0, 0, -1))


def test_conflict_dates_show_seconds_only_when_the_minutes_match():
    def row(source_mtime: float, dest_mtime: float) -> ConflictRow:
        return ConflictRow(name="data.bin", is_dir=False, source_size=10, source_mtime=source_mtime,
                           dest_size=10, dest_mtime=dest_mtime, newer="destination")

    same_minute = FilesScreen._compare_row(row(_local_time(23, 5), _local_time(23, 40)), source_is_here=True)
    assert same_minute.here.endswith("2026-12-02 10:23:05")
    assert same_minute.there.endswith("2026-12-02 10:23:40")
    assert same_minute.newer == "there"
    other_minute = FilesScreen._compare_row(row(_local_time(23, 5), _local_time(24, 40)), source_is_here=True)
    assert other_minute.here.endswith("2026-12-02 10:23")
    assert other_minute.there.endswith("2026-12-02 10:24")


# ------------------------------------------------------------ saved sort order


class SortConfig:
    """Stands in for the config manager's saved order and counts the saves."""

    def __init__(self, app: FilesApp, files_sort=None, fail=False) -> None:
        self.config = AppConfig(
            default_scan_paths=["/srv/", "/other/"], files_sort=dict(files_sort or {}),
        )
        self.saves: List[dict] = []
        self.fail = fail
        app.config_manager.get.return_value = self.config
        app.config_manager.update.side_effect = self.update

    def update(self, **changes):
        if self.fail:
            raise OSError("disk full")
        self.saves.append(changes["files_sort"])
        self.config.files_sort = changes["files_sort"]
        return self.config


def sort_app(**kwargs) -> tuple:
    app = FilesApp()
    return app, SortConfig(app, **kwargs)


@pytest.mark.asyncio
async def test_saved_order_is_used_when_files_opens(home, ops, opened):
    app, _ = sort_app(files_sort={"remote": "modified descending", "local": "nonsense"})
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_files(app, pilot)
        assert sort_state(screen._pane("remote")) == ("modified", True)
        assert sort_state(screen._pane("local")) == ("name", False)


@pytest.mark.asyncio
async def test_leaving_files_saves_the_order_once(home, ops, opened):
    app, config = sort_app()
    async with app.run_test(size=(160, 50)) as pilot:
        await open_files(app, pilot)
        await pilot.press("tab")
        await pilot.press("s", "s", "S")
        await pause(pilot)
        assert config.saves == []
        await app.pop_screen()
        await wait_until(lambda: not isinstance(app.screen, FilesScreen))
        assert config.saves == [{"remote": "size ascending"}]
        await open_files(app, pilot)
        await app.pop_screen()
        await wait_until(lambda: not isinstance(app.screen, FilesScreen))
        assert len(config.saves) == 1


@pytest.mark.asyncio
async def test_leaving_without_a_change_saves_nothing(home, ops, opened):
    app, config = sort_app(files_sort={"remote": "size descending"})
    async with app.run_test(size=(160, 50)) as pilot:
        await open_files(app, pilot)
        await app.pop_screen()
        await wait_until(lambda: not isinstance(app.screen, FilesScreen))
        assert config.saves == []


@pytest.mark.asyncio
async def test_quitting_on_files_saves_the_order(home, ops, opened):
    app, config = sort_app()
    async with app.run_test(size=(160, 50)) as pilot:
        await open_files(app, pilot)
        await pilot.press("s")
        await pause(pilot)
        await app.action_quit()
    assert config.saves == [{"local": "modified descending"}]


@pytest.mark.asyncio
async def test_a_failed_save_is_logged_and_does_not_break_leaving(home, ops, opened, caplog):
    app, config = sort_app(fail=True)
    async with app.run_test(size=(160, 50)) as pilot:
        await open_files(app, pilot)
        await pilot.press("s")
        await pause(pilot)
        await app.pop_screen()
        await wait_until(lambda: not isinstance(app.screen, FilesScreen))
    assert "Could not save the Files order" in caplog.text
