"""Screenshots of the Files screen between two servers.

The left pane shows db-1 and the right pane web-1; the queue holds a running
relay, a finished one and a failed one. Everything reuses the helpers of
``test_screens`` so the fakes (pool, remote folders, clock) stay in one place.
"""

from __future__ import annotations

from typing import Any

import pytest

from . import _harness
from .test_screens import (
    _fake_remote,
    _files_app_class,
    _make_local_files,
    _pin_time_zone,
    _run,
)

sizes = pytest.mark.parametrize("size", list(_harness.SIZES))

_SOURCE = "db-1"
_TARGET = "web-1"
_FOLDER = "/srv"


def _relay_items() -> list:
    """One running, one done and one failed server-to-server transfer."""
    from servonaut.services.transfer_queue import TransferItem

    source = {"id": f"id-{_SOURCE}", "name": _SOURCE}
    target = {"id": f"id-{_TARGET}", "name": _TARGET}

    def item(number: int, name: str, **fields: Any) -> TransferItem:
        return TransferItem(
            id=f"r-{number}", direction="relay", instance=target, server_name=_TARGET,
            source=f"{_FOLDER}/{name}", destination_dir=_FOLDER, name=name, is_dir=False,
            source_instance=source, source_server_name=_SOURCE,
            source_server_key=source["id"], server_key=target["id"], **fields,
        )

    return [
        item(1, "app.log", total_bytes=2_097_152, bytes_done=796_917, speed_bps=25_270_681.0,
             state="running"),
        item(2, "notes.txt", total_bytes=12_288, bytes_done=12_288, state="done"),
        item(3, "report.txt", total_bytes=1_024, state="failed",
             error=f"{_TARGET}: No space left on device",
             error_details="tar: report.txt: Cannot write: No space left on device"),
    ]


def _app_class() -> type:
    base = _files_app_class()

    class RelaySnapshotApp(base):  # type: ignore[valid-type, misc]
        def _init_services(self) -> None:
            super()._init_services()
            self.transfer_manager.items = _relay_items()

    return RelaySnapshotApp


def _row_named(pilot: Any, name: str) -> dict:
    """The displayed row of the server called *name* (demo mode shows stand-ins)."""
    real = getattr(pilot.app, "_instances_pristine", None) or pilot.app.instances
    index = next(i for i, row in enumerate(real) if row.get("name") == name)
    return pilot.app.instances[index]


async def _open_two_servers(pilot: Any) -> Any:
    from servonaut.screens.files import FilesScreen

    screen = FilesScreen(_row_named(pilot, _TARGET), remote_path=_FOLDER)
    await pilot.app.push_screen(screen)
    await _harness.wait_for_screen(pilot, "FilesScreen")
    await _harness.wait_until(
        pilot, lambda: screen._ends["remote"].conn is not None and screen._pane("remote").entries,
        "the right pane",
    )
    await screen._show_server("local", _row_named(pilot, _SOURCE))
    await _harness.wait_until(
        pilot, lambda: screen._ends["local"].conn is not None, "the left server",
    )
    await screen._go_remote("local", _FOLDER)
    await _harness.wait_until(
        pilot, lambda: screen._pane("local").entries and screen._pane("local").path == _FOLDER,
        "the left listing",
    )
    await pilot.pause()
    return screen


def _mark_left(screen: Any, *names: str) -> None:
    from servonaut.widgets.file_pane import FilePane

    pane = screen._pane("local")
    pane.marked = {e["path"] for e in pane.entries if e["name"] in names}
    pane.post_message(FilePane.Changed(pane))
    pane.start_listing(pane.path, keep_cursor=True)


def _capture(
    screen_snapshot: Any, monkeypatch: pytest.MonkeyPatch, home: Any, size: str,
    after: Any, demo: bool = False,
) -> None:
    _pin_time_zone(monkeypatch)
    _fake_remote(monkeypatch)
    _make_local_files(home)

    async def scenario(pilot: Any) -> None:
        screen = await _open_two_servers(pilot)
        _mark_left(screen, "report.txt")
        await pilot.pause()
        await after(pilot, screen)

    screen_snapshot(_app_class()(demo=demo), _harness.SIZES[size], _run(scenario))


async def _nothing(pilot: Any, screen: Any) -> None:
    del pilot, screen


@sizes
def test_files_two_servers(
    screen_snapshot: Any, monkeypatch: pytest.MonkeyPatch, empty_home: Any, size: str,
) -> None:
    """db-1 left, web-1 right, one marked entry and a relay queue."""
    _capture(screen_snapshot, monkeypatch, empty_home, size, _nothing)


@sizes
def test_files_two_servers_demo_mode(
    screen_snapshot: Any, monkeypatch: pytest.MonkeyPatch, empty_home: Any, size: str,
) -> None:
    """The same scene in demo mode: no real name or path is visible."""
    _capture(screen_snapshot, monkeypatch, empty_home, size, _nothing, demo=True)


@sizes
def test_files_source_menu(
    screen_snapshot: Any, monkeypatch: pytest.MonkeyPatch, empty_home: Any, size: str,
) -> None:
    """The left pane's source menu: this computer's places, then the servers."""

    async def after(pilot: Any, screen: Any) -> None:
        screen._spawn(screen._pick_source(screen._pane("local")), "files_pick_source")
        await _harness.wait_for_screen(pilot, "ServerPickerModal")

    _capture(screen_snapshot, monkeypatch, empty_home, size, after)


@sizes
def test_files_move_confirm(
    screen_snapshot: Any, monkeypatch: pytest.MonkeyPatch, empty_home: Any, size: str,
) -> None:
    """The move dialog between two servers: both paths, the items, the bytes."""
    from servonaut.screens.files_dialogs import MoveConfirmModal, MoveRow

    async def after(pilot: Any, screen: Any) -> None:
        rows = [
            MoveRow(f"{_FOLDER}/releases/current", "folder · 41 files · 2.2 GB"),
            MoveRow(f"{_FOLDER}/releases/notes.txt", "12.0 KB"),
        ]
        modal = MoveConfirmModal(
            rows, f"{_SOURCE}:{_FOLDER}/releases", f"{_TARGET}:{_FOLDER}",
            "About 2.2 GB down and 2.2 GB up cross this computer.",
        )
        await pilot.app.push_screen(modal)
        await _harness.wait_for_screen(pilot, "MoveConfirmModal")

    _capture(screen_snapshot, monkeypatch, empty_home, size, after)
