"""Server-to-server Files dialogs: source menu, move confirmation, queue rows."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any, List

import pytest
from textual.widgets import Button, OptionList, Static

from servonaut.screens.files_dialogs import MoveConfirmModal, MoveRow
from servonaut.screens.server_picker import ServerPickerModal
from servonaut.widgets.transfer_queue_panel import _direction_text, where_text
from tests._async_bounds import wait_until
from tests.test_tool_dialogs import DialogHost, _open, _text

pytestmark = pytest.mark.asyncio

SERVERS = [
    {"id": "i-1", "name": "web-1", "provider": "aws", "state": "running"},
    {"id": "i-2", "name": "db-1", "provider": "aws", "state": "stopped"},
]
PLACES = [("Home", "/home/user"), ("Downloads", "/home/user/Downloads")]


def _labels(app: DialogHost) -> List[str]:
    option_list = app.screen.query_one("#server_picker_list", OptionList)
    return [str(option_list.get_option_at_index(i).prompt) for i in range(option_list.option_count)]


def _pick(app: DialogHost, index: int) -> None:
    option_list = app.screen.query_one("#server_picker_list", OptionList)
    option_list.highlighted = index
    option_list.action_select()


async def test_picker_lists_places_before_servers() -> None:
    app = DialogHost()
    async with app.run_test(size=(160, 50)) as pilot:
        await _open(pilot, ServerPickerModal(SERVERS, "i-1", places=PLACES, title="Show in this pane"))
        assert _text(app.screen.query_one("#server_picker_title", Static)) == "Show in this pane"
        labels = _labels(app)
        assert labels[0] == "This computer · Home"
        assert labels[1] == "This computer · Downloads"
        assert labels[2] == "web-1 · aws · running  (current)"
        assert labels[3] == "db-1 · aws · stopped"


async def test_picker_filter_applies_to_places_and_servers() -> None:
    app = DialogHost()
    async with app.run_test(size=(160, 50)) as pilot:
        await _open(pilot, ServerPickerModal(SERVERS, places=PLACES))
        app.screen._apply_filter("down")
        assert _labels(app) == ["This computer · Downloads"]
        app.screen._apply_filter("db-")
        assert _labels(app) == ["db-1 · aws · stopped"]


async def test_picker_returns_place_or_row() -> None:
    app = DialogHost()
    async with app.run_test(size=(160, 50)) as pilot:
        results = await _open(pilot, ServerPickerModal(SERVERS, places=PLACES))
        _pick(app, 1)
        await wait_until(lambda: bool(results))
        assert results == [{"local_place": "/home/user/Downloads"}]
    app = DialogHost()
    async with app.run_test(size=(160, 50)) as pilot:
        results = await _open(pilot, ServerPickerModal(SERVERS, places=PLACES))
        _pick(app, 3)
        await wait_until(lambda: bool(results))
        assert results == [SERVERS[1]]


async def test_picker_without_places_lists_only_servers() -> None:
    app = DialogHost()
    async with app.run_test(size=(160, 50)) as pilot:
        await _open(pilot, ServerPickerModal(SERVERS))
        assert _text(app.screen.query_one("#server_picker_title", Static)) == "Switch server"
        assert len(_labels(app)) == 2
        assert not any(label.startswith("This computer") for label in _labels(app))


def _move() -> MoveConfirmModal:
    rows = [MoveRow("/srv/app/data", "folder · 2.2 GB"), MoveRow("/srv/app/a b.txt", "1 KB")]
    return MoveConfirmModal(
        rows, "db-1:/srv/app", "web-1:/srv/www",
        "About 2.2 GB down and 2.2 GB up cross this computer.",
    )


async def test_move_confirm_shows_paths_items_and_crossing() -> None:
    app = DialogHost()
    async with app.run_test(size=(160, 50)) as pilot:
        await _open(pilot, _move())
        screen = app.screen
        assert _text(screen.query_one("#move_title", Static)) == "Move 2 items?"
        assert _text(screen.query_one("#move_from", Static)) == "From db-1:/srv/app"
        assert _text(screen.query_one("#move_to", Static)) == "To web-1:/srv/www"
        paths = [_text(w) for w in screen.query(".move-path").results(Static)]
        assert paths == ["/srv/app/data", "/srv/app/a b.txt"]
        crossing = _text(screen.query_one("#move_crossing", Static))
        assert crossing.startswith("About 2.2 GB down and 2.2 GB up")
        assert crossing.endswith("The originals are deleted after each item has arrived.")
        assert str(screen.query_one("#move_confirm", Button).label) == "Move 2 items"
        assert screen.focused.id == "move_cancel"


async def test_move_confirm_answers() -> None:
    for action, expected in (("escape", False), ("move_cancel", False), ("move_confirm", True)):
        app = DialogHost()
        async with app.run_test(size=(160, 50)) as pilot:
            results = await _open(pilot, _move())
            if action == "escape":
                await pilot.press("escape")
            else:
                app.screen.query_one(f"#{action}", Button).press()
            await wait_until(lambda: bool(results))
            assert results == [expected]


async def test_move_confirm_fits_100x30() -> None:
    app = DialogHost()
    async with app.run_test(size=(100, 30)) as pilot:
        await _open(pilot, _move())
        region = app.screen.query_one("#move_container").region
        assert region.right <= 100 and region.bottom <= 30
        assert app.screen.query_one("#move_confirm", Button).region.bottom <= 30


def _demo_app() -> DialogHost:
    app = DialogHost()
    app.redact_display_text = lambda text: text.replace("real-host", "demo-host")
    return app


async def test_demo_mode_hides_names_in_both_dialogs() -> None:
    app = _demo_app()
    servers = [{"id": "i-1", "name": "real-host", "provider": "aws", "state": "running"}]
    async with app.run_test(size=(160, 50)) as pilot:
        await _open(pilot, ServerPickerModal(servers, places=[("real-host dir", "/x")]))
        labels = " ".join(_labels(app))
        assert "demo-host" in labels and "real-host" not in labels
    app = _demo_app()
    async with app.run_test(size=(160, 50)) as pilot:
        modal = MoveConfirmModal(
            [MoveRow("/srv/real-host/a", "1 KB")], "real-host:/srv", "real-host:/dst", "nothing crosses",
        )
        await _open(pilot, modal)
        shown = " ".join(
            _text(w) for w in app.screen.query(Static).results(Static)
            if w.id in ("move_from", "move_to", "move_crossing") or w.has_class("move-path")
        )
        assert "demo-host" in shown and "real-host" not in shown


def _item(direction: str, **extra: Any) -> SimpleNamespace:
    base = dict(
        direction=direction, server_name="web-1", source_server_name="db-1",
        destination_dir="/srv/www/", source="/srv/app/f.txt", delete_source_after=False,
    )
    base.update(extra)
    return SimpleNamespace(**base)


async def test_where_text_for_server_to_server_and_unchanged_for_scp() -> None:
    assert where_text(_item("relay")) == "db-1 → web-1:/srv/www/"
    assert where_text(_item("in_place", source_server_name="")) == "web-1 → web-1:/srv/www/"
    assert where_text(_item("upload")) == "→ /srv/www/"
    assert where_text(_item("download")) == "← /srv/app/"


async def test_details_direction_texts() -> None:
    assert _direction_text(_item("relay")) == "Copy from db-1 to web-1"
    assert _direction_text(_item("relay", delete_source_after=True)) == "Move from db-1 to web-1"
    assert _direction_text(_item("in_place")) == "Copy on web-1"
    assert _direction_text(_item("in_place", delete_source_after=True)) == "Move on web-1"
    assert _direction_text(_item("upload")) == "Upload to the server"
    assert _direction_text(_item("download")) == "Download to this computer"


async def test_move_confirm_shows_the_crossing_text_as_its_own_sentence() -> None:
    from servonaut.screens.files_ends import bytes_crossing_text

    modal = MoveConfirmModal(
        [MoveRow("/srv/a", "14 B")], "db-1:/srv", "web-1:/srv/www", bytes_crossing_text(14, True),
    )
    app = DialogHost()
    async with app.run_test(size=(160, 50)) as pilot:
        await _open(pilot, modal)
        crossing = _text(app.screen.query_one("#move_crossing", Static))
        assert crossing.startswith("About 14 B down")
        assert "cross this computer. The originals" in crossing


async def test_move_confirm_is_not_taller_than_its_content() -> None:
    app = DialogHost()
    async with app.run_test(size=(160, 50)) as pilot:
        await _open(pilot, _move())
        screen = app.screen
        container = screen.query_one("#move_container")
        buttons = screen.query_one("#move_buttons")
        last_row = list(screen.query(".move-row"))[-1]
        await wait_until(lambda: last_row.region.height > 0)
        # The dialog ends right after its rows: heading, a short body, the
        # bytes line, the not-carried-over note and the buttons, with no band of
        # empty rows between them.
        assert buttons.region.bottom <= container.region.bottom
        assert container.region.height <= 17
        assert screen.query_one("#move_crossing").region.y - last_row.region.bottom <= 2


async def test_move_confirm_with_many_items_scrolls_and_keeps_its_buttons() -> None:
    rows = [MoveRow(f"/srv/app/page-{i:02d}.html", "2 KB") for i in range(40)]
    modal = MoveConfirmModal(rows, "db-1:/srv/app", "web-1:/srv/www", "About 80 KB down and 80 KB up cross this computer.")
    app = DialogHost()
    async with app.run_test(size=(100, 30)) as pilot:
        await _open(pilot, modal)
        screen = app.screen
        body = screen.query_one("#move_body")
        await wait_until(lambda: body.max_scroll_y > 0)
        for widget in [*screen.query(Button), screen.query_one("#move_title"), screen.query_one("#move_crossing")]:
            assert screen.region.contains_region(widget.region), widget.id
