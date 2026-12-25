"""FilePane: ordering, columns, marks, filter, navigation, errors, clicks."""

from __future__ import annotations

import asyncio
from pathlib import Path
from types import SimpleNamespace
from typing import Dict, List

import pytest
from rich.text import Text
from textual.app import App, ComposeResult

import servonaut.widgets.file_pane as file_pane_module
from servonaut.widgets.file_pane import FilePane

CSS = (Path(file_pane_module.__file__).parent.parent / "styles" / "screens" / "file_pane.tcss").read_text()


def entry(name: str, kind: str = "file", size: str = "10", parent: str = "/data", **extra) -> dict:
    data = {
        "name": name, "type": kind, "size": size, "permissions": "-rw-r--r--",
        "path": f"{parent.rstrip('/')}/{name}", "symlink": False, "modified": "2026-01-02 03:04",
    }
    data.update(extra)
    return data


class FakeSource:
    def __init__(self, tree: Dict[str, List[dict]], *, remote: bool = False, label: str = "web-1") -> None:
        self.tree = tree
        self.is_remote = remote
        self.label = label
        self.calls: List[str] = []
        self.failures: Dict[str, str] = {}
        self.gates: Dict[str, asyncio.Event] = {}

    async def list(self, path: str) -> List[dict]:
        self.calls.append(path)
        gate = self.gates.get(path)
        if gate is not None:
            await gate.wait()
        if path in self.failures:
            raise RuntimeError(self.failures[path])
        return [dict(e) for e in self.tree[path]]

    def parent(self, path: str) -> str:
        stripped = path.rstrip("/")
        return stripped.rsplit("/", 1)[0] or "/"


class Host(App):
    CSS = CSS

    def __init__(self, pane: FilePane) -> None:
        super().__init__()
        self.pane = pane
        self.opened: List[dict] = []
        self.messages: List[str] = []

    def compose(self) -> ComposeResult:
        yield self.pane

    def on_file_pane_opened(self, message: FilePane.Opened) -> None:
        self.opened.append(message.entry)

    def on_file_pane_source_pressed(self, message) -> None:
        self.messages.append("source")

    def on_file_pane_places_pressed(self, message) -> None:
        self.messages.append("places")


TREE = {
    "/data": [
        entry("zeta.txt", size="1900"),
        entry("Beta", "directory"),
        entry("alpha.log", size="612"),
        entry("apple", "directory"),
        entry("sock", "other"),
    ],
    "/data/apple": [entry("inner.txt", parent="/data/apple")],
    "/data/Beta": [],
    "/": [entry("data", "directory", parent="/")],
}


def make_pane(tree=None, *, remote: bool = False, start: str = "/data", label: str = "web-1"):
    source = FakeSource(tree or TREE, remote=remote, label=label)
    pane = FilePane(source, start, side="remote" if remote else "local", pane_id="pane")
    return pane, source


async def settle(pilot) -> None:
    await pilot.pause()
    await pilot.app.workers.wait_for_complete()
    await pilot.pause()


def row_texts(pane: FilePane) -> List[List[str]]:
    table = pane.table
    return [[str(cell.plain if isinstance(cell, Text) else cell) for cell in table.get_row_at(i)]
            for i in range(table.row_count)]


def names(pane: FilePane) -> List[str]:
    return [row[1] for row in row_texts(pane)]


@pytest.mark.asyncio
async def test_ordering_and_parent_row():
    pane, _ = make_pane()
    async with Host(pane).run_test() as pilot:
        await settle(pilot)
        assert names(pane) == ["..", "▸ apple/", "▸ Beta/", "alpha.log", "sock", "zeta.txt"]


@pytest.mark.asyncio
async def test_no_parent_row_at_root():
    pane, _ = make_pane(start="/")
    async with Host(pane).run_test() as pilot:
        await settle(pilot)
        assert names(pane) == ["▸ data/"]


@pytest.mark.asyncio
async def test_sizes_are_human_readable_and_folders_dashed():
    pane, _ = make_pane()
    async with Host(pane).run_test() as pilot:
        await settle(pilot)
        rows = {row[1]: row for row in row_texts(pane)}
        assert rows["alpha.log"][2] == "612 B"
        assert rows["zeta.txt"][2] == "1.9 KB"
        assert rows["▸ apple/"][2] == "—"


@pytest.mark.asyncio
async def test_columns_wide_local_remote_and_narrow():
    local, _ = make_pane()
    remote, _ = make_pane(remote=True)
    async with Host(local).run_test() as pilot:
        await settle(pilot)
        assert [str(c.label) for c in local.table.columns.values()] == ["", "Name ▲", "Size", "Modified"]
        local.set_narrow(True)
        await settle(pilot)
        assert [str(c.label) for c in local.table.columns.values()] == ["", "Name ▲", "Size"]
        assert len(row_texts(local)[1]) == 3
    async with Host(remote).run_test() as pilot:
        await settle(pilot)
        assert [str(c.label) for c in remote.table.columns.values()] == ["", "Name ▲", "Size", "Modified", "Perms"]
        assert row_texts(remote)[3][4] == "-rw-r--r--"
        remote.set_narrow(True)
        await settle(pilot)
        assert [str(c.label) for c in remote.table.columns.values()] == ["", "Name ▲", "Size"]


@pytest.mark.asyncio
async def test_header_labels_and_places_button():
    local, _ = make_pane()
    remote, _ = make_pane(remote=True, label="web-1")
    async with Host(local).run_test() as pilot:
        await settle(pilot)
        assert str(local.query_one(".pane-source").label) == "This computer ▾"
        assert not local.query_one(".pane-places").display
        local.set_narrow(True)
        await settle(pilot)
        assert str(local.query_one(".pane-source").label) == "Local ▾"
    async with Host(remote).run_test() as pilot:
        await settle(pilot)
        assert str(remote.query_one(".pane-source").label) == "web-1 ▾"
        assert remote.query_one(".pane-places").display
        await pilot.click(".pane-places")
        await pilot.click(".pane-source")
        await pilot.pause()
        assert pilot.app.messages == ["places", "source"]


@pytest.mark.asyncio
async def test_marks_footer_and_cursor_moves_down():
    pane, _ = make_pane()
    async with Host(pane).run_test() as pilot:
        await settle(pilot)
        assert str(pane.query_one(".pane-marks").render()) .strip() == "no marks"
        assert str(pane.query_one(".pane-count").render()).strip() == "5 items"
        pane.table.move_cursor(row=3)
        pane.toggle_mark()
        await settle(pilot)
        assert pane.table.cursor_row == 4
        assert pane.marked == {"/data/alpha.log"}
        assert row_texts(pane)[3][0] == "■"
        assert "1 marked · 612 B" in str(pane.query_one(".pane-marks").render())
        pane.table.move_cursor(row=3)
        pane.toggle_mark()
        assert pane.marked == set()


@pytest.mark.asyncio
async def test_space_key_marks_and_parent_row_is_not_markable():
    pane, _ = make_pane()
    async with Host(pane).run_test() as pilot:
        await settle(pilot)
        pane.table.focus()
        await pilot.press("space")
        assert pane.marked == set()
        assert pane.table.cursor_row == 1
        await pilot.press("space")
        assert pane.marked == {"/data/apple"}


@pytest.mark.asyncio
async def test_selection_rules():
    pane, _ = make_pane()
    async with Host(pane).run_test() as pilot:
        await settle(pilot)
        assert pane.selection() == []  # cursor on '..'
        pane.table.move_cursor(row=3)
        assert [e["name"] for e in pane.selection()] == ["alpha.log"]
        pane.marked = {"/data/zeta.txt", "/data/apple"}
        assert sorted(e["name"] for e in pane.selection()) == ["apple", "zeta.txt"]
        pane.clear_marks()
        assert [e["name"] for e in pane.selection()] == ["alpha.log"]


@pytest.mark.asyncio
async def test_filter_keeps_parent_row_and_matches_case_insensitively():
    pane, _ = make_pane()
    async with Host(pane).run_test() as pilot:
        await settle(pilot)
        pane.set_filter("ALPHA")
        assert names(pane) == ["..", "alpha.log"]
        assert str(pane.query_one(".pane-count").render()).strip() == "1 item"
        pane.set_filter("")
        assert len(names(pane)) == 6


@pytest.mark.asyncio
async def test_go_and_go_up():
    pane, source = make_pane()
    async with Host(pane).run_test() as pilot:
        await settle(pilot)
        pane.marked.add("/data/zeta.txt")
        await pane.go("/data/apple")
        assert pane.path == "/data/apple"
        assert names(pane) == ["..", "inner.txt"]
        assert pane.marked == set()
        await pane.go_up()
        assert pane.path == "/data"
        assert source.calls[-1] == "/data"


@pytest.mark.asyncio
async def test_enter_opens_folder_and_backspace_goes_up():
    pane, _ = make_pane()
    async with Host(pane).run_test() as pilot:
        await settle(pilot)
        pane.table.focus()
        await pilot.press("down", "enter")
        await settle(pilot)
        assert pane.path == "/data/apple"
        await pilot.press("backspace")
        await settle(pilot)
        assert pane.path == "/data"


@pytest.mark.asyncio
async def test_enter_on_file_posts_opened_and_other_is_inert():
    pane, _ = make_pane()
    async with Host(pane).run_test() as pilot:
        await settle(pilot)
        pane.table.focus()
        pane.table.move_cursor(row=3)
        await pilot.press("enter")
        await pilot.pause()
        pane.table.move_cursor(row=4)  # sock (other)
        await pilot.press("enter")
        await pilot.pause()
        assert [e["name"] for e in pilot.app.opened] == ["alpha.log"]
        assert pane.path == "/data"


@pytest.mark.asyncio
async def test_error_keeps_path_and_retry_recovers():
    pane, source = make_pane()
    async with Host(pane).run_test() as pilot:
        await settle(pilot)
        source.failures["/data/apple"] = "Permission denied [bold]"
        await pane.go("/data/apple")
        assert pane.path == "/data"
        assert pane.listing_error == "Permission denied [bold]"
        assert pane.query_one(".pane-error-row").display is True
        assert "Permission denied [bold]" in str(pane.query_one(".pane-error").render())
        assert len(names(pane)) == 6
        del source.failures["/data/apple"]
        await pilot.pause()
        await pilot.click(".pane-retry")
        await settle(pilot)
        assert pane.listing_error is None
        assert pane.path == "/data/apple"
        assert pane.query_one(".pane-error-row").display is False


@pytest.mark.asyncio
async def test_long_multiline_error_wraps_instead_of_cutting_off():
    pane, source = make_pane()
    stderr = (
        "Warning: Permanently added 'web-1' to the list of known hosts.\r\n"
        "ssh: connect to host web-1 port 22: Connection refused, check the security group and firewall\n"
    )
    async with Host(pane).run_test(size=(60, 24)) as pilot:
        await settle(pilot)
        source.failures["/data/apple"] = stderr
        await pane.go("/data/apple")
        await pilot.pause()
        error = pane.query_one(".pane-error")
        shown = str(error.render())
        assert "\\n" not in shown and "\\r" not in shown
        assert error.tooltip.endswith("check the security group and firewall")
        assert pane.query_one(".pane-error-row").size.height > 1


@pytest.mark.asyncio
async def test_loading_indicator_shows_while_listing():
    pane, source = make_pane()
    source.gates["/data"] = asyncio.Event()
    async with Host(pane).run_test() as pilot:
        await pilot.pause()
        assert pane.is_loading is True
        assert pane.query_one(".pane-busy").has_class("-active")
        source.gates["/data"].set()
        await settle(pilot)
        assert pane.is_loading is False
        assert not pane.query_one(".pane-busy").has_class("-active")


@pytest.mark.asyncio
async def test_superseded_listing_is_ignored():
    pane, source = make_pane()
    async with Host(pane).run_test() as pilot:
        await settle(pilot)
        source.gates["/data/apple"] = asyncio.Event()
        slow = pane.start_listing("/data/apple")
        fast = pane.start_listing("/data/Beta")
        await fast.wait()
        source.gates["/data/apple"].set()
        await settle(pilot)
        assert slow.is_cancelled
        assert pane.path == "/data/Beta"
        assert names(pane) == [".."]


@pytest.mark.asyncio
async def test_ctrl_click_marks_and_double_click_opens():
    pane, _ = make_pane()
    async with Host(pane).run_test() as pilot:
        await settle(pilot)
        table = pane.table
        # Header is row 0 of the widget, data rows follow.
        await pilot.click(table, offset=(6, 4), control=True)  # alpha.log
        await pilot.pause()
        assert pane.marked == {"/data/alpha.log"}
        await pilot.click(table, offset=(6, 2))  # apple: single click only moves
        await pilot.pause()
        assert pane.path == "/data"
        assert table.cursor_row == 1
        await pilot.click(table, offset=(6, 2), times=2)
        await settle(pilot)
        assert pane.path == "/data/apple"


@pytest.mark.asyncio
async def test_hostile_names_render_literally():
    tree = {"/data": [entry("[bold]x"), entry("two\nlines"), entry("[link=http://9.9.9.9]y", "directory")]}
    pane, _ = make_pane(tree)
    async with Host(pane).run_test() as pilot:
        await settle(pilot)
        shown = names(pane)
        assert "[bold]x" in shown
        assert "two\\nlines" in shown
        assert "▸ [link=http://9.9.9.9]y/" in shown
        assert all("\n" not in n for n in shown)
        pane.table.move_cursor(row=2)
        pane.toggle_mark()
        await pilot.pause()
        assert row_texts(pane)[2][:2] == ["■", "[bold]x"]


@pytest.mark.asyncio
async def test_refresh_listing_keeps_cursor_and_prunes_marks():
    pane, source = make_pane()
    async with Host(pane).run_test() as pilot:
        await settle(pilot)
        pane.table.move_cursor(row=5)
        pane.marked = {"/data/zeta.txt", "/data/gone"}
        source.tree["/data"] = [e for e in TREE["/data"] if e["name"] != "sock"]
        await pane.refresh_listing()
        assert pane.table.cursor_row == 4
        assert pane.cursor_entry()["name"] == "zeta.txt"
        assert pane.marked == {"/data/zeta.txt"}


@pytest.mark.asyncio
async def test_set_source_switches_server_and_labels():
    pane, _ = make_pane(remote=True, label="web-1")
    other = FakeSource({"/srv": [entry("a.txt", parent="/srv")]}, remote=True, label="[red]db-2")
    async with Host(pane).run_test() as pilot:
        await settle(pilot)
        pane.set_source(other, "/srv")
        await settle(pilot)
        assert names(pane) == ["..", "a.txt"]
        assert str(pane.query_one(".pane-source").label) == "[red]db-2 ▾"


# --------------------------------------------------------------------- sorting

SORT_TREE = {
    "/data": [
        entry("old.txt", size="50", mtime=100.0, size_bytes=50),
        entry("new.txt", size="900", mtime=300.0, size_bytes=900),
        entry("mid.txt", size="5000", mtime=200.0, size_bytes=5000),
        entry("mystery.txt", size="?"),
        entry("Zdir", "directory", size="4096", mtime=150.0),
        entry("adir", "directory", size="4096", mtime=250.0),
    ],
}


def header_x(pane: FilePane, key: str) -> int:
    """A column's x inside the table, from the widths the table drew."""
    x = 0
    for column in pane.table.ordered_columns:
        width = column.get_render_width(pane.table)
        if column.key.value == key:
            return x + width // 2
        x += width
    raise AssertionError(key)


async def click_header(pilot, pane: FilePane, key: str) -> None:
    await pilot.click(pane.table, offset=(header_x(pane, key), 0))
    await settle(pilot)


def sort_pane(**kwargs):
    return make_pane(SORT_TREE, **kwargs)


@pytest.mark.asyncio
async def test_default_order_and_name_header_arrow():
    pane, _ = sort_pane()
    async with Host(pane).run_test() as pilot:
        await settle(pilot)
        assert [c.label.plain for c in pane.table.columns.values()] == ["", "Name ▲", "Size", "Modified"]
        assert names(pane)[1:3] == ["▸ adir/", "▸ Zdir/"]


@pytest.mark.asyncio
async def test_modified_click_sorts_newest_first_then_reverses():
    pane, source = sort_pane()
    async with Host(pane).run_test() as pilot:
        await settle(pilot)
        await click_header(pilot, pane, "modified")
        assert names(pane) == [
            "..", "▸ adir/", "▸ Zdir/", "new.txt", "mid.txt", "old.txt", "mystery.txt",
        ]
        assert [c.label.plain for c in pane.table.columns.values()] == ["", "Name", "Size", "Modified ▼"]
        await click_header(pilot, pane, "modified")
        assert names(pane) == [
            "..", "▸ Zdir/", "▸ adir/", "old.txt", "mid.txt", "new.txt", "mystery.txt",
        ]
        assert pane.table.columns["modified"].label.plain == "Modified ▲"
        assert source.calls == ["/data"]  # sorting never lists again


@pytest.mark.asyncio
async def test_size_sort_puts_unknown_last_both_ways_and_folders_by_name():
    pane, _ = sort_pane()
    async with Host(pane).run_test() as pilot:
        await settle(pilot)
        await click_header(pilot, pane, "size")
        assert names(pane) == [
            "..", "▸ adir/", "▸ Zdir/", "mid.txt", "new.txt", "old.txt", "mystery.txt",
        ]
        await click_header(pilot, pane, "size")
        assert names(pane) == [
            "..", "▸ adir/", "▸ Zdir/", "old.txt", "new.txt", "mid.txt", "mystery.txt",
        ]


@pytest.mark.asyncio
async def test_name_click_reverses_and_ties_break_by_name():
    tree = {"/data": [entry("b", size="7"), entry("A", size="7"), entry("a", size="7")]}
    pane, _ = make_pane(tree)
    async with Host(pane).run_test() as pilot:
        await settle(pilot)
        await click_header(pilot, pane, "size")
        assert names(pane)[1:] == ["A", "a", "b"]
        await click_header(pilot, pane, "name")
        assert names(pane)[1:] == ["A", "a", "b"]
        await click_header(pilot, pane, "name")
        assert names(pane)[1:] == ["b", "a", "A"]


@pytest.mark.asyncio
async def test_cursor_stays_on_the_same_entry_when_sorting():
    pane, _ = sort_pane()
    async with Host(pane).run_test() as pilot:
        await settle(pilot)
        pane.table.move_cursor(row=names(pane).index("mid.txt"))
        await click_header(pilot, pane, "modified")
        assert pane.cursor_entry()["name"] == "mid.txt"
        pane.table.move_cursor(row=0)
        await click_header(pilot, pane, "size")
        assert pane.cursor_entry()["is_parent"]


@pytest.mark.asyncio
async def test_inert_headers_do_nothing():
    pane, _ = sort_pane(remote=True)
    async with Host(pane).run_test() as pilot:
        await settle(pilot)
        before = names(pane)
        await click_header(pilot, pane, "perms")
        await click_header(pilot, pane, "mark")
        assert names(pane) == before
        assert (pane.sort_column, pane.sort_descending) == ("name", False)


@pytest.mark.asyncio
async def test_header_click_neither_moves_the_cursor_nor_opens():
    pane, _ = sort_pane()
    async with Host(pane).run_test() as pilot:
        await settle(pilot)
        pane.table.move_cursor(row=3)
        await pilot.click(pane.table, offset=(header_x(pane, "name"), 0), times=2)
        await settle(pilot)
        assert pane.table.cursor_row == 3 and pane.path == "/data"
        assert pilot.app.opened == []


@pytest.mark.asyncio
async def test_narrow_count_line_names_a_hidden_sort_column():
    pane, _ = sort_pane()
    async with Host(pane).run_test() as pilot:
        await settle(pilot)
        count = lambda: str(pane.query_one(".pane-count").render())  # noqa: E731
        assert count() == "6 items"
        pane.set_narrow(True)
        pane.sort_by("modified")
        await settle(pilot)
        assert count() == "6 items · Modified ▼"
        pane.sort_by("size")
        await settle(pilot)
        assert count() == "6 items"
        pane.set_narrow(False)
        pane.sort_by("modified")
        await settle(pilot)
        assert count() == "6 items"


@pytest.mark.asyncio
async def test_sort_survives_refresh():
    pane, _ = sort_pane()
    async with Host(pane).run_test() as pilot:
        await settle(pilot)
        pane.sort_by("modified")
        await pane.refresh_listing()
        assert names(pane)[3] == "new.txt"
        pane.reverse_sort()
        await pane.refresh_listing()
        assert names(pane)[3] == "old.txt"


@pytest.mark.asyncio
async def test_sort_is_remembered_per_side_on_the_app():
    first, _ = sort_pane()
    host = Host(first)
    async with host.run_test() as pilot:
        await settle(pilot)
        first.sort_by("size")
        assert host.files_sort == {"local": ("size", True)}
    second, _ = sort_pane()
    async with Host(second).run_test() as pilot:
        await settle(pilot)
        assert (second.sort_column, second.sort_descending) == ("name", False)


class ConfiguredHost(Host):
    """A host whose app has a config manager holding a saved order."""

    def __init__(self, pane: FilePane, saved) -> None:
        super().__init__(pane)
        self.config_manager = SimpleNamespace(get=lambda: SimpleNamespace(files_sort=saved))


@pytest.mark.asyncio
@pytest.mark.parametrize("saved, expected", [
    ({"local": "modified descending"}, ("modified", True)),
    ({"local": "size ascending"}, ("size", False)),
    ({"remote": "size descending"}, ("name", False)),
    ({"local": "weight descending"}, ("name", False)),
    ({"local": "name sideways"}, ("name", False)),
    ({"local": "modified"}, ("name", False)),
    ({"local": 5}, ("name", False)),
    (["modified descending"], ("name", False)),
    (7, ("name", False)),
    (None, ("name", False)),
])
async def test_saved_order_comes_from_the_config(saved, expected):
    pane, _ = sort_pane()
    async with ConfiguredHost(pane, saved).run_test() as pilot:
        await settle(pilot)
        assert (pane.sort_column, pane.sort_descending) == expected


@pytest.mark.asyncio
async def test_session_order_beats_the_saved_one():
    pane, _ = sort_pane()
    host = ConfiguredHost(pane, {"local": "modified descending"})
    host.files_sort = {"local": ("size", False)}
    async with host.run_test() as pilot:
        await settle(pilot)
        assert (pane.sort_column, pane.sort_descending) == ("size", False)


@pytest.mark.asyncio
async def test_a_key_pressed_while_refreshing_keeps_its_move():
    pane, source = make_pane()
    async with Host(pane).run_test() as pilot:
        await settle(pilot)
        pane.table.focus()
        source.gates["/data"] = asyncio.Event()
        pane.refresh_soon()
        await pilot.pause()

        await pilot.press("down", "down")
        moved_to = pane.cursor_entry()["path"]
        source.gates["/data"].set()
        await settle(pilot)

        assert pane.cursor_entry()["path"] == moved_to
        assert pane.table.cursor_row == 2
