"""One flat, commander-style pane listing a local or remote folder.

The pane owns listing, marks, filtering and rendering; what a source button or
the Places menu opens, and what happens to a file that is opened, is the
screen's decision (the pane only posts messages). Every name shown comes from
outside the app, so cells are ``rich.text.Text`` (never markup) and control
characters are written out visibly.
"""

from __future__ import annotations

import asyncio
import logging
import os
import posixpath
from typing import Any, List, Optional, Protocol, Set

from rich.text import Text
from textual import events
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.content import Content
from textual.message import Message
from textual.widgets import Button, Static
from textual.worker import Worker

from servonaut.i18n import tr, trc, trn
from servonaut.utils.demo_display import display_text
from servonaut.services import local_files
from servonaut.utils.formatting import format_file_size
from servonaut.utils.markup import escape_markup, inert_text
from servonaut.widgets.busy_indicator import BusyIndicator
from servonaut.widgets.redrawn_table import RedrawnTable

logger = logging.getLogger(__name__)

LISTING_GROUP = "files_listing"
PARENT_NAME = ".."
FOLDER_SIZE = "—"
MARK_GLYPH = "■"
_FALLBACK_ACCENT = "cyan"
_FALLBACK_WARNING = "yellow"
_FALLBACK_ERROR = "#ff5555"

LOCAL_LABEL = tr("This computer")
LOCAL_LABEL_NARROW = trc("this computer, short", "Local")


class PaneSource(Protocol):
    """Where a pane's entries come from."""

    label: str
    is_remote: bool

    async def list(self, path: str) -> List[dict]: ...

    def parent(self, path: str) -> str: ...


class LocalSource:
    """This computer's folders."""

    is_remote = False

    def __init__(self, label: str = LOCAL_LABEL) -> None:
        self.label = label

    async def list(self, path: str) -> List[dict]:
        return await asyncio.get_running_loop().run_in_executor(None, local_files.list_folder, path)

    def parent(self, path: str) -> str:
        stripped = path.rstrip(os.sep) or path
        return os.path.dirname(stripped) or path


class RemoteSource:
    """A server's folders, listed through a shared connection."""

    is_remote = True

    def __init__(self, connection: Any, label: Optional[str] = None) -> None:
        self.connection = connection
        if label is None:
            instance = getattr(getattr(connection, "session", None), "instance", None) or {}
            label = str(instance.get("name") or instance.get("id") or trc("unnamed server", "Server"))
        self.label = label

    async def list(self, path: str) -> List[dict]:
        ensure = getattr(self.connection, "ensure_master", None)
        if callable(ensure):
            await ensure()
        return await self.connection.listing.list_async(path)

    def parent(self, path: str) -> str:
        return posixpath.dirname(path.rstrip("/")) or "/"


def _visible(name: str) -> str:
    """*name* on one line with control characters written out."""
    return inert_text(name).replace("\n", "\\n").replace("\t", "\\t")


def _error_text(message: str) -> str:
    """*message* (often several lines of SSH stderr) as one sentence that can wrap."""
    lines = (line.strip() for line in str(message).splitlines())
    return inert_text(" ".join(line for line in lines if line))


def format_entry_size(entry: dict) -> str:
    if entry.get("type") == "directory":
        return FOLDER_SIZE
    raw = str(entry.get("size", "?"))
    return format_file_size(int(raw)) if raw.isdigit() else "?"


SORT_COLUMNS = ("name", "modified", "size")  # the order `s` cycles through
SORT_LABELS = {
    "name": tr("Name"),
    "modified": trc("column heading", "Modified"),
    "size": trc("column heading", "Size"),
}
# Ascending is A-Z; Modified and Size start with the newest and the largest.
NATURAL_DESCENDING = {"name": False, "modified": True, "size": True}
ARROW_UP = "▲"
ARROW_DOWN = "▼"


def format_saved_sort(column: str, descending: bool) -> str:
    """The config form of an order: "modified descending"."""
    return f"{column} {'descending' if descending else 'ascending'}"


def parse_saved_sort(value: Any) -> Optional[tuple]:
    """(column, descending) from a saved "<column> <direction>", or None when unreadable."""
    if not isinstance(value, str):
        return None
    parts = value.split()
    if len(parts) != 2 or parts[0] not in SORT_COLUMNS or parts[1] not in ("ascending", "descending"):
        return None
    return parts[0], parts[1] == "descending"


def _name_key(entry: dict) -> tuple:
    name = str(entry.get("name", ""))
    return (name.lower(), name)


def _number(value: Any) -> Optional[float]:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return value
    return int(value) if isinstance(value, str) and value.isdigit() else None


def _sort_value(entry: dict, column: str) -> Optional[float]:
    """The number *column* sorts by, or None when the entry does not know it."""
    if column == "modified":
        return _number(entry.get("mtime"))
    size = _number(entry.get("size_bytes"))
    return size if size is not None else _number(entry.get("size"))


def _sort_group(group: List[dict], column: str, descending: bool) -> List[dict]:
    if column == "name":
        return sorted(group, key=_name_key, reverse=descending)

    def key(entry: dict) -> tuple:
        value = _sort_value(entry, column)
        # Unknown values go last in both directions, so they cannot be reversed.
        if value is None:
            return (True, 0, *_name_key(entry))
        return (False, -value if descending else value, *_name_key(entry))

    return sorted(group, key=key)


def sort_entries(entries: List[dict], column: str = "name", descending: bool = False) -> List[dict]:
    """Folders first, then files, each group ordered by *column*."""
    folders = [e for e in entries if e.get("type") == "directory"]
    files = [e for e in entries if e.get("type") != "directory"]
    # A folder has no size: Size orders folders by name, whatever the direction.
    folders = _sort_group(folders, column, descending) if column != "size" else _sort_group(folders, "name", False)
    return folders + _sort_group(files, column, descending)


class _PaneTable(RedrawnTable):
    """The pane's list; keys and clicks go to the owning pane."""

    BINDINGS = [
        Binding("backspace", "pane_up", trc("go to the parent folder", "Up"), show=False),
        Binding("space", "pane_mark", trc("verb", "Mark"), show=False),
    ]

    def __init__(self, pane: "FilePane") -> None:
        super().__init__(cursor_type="row", zebra_stripes=False, classes="pane-table")
        self._pane = pane

    def action_select_cursor(self) -> None:
        self._pane.open_cursor()

    def action_pane_up(self) -> None:
        self._pane.start_listing(self._pane.up_path())

    def action_pane_mark(self) -> None:
        self._pane.toggle_mark()

    def _on_header_click(self, index: object) -> None:
        # Only the sortable headers act; the mark and Perms headers are inert.
        if isinstance(index, int) and 0 <= index < len(self.ordered_columns):
            self._pane.sort_by(str(self.ordered_columns[index].key.value))

    async def _on_click(self, event: events.Click) -> None:
        # The stock handler would select (open) a row that is already the
        # cursor row on a single click; the pane decides what a click does.
        event.prevent_default()
        row = event.style.meta.get("row")
        if row == -1:
            self._on_header_click(event.style.meta.get("column"))
            return
        if not isinstance(row, int) or row < 0 or row >= self.row_count:
            return
        self.move_cursor(row=row)
        if event.ctrl:
            self._pane.toggle_mark_at(row, advance=False)
        elif event.chain >= 2:
            self._pane.open_cursor()


class FilePane(Vertical):
    """A folder listing with marks, a filter and a source/places header."""

    class SourcePressed(Message):
        def __init__(self, pane: "FilePane") -> None:
            super().__init__()
            self.pane = pane

    class PlacesPressed(Message):
        def __init__(self, pane: "FilePane") -> None:
            super().__init__()
            self.pane = pane

    class Opened(Message):
        """A file was opened (Enter or double-click); folders open in the pane."""

        def __init__(self, pane: "FilePane", entry: dict) -> None:
            super().__init__()
            self.pane = pane
            self.entry = entry

    class Changed(Message):
        """The path, the marks or the listing changed (``moved``: a different folder is shown)."""

        def __init__(self, pane: "FilePane", moved: bool = False) -> None:
            super().__init__()
            self.pane = pane
            self.moved = moved

    class Focused(Message):
        def __init__(self, pane: "FilePane") -> None:
            super().__init__()
            self.pane = pane

    def __init__(self, source: PaneSource, start_path: str, *, side: str, pane_id: str) -> None:
        super().__init__(id=pane_id, classes=f"file-pane pane-{side}")
        self.source = source
        self.side = side
        self.path = start_path
        self.entries: List[dict] = []
        self.marked: Set[str] = set()
        self.narrow = False
        self.filter_text = ""
        self.listing_error: Optional[str] = None
        self.sort_column = "name"
        self.sort_descending = False
        self.is_loading = False
        self._requested = start_path
        self._refresh_when_idle = False
        self._generation = 0
        self._worker: Optional[Worker] = None
        self._shown: List[dict] = []
        self._table: Optional[_PaneTable] = None

    # ------------------------------------------------------------------ compose

    def compose(self) -> ComposeResult:
        with Horizontal(classes="pane-header"):
            yield Button(Content(self._source_label()), classes="pane-source", compact=True)
            yield Static(Text(), classes="pane-path", markup=False)
            yield Button(tr("Places ▾"), classes="pane-places", compact=True)
        yield BusyIndicator(classes="pane-busy")
        with Horizontal(classes="pane-error-row"):
            yield Static(Text(), classes="pane-error", markup=False)
            yield Button(tr("Retry"), classes="pane-retry", compact=True)
        self._table = _PaneTable(self)
        yield self._table
        with Horizontal(classes="pane-footer"):
            yield Static(Text(), classes="pane-marks", markup=False)
            yield Static(Text(), classes="pane-count", markup=False)

    def on_mount(self) -> None:
        self._restore_sort()
        self._build_columns()
        self._render_all()
        self.start_listing(self.path)

    def on_unmount(self) -> None:
        self._generation += 1
        if self._worker is not None:
            self._worker.cancel()

    def on_descendant_focus(self, event: events.DescendantFocus) -> None:
        if event.widget is self._table:
            self.post_message(self.Focused(self))

    # --------------------------------------------------------------- properties

    @property
    def table(self) -> _PaneTable:
        assert self._table is not None
        return self._table

    def set_active(self, active: bool) -> None:
        self.set_class(active, "-active")

    def set_narrow(self, narrow: bool) -> None:
        if narrow == self.narrow:
            return
        self.narrow = narrow
        self.set_class(narrow, "-narrow")
        if self.is_ready:
            # Rebuilding the columns clears the table: keep the cursor row.
            row = self.table.cursor_row if self.table.row_count else None
            self._build_columns()
            self._render_all(cursor_row=row)

    @property
    def is_ready(self) -> bool:
        return self._table is not None and self._table.is_attached

    # --------------------------------------------------------------------- sort

    def _restore_sort(self) -> None:
        saved = getattr(self.app, "files_sort", None) or {}
        if self.side in saved:
            column, descending = saved[self.side]
        else:
            column, descending = self._configured_sort() or ("name", False)
        if column in SORT_COLUMNS:
            self.sort_column, self.sort_descending = column, bool(descending)

    def _configured_sort(self) -> Optional[tuple]:
        # Test apps may have no config manager; a bad saved value is just ignored.
        manager = getattr(self.app, "config_manager", None)
        try:
            saved = getattr(manager.get(), "files_sort", None) if manager is not None else None
        except Exception:  # noqa: BLE001 - a broken config must not stop the pane mounting
            return None
        return parse_saved_sort(saved.get(self.side)) if isinstance(saved, dict) else None

    def _remember_sort(self) -> None:
        # Per app, not per module: tests run many apps in one process.
        saved = getattr(self.app, "files_sort", None)
        if not isinstance(saved, dict):
            saved = {}
            try:
                self.app.files_sort = saved
            except AttributeError:
                return
        saved[self.side] = (self.sort_column, self.sort_descending)

    def sort_by(self, column: str) -> None:
        """Sort by *column*; the active column flips direction, a new one starts natural."""
        if column not in SORT_COLUMNS:
            return
        if column == self.sort_column:
            self.set_sort(column, not self.sort_descending)
        else:
            self.set_sort(column, NATURAL_DESCENDING[column])

    def cycle_sort(self) -> None:
        index = SORT_COLUMNS.index(self.sort_column)
        self.sort_by(SORT_COLUMNS[(index + 1) % len(SORT_COLUMNS)])

    def reverse_sort(self) -> None:
        self.set_sort(self.sort_column, not self.sort_descending)

    def set_sort(self, column: str, descending: bool) -> None:
        """Re-order the entries already listed (no new listing) and keep the cursor on its entry."""
        self.sort_column, self.sort_descending = column, descending
        self._remember_sort()
        if not self.is_ready:
            return
        current = self.cursor_entry()
        on_parent = current is not None and bool(current.get("is_parent"))
        cursor_path = current["path"] if current is not None and not on_parent else None
        self.entries = sort_entries(self.entries, column, descending)
        # New labels change the auto-width columns; rebuilding makes them re-measure.
        self._build_columns()
        self._render_all(cursor_path=cursor_path, cursor_row=0 if on_parent else None)

    def _sort_arrow(self) -> str:
        return ARROW_DOWN if self.sort_descending else ARROW_UP

    def _column_label(self, column: str) -> str:
        label = SORT_LABELS[column]
        return f"{label} {self._sort_arrow()}" if column == self.sort_column else label

    # ---------------------------------------------------------------- selection

    def cursor_entry(self) -> Optional[dict]:
        if not self.is_ready or not self._shown or self.table.row_count == 0:
            return None
        return self._row_entry(self.table.cursor_row)

    def selection(self) -> List[dict]:
        """The marked entries, or the cursor entry when nothing is marked."""
        if self.marked:
            return [entry for entry in self.entries if entry["path"] in self.marked]
        entry = self.cursor_entry()
        if entry is None or entry.get("is_parent"):
            return []
        return [entry]

    def _row_entry(self, row: int) -> Optional[dict]:
        return self._shown[row] if 0 <= row < len(self._shown) else None

    def toggle_mark(self) -> None:
        """Mark or unmark the cursor row and move the cursor down."""
        if self.is_ready:
            self.toggle_mark_at(self.table.cursor_row, advance=True)

    def toggle_mark_at(self, row: int, *, advance: bool) -> None:
        entry = self._row_entry(row)
        if entry is not None and not entry.get("is_parent"):
            path = entry["path"]
            if path in self.marked:
                self.marked.discard(path)
            else:
                self.marked.add(path)
            self._render_all(cursor_row=row)
            self.post_message(self.Changed(self))
        if advance and self.is_ready:
            self.table.move_cursor(row=min(row + 1, self.table.row_count - 1))

    def clear_marks(self) -> None:
        if not self.marked:
            return
        self.marked.clear()
        self._render_all()
        self.post_message(self.Changed(self))

    def unmark(self, paths: List[str]) -> None:
        """Drop the marks of *paths* only (they were deleted or renamed)."""
        gone = self.marked & set(paths)
        if not gone:
            return
        self.marked -= gone
        self._render_all()
        self.post_message(self.Changed(self))

    def set_filter(self, text: str) -> None:
        self.filter_text = text
        self._render_all()
        self.post_message(self.Changed(self))

    # --------------------------------------------------------------- navigation

    def up_path(self) -> str:
        return self.source.parent(self.path)

    def open_cursor(self) -> None:
        entry = self.cursor_entry()
        if entry is None:
            return
        if entry.get("is_parent") or entry.get("type") == "directory":
            self.start_listing(entry["path"])
        elif entry.get("type") == "file":
            self.post_message(self.Opened(self, dict(entry)))

    async def go(self, path: str) -> None:
        """List *path* and wait until the listing has been applied (or failed)."""
        await self.start_listing(path).wait()

    async def go_up(self) -> None:
        await self.go(self.up_path())

    def refresh_soon(self) -> None:
        """List this folder again without cancelling a listing the user started.

        A refresh that arrives while the pane is listing waits for that
        listing, so the user's target folder is kept.
        """
        if self.is_loading:
            self._refresh_when_idle = True
            return
        self.start_listing(self.path, keep_cursor=True)

    async def refresh_listing(self, keep_cursor: bool = True) -> None:
        await self.start_listing(self.path, keep_cursor=keep_cursor).wait()

    def set_source(self, source: PaneSource, start_path: str) -> None:
        self.source = source
        self.path = start_path
        self.entries = []
        self._shown = []
        self.marked.clear()
        self.filter_text = ""
        self.listing_error = None
        if self.is_ready:
            self._build_columns()
            self._render_all()
            self.start_listing(start_path)

    # ------------------------------------------------------------------ listing

    def start_listing(self, path: str, *, keep_cursor: bool = False) -> Worker:
        """Begin listing *path*; a newer request supersedes an older one."""
        self._generation += 1
        generation = self._generation
        if self._worker is not None:
            self._worker.cancel()
        self._requested = path
        remember = None
        if keep_cursor:
            current = self.cursor_entry()
            remember = current["path"] if current else None
        self._set_loading(True)
        async def work() -> None:
            await self._list(path, generation, remember)

        self._worker = self.run_worker(
            work,
            group=LISTING_GROUP, exit_on_error=False, name=f"list:{self.side}",
        )
        return self._worker

    async def _list(self, path: str, generation: int, remember: Optional[str]) -> None:
        try:
            entries = await self.source.list(path)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - any failure is shown in the pane
            if generation == self._generation and self.is_attached:
                self._apply_error(str(exc) or type(exc).__name__)
            return
        if generation != self._generation or not self.is_attached:
            return
        self._apply_listing(path, entries, remember)

    def _apply_listing(self, path: str, entries: List[dict], remember: Optional[str]) -> None:
        moved = path != self.path
        self.path = path
        self.entries = sort_entries(
            [dict(e) for e in entries if e.get("name") not in (PARENT_NAME, ".")],
            self.sort_column, self.sort_descending,
        )
        if moved:
            self.marked.clear()
            self.filter_text = ""
        else:
            self.marked &= {e["path"] for e in self.entries}
        self.listing_error = None
        self._set_loading(False)
        self._render_all(cursor_path=remember)
        self.post_message(self.Changed(self, moved=moved))
        if self._refresh_when_idle:
            self._refresh_when_idle = False
            self.start_listing(self.path, keep_cursor=True)

    def _apply_error(self, message: str) -> None:
        self.listing_error = message
        self._refresh_when_idle = False
        self._set_loading(False)
        self._render_all()
        self.post_message(self.Changed(self))

    def _set_loading(self, loading: bool) -> None:
        self.is_loading = loading
        if not self.is_ready:
            return
        busy = self.query_one(".pane-busy", BusyIndicator)
        if loading:
            busy.start(tr("Listing {path}", path=_visible(self._display(self._requested))))
        else:
            busy.stop()

    # ----------------------------------------------------------------- rendering

    def _theme_color(self, name: str, fallback: str) -> str:
        try:
            value = self.app.get_css_variables().get(name)
        except Exception:  # noqa: BLE001 - styling must never break a listing
            value = None
        return value if isinstance(value, str) and value else fallback

    def _display(self, text: str) -> str:
        return display_text(self.app, text)

    def _display_path(self) -> str:
        path = self.path
        if not self.source.is_remote:
            home = os.path.expanduser("~")
            if home and home != os.sep and (path == home or path.startswith(home + os.sep)):
                path = "~" + path[len(home):]
        return _visible(self._display(path))

    def _source_label(self) -> str:
        if not self.source.is_remote:
            return f"{LOCAL_LABEL_NARROW if self.narrow else LOCAL_LABEL} ▾"
        return f"{_visible(self._display(self.source.label))} ▾"

    def _build_columns(self) -> None:
        table = self.table
        table.clear(columns=True)
        table.add_column("", key="mark", width=1)
        table.add_column(self._column_label("name"), key="name")
        table.add_column(self._column_label("size"), key="size")
        if not self.narrow:
            table.add_column(self._column_label("modified"), key="modified")
            if self.source.is_remote:
                table.add_column(trc("column heading", "Perms"), key="perms")

    def _visible_entries(self) -> List[dict]:
        needle = self.filter_text.casefold()
        rows = [e for e in self.entries if not needle or needle in str(e["name"]).casefold()]
        parent_path = self.source.parent(self.path)
        if parent_path != self.path:
            rows.insert(0, {
                "name": PARENT_NAME, "type": "directory", "size": "", "permissions": "",
                "path": parent_path, "modified": "", "symlink": False, "is_parent": True,
            })
        return rows

    def _row_cells(self, entry: dict, accent: str, warning: str) -> List[Text]:
        is_parent = bool(entry.get("is_parent"))
        marked = entry["path"] in self.marked and not is_parent
        kind = entry.get("type")
        # A file name can carry a host or address: demo mode redacts it like the path.
        name = _visible(self._display(str(entry["name"])))
        if is_parent:
            shown = PARENT_NAME
        elif kind == "directory":
            shown = f"▸ {name}/"
        else:
            shown = name
        style = ""
        if marked:
            style = warning
        elif kind == "directory":
            style = accent
        elif kind == "other":
            style = "dim"

        def cell(value: str) -> Text:
            return Text(value, style=style, no_wrap=True, end="")

        cells = [
            cell(MARK_GLYPH if marked else " "),
            cell(shown),
            cell("" if is_parent else format_entry_size(entry)),
        ]
        if not self.narrow:
            cells.append(cell(_visible(str(entry.get("modified") or ""))))
            if self.source.is_remote:
                cells.append(cell(_visible(str(entry.get("permissions") or ""))))
        return cells

    def _render_all(self, cursor_path: Optional[str] = None, cursor_row: Optional[int] = None) -> None:
        if not self.is_ready:
            return
        table = self.table
        if cursor_row is None and cursor_path is None:
            current = self.cursor_entry()
            cursor_path = current["path"] if current else None
            if current is not None and current.get("is_parent"):
                cursor_row = 0
                cursor_path = None
        accent = self._theme_color("accent", _FALLBACK_ACCENT)
        warning = self._theme_color("warning", _FALLBACK_WARNING)
        self._shown = self._visible_entries()
        table.clear()
        target = cursor_row if cursor_row is not None else 0
        for index, entry in enumerate(self._shown):
            table.add_row(*self._row_cells(entry, accent, warning), key=str(index))
            if cursor_row is None and cursor_path is not None \
                    and entry["path"] == cursor_path and not entry.get("is_parent"):
                target = index
        if self._shown:
            table.move_cursor(row=min(target, len(self._shown) - 1), animate=False)
        self._render_chrome(warning)

    def _render_chrome(self, warning: str) -> None:
        self.query_one(".pane-path", Static).update(Text(self._display_path(), no_wrap=True))
        source = self.query_one(".pane-source", Button)
        source.label = Content(self._source_label())
        source.refresh(layout=True)  # a Button's auto width follows its label
        # Places lists a server's folders: a pane showing this computer has none.
        self.query_one(".pane-places", Button).display = bool(self.source.is_remote)
        self.query_one(".pane-error-row").display = self.listing_error is not None
        if self.listing_error is not None:
            shown = _error_text(self._display(self.listing_error))
            error = self.query_one(".pane-error", Static)
            error.update(Text(shown, style=f"bold {self._theme_color('error', _FALLBACK_ERROR)}"))  # not-ui: a style
            error.tooltip = escape_markup(shown)  # the row stops at a few lines; the tooltip keeps the rest
        self.query_one(".pane-marks", Static).update(
            Text(self._marks_text(), style=warning if self.marked else "dim"),
        )
        count = len([e for e in self._shown if not e.get("is_parent")])
        self.query_one(".pane-count", Static).update(Text(self._count_text(count), style="dim"))

    def _count_text(self, count: int) -> str:
        text = trn("{count} item", "{count} items", count=count)
        if self.narrow and self.sort_column == "modified":
            # The narrow layout hides the column, so the footer says what the order is.
            text += f" · {self._column_label('modified')}"
        return text

    def _marks_text(self) -> str:
        if not self.marked:
            return tr("no marks")
        marked = [e for e in self.entries if e["path"] in self.marked]
        if self.narrow:
            return trn("{count} marked", "{count} marked", count=len(marked))
        total = sum(
            int(e["size"]) for e in marked
            if e.get("type") != "directory" and str(e.get("size", "")).isdigit()
        )
        return trn(
            "{count} marked · {size}",
            "{count} marked · {size}",
            count=len(marked),
            size=format_file_size(total),
        )

    def refresh_labels(self) -> None:
        """Redraw every name and path (demo mode was switched)."""
        self._render_all()

    # ------------------------------------------------------------------ buttons

    def on_button_pressed(self, event: Button.Pressed) -> None:
        event.stop()
        if event.button.has_class("pane-source"):
            self.post_message(self.SourcePressed(self))
        elif event.button.has_class("pane-places"):
            self.post_message(self.PlacesPressed(self))
        elif event.button.has_class("pane-retry"):
            # A source that lost its connection knows how to reopen it.
            reconnect = getattr(self.source, "reconnect", None)
            if callable(reconnect):
                reconnect()
            else:
                self.start_listing(self._requested)
