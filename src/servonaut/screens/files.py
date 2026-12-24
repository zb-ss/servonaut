"""Files screen: two panes, each showing this computer or a server, with a transfer queue.

Browse and copy files between this computer and a server, or between two
servers. Two flat panes (``FilePane``, slots ``local`` = left and ``remote`` =
right) each list one folder; a pane's source menu switches it to this computer
(offered only while the other pane shows a server, so there is never a
local-to-local copy) or to any server, the same server on both sides included.
F5 and F6 copy or move the marked entries (or the cursor row) to the other pane
through the app-level ``TransferManager``, so transfers keep running when the
user leaves. Each server end owns a connection acquired from
``app.server_connections``; per-pane end state and the pure rules live in
``files_ends``.
"""

from __future__ import annotations

import asyncio
import logging
import os
import posixpath
import functools
import threading
import time
from typing import Any, Dict, List, NamedTuple, Optional, Tuple

from rich.cells import cell_len
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.content import Content
from textual.css.query import NoMatches
from textual.events import Resize
from textual.widgets import Button, Footer, Input, Static, TextArea

from servonaut.i18n import tr, trc, trn
from servonaut.screens._demo_resolve import connection_instance, display_text
from servonaut.screens.choice_menu import ChoiceMenuModal
from servonaut.screens import files_ends
from servonaut.screens.files_dialogs import (
    CompareRow,
    CopyConflictModal,
    DeleteConfirmModal,
    DeleteRow,
    MoveConfirmModal,
    MoveRow,
    NameInputModal,
)
from servonaut.screens.files_ends import (
    LOCAL_NAME,
    LOCAL_PLACE_KEY,
    STATE_CONNECTED,
    STATE_CONNECTING,
    STATE_FAILED,
    PaneEnd,
)
from servonaut.screens.server_picker import ServerPickerModal
from servonaut.screens.server_tools import open_console
from servonaut.services import local_files, remote_file_ops
from servonaut.services.local_files import LocalOpError
from servonaut.services.remote_file_ops import RemoteDeleteTimeout, RemoteOpError
from servonaut.services.transfer_conflicts import (
    ConflictAnswer,
    DestStat,
    SourceEntry,
    apply_answer,
    plan_copy,
)
from servonaut.services.transfer_queue import TransferRequest
from servonaut.utils.formatting import format_file_size
from servonaut.utils.instance_resolver import display_name
from servonaut.utils.markup import literal, single_line_text
from servonaut.utils.scan_paths import get_scan_paths_for_instance
from servonaut.widgets.action_button import action_label
from servonaut.widgets.busy_indicator import BusyIndicator
from servonaut.widgets.file_pane import FilePane, LocalSource, RemoteSource, format_saved_sort
from servonaut.widgets.link_button import LinkButton
from servonaut.widgets.safe_header import SafeHeader
from servonaut.widgets.transfer_queue_panel import TransferQueuePanel
from servonaut.widgets.workspace import WorkspaceControls, WorkspaceScreen

logger = logging.getLogger(__name__)

WORKER_GROUP = "files_ops"
CONNECT_GROUP = "files_connect"

CONSOLE_HERE = tr("Console here")
HINT = tr("Space marks · Tab switches pane")
HINT_SHORT = tr("Space marks")

# RuntimeError: a credential or connection failure from the shared connection.
_OP_ERRORS = (RemoteOpError, LocalOpError, ValueError, OSError, RuntimeError)

# Actions bound to a printable key: inert while a text field has focus.
_TEXT_GUARDED = frozenset({"refresh", "filter", "console"})
# Actions that act on the focused pane's list.
_PANE_ACTIONS = frozenset({"open", "up", "mark"})

_BUTTON_ACTIONS = {
    "files_copy": "copy",
    "files_move": "move",
    "files_new_folder": "new_folder",
    "files_rename": "rename",
    "files_delete": "delete",
    "files_filter": "filter",
    "files_refresh": "refresh",
    "files_console_here": "console",
}


class _Target(NamedTuple):
    """One pane end as it was when an action started.

    A flow awaits dialogs and remote calls; reading the connection, server or
    folder again afterwards could pick up a different one (a server switch, a
    folder the user opened meanwhile).
    """

    side: str
    conn: Any
    generation: int
    instance: Optional[dict]
    server_name: str


class _PendingSource:
    """The server pane's source until the connection is open: listing waits."""

    is_remote = True

    def __init__(self, label: str) -> None:
        self.label = label

    async def list(self, path: str) -> List[dict]:
        await asyncio.Event().wait()  # cancelled when the real source arrives
        return []

    def parent(self, path: str) -> str:
        return posixpath.dirname(path.rstrip("/")) or "/"


class _FailedSource(_PendingSource):
    """The server pane's source when the connection could not be opened."""

    def __init__(self, label: str, message: str, reconnect: Any = None) -> None:
        super().__init__(label)
        self._message = message
        # The pane's Retry opens the connection again through this.
        self.reconnect = reconnect

    async def list(self, path: str) -> List[dict]:
        raise RuntimeError(self._message)


def _format_time(mtime: Optional[float], seconds: bool = False) -> str:
    if mtime is None:
        return tr("unknown date")
    return time.strftime("%Y-%m-%d %H:%M:%S" if seconds else "%Y-%m-%d %H:%M", time.localtime(mtime))


def _needs_seconds(first: Optional[float], second: Optional[float]) -> bool:
    """Whether two dates read the same to the minute yet one is newer."""
    if first is None or second is None or int(first) == int(second):
        return False
    return _format_time(first) == _format_time(second)


def _side_text(size: Optional[int], mtime: Optional[float], is_dir: bool, seconds: bool = False) -> str:
    if is_dir:
        return tr("folder · {time}", time=_format_time(mtime, seconds))
    shown = format_file_size(size) if size is not None else "? B"
    return f"{shown} · {_format_time(mtime, seconds)}"


def _folder_detail(count: int, total: int) -> str:
    return trn(
        "folder · {count} file · {size}",
        "folder · {count} files · {size}",
        count=count,
        size=format_file_size(total),
    )


def _copy_label(number: int, arrow: str, target: Optional[str], *, narrow: bool) -> str:
    """The Copy button's words; *target* is None for this computer."""
    if narrow:
        if number:
            return tr("Copy {number} {arrow}", number=number, arrow=arrow)
        return tr("Copy {arrow}", arrow=arrow)
    if target is None:
        if number:
            return tr("Copy {number} {arrow} this computer", number=number, arrow=arrow)
        return tr("Copy {arrow} this computer", arrow=arrow)
    if number:
        return tr("Copy {number} {arrow} {target}", number=number, arrow=arrow, target=target)
    return tr("Copy {arrow} {target}", arrow=arrow, target=target)


def _move_label(number: int, arrow: str, target: Optional[str], *, narrow: bool) -> str:
    """The Move button's words; *target* is None for this computer."""
    if narrow:
        return trc("verb", "Move")
    if target is None:
        if number:
            return tr("Move {number} {arrow} this computer", number=number, arrow=arrow)
        return tr("Move {arrow} this computer", arrow=arrow)
    if number:
        return tr("Move {number} {arrow} {target}", number=number, arrow=arrow, target=target)
    return tr("Move {arrow} {target}", arrow=arrow, target=target)


def _entry_size(entry: dict) -> Optional[int]:
    if entry.get("type") == "directory":
        return None
    raw = entry.get("size_bytes", entry.get("size"))
    return int(raw) if str(raw).isdigit() else None


class FilesScreen(WorkspaceScreen):
    """Two panes, each this computer or a server, commander style, with a background queue."""

    CHAT_REFLOW = True
    # Two panes (about 24 columns each) and the action row need this much.
    CHAT_MIN_CONTENT_WIDTH = 64
    # Name + Size only (no Modified, Perms or long action labels) below this.
    CONTENT_NARROW_WIDTH = 110
    AUTO_FOCUS = "#pane_local .pane-table"

    BINDINGS = [
        # Tooltips double as the key descriptions on the help screen.
        Binding("tab", "switch_pane", trc("key hint", "Pane"), show=True,
                tooltip=tr("Switch to the other pane")),
        Binding("enter", "open", trc("verb", "Open"), show=False,
                tooltip=tr("Open the folder under the cursor")),
        Binding("backspace", "up", trc("go to the parent folder", "Up"), show=False,
                tooltip=tr("Go to the parent folder")),
        Binding("space", "mark", trc("verb", "Mark"), show=False,
                tooltip=tr("Mark or unmark the row and move down")),
        Binding("ctrl+l", "path", trc("key hint", "Path"), show=False,
                tooltip=tr("Type a folder path to go to")),
        Binding("slash", "filter", trc("verb", "Filter"), show=True,
                tooltip=tr("Filter the names in this pane")),
        Binding("r", "refresh", tr("Refresh"), show=False,
                tooltip=tr("List this folder again")),
        Binding("s", "sort", trc("verb", "Sort"), show=False,
                tooltip=tr("Sort this pane by Name, Modified or Size in turn (a header click sorts too)")),
        Binding("S", "reverse_sort", tr("Reverse sort"), show=False,
                tooltip=tr("Reverse the sort order of this pane")),
        Binding("f5", "copy", trc("verb", "Copy"), show=True,
                tooltip=tr("Copy the marked entries (or the cursor row) to the other pane")),
        Binding("f6", "move", trc("verb", "Move"), show=True,
                tooltip=tr("Move the marked entries to the other pane (copy, then delete the source)")),
        Binding("f7", "new_folder", trc("key hint", "Folder"), show=True,
                tooltip=tr("Create a folder in this pane")),
        Binding("f2", "rename", tr("Rename"), show=True,
                tooltip=tr("Rename the entry under the cursor (shadows the chat key here)")),
        Binding("f8", "delete", tr("Delete"), show=True,
                tooltip=tr("Delete the marked entries; this cannot be undone")),
        Binding("c", "console", trc("key hint", "Console"), show=True,
                tooltip=tr("Open the Console on this pane's server (the other pane's while this one is this computer)")),
        Binding("escape", "back", tr("Back"), show=True,
                tooltip=tr("Clear the filter, then go back; transfers keep running")),
    ]

    def __init__(
        self,
        instance: dict,
        *,
        remote_path: Optional[str] = None,
        show_transfers: bool = False,
    ) -> None:
        super().__init__()
        self._ends: Dict[str, PaneEnd] = {
            "local": PaneEnd("local"),
            "remote": PaneEnd(
                "remote", instance=instance, state=STATE_CONNECTING, request=remote_path,
            ),
        }
        self._show_transfers_request = show_transfers
        self._active_side = "local"
        self._narrow = False
        self._tracked: Dict[str, Any] = {}
        self._unsubscribe: Any = None

    # ------------------------------------------------------------------
    # Identity and display helpers
    # ------------------------------------------------------------------

    @property
    def server_id(self) -> Optional[str]:
        """The real id of the server the Console link would use (demo mode shows stand-ins)."""
        side = files_ends.context_side(self._ends, self._active_side)
        end = self._ends[side]
        if end.is_local:
            return None
        try:
            return self._real_instance(end).get("id")
        except Exception:  # noqa: BLE001 - no app yet
            return end.instance.get("id") if isinstance(end.instance, dict) else None

    def _real_instance(self, end: PaneEnd) -> dict:
        """The pristine record behind an end's shown row (demo mode redacts rows)."""
        assert end.instance is not None
        return connection_instance(self.app, end.instance) or end.instance

    def _real_id(self, end: PaneEnd) -> str:
        return "" if end.is_local else str(self._real_instance(end).get("id") or "")

    def _server_name(self, end: PaneEnd) -> str:
        real = self._real_instance(end)
        return display_name(real) or str(real.get("id") or trc("unnamed server", "server"))

    def _shown_name(self, end: PaneEnd) -> str:
        if end.is_local:
            return LOCAL_NAME
        return single_line_text(display_text(self.app, self._server_name(end)))

    def _shown_text(self, text: str) -> str:
        return single_line_text(display_text(self.app, text))

    def _title_content(self) -> Content:
        names = files_ends.title_names(
            self._shown_name(self._ends["local"]), self._shown_name(self._ends["remote"]),
        )
        return Content.assemble(
            (trc("screen title", "Files"), "bold"), " · ", literal(names), " · ",
            files_ends.state_text(files_ends.overall_state(self._ends)),
        )

    def _context_label(self) -> str:
        local, remote = self._ends["local"], self._ends["remote"]
        if not local.is_local and not remote.is_local:
            names = files_ends.title_names(self._shown_name(local), self._shown_name(remote))
            return tr("Files · {names}", names=names)
        server = remote if local.is_local else local
        return tr("Files · {names}", names=self._shown_name(server))

    def _console_label(self) -> str:
        """'Console on <server>' when both panes show servers, else 'Console here'."""
        local, remote = self._ends["local"], self._ends["remote"]
        if local.is_local or remote.is_local:
            return CONSOLE_HERE
        side = files_ends.context_side(self._ends, self._active_side)
        return tr("Console on {server}", server=self._shown_name(self._ends[side]))

    def _sync_console_link(self) -> None:
        try:
            link = self.query_one("#files_console_here", LinkButton)
        except NoMatches:
            return
        link.label = action_label(self._console_label(), "c")
        link.refresh(layout=True)

    def _local_start(self) -> str:
        downloads = os.path.join(os.path.expanduser("~"), "Downloads")  # not-ui: a folder name
        return downloads if os.path.isdir(downloads) else os.path.expanduser("~")

    # ------------------------------------------------------------------
    # Layout
    # ------------------------------------------------------------------

    def compose(self) -> ComposeResult:
        local = FilePane(LocalSource(), self._local_start(), side="local", pane_id="pane_local")
        remote = FilePane(
            _PendingSource(self._server_name(self._ends["remote"])),
            self._ends["remote"].request or "~",
            side="remote", pane_id="pane_remote",
        )
        yield SafeHeader()
        yield WorkspaceControls(self._context_label())
        with Horizontal(id="main-layout", classes="workspace-chat-layout"):
            yield self.workspace_sidebar()
            with Vertical(id="files_container", classes="workspace-content"):
                with Horizontal(id="files_title_row"):
                    yield Static(self._title_content(), id="files_title", markup=False)
                    yield Static("", id="files_title_gap")
                    link = LinkButton(self._console_label(), id="files_console_here", key="c",
                                      tooltip=tr("Open the Console on this pane's server (the other pane's while this one is this computer) · c"))
                    link.can_focus = False
                    yield link
                yield BusyIndicator(id="files_busy")
                with Horizontal(id="files_panes"):
                    yield local
                    yield remote
                with Horizontal(id="files_filter_row"):
                    yield Static(trc("field label", "Filter"), id="files_filter_label", markup=False)
                    yield Input(placeholder=tr("part of a name"), id="files_filter_input")
                with Horizontal(id="files_actions"):
                    yield self._action_button("files_copy", trc("verb", "Copy"), "F5", primary=True)
                    yield self._action_button("files_move", trc("verb", "Move"), "F6")
                    yield self._action_button("files_new_folder", tr("New folder"), "F7")
                    yield self._action_button("files_rename", tr("Rename"), "F2")
                    yield self._action_button("files_delete", tr("Delete"), "F8")
                    yield Static("│", id="files_actions_sep", markup=False)
                    yield self._action_button("files_filter", trc("verb", "Filter"), "/")
                    yield self._action_button("files_refresh", tr("Refresh"), "r")
                    yield Static(HINT, id="files_hint", markup=False)
                    yield Static(HINT_SHORT, id="files_hint_short", markup=False)
                yield TransferQueuePanel(id="transfer_queue")
        yield Footer()

    @staticmethod
    def _action_button(button_id: str, words: str, key: str, primary: bool = False) -> Button:
        button = Button(
            action_label(words, key), id=button_id, compact=True,
            variant="primary" if primary else "default",
        )
        button.can_focus = False
        return button

    # ------------------------------------------------------------------
    # Panes
    # ------------------------------------------------------------------

    def _pane(self, side: str) -> FilePane:
        return self.query_one(f"#pane_{side}", FilePane)

    def _active_pane(self) -> FilePane:
        return self._pane(self._active_side)

    def _other_pane(self) -> FilePane:
        return self._pane(files_ends.other_side(self._active_side))

    def _pane_has_focus(self) -> bool:
        focused = self.focused
        return focused is not None and any(
            isinstance(node, FilePane) for node in focused.ancestors_with_self
        )

    def _set_active(self, side: str, *, focus: bool = False) -> None:
        self._active_side = side
        for name in ("local", "remote"):
            self._pane(name).set_active(name == side)
        if focus:
            self._pane(side).table.focus()
        self._sync_filter_row()
        self._sync_actions()

    def _focus_active(self) -> None:
        if self.is_attached:
            self._active_pane().table.focus()

    # ------------------------------------------------------------------
    # Mount, unmount, requests
    # ------------------------------------------------------------------

    async def on_mount(self) -> None:
        if self.is_being_dismantled():
            return
        manager = getattr(self.app, "transfer_manager", None)
        if manager is not None:
            self._unsubscribe = manager.subscribe(self._on_transfers_changed)
        self._set_active("local", focus=True)
        self._apply_narrow()
        self.query_one("#files_filter_row").display = False
        if self._show_transfers_request:
            self._expand_transfers(True)
        for side, end in self._ends.items():
            if not end.is_local:
                self._start_connect(side)

    def _start_connect(self, side: str) -> None:
        self.run_worker(
            self._connect(side), group=self._connect_group(side), exit_on_error=False,
            name="files_connect",
        )

    @staticmethod
    def _connect_group(side: str) -> str:
        """Each pane connects in its own group: switching one never cancels the other."""
        return f"{CONNECT_GROUP}_{side}"

    async def on_unmount(self) -> None:
        self._save_sort()
        unsubscribe, self._unsubscribe = self._unsubscribe, None
        if unsubscribe is not None:
            unsubscribe()
        for side in self._ends:
            await self._release_connection(side)

    def _save_sort(self) -> None:
        """Write the panes' order to the config once, on leaving, and only if it changed.

        Saving per click would rotate the config backups out for a cosmetic setting.
        """
        session = getattr(self.app, "files_sort", None)
        manager = getattr(self.app, "config_manager", None)
        if not isinstance(session, dict) or not session or manager is None:
            return
        try:
            held = getattr(manager.get(), "files_sort", None)
            saved = dict(held) if isinstance(held, dict) else {}
            wanted = dict(saved)
            for side, (column, descending) in session.items():
                wanted[side] = format_saved_sort(column, descending)
            if wanted != saved:
                manager.update(files_sort=wanted)
        except OSError as e:  # the order still applies for this session
            logger.warning("Could not save the Files order: %s", e)

    def apply_request(
        self, *, remote_path: Optional[str] = None, show_transfers: bool = False,
    ) -> None:
        """Handle a request from the launcher on an already open screen."""
        if remote_path:
            side = files_ends.context_side(self._ends, self._active_side)
            self._spawn(self._go_remote(side, remote_path), "files_goto")
        if show_transfers:
            self._expand_transfers(True)

    def _spawn(self, coro: Any, name: str) -> None:
        self.run_worker(coro, name=name, group=WORKER_GROUP, exclusive=False, exit_on_error=False)

    # ------------------------------------------------------------------
    # Connection
    # ------------------------------------------------------------------

    def _set_state(self, side: str, state: str) -> None:
        self._ends[side].state = state
        try:
            self.query_one("#files_title", Static).update(self._title_content())
        except NoMatches:
            return

    async def _connect(self, side: str) -> None:
        """Acquire the server's shared connection and open its first folder."""
        end = self._ends[side]
        end.generation += 1
        generation = end.generation
        real = self._real_instance(end)
        instance_id = real.get("id")
        self._set_state(side, STATE_CONNECTING)
        try:
            conn = await self.app.server_connections.acquire(real)
        except Exception as exc:  # noqa: BLE001 - shown in the pane, not raised
            if not self._connect_is_stale(side, generation):
                self._connection_failed(side, str(exc) or type(exc).__name__)
            return
        if self._connect_is_stale(side, generation) or self.is_being_dismantled() or not self.is_attached:
            await self._release_acquired(instance_id)
            return
        # The connection stays local until the first folder resolved: while the
        # screen shows "connecting…" no write action has a folder to act in.
        try:
            start = await self._first_remote_folder(conn, end)
        except asyncio.CancelledError:
            await asyncio.shield(self._release_acquired(instance_id))
            raise
        except Exception as exc:  # noqa: BLE001 - any failure of the first command is a failed connection
            if not isinstance(exc, (RuntimeError, OSError)):
                logger.warning("Opening the first folder failed unexpectedly (%s)", type(exc).__name__)
            await self._release_acquired(instance_id)
            if not self._connect_is_stale(side, generation):
                self._connection_failed(side, str(exc) or type(exc).__name__)
            return
        if self._connect_is_stale(side, generation) or not self.is_attached:
            await self._release_acquired(instance_id)
            return
        end.conn = conn
        end.request = None  # kept until now so a retry starts in the same folder
        self._set_state(side, STATE_CONNECTED)
        self._pane(side).set_source(RemoteSource(conn), start)
        self._sync_actions()

    def _connect_is_stale(self, side: str, generation: int) -> bool:
        """True when another connect or a source switch replaced this attempt."""
        return generation != self._ends[side].generation

    def _connection_failed(self, side: str, message: str) -> None:
        end = self._ends[side]
        self._set_state(side, STATE_FAILED)
        if not self.is_attached:
            return
        self._pane(side).set_source(
            _FailedSource(
                self._server_name(end), message, reconnect=functools.partial(self.reconnect, side),
            ),
            "/",
        )
        self._notify(display_text(self.app, message), "error")
        self._sync_actions()

    def reconnect(self, side: str, start_path: Optional[str] = None) -> None:
        """Open a pane's connection again after it failed (Refresh, Retry, Places, Go to folder)."""
        end = self._ends[side]
        if not self.is_attached or end.is_local:
            return
        end.generation += 1  # a connect still running is superseded
        self.workers.cancel_group(self, self._connect_group(side))
        if start_path:
            end.request = start_path
        self._set_state(side, STATE_CONNECTING)
        self._pane(side).set_source(_PendingSource(self._server_name(end)), "/")
        self._start_connect(side)

    async def _first_remote_folder(self, conn: Any, end: PaneEnd) -> str:
        if end.request:
            candidates = [end.request]
        else:
            config = self.app.config_manager.get()
            candidates = get_scan_paths_for_instance(config, self._real_instance(end))
        for candidate in candidates[:3]:
            try:
                return await remote_file_ops.resolve_folder(conn, candidate)
            except RemoteOpError as exc:
                if exc.connection_failed:
                    raise
            except ValueError:
                continue
        try:
            return await remote_file_ops.resolve_folder(conn, "~")
        except RemoteOpError as exc:
            if exc.connection_failed:
                raise
            return "/"
        except ValueError:
            return "/"

    async def _release_acquired(self, server_id: Optional[str]) -> None:
        pool = getattr(self.app, "server_connections", None)
        if pool is None or server_id is None:
            return
        try:
            await pool.release(server_id)
        except Exception as exc:  # noqa: BLE001 - closing must never raise
            logger.debug("Releasing the connection failed (%s)", type(exc).__name__)

    async def _release_connection(self, side: str) -> None:
        end = self._ends[side]
        if end.conn is None:
            return
        end.conn = None
        await self._release_acquired(self._real_id(end))

    def _supersede(self, side: str) -> None:
        """Stop whatever connects this pane's end: its source is about to change."""
        self._ends[side].generation += 1
        self.workers.cancel_group(self, self._connect_group(side))

    async def _show_local(self, side: str, path: str) -> None:
        end = self._ends[side]
        pane = self._pane(side)
        if end.is_local:
            await pane.go(path)
            return
        self._supersede(side)
        await self._release_connection(side)
        end.instance, end.request, end.state = None, None, STATE_CONNECTED
        pane.set_source(LocalSource(), path)
        self._refresh_names()

    async def _show_server(self, side: str, row: dict) -> None:
        end = self._ends[side]
        # The picker lists the displayed rows (demo mode shows stand-in ids).
        if end.instance is not None and str(row.get("id")) == str(end.instance.get("id")):
            if end.failed:
                self.reconnect(side)  # picking the same server again is a retry
            return
        self._supersede(side)
        await self._release_connection(side)
        end.instance, end.request, end.state = row, None, STATE_CONNECTING
        self._pane(side).set_source(_PendingSource(self._server_name(end)), "/")
        self._refresh_names()
        await self._connect(side)

    # ------------------------------------------------------------------
    # Layout state: narrow, actions, demo mode
    # ------------------------------------------------------------------

    def on_resize(self, event: Resize) -> None:
        self.call_after_refresh(self._apply_narrow)

    def _apply_narrow(self) -> None:
        if not self.is_attached:
            return
        narrow = self.has_class("-content-narrow")
        self._narrow = narrow
        try:
            for side in ("local", "remote"):
                self._pane(side).set_narrow(narrow)
            self.query_one(TransferQueuePanel).set_narrow(narrow)
            self.query_one("#files_container").set_class(
                narrow and self.query_one(TransferQueuePanel).expanded, "-show-transfers",
            )
        except NoMatches:
            return
        self._sync_actions()

    def _sync_actions(self) -> None:
        if not self.is_attached:
            return
        try:
            active = self._active_pane()
            count = len(active.selection())
            arrow = files_ends.arrow(self._active_side)
            other = self._ends[files_ends.other_side(self._active_side)]
            target = None if other.is_local else self._shown_name(other)
            narrow = self._narrow
            labels = {
                "files_copy": (_copy_label(count, arrow, target, narrow=narrow), "F5"),
                "files_move": (_move_label(count, arrow, target, narrow=narrow), "F6"),
                "files_new_folder": (trc("button", "Folder") if narrow else tr("New folder"), "F7"),
                "files_rename": (tr("Rename"), "F2"),
                "files_delete": (tr("Delete"), "F8"),
                "files_filter": (trc("verb", "Filter"), "/"),
                "files_refresh": (tr("Refresh"), "r"),
            }
            for button_id, (words, key) in labels.items():
                button = self.query_one(f"#{button_id}", Button)
                button.label = action_label(words, key)
                # A Button's auto width follows its label only after a layout pass:
                # without it the new label is cut to the old width (key cap lost).
                button.refresh(layout=True)
        except NoMatches:
            return
        self._sync_console_link()
        self.call_after_refresh(self._fit_hint)

    def _fit_hint(self) -> None:
        """Show the longest key hint that fits beside the buttons, or none."""
        if not self.is_attached:
            return
        try:
            row = self.query_one("#files_actions")
            full = self.query_one("#files_hint", Static)
            short = self.query_one("#files_hint_short", Static)
        except NoMatches:
            return
        # Each button and the separator carry a one-column right margin.
        used = sum(
            child.outer_size.width + 1
            for child in row.children if child not in (full, short) and child.display
        )
        free = row.size.width - used
        full.set_class(free < cell_len(HINT), "-no-room")
        short.set_class(free >= cell_len(HINT) or free < cell_len(HINT_SHORT), "-no-room")

    def _refresh_names(self) -> None:
        """Redraw the server name wherever it shows (title, context, labels)."""
        if not self.is_attached:
            return
        try:
            self.query_one("#files_title", Static).update(self._title_content())
            for controls in self.query(WorkspaceControls):
                controls.set_context(self._context_label())
        except NoMatches:
            return
        self._sync_actions()

    def refresh_after_demo_toggle(self) -> None:
        """Redraw names and paths after demo mode was switched."""
        self._refresh_names()
        if not self.is_attached:
            return
        for side in ("local", "remote"):
            self._pane(side).refresh_labels()
        self.query_one(TransferQueuePanel).refresh_items()

    def on_file_pane_focused(self, message: FilePane.Focused) -> None:
        message.stop()
        if message.pane.side != self._active_side:
            self._set_active(message.pane.side)

    def on_file_pane_changed(self, message: FilePane.Changed) -> None:
        message.stop()
        self._sync_actions()
        if message.moved and message.pane.side == self._active_side:
            # The pane dropped its filter with the old folder: so does the row.
            typing = isinstance(self.focused, Input)
            self._sync_filter_row()
            if typing and not message.pane.filter_text:
                self._focus_active()

    # ------------------------------------------------------------------
    # Key availability
    # ------------------------------------------------------------------

    def check_action(self, action: str, parameters: tuple) -> bool | None:
        focused = self.focused
        if action in _TEXT_GUARDED and isinstance(focused, (Input, TextArea)):
            return False
        if action in _PANE_ACTIONS and focused is not None and not self._pane_has_focus():
            return False
        return super().check_action(action, parameters)

    # ------------------------------------------------------------------
    # Navigation actions
    # ------------------------------------------------------------------

    def action_switch_pane(self) -> None:
        if not self._pane_has_focus():
            self.focus_next()
            return
        self._set_active(files_ends.other_side(self._active_side), focus=True)

    def action_open(self) -> None:
        self._active_pane().open_cursor()

    def action_up(self) -> None:
        pane = self._active_pane()
        pane.start_listing(pane.up_path())

    def action_mark(self) -> None:
        self._active_pane().toggle_mark()

    def action_sort(self) -> None:
        self._active_pane().cycle_sort()

    def action_reverse_sort(self) -> None:
        self._active_pane().reverse_sort()

    def action_refresh(self) -> None:
        pane = self._active_pane()
        if pane.source.is_remote and self._ends[pane.side].failed:
            self.reconnect(pane.side)
            return
        pane.start_listing(pane.path, keep_cursor=True)

    def action_back(self) -> None:
        pane = self._active_pane()
        if pane.filter_text or self.query_one("#files_filter_row").display:
            self._clear_filter()
            return
        panel = self.query_one(TransferQueuePanel)
        if self._narrow and panel.expanded:
            self._expand_transfers(False)
            return
        self.app.pop_screen()

    def action_console(self) -> None:
        side = files_ends.context_side(self._ends, self._active_side)
        open_console(self.app, self._ends[side].instance, working_folder=self._pane(side).path)

    def action_path(self) -> None:
        self._spawn(self._path_flow(), "files_path")

    def action_filter(self) -> None:
        pane = self._active_pane()
        row = self.query_one("#files_filter_row")
        field = self.query_one("#files_filter_input", Input)
        row.display = True
        field.value = pane.filter_text
        field.focus()

    def action_copy(self) -> None:
        self._spawn(self._transfer_flow(move=False), "files_copy")

    def action_move(self) -> None:
        self._spawn(self._transfer_flow(move=True), "files_move")

    def action_new_folder(self) -> None:
        self._spawn(self._new_folder_flow(self._active_pane()), "files_mkdir")

    def action_rename(self) -> None:
        pane = self._active_pane()
        entry = pane.cursor_entry()
        if entry is None or entry.get("is_parent"):
            self._notify(tr("Move the cursor to the entry to rename."), "warning")
            return
        self._spawn(self._rename_flow(pane, entry), "files_rename")

    def action_delete(self) -> None:
        pane = self._active_pane()
        entries = pane.selection()
        if not entries:
            self._notify(tr("Nothing selected to delete."), "warning")
            return
        self._spawn(self._delete_flow(pane, entries), "files_delete")

    def _notify(self, text: str, severity: str = "information") -> None:
        # Server text (names, ssh errors) may carry terminal control bytes.
        self.app.notify(single_line_text(text), severity=severity, markup=False)  # type: ignore[arg-type]

    def _report(self, exc: BaseException) -> None:
        self._notify(str(exc) or type(exc).__name__, "error")

    # ------------------------------------------------------------------
    # Buttons
    # ------------------------------------------------------------------

    def on_button_pressed(self, event: Button.Pressed) -> None:
        action = _BUTTON_ACTIONS.get(event.button.id or "")
        if action is None:
            return
        event.stop()
        getattr(self, f"action_{action}")()

    def on_transfer_queue_panel_show_toggled(self, message: TransferQueuePanel.ShowToggled) -> None:
        message.stop()
        self._expand_transfers(not message.panel.expanded)

    def _expand_transfers(self, expanded: bool) -> None:
        try:
            panel = self.query_one(TransferQueuePanel)
            panel.set_expanded(expanded)
            self.query_one("#files_container").set_class(
                self._narrow and expanded, "-show-transfers",
            )
        except NoMatches:
            return

    # ------------------------------------------------------------------
    # Filter
    # ------------------------------------------------------------------

    def _sync_filter_row(self) -> None:
        try:
            row = self.query_one("#files_filter_row")
            field = self.query_one("#files_filter_input", Input)
        except NoMatches:
            return
        text = self._active_pane().filter_text
        row.display = bool(text)
        if field.value != text:
            field.value = text

    def _clear_filter(self) -> None:
        self._active_pane().set_filter("")
        field = self.query_one("#files_filter_input", Input)
        field.value = ""
        self.query_one("#files_filter_row").display = False
        self._focus_active()

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id == "files_filter_input":
            event.stop()
            pane = self._active_pane()
            if pane.filter_text != event.value:
                pane.set_filter(event.value)

    def on_input_submitted(self, event: Input.Submitted) -> None:
        if event.input.id == "files_filter_input":
            event.stop()
            self.query_one("#files_filter_row").display = bool(event.value)
            self._focus_active()

    # ------------------------------------------------------------------
    # Source, places, path
    # ------------------------------------------------------------------

    def on_file_pane_source_pressed(self, message: FilePane.SourcePressed) -> None:
        message.stop()
        self._spawn(self._pick_source(message.pane), "files_pick_source")

    def on_file_pane_places_pressed(self, message: FilePane.PlacesPressed) -> None:
        message.stop()
        self._spawn(self._pick_remote_place(message.pane), "files_places")

    async def _pick_source(self, pane: FilePane) -> None:
        """One menu for either pane: the servers, and this computer's places when allowed."""
        end = self._ends[pane.side]
        rows = [row for row in (getattr(self.app, "instances", None) or []) if isinstance(row, dict)]
        places = None
        if files_ends.offers_local(self._ends, pane.side):
            places = [(label, path) for label, path in local_files.local_places()]
        current = None if end.is_local else self._real_id(end)
        result = await self.app.push_screen_wait(
            ServerPickerModal(rows, current, places=places, title=tr("Show in this pane")),
        )
        if isinstance(result, dict) and LOCAL_PLACE_KEY in result:
            await self._show_local(pane.side, result[LOCAL_PLACE_KEY])
        elif result:
            await self._show_server(pane.side, result)
        self._focus_active()

    async def _pick_remote_place(self, pane: FilePane) -> None:
        end = self._ends[pane.side]
        if end.is_local:
            return
        paths = get_scan_paths_for_instance(self.app.config_manager.get(), self._real_instance(end))
        path = await self.app.push_screen_wait(
            ChoiceMenuModal(trc("menu title", "Places"), [(p, p) for p in paths]),
        )
        if path:
            await self._go_remote(pane.side, path)
        self._focus_active()

    async def _go_remote(self, side: str, path: str) -> None:
        end = self._ends[side]
        if end.failed:
            self.reconnect(side, path)  # the folder asked for is where the new connection starts
            return
        if not self._require_connection(side):
            return
        target = self._target(side)
        try:
            resolved = await remote_file_ops.resolve_folder(target.conn, path)
        except _OP_ERRORS as exc:
            self._report(exc)
            return
        if self._target_changed(target):
            return  # another server is shown now: this folder is not on it
        await self._pane(side).go(resolved)

    async def _path_flow(self) -> None:
        pane = self._active_pane()
        value = await self.app.push_screen_wait(
            NameInputModal(tr("Go to folder"), initial=pane.path, mode="path"),
        )
        self._focus_active()
        if not value:
            return
        if pane.source.is_remote:
            await self._go_remote(pane.side, value.strip())
            return
        target = os.path.abspath(os.path.expanduser(value.strip()))
        if not os.path.isdir(target):
            self._notify(tr("{path} is not a folder on this computer.", path=target), "error")
            return
        await pane.go(target)

    # ------------------------------------------------------------------
    # Opening a file
    # ------------------------------------------------------------------

    def on_file_pane_opened(self, message: FilePane.Opened) -> None:
        message.stop()
        self._spawn(self._file_menu(message.pane, message.entry), "files_menu")

    async def _file_menu(self, pane: FilePane, entry: dict) -> None:
        remote = pane.source.is_remote
        options: List[Tuple[str, str]] = []
        if remote and remote_file_ops.is_log_like(entry["path"]):
            options.append(("follow", tr("Follow in Console")))
        other = self._ends[files_ends.other_side(pane.side)]
        copy_to = (
            tr("Copy to this computer") if other.is_local
            else tr("Copy to {target}", target=self._shown_name(other))
        )
        options.append(("copy", copy_to))
        options += [
            ("rename", tr("Rename")),
            ("delete", tr("Delete")),
            ("path", tr("Copy path")),
        ]
        choice = await self.app.push_screen_wait(
            ChoiceMenuModal(str(entry["name"]), options),
        )
        if choice == "follow":
            open_console(self.app, self._ends[pane.side].instance, follow_path=entry["path"])
        elif choice == "copy":
            await self._transfer_flow(move=False, source_pane=pane, entries=[entry])
        elif choice == "rename":
            await self._rename_flow(pane, entry)
        elif choice == "delete":
            await self._delete_flow(pane, [entry])
        elif choice == "path":
            self.app.copy_to_clipboard(entry["path"])
            self._notify(tr("Path copied."))
        self._focus_active()

    # ------------------------------------------------------------------
    # Copy and move
    # ------------------------------------------------------------------

    def _require_connection(self, side: str) -> bool:
        """True when the pane's server end is connected (false while it still says "connecting…")."""
        end = self._ends[side]
        if end.is_local:
            return True
        if end.conn is None:
            self._notify(tr("Not connected to {server} yet.", server=self._shown_name(end)), "warning")
            return False
        return True

    def _target(self, side: str) -> _Target:
        end = self._ends[side]
        if end.is_local:
            return _Target(side, None, end.generation, None, LOCAL_NAME)
        return _Target(
            side, end.conn, end.generation, self._real_instance(end), self._server_name(end),
        )

    def _target_changed(self, target: _Target) -> bool:
        """True when the pane was switched or reconnected since *target* was read."""
        end = self._ends[target.side]
        return end.generation != target.generation or end.conn is not target.conn

    @staticmethod
    def _join_in(remote: bool, folder: str, name: str) -> str:
        if remote:
            return remote_file_ops.join_name(folder, name)
        return os.path.join(folder, name)

    async def _stat(self, conn: Any, remote: bool, paths: List[str]) -> Dict[str, DestStat]:
        if remote:
            found = await remote_file_ops.stat_many(conn, paths)
            return {p: DestStat(s.size, s.mtime, s.is_dir) for p, s in found.items()}
        found_local = await asyncio.to_thread(local_files.stat_many, paths)
        return {p: DestStat(s[0], s[1], s[2]) for p, s in found_local.items()}

    async def _source_entries(
        self, conn: Any, pane: FilePane, entries: List[dict],
    ) -> List[SourceEntry]:
        """Entries with modification times (remote listings only carry text dates)."""
        times: Dict[str, DestStat] = {}
        if pane.source.is_remote:
            times = await self._stat(conn, True, [e["path"] for e in entries])
        result = []
        for entry in entries:
            stat = times.get(entry["path"])
            mtime = stat.mtime if stat is not None else entry.get("mtime")
            result.append(SourceEntry(
                name=str(entry["name"]), path=entry["path"],
                is_dir=entry.get("type") == "directory",
                size=_entry_size(entry), mtime=mtime,
            ))
        return result

    async def _transfer_flow(
        self, *, move: bool, source_pane: Optional[FilePane] = None,
        entries: Optional[List[dict]] = None,
    ) -> None:
        try:
            await self._transfer(move, source_pane, entries)
        except _OP_ERRORS as exc:
            self._report(exc)
        self._focus_active()

    async def _transfer(
        self, move: bool, source_pane: Optional[FilePane], entries: Optional[List[dict]],
    ) -> None:
        src = source_pane or self._active_pane()
        dst = self._pane(files_ends.other_side(src.side))
        entries = entries if entries is not None else src.selection()
        kind = self._transfer_precheck(src, dst, entries)
        if kind is None:
            return
        # One reading of both ends for the check and for the queue.
        src_target, dst_target = self._target(src.side), self._target(dst.side)
        dst_folder = dst.path
        sources = await self._source_entries(src_target.conn, src, entries)
        chosen = await self._plan_choice(
            src, dst, (src_target, dst_target), sources, kind, move,
        )
        if chosen is None:
            return
        if move and kind in ("relay", "in_place"):
            folders = (src.path, dst_folder)
            if not await self._confirm_move(chosen, (src_target, dst_target), folders, kind):
                return
        if (
            self._target_changed(src_target) or self._target_changed(dst_target)
            or dst.path != dst_folder or dst.is_loading
        ):
            # The folder that was checked is not the one now shown.
            self._notify(tr("The folder changed while checking. Nothing was copied."), "warning")
            return
        self._enqueue(src, (src_target, dst_target), dst_folder, chosen, kind, move)

    def _transfer_precheck(
        self, src: FilePane, dst: FilePane, entries: List[dict],
    ) -> Optional[str]:
        """The transfer kind, or None (the user was told why) when nothing can start."""
        if not entries:
            self._notify(tr("Nothing selected to copy."), "warning")
            return None
        src_end, dst_end = self._ends[src.side], self._ends[dst.side]
        kind = files_ends.transfer_kind(
            src_end, dst_end, self._real_id(src_end), self._real_id(dst_end),
        )
        if not (self._require_connection(src.side) and self._require_connection(dst.side)):
            return None
        if dst.is_loading:
            self._notify(tr("The other folder is still loading. Try again in a moment."), "warning")
            return None
        if kind in ("relay", "in_place"):
            self._check_server_names(kind, entries, dst.path)
        return kind

    async def _plan_choice(
        self, src: FilePane, dst: FilePane, targets: Tuple[_Target, _Target],
        sources: List[SourceEntry], kind: str, move: bool,
    ) -> Optional[List[SourceEntry]]:
        """The entries to transfer after any conflict answer; None when nothing goes on."""
        src_target, dst_target = targets
        dst_folder = dst.path
        dest_paths = {
            e.name: self._join_in(dst.source.is_remote, dst_folder, e.name) for e in sources
        }
        found = await self._stat(dst_target.conn, dst.source.is_remote, list(dest_paths.values()))
        existing = {n: found[p] for n, p in dest_paths.items() if p in found}
        plan = plan_copy(sources, existing)
        chosen = sources
        if plan.conflicts:
            ends = (self._ends[src.side], self._ends[dst.side])
            answer = await self._conflict_answer(
                plan, sources, kind, move, ends, (src.path, dst_folder),
            )
            if answer is None or answer is ConflictAnswer.CANCEL:
                return None
            chosen = apply_answer(sources, plan, answer)
        if not chosen:
            self._notify(tr("Nothing to copy: every item was skipped."))
            return None
        return chosen

    @staticmethod
    def _check_server_names(kind: str, entries: List[dict], dst_folder: str) -> None:
        """Refuse names that are not one plain entry, and an in-place copy onto itself."""
        for entry in entries:
            remote_file_ops.validate_name(str(entry["name"]))
            if kind == "in_place" and files_ends.same_or_nested(str(entry["path"]), dst_folder):
                raise ValueError(tr("The source and the target are the same folder."))

    async def _confirm_move(
        self, chosen: List[SourceEntry], targets: Tuple[_Target, _Target],
        folders: Tuple[str, str], kind: str,
    ) -> bool:
        """Ask before a server-to-server move: both paths, every item, the bytes that cross."""
        src, dst = targets
        busy = self.query_one("#files_busy", BusyIndicator)
        busy.start(self._busy_text(tr("Reading sizes")))
        try:
            sized = [await self._move_row(src.conn, entry) for entry in chosen]
        except _OP_ERRORS as exc:
            self._report(exc)
            return False
        finally:
            busy.stop()
        sizes = [size for _, size in sized]
        total = None if any(size is None for size in sizes) else sum(sizes)  # type: ignore[arg-type]
        confirmed = await self.app.push_screen_wait(MoveConfirmModal(
            [row for row, _ in sized],
            f"{src.server_name}:{folders[0]}", f"{dst.server_name}:{folders[1]}",
            files_ends.bytes_crossing_text(total, relayed=kind == "relay"),
            relayed=kind == "relay",
        ))
        self._focus_active()
        return confirmed is True

    async def _move_row(self, conn: Any, entry: SourceEntry) -> Tuple[MoveRow, Optional[int]]:
        if not entry.is_dir:
            detail = (
                format_file_size(entry.size) if entry.size is not None
                else trc("entry type", "file")
            )
            return MoveRow(entry.path, detail), entry.size
        summary = await remote_file_ops.summarise(conn, entry.path)
        if summary is None:
            return MoveRow(entry.path, tr("folder · size unknown")), None
        return MoveRow(entry.path, _folder_detail(*summary)), summary[1]

    def _headings(
        self, kind: str, ends: Tuple[PaneEnd, PaneEnd], folders: Tuple[str, str],
    ) -> Tuple[str, str]:
        """What the conflict dialog calls the source side and the target side."""
        src_end, dst_end = ends
        if kind == "in_place":
            return (
                tr("In {folder}", folder=self._shown_text(folders[0])),
                tr("In {folder}", folder=self._shown_text(folders[1])),
            )
        if kind == "relay":
            return (
                tr("On {server}", server=self._shown_name(src_end)),
                tr("On {server}", server=self._shown_name(dst_end)),
            )
        server = dst_end if kind == "upload" else src_end
        return tr("On this computer"), tr("On {server}", server=self._shown_name(server))

    async def _conflict_answer(
        self, plan: Any, sources: List[SourceEntry], kind: str, move: bool,
        ends: Tuple[PaneEnd, PaneEnd], folders: Tuple[str, str],
    ) -> Optional[ConflictAnswer]:
        manager = self.app.transfer_manager
        if manager.remembered_conflict_answer is not None:
            return manager.remembered_conflict_answer
        conflict_names = {row.name for row in plan.conflicts}
        source_is_here = kind != "download"
        rows = [self._compare_row(row, source_is_here) for row in plan.conflicts]
        new_names = [e.name for e in sources if e.name not in conflict_names]
        title = (
            trn("Move {count} item", "Move {count} items", count=len(sources)) if move
            else trn("Copy {count} item", "Copy {count} items", count=len(sources))
        )
        here, there = self._headings(kind, ends, folders)
        result = await self.app.push_screen_wait(CopyConflictModal(
            title, rows, new_names, here_heading=here, there_heading=there,
        ))
        if result is None:
            return None
        answer_value, remember = result
        answer = ConflictAnswer(answer_value)
        if remember and answer is not ConflictAnswer.CANCEL:
            manager.remembered_conflict_answer = answer
        return answer

    @staticmethod
    def _compare_row(row: Any, source_is_here: bool) -> CompareRow:
        # "newer" next to two identical minutes reads as a mistake: show the seconds.
        seconds = _needs_seconds(row.source_mtime, row.dest_mtime)
        source = _side_text(row.source_size, row.source_mtime, row.is_dir, seconds)
        dest = _side_text(row.dest_size, row.dest_mtime, row.is_dir, seconds)
        here, there = (source, dest) if source_is_here else (dest, source)
        source_side, dest_side = ("here", "there") if source_is_here else ("there", "here")
        newer = {"source": source_side, "destination": dest_side}.get(row.newer, "same")
        return CompareRow(row.name, here, there, newer, row.is_dir)  # type: ignore[arg-type]

    def _enqueue(
        self, src: FilePane, targets: Tuple[_Target, _Target], dst_folder: str,
        chosen: List[SourceEntry], kind: str, move: bool,
    ) -> None:
        src_target, dst_target = targets
        # The server a request names: the destination, except a download's source.
        server = src_target if kind == "download" else dst_target
        between_servers = kind in ("relay", "in_place")
        requests = [
            TransferRequest(
                direction=kind, instance=server.instance,  # type: ignore[arg-type]
                server_name=server.server_name,
                source=entry.path, destination_dir=dst_folder, name=entry.name,
                is_dir=entry.is_dir, size=entry.size, delete_source_after=move,
                source_instance=src_target.instance if between_servers else None,
                source_server_name=src_target.server_name if between_servers else "",
            )
            for entry in chosen
        ]
        items = self.app.transfer_manager.enqueue(requests)
        for item in items:
            self._tracked[item.id] = item
        src.clear_marks()

    def _on_transfers_changed(self) -> None:
        """Refresh the folders a finished transfer wrote to (or moved from)."""
        finished = [i for i in self._tracked.values() if i.state in ("done", "failed", "cancelled")]
        if not finished:
            return
        for item in finished:
            self._tracked.pop(item.id, None)
        try:
            if threading.get_ident() == self.app._thread_id:
                self._refresh_after(finished)
            else:
                self.app.call_from_thread(self._refresh_after, finished)
        except Exception:  # noqa: BLE001 - the app may be shutting down
            logger.debug("Folder refresh after a transfer skipped")

    @staticmethod
    def _dirname(path: str, remote: bool) -> str:
        if remote:
            return posixpath.dirname(path.rstrip("/")) or "/"
        return os.path.dirname(path.rstrip("/" + os.sep))

    @staticmethod
    def _folder_key(path: str, remote: bool) -> str:
        if remote:
            return path.rstrip("/") or "/"
        return os.path.normcase(os.path.normpath(path))

    def _shows_server(self, pane: FilePane, server_key: str) -> bool:
        end = self._ends[pane.side]
        return not end.is_local and bool(server_key) and self._real_id(end) == server_key

    def _pane_shows_destination(self, pane: FilePane, item: Any) -> bool:
        """Whether *pane* lists the folder *item* was written to."""
        if item.direction == "download":
            shows_end = self._ends[pane.side].is_local
        else:
            shows_end = self._shows_server(pane, item.server_key)
        remote = pane.source.is_remote
        return shows_end and (
            self._folder_key(pane.path, remote) == self._folder_key(item.destination_dir, remote)
        )

    def _pane_shows_source(self, pane: FilePane, item: Any) -> bool:
        """Whether *pane* lists the folder a moved *item* was taken from."""
        if item.direction == "upload":
            shows_end = self._ends[pane.side].is_local
        elif item.direction == "relay":
            shows_end = self._shows_server(pane, item.source_server_key)
        else:
            shows_end = self._shows_server(pane, item.server_key)
        remote = pane.source.is_remote
        moved_from = self._folder_key(self._dirname(item.source, remote), remote)
        return shows_end and self._folder_key(pane.path, remote) == moved_from

    def _refresh_after(self, finished: List[Any]) -> None:
        if not self.is_attached:
            return
        for pane in (self._pane("local"), self._pane("remote")):
            for item in finished:
                if self._pane_shows_destination(pane, item) or (
                    item.delete_source_after and self._pane_shows_source(pane, item)
                ):
                    pane.refresh_soon()  # never cancels a folder the user is opening
                    break

    # ------------------------------------------------------------------
    # New folder, rename, delete
    # ------------------------------------------------------------------

    def _cursor_to(self, pane: FilePane, path: str) -> None:
        for index, entry in enumerate(getattr(pane, "_shown", [])):
            if entry.get("path") == path and not entry.get("is_parent"):
                pane.table.move_cursor(row=index)
                return

    async def _refresh_after_change(
        self, pane: FilePane, folder: str, select: Optional[str] = None,
    ) -> None:
        """List *folder* again, leaving alone a folder the user has moved on to."""
        if pane.path != folder:
            return
        if pane.is_loading:
            pane.refresh_soon()
            return
        await pane.refresh_listing()
        if select:
            self._cursor_to(pane, select)

    async def _new_folder_flow(self, pane: FilePane) -> None:
        folder, remote = pane.path, pane.source.is_remote
        target = self._target(pane.side)
        name = await self.app.push_screen_wait(NameInputModal(tr("New folder"), parent=folder))
        self._focus_active()
        if not name:
            return
        try:
            path = self._join_in(remote, folder, name)
            if remote:
                if not self._require_connection(pane.side) or self._target_changed(target):
                    return
                await remote_file_ops.make_folder(target.conn, path)
            else:
                await asyncio.to_thread(local_files.make_folder, path)
        except _OP_ERRORS as exc:
            self._report(exc)
            return
        await self._refresh_after_change(pane, folder, path)

    async def _rename_flow(self, pane: FilePane, entry: dict) -> None:
        folder, remote = pane.path, pane.source.is_remote
        target = self._target(pane.side)
        name = await self.app.push_screen_wait(
            NameInputModal(tr("Rename"), initial=str(entry["name"]), parent=folder),
        )
        self._focus_active()
        if not name or name == entry["name"]:
            return
        try:
            new_path = self._join_in(remote, folder, name)
            if remote:
                if not self._require_connection(pane.side) or self._target_changed(target):
                    return
                await remote_file_ops.rename(target.conn, entry["path"], new_path)
            else:
                await asyncio.to_thread(local_files.rename, entry["path"], new_path)
        except _OP_ERRORS as exc:
            self._report(exc)
            return
        pane.unmark([entry["path"]])
        await self._refresh_after_change(pane, folder, new_path)

    async def _delete_detail(self, conn: Any, pane: FilePane, entry: dict) -> str:
        if entry.get("type") != "directory":
            size = _entry_size(entry)
            return format_file_size(size) if size is not None else trc("entry type", "file")
        if pane.source.is_remote:
            summary = await remote_file_ops.summarise(conn, entry["path"])
        else:
            try:
                summary = await asyncio.to_thread(local_files.summarise, entry["path"])
            except LocalOpError:
                summary = None
        if summary is None:
            return tr("folder · size unknown")
        return _folder_detail(*summary)

    def _delete_timeout(self) -> Optional[float]:
        try:
            return float(self.app.config_manager.get().ssh.remote_delete_timeout_seconds)
        except (AttributeError, TypeError, ValueError):
            return None

    def _busy_text(self, text: str) -> str:
        return single_line_text(display_text(self.app, text))

    async def _delete_flow(self, pane: FilePane, entries: List[dict]) -> None:
        remote = pane.source.is_remote
        if remote and not self._require_connection(pane.side):
            return
        folder = pane.path
        target = self._target(pane.side)
        busy = self.query_one("#files_busy", BusyIndicator)
        busy.start(self._busy_text(tr("Reading sizes")))
        try:
            rows = [
                DeleteRow(e["path"], await self._delete_detail(target.conn, pane, e))
                for e in entries
            ]
        except _OP_ERRORS as exc:
            self._report(exc)
            return
        finally:
            busy.stop()
        where = target.server_name if remote else "this computer"  # not-ui: the dialog words it
        confirmed = await self.app.push_screen_wait(
            DeleteConfirmModal(rows, where, is_local=not remote),
        )
        self._focus_active()
        if not confirmed:
            return
        if remote and self._target_changed(target):
            self._notify(tr("The server changed while asking. Nothing was deleted."), "warning")
            return
        paths = [e["path"] for e in entries]
        busy.start(self._busy_text(tr("Deleting…")))
        try:
            if remote:
                await remote_file_ops.delete(target.conn, paths, self._delete_timeout())
            else:
                await asyncio.to_thread(local_files.delete, paths)
        except RemoteDeleteTimeout as exc:
            # Not a failure: the server carries on, so say that and list again.
            self._notify(str(exc), "warning")
        except _OP_ERRORS as exc:
            self._report(exc)
        finally:
            busy.stop()
        pane.unmark(paths)
        await self._refresh_after_change(pane, folder)
