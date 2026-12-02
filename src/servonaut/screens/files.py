"""Files screen: this computer and one server side by side, with a transfer queue.

Browse and copy files between this computer and a server. Two flat panes (``FilePane``)
list a local and a remote folder; F5 and F6 copy or move the marked entries
(or the cursor row) to the other pane through the app-level
``TransferManager``, so transfers keep running when the user leaves. All
remote listing, stats and write operations share the one connection the
screen acquires from ``app.server_connections``.
"""

from __future__ import annotations

import asyncio
import logging
import os
import posixpath
import threading
import time
from typing import Any, Dict, List, NamedTuple, Optional, Tuple

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.content import Content
from textual.css.query import NoMatches
from textual.events import Resize
from textual.widgets import Button, Footer, Input, Static, TextArea

from servonaut.screens._demo_resolve import connection_instance, display_text
from servonaut.screens.choice_menu import ChoiceMenuModal
from servonaut.screens.files_dialogs import (
    CompareRow,
    CopyConflictModal,
    DeleteConfirmModal,
    DeleteRow,
    NameInputModal,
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

STATE_CONNECTING = "connecting…"
STATE_CONNECTED = "connected"
STATE_FAILED = "not connected"

HINT = "Space marks · Tab switches pane"
HINT_SHORT = "Space marks"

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
    """What a write action works on, read once when the action starts.

    A flow awaits dialogs and remote calls; reading the connection, server or
    folder again afterwards could pick up a different one (a server switch, a
    folder the user opened meanwhile).
    """

    conn: Any
    generation: int
    instance: dict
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
        return "unknown date"
    return time.strftime("%Y-%m-%d %H:%M:%S" if seconds else "%Y-%m-%d %H:%M", time.localtime(mtime))


def _needs_seconds(first: Optional[float], second: Optional[float]) -> bool:
    """Whether two dates read the same to the minute yet one is newer."""
    if first is None or second is None or int(first) == int(second):
        return False
    return _format_time(first) == _format_time(second)


def _side_text(size: Optional[int], mtime: Optional[float], is_dir: bool, seconds: bool = False) -> str:
    if is_dir:
        return f"folder · {_format_time(mtime, seconds)}"
    shown = format_file_size(size) if size is not None else "? B"
    return f"{shown} · {_format_time(mtime, seconds)}"


def _entry_size(entry: dict) -> Optional[int]:
    if entry.get("type") == "directory":
        return None
    raw = entry.get("size_bytes", entry.get("size"))
    return int(raw) if str(raw).isdigit() else None


class FilesScreen(WorkspaceScreen):
    """This computer | the server, commander style, with a background queue."""

    CHAT_REFLOW = True
    # Two panes (about 24 columns each) and the action row need this much.
    CHAT_MIN_CONTENT_WIDTH = 64
    # Name + Size only (no Modified, Perms or long action labels) below this.
    CONTENT_NARROW_WIDTH = 110
    AUTO_FOCUS = "#pane_local .pane-table"

    BINDINGS = [
        # Tooltips double as the key descriptions on the help screen.
        Binding("tab", "switch_pane", "Pane", show=True,
                tooltip="Switch to the other pane"),
        Binding("enter", "open", "Open", show=False,
                tooltip="Open the folder under the cursor"),
        Binding("backspace", "up", "Up", show=False,
                tooltip="Go to the parent folder"),
        Binding("space", "mark", "Mark", show=False,
                tooltip="Mark or unmark the row and move down"),
        Binding("ctrl+l", "path", "Path", show=False,
                tooltip="Type a folder path to go to"),
        Binding("slash", "filter", "Filter", show=True,
                tooltip="Filter the names in this pane"),
        Binding("r", "refresh", "Refresh", show=False,
                tooltip="List this folder again"),
        Binding("s", "sort", "Sort", show=False,
                tooltip="Sort this pane by Name, Modified or Size in turn (a header click sorts too)"),
        Binding("S", "reverse_sort", "Reverse sort", show=False,
                tooltip="Reverse the sort order of this pane"),
        Binding("f5", "copy", "Copy", show=True,
                tooltip="Copy the marked entries (or the cursor row) to the other pane"),
        Binding("f6", "move", "Move", show=True,
                tooltip="Move the marked entries to the other pane (copy, then delete the source)"),
        Binding("f7", "new_folder", "Folder", show=True,
                tooltip="Create a folder in this pane"),
        Binding("f2", "rename", "Rename", show=True,
                tooltip="Rename the entry under the cursor (shadows the chat key here)"),
        Binding("f8", "delete", "Delete", show=True,
                tooltip="Delete the marked entries; this cannot be undone"),
        Binding("c", "console", "Console", show=True,
                tooltip="Open the Console in the server pane's folder"),
        Binding("escape", "back", "Back", show=True,
                tooltip="Clear the filter, then go back; transfers keep running"),
    ]

    def __init__(
        self,
        instance: dict,
        *,
        remote_path: Optional[str] = None,
        show_transfers: bool = False,
    ) -> None:
        super().__init__()
        self._instance = instance
        self._remote_request = remote_path
        self._show_transfers_request = show_transfers
        self._conn: Any = None
        self._connect_generation = 0
        self._state = STATE_CONNECTING
        self._active_side = "local"
        self._narrow = False
        self._tracked: Dict[str, Any] = {}
        self._unsubscribe: Any = None

    # ------------------------------------------------------------------
    # Identity and display helpers
    # ------------------------------------------------------------------

    @property
    def server_id(self) -> Optional[str]:
        """The real id of this screen's server (demo mode shows stand-ins)."""
        try:
            resolved = connection_instance(self.app, self._instance)
        except Exception:  # noqa: BLE001 - no app yet
            resolved = self._instance
        return resolved.get("id") if isinstance(resolved, dict) else None

    def _real_instance(self) -> dict:
        return connection_instance(self.app, self._instance) or self._instance

    def _server_name(self) -> str:
        real = self._real_instance()
        return display_name(real) or str(real.get("id") or "server")

    def _shown_server(self) -> str:
        return single_line_text(display_text(self.app, self._server_name()))

    def _title_content(self) -> Content:
        return Content.assemble(
            ("Files", "bold"), " · ", literal(self._shown_server()), " · ", self._state,
        )

    def _context_label(self) -> str:
        return f"Files · {self._shown_server()}"

    def _local_start(self) -> str:
        downloads = os.path.join(os.path.expanduser("~"), "Downloads")
        return downloads if os.path.isdir(downloads) else os.path.expanduser("~")

    # ------------------------------------------------------------------
    # Layout
    # ------------------------------------------------------------------

    def compose(self) -> ComposeResult:
        local = FilePane(LocalSource(), self._local_start(), side="local", pane_id="pane_local")
        remote = FilePane(
            _PendingSource(self._server_name()), self._remote_request or "~",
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
                    link = LinkButton("Console here", id="files_console_here", key="c",
                                      tooltip="Open the Console in the server pane's folder · c")
                    link.can_focus = False
                    yield link
                yield BusyIndicator(id="files_busy")
                with Horizontal(id="files_panes"):
                    yield local
                    yield remote
                with Horizontal(id="files_filter_row"):
                    yield Static("Filter", id="files_filter_label", markup=False)
                    yield Input(placeholder="part of a name", id="files_filter_input")
                with Horizontal(id="files_actions"):
                    yield self._action_button("files_copy", "Copy", "F5", primary=True)
                    yield self._action_button("files_move", "Move", "F6")
                    yield self._action_button("files_new_folder", "New folder", "F7")
                    yield self._action_button("files_rename", "Rename", "F2")
                    yield self._action_button("files_delete", "Delete", "F8")
                    yield Static("│", id="files_actions_sep", markup=False)
                    yield self._action_button("files_filter", "Filter", "/")
                    yield self._action_button("files_refresh", "Refresh", "r")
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
        return self._pane("remote" if self._active_side == "local" else "local")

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
        self.run_worker(
            self._connect(), group=CONNECT_GROUP, exit_on_error=False, name="files_connect",
        )

    async def on_unmount(self) -> None:
        self._save_sort()
        unsubscribe, self._unsubscribe = self._unsubscribe, None
        if unsubscribe is not None:
            unsubscribe()
        await self._release_connection()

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
            self._spawn(self._go_remote(remote_path), "files_goto")
        if show_transfers:
            self._expand_transfers(True)

    def _spawn(self, coro: Any, name: str) -> None:
        self.run_worker(coro, name=name, group=WORKER_GROUP, exclusive=False, exit_on_error=False)

    # ------------------------------------------------------------------
    # Connection
    # ------------------------------------------------------------------

    def _set_state(self, state: str) -> None:
        self._state = state
        try:
            self.query_one("#files_title", Static).update(self._title_content())
        except NoMatches:
            return

    async def _connect(self) -> None:
        """Acquire the server's shared connection and open its first folder."""
        self._connect_generation += 1
        generation = self._connect_generation
        instance_id = self.server_id
        self._set_state(STATE_CONNECTING)
        pool = self.app.server_connections
        try:
            conn = await pool.acquire(self._real_instance())
        except Exception as exc:  # noqa: BLE001 - shown in the pane, not raised
            if generation == self._connect_generation:
                self._connection_failed(str(exc) or type(exc).__name__)
            return
        if self._connect_is_stale(generation) or self.is_being_dismantled() or not self.is_attached:
            await self._release_acquired(instance_id)
            return
        # The connection stays local until the first folder resolved: while the
        # screen shows "connecting…" no write action has a folder to act in.
        try:
            start = await self._first_remote_folder(conn)
        except asyncio.CancelledError:
            await asyncio.shield(self._release_acquired(instance_id))
            raise
        except Exception as exc:  # noqa: BLE001 - any failure of the first command is a failed connection
            if not isinstance(exc, (RuntimeError, OSError)):
                logger.warning("Opening the first folder failed unexpectedly (%s)", type(exc).__name__)
            await self._release_acquired(instance_id)
            if not self._connect_is_stale(generation):
                self._connection_failed(str(exc) or type(exc).__name__)
            return
        if self._connect_is_stale(generation) or not self.is_attached:
            await self._release_acquired(instance_id)
            return
        self._conn = conn
        self._remote_request = None  # kept until now so a retry starts in the same folder
        self._set_state(STATE_CONNECTED)
        remote = self._pane("remote")
        remote.set_source(RemoteSource(conn), start)
        self._sync_actions()

    def _connect_is_stale(self, generation: int) -> bool:
        """True when another connect or a server switch replaced this attempt."""
        return generation != self._connect_generation

    def _connection_failed(self, message: str) -> None:
        self._set_state(STATE_FAILED)
        if not self.is_attached:
            return
        self._pane("remote").set_source(
            _FailedSource(self._server_name(), message, reconnect=self.reconnect), "/",
        )
        self._notify(display_text(self.app, message), "error")
        self._sync_actions()

    @property
    def _connection_failed_state(self) -> bool:
        return self._state == STATE_FAILED and self._conn is None

    def reconnect(self, start_path: Optional[str] = None) -> None:
        """Open the connection again after it failed (Refresh, Retry, Places, Go to folder)."""
        if not self.is_attached:
            return
        self._connect_generation += 1  # a connect still running is superseded
        self.workers.cancel_group(self, CONNECT_GROUP)
        if start_path:
            self._remote_request = start_path
        self._set_state(STATE_CONNECTING)
        self._pane("remote").set_source(_PendingSource(self._server_name()), "/")
        self.run_worker(
            self._connect(), group=CONNECT_GROUP, exit_on_error=False, name="files_connect",
        )

    async def _first_remote_folder(self, conn: Any) -> str:
        config = self.app.config_manager.get()
        if self._remote_request:
            candidates = [self._remote_request]
        else:
            candidates = get_scan_paths_for_instance(config, self._real_instance())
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

    async def _release_connection(self) -> None:
        if self._conn is None:
            return
        self._conn = None
        await self._release_acquired(self.server_id)

    async def _switch_server(self, row: dict) -> None:
        # The picker lists the displayed rows (demo mode shows stand-in ids).
        if str(row.get("id")) == str(self._instance.get("id")):
            if self._connection_failed_state:
                self.reconnect()  # picking the same server again is a retry
            return
        self._connect_generation += 1
        self.workers.cancel_group(self, CONNECT_GROUP)
        await self._release_connection()
        self._instance = row
        self._remote_request = None
        remote = self._pane("remote")
        remote.set_source(_PendingSource(self._server_name()), "/")
        self._refresh_names()
        await self._connect()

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
            to_server = not active.source.is_remote
            arrow = "→" if to_server else "←"
            number = f" {count}" if count else ""
            target = self._shown_server() if to_server else "this computer"
            narrow = self._narrow
            labels = {
                "files_copy": (f"Copy{number} {arrow}" if narrow else f"Copy{number} {arrow} {target}", "F5"),
                "files_move": (f"Move{number} {arrow}" if not narrow else "Move", "F6"),
                "files_new_folder": ("Folder" if narrow else "New folder", "F7"),
                "files_rename": ("Rename", "F2"),
                "files_delete": ("Delete", "F8"),
                "files_filter": ("Filter", "/"),
                "files_refresh": ("Refresh", "r"),
            }
            for button_id, (words, key) in labels.items():
                button = self.query_one(f"#{button_id}", Button)
                button.label = action_label(words, key)
                # A Button's auto width follows its label only after a layout pass:
                # without it the new label is cut to the old width (key cap lost).
                button.refresh(layout=True)
        except NoMatches:
            return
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
        full.set_class(free < len(HINT), "-no-room")
        short.set_class(free >= len(HINT) or free < len(HINT_SHORT), "-no-room")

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
        side = "remote" if self._active_side == "local" else "local"
        self._set_active(side, focus=True)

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
        if pane.source.is_remote and self._connection_failed_state:
            self.reconnect()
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
        open_console(self.app, self._instance, working_folder=self._pane("remote").path)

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
            self._notify("Move the cursor to the entry to rename.", "warning")
            return
        self._spawn(self._rename_flow(pane, entry), "files_rename")

    def action_delete(self) -> None:
        pane = self._active_pane()
        entries = pane.selection()
        if not entries:
            self._notify("Nothing selected to delete.", "warning")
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
        if message.pane.source.is_remote:
            self._spawn(self._pick_server(), "files_pick_server")
        else:
            self._spawn(self._pick_local_place(message.pane), "files_pick_place")

    def on_file_pane_places_pressed(self, message: FilePane.PlacesPressed) -> None:
        message.stop()
        self._spawn(self._pick_remote_place(), "files_places")

    async def _pick_server(self) -> None:
        rows = [row for row in (getattr(self.app, "instances", None) or []) if isinstance(row, dict)]
        row = await self.app.push_screen_wait(ServerPickerModal(rows, self.server_id))
        if row:
            await self._switch_server(row)
        self._focus_active()

    async def _pick_local_place(self, pane: FilePane) -> None:
        options = [(path, label) for label, path in local_files.local_places()]
        path = await self.app.push_screen_wait(ChoiceMenuModal("This computer", options))
        if path:
            await pane.go(path)
        self._focus_active()

    async def _pick_remote_place(self) -> None:
        paths = get_scan_paths_for_instance(self.app.config_manager.get(), self._real_instance())
        path = await self.app.push_screen_wait(
            ChoiceMenuModal("Places", [(p, p) for p in paths]),
        )
        if path:
            await self._go_remote(path)
        self._focus_active()

    async def _go_remote(self, path: str) -> None:
        if self._connection_failed_state:
            self.reconnect(path)  # the folder asked for is where the new connection starts
            return
        if self._conn is None:
            self._notify("Not connected to the server yet.", "warning")
            return
        target = self._target()
        try:
            resolved = await remote_file_ops.resolve_folder(target.conn, path)
        except _OP_ERRORS as exc:
            self._report(exc)
            return
        if self._target_changed(target):
            return  # another server is shown now: this folder is not on it
        await self._pane("remote").go(resolved)

    async def _path_flow(self) -> None:
        pane = self._active_pane()
        value = await self.app.push_screen_wait(
            NameInputModal("Go to folder", initial=pane.path, mode="path"),
        )
        self._focus_active()
        if not value:
            return
        if pane.source.is_remote:
            await self._go_remote(value.strip())
            return
        target = os.path.abspath(os.path.expanduser(value.strip()))
        if not os.path.isdir(target):
            self._notify(f"{target} is not a folder on this computer.", "error")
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
            options.append(("follow", "Follow in Console"))
        options.append(
            ("copy", "Copy to this computer" if remote else f"Copy to {self._shown_server()}"),
        )
        options += [("rename", "Rename"), ("delete", "Delete"), ("path", "Copy path")]
        choice = await self.app.push_screen_wait(
            ChoiceMenuModal(str(entry["name"]), options),
        )
        if choice == "follow":
            open_console(self.app, self._instance, follow_path=entry["path"])
        elif choice == "copy":
            await self._transfer_flow(move=False, source_pane=pane, entries=[entry])
        elif choice == "rename":
            await self._rename_flow(pane, entry)
        elif choice == "delete":
            await self._delete_flow(pane, [entry])
        elif choice == "path":
            self.app.copy_to_clipboard(entry["path"])
            self._notify("Path copied.")
        self._focus_active()

    # ------------------------------------------------------------------
    # Copy and move
    # ------------------------------------------------------------------

    def _require_connection(self) -> bool:
        # _conn is only set once the first folder resolved, so this is also
        # false while the screen still says "connecting…".
        if self._conn is None:
            self._notify("Not connected to the server yet.", "warning")
            return False
        return True

    def _target(self) -> _Target:
        return _Target(
            self._conn, self._connect_generation, self._real_instance(), self._server_name(),
        )

    def _target_changed(self, target: _Target) -> bool:
        """True when the server was switched or reconnected since *target* was read."""
        return self._connect_generation != target.generation or self._conn is not target.conn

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
        dst = self._pane("remote" if src.side == "local" else "local")
        entries = entries if entries is not None else src.selection()
        if not entries:
            self._notify("Nothing selected to copy.", "warning")
            return
        if not self._require_connection():
            return
        if dst.is_loading:
            self._notify("The other folder is still loading. Try again in a moment.", "warning")
            return
        # One reading of the destination for the check and for the queue.
        target = self._target()
        dst_folder = dst.path
        dst_remote = dst.source.is_remote
        upload = not src.source.is_remote
        sources = await self._source_entries(target.conn, src, entries)
        dest_paths = {e.name: self._join_in(dst_remote, dst_folder, e.name) for e in sources}
        found = await self._stat(target.conn, dst_remote, list(dest_paths.values()))
        existing = {n: found[p] for n, p in dest_paths.items() if p in found}
        plan = plan_copy(sources, existing)
        chosen = sources
        if plan.conflicts:
            answer = await self._conflict_answer(plan, sources, upload, move)
            if answer is None or answer is ConflictAnswer.CANCEL:
                return
            chosen = apply_answer(sources, plan, answer)
        if not chosen:
            self._notify("Nothing to copy: every item was skipped.")
            return
        if self._target_changed(target) or dst.path != dst_folder or dst.is_loading:
            # The folder that was checked is not the one now shown.
            self._notify("The folder changed while checking. Nothing was copied.", "warning")
            return
        self._enqueue(src, target, dst_folder, chosen, upload, move)

    async def _conflict_answer(
        self, plan: Any, sources: List[SourceEntry], upload: bool, move: bool,
    ) -> Optional[ConflictAnswer]:
        manager = self.app.transfer_manager
        if manager.remembered_conflict_answer is not None:
            return manager.remembered_conflict_answer
        conflict_names = {row.name for row in plan.conflicts}
        rows = [self._compare_row(row, upload) for row in plan.conflicts]
        new_names = [e.name for e in sources if e.name not in conflict_names]
        verb = "Move" if move else "Copy"
        title = f"{verb} {len(sources)} item{'' if len(sources) == 1 else 's'}"
        result = await self.app.push_screen_wait(CopyConflictModal(
            title, rows, new_names,
            here_heading="On this computer",
            there_heading=f"On {self._shown_server()}",
        ))
        if result is None:
            return None
        answer_value, remember = result
        answer = ConflictAnswer(answer_value)
        if remember and answer is not ConflictAnswer.CANCEL:
            manager.remembered_conflict_answer = answer
        return answer

    @staticmethod
    def _compare_row(row: Any, upload: bool) -> CompareRow:
        # "newer" next to two identical minutes reads as a mistake: show the seconds.
        seconds = _needs_seconds(row.source_mtime, row.dest_mtime)
        source = _side_text(row.source_size, row.source_mtime, row.is_dir, seconds)
        dest = _side_text(row.dest_size, row.dest_mtime, row.is_dir, seconds)
        here, there = (source, dest) if upload else (dest, source)
        source_side, dest_side = ("here", "there") if upload else ("there", "here")
        newer = {"source": source_side, "destination": dest_side}.get(row.newer, "same")
        return CompareRow(row.name, here, there, newer, row.is_dir)  # type: ignore[arg-type]

    def _enqueue(
        self, src: FilePane, target: _Target, dst_folder: str, chosen: List[SourceEntry],
        upload: bool, move: bool,
    ) -> None:
        requests = [
            TransferRequest(
                direction="upload" if upload else "download",
                instance=target.instance, server_name=target.server_name,
                source=entry.path, destination_dir=dst_folder, name=entry.name,
                is_dir=entry.is_dir, size=entry.size, delete_source_after=move,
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

    def _refresh_after(self, finished: List[Any]) -> None:
        if not self.is_attached:
            return
        for pane in (self._pane("local"), self._pane("remote")):
            remote = pane.source.is_remote
            here = self._folder_key(pane.path, remote)
            for item in finished:
                # An upload's destination is on the server and its source is local.
                dest_remote = item.direction == "upload"
                destination = moved_from = None
                if remote == dest_remote:
                    destination = self._folder_key(item.destination_dir, remote)
                else:
                    moved_from = self._folder_key(self._dirname(item.source, remote), remote)
                if here == destination or (item.delete_source_after and here == moved_from):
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
        target = self._target()
        name = await self.app.push_screen_wait(NameInputModal("New folder", parent=folder))
        self._focus_active()
        if not name:
            return
        try:
            path = self._join_in(remote, folder, name)
            if remote:
                if not self._require_connection() or self._target_changed(target):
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
        target = self._target()
        name = await self.app.push_screen_wait(
            NameInputModal("Rename", initial=str(entry["name"]), parent=folder),
        )
        self._focus_active()
        if not name or name == entry["name"]:
            return
        try:
            new_path = self._join_in(remote, folder, name)
            if remote:
                if not self._require_connection() or self._target_changed(target):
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
            return format_file_size(size) if size is not None else "file"
        if pane.source.is_remote:
            summary = await remote_file_ops.summarise(conn, entry["path"])
        else:
            try:
                summary = await asyncio.to_thread(local_files.summarise, entry["path"])
            except LocalOpError:
                summary = None
        if summary is None:
            return "folder · size unknown"
        count, total = summary
        noun = "file" if count == 1 else "files"
        return f"folder · {count} {noun} · {format_file_size(total)}"

    def _delete_timeout(self) -> Optional[float]:
        try:
            return float(self.app.config_manager.get().ssh.remote_delete_timeout_seconds)
        except (AttributeError, TypeError, ValueError):
            return None

    def _busy_text(self, text: str) -> str:
        return single_line_text(display_text(self.app, text))

    async def _delete_flow(self, pane: FilePane, entries: List[dict]) -> None:
        remote = pane.source.is_remote
        if remote and not self._require_connection():
            return
        folder = pane.path
        target = self._target()
        busy = self.query_one("#files_busy", BusyIndicator)
        busy.start(self._busy_text("Reading sizes"))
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
        where = target.server_name if remote else "this computer"
        confirmed = await self.app.push_screen_wait(
            DeleteConfirmModal(rows, where, is_local=not remote),
        )
        self._focus_active()
        if not confirmed:
            return
        if remote and self._target_changed(target):
            self._notify("The server changed while asking. Nothing was deleted.", "warning")
            return
        paths = [e["path"] for e in entries]
        busy.start(self._busy_text("Deleting…"))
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
