"""The transfer queue of the Files screen: one row per transfer.

The panel follows ``app.transfer_manager`` and redraws when the manager says
something changed (never on a busy timer). Names and paths come from the user
or a server, so every cell is literal content and passes through demo mode's
display redaction.
"""

from __future__ import annotations

import logging
import posixpath
import threading
from typing import Any, Callable, Dict, List, Optional

from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.content import Content
from textual.css.query import NoMatches
from textual.message import Message
from textual.widgets import Button, Static

from servonaut.i18n import tr, trc, trn
from servonaut.utils.demo_display import display_text
from servonaut.utils.formatting import format_file_size
from servonaut.utils.markup import literal, single_line_text
from servonaut.widgets.link_button import LinkButton

logger = logging.getLogger(__name__)

STATE_MARKS = {"done": "✓", "running": "⟳", "queued": "·", "finishing": "⟳", "failed": "✗", "cancelled": "⊘"}
DIRECTION_MARKS = {"upload": "↑", "download": "↓", "relay": "⇄", "in_place": "⇄"}
BAR_FULL = "█"
BAR_EMPTY = "░"
BAR_WIDTH = 12
BAR_WIDTH_NARROW = 6
PAUSE_TOOLTIP = tr("Queued transfers wait; the one that is running finishes.")

_COUNT_TEXTS = {
    "running": lambda count: trn("{count} running", "{count} running", count=count),
    "done": lambda count: trn("{count} done", "{count} done", count=count),
    "failed": lambda count: trn("{count} failed", "{count} failed", count=count),
    "cancelled": lambda count: trn("{count} cancelled", "{count} cancelled", count=count),
}


def progress_bar(percent: int, width: int) -> str:
    filled = max(0, min(width, round(width * percent / 100)))
    return BAR_FULL * filled + BAR_EMPTY * (width - filled)


def format_speed(bytes_per_second: float) -> str:
    return f"{format_file_size(int(bytes_per_second))}/s"


def queued_text(summary: Any) -> str:
    """'2 queued', or '2 queued (paused)' while Pause all holds them."""
    if getattr(summary, "paused", False):
        return trn("{count} queued (paused)", "{count} queued (paused)", count=summary.queued)
    return trn("{count} queued", "{count} queued", count=summary.queued)


def counts_text(summary: Any) -> str:
    """'1 running · 1 queued · 1 done · 1 failed' with the zero parts left out."""
    parts = [
        queued_text(summary) if name == "queued" else _COUNT_TEXTS[name](count)
        for name, count in (
            ("running", summary.running), ("queued", summary.queued),
            ("done", summary.done), ("failed", summary.failed),
            ("cancelled", getattr(summary, "cancelled", 0)),
        )
        if count
    ]
    return " · ".join(parts) if parts else tr("nothing queued")


def status_text(item: Any, *, narrow: bool = False) -> str:
    """The state-dependent part of a row (plain text, no markup)."""
    if item.state == "done":
        size = format_file_size(item.total_bytes) if item.total_bytes is not None else ""
        text = tr("{size} · done", size=size) if size else trc("transfer state", "done")
        return f"{text} · {item.note}" if getattr(item, "note", "") else text
    if item.state == "queued":
        return trc("transfer state", "queued")
    if item.state == "finishing":
        return trc("transfer state", "finishing")
    if item.state == "failed":
        return item.error or trc("transfer state", "failed")
    if item.state == "cancelled":
        return trc("transfer state", "cancelled")
    percent = item.percent
    if percent is None:
        return f"{format_file_size(item.bytes_done)} · {format_speed(item.speed_bps)}" \
            if item.speed_bps else format_file_size(item.bytes_done)
    bar = progress_bar(percent, BAR_WIDTH_NARROW if narrow else BAR_WIDTH)
    speed = f" · {format_speed(item.speed_bps)}" if item.speed_bps else ""
    return f"{bar} {percent}%{speed}"


def where_text(item: Any) -> str:
    """'→ /dest/' for an upload, '← /source/' for a download, 'db-1 → web-1:/dest/' between servers."""
    if item.direction in ("relay", "in_place"):
        source = getattr(item, "source_server_name", "") or item.server_name
        return f"{source} → {item.server_name}:{item.destination_dir.rstrip('/')}/"
    if item.direction == "upload":
        return f"→ {item.destination_dir.rstrip('/') or ''}/"
    return f"← {posixpath.dirname(item.source.rstrip('/')).rstrip('/')}/"


def _direction_text(item: Any) -> str:
    """The 'Direction' line of the details dialog."""
    move = getattr(item, "delete_source_after", False)
    if item.direction == "relay":
        source = getattr(item, "source_server_name", "") or item.server_name
        if move:
            return tr("Move from {source} to {server}", source=source, server=item.server_name)
        return tr("Copy from {source} to {server}", source=source, server=item.server_name)
    if item.direction == "in_place":
        if move:
            return tr("Move on {server}", server=item.server_name)
        return tr("Copy on {server}", server=item.server_name)
    if item.direction == "upload":
        return tr("Upload to the server")
    return tr("Download to this computer")


class _TransferRow(Horizontal):
    """One transfer: state, direction, file and where, status, and its links.

    The links sit in a slot of fixed width so the status column lines up on
    every row whatever links a row shows.
    """

    def __init__(self, item: Any) -> None:
        super().__init__(classes="transfer-row")
        self.item_id = item.id
        self.item = item

    def compose(self) -> ComposeResult:
        yield Static("", classes="transfer-mark", markup=False)
        yield Static("", classes="transfer-file")
        yield Static("", classes="transfer-status")
        with Horizontal(classes="transfer-links"):
            cancel = LinkButton(tr("Cancel"), classes="transfer-cancel")
            cancel.can_focus = False
            yield cancel
            retry = LinkButton(tr("Retry"), classes="transfer-retry")
            retry.can_focus = False
            yield retry
            details = LinkButton(tr("Details"), classes="transfer-details")
            details.can_focus = False
            yield details

    def on_mount(self) -> None:
        self.update_item(self.item)

    def update_item(self, item: Any, *, narrow: Optional[bool] = None) -> None:
        self.item = item
        if not self.is_attached:
            return
        try:
            self._draw(item, narrow)
        except NoMatches:
            return  # not composed yet: on_mount draws it

    def _draw(self, item: Any, narrow: Optional[bool]) -> None:
        if narrow is None:
            panels = self.query_ancestor(TransferQueuePanel) if self.parent else None
            narrow = bool(panels and panels.narrow)
        app = self.app
        shown = lambda text: single_line_text(display_text(app, text))  # noqa: E731
        mark = f"{STATE_MARKS.get(item.state, '?')}{DIRECTION_MARKS.get(item.direction, '?')}"
        self.set_class(item.state == "failed", "-failed")
        self.set_class(item.state == "done", "-done")
        self.set_class(item.state == "cancelled", "-cancelled")
        self.query_one(".transfer-mark", Static).update(mark)
        label = Content.assemble(
            literal(shown(item.name)), "  ", literal(shown(where_text(item)), "dim"),
        )
        self.query_one(".transfer-file", Static).update(label)
        status = self.query_one(".transfer-status", Static)
        # The theme colours a failure (files.tcss): no named colour here.
        status.set_class(item.state == "failed", "-failed")
        status.update(literal(shown(status_text(item, narrow=narrow))))
        stopped = item.state in ("failed", "cancelled")
        self.query_one(".transfer-cancel").display = item.state in ("queued", "running")
        self.query_one(".transfer-retry").display = stopped
        self.query_one(".transfer-details").display = stopped


class TransferQueuePanel(Vertical):
    """Rows for every transfer plus Pause all / Clear done."""

    class ShowToggled(Message):
        """The narrow layout's 'Show transfers' link was pressed."""

        def __init__(self, panel: "TransferQueuePanel") -> None:
            super().__init__()
            self.panel = panel

    def __init__(self, *, id: Optional[str] = None) -> None:
        super().__init__(id=id)
        self.narrow = False
        self.expanded = False
        self._rows: Dict[str, _TransferRow] = {}
        self._unsubscribe: Optional[Callable[[], None]] = None

    # ------------------------------------------------------------------ layout

    def compose(self) -> ComposeResult:
        with Horizontal(id="transfer_line"):
            yield Static("", id="transfer_line_text")
            show = LinkButton(tr("Show transfers"), id="transfers_show")
            show.can_focus = False
            yield show
        with Horizontal(id="transfer_header"):
            yield Static(tr("Transfers"), id="transfer_title", markup=False)
            yield Static("", id="transfer_counts", markup=False)
            pause = LinkButton(tr("Pause all"), id="transfers_pause", tooltip=PAUSE_TOOLTIP)
            pause.can_focus = False
            yield pause
            clear = LinkButton(
                tr("Clear done"), id="transfers_clear",
                tooltip=tr("Remove the finished, failed and cancelled transfers from the list"),
            )
            clear.can_focus = False
            yield clear
        yield VerticalScroll(id="transfer_rows")

    def on_mount(self) -> None:
        manager = getattr(self.app, "transfer_manager", None)
        if manager is not None:
            self._unsubscribe = manager.subscribe(self._on_manager_changed)
        self.refresh_items()

    def on_unmount(self) -> None:
        unsubscribe, self._unsubscribe = self._unsubscribe, None
        if unsubscribe is not None:
            unsubscribe()

    def set_narrow(self, narrow: bool) -> None:
        if narrow != self.narrow:
            self.narrow = narrow
            self.refresh_items()

    def set_expanded(self, expanded: bool) -> None:
        if expanded != self.expanded:
            self.expanded = expanded
            self.refresh_items()

    # ------------------------------------------------------------------- state

    def _on_manager_changed(self) -> None:
        # The manager may notify from a worker thread.
        try:
            if threading.get_ident() == self.app._thread_id:
                self.refresh_items()
            else:
                self.app.call_from_thread(self.refresh_items)
        except Exception:  # noqa: BLE001 - the app may be shutting down
            logger.debug("Transfer queue refresh skipped")

    @property
    def showing_list(self) -> bool:
        return not self.narrow or self.expanded

    def refresh_items(self) -> None:
        if not self.is_attached:
            return
        manager = getattr(self.app, "transfer_manager", None)
        items: List[Any] = list(manager.items) if manager is not None else []
        summary = manager.summary() if manager is not None else None
        try:
            self._sync_rows(items)
            self._sync_chrome(items, summary, manager)
        except NoMatches:
            return

    def _sync_rows(self, items: List[Any]) -> None:
        container = self.query_one("#transfer_rows", VerticalScroll)
        wanted = {item.id for item in items}
        for item_id in [key for key in self._rows if key not in wanted]:
            self._rows.pop(item_id).remove()
        new_rows = []
        for item in items:
            row = self._rows.get(item.id)
            if row is None:
                row = self._rows[item.id] = _TransferRow(item)
                new_rows.append(row)
            else:
                row.update_item(item, narrow=self.narrow)
        if new_rows:
            container.mount(*new_rows)
        container.display = self.showing_list and bool(items)

    def _sync_chrome(self, items: List[Any], summary: Any, manager: Any) -> None:
        paused = bool(manager is not None and manager.paused)
        self.set_class(self.narrow, "-narrow")
        self.set_class(self.expanded, "-expanded")
        self.query_one("#transfer_line").display = self.narrow
        self.query_one("#transfer_header").display = self.showing_list
        if summary is not None:
            self.query_one("#transfer_counts", Static).update(counts_text(summary))
            self.query_one("#transfer_line_text", Static).update(self._line_content(items, summary))
        pause = self.query_one("#transfers_pause", Button)
        pause.label = trc("button", "Resume") if paused else tr("Pause all")
        self.query_one("#transfers_show", Button).label = (
            tr("Hide transfers") if self.expanded else tr("Show transfers")
        )

    def _line_content(self, items: List[Any], summary: Any) -> Content:
        app = self.app
        running = next((i for i in items if i.state == "running"), None)
        parts: List[Any] = []
        if running is not None:
            percent = running.percent
            bar = "" if percent is None else f"  {progress_bar(percent, BAR_WIDTH_NARROW)} {percent}%"
            name = single_line_text(display_text(app, running.name))
            parts.append(Content.assemble("⟳ ", literal(name), bar))
        if summary.queued:
            parts.append(Content(queued_text(summary)))
        if summary.failed:
            parts.append(Content(_COUNT_TEXTS["failed"](summary.failed)))
        if not parts:
            parts.append(Content(counts_text(summary)))
        return Content(" · ").join(parts)

    # ----------------------------------------------------------------- actions

    def on_button_pressed(self, event: Button.Pressed) -> None:
        button = event.button
        manager = getattr(self.app, "transfer_manager", None)
        if manager is None:
            return
        if button.id == "transfers_pause":
            event.stop()
            manager.resume_all() if manager.paused else manager.pause_all()
        elif button.id == "transfers_clear":
            event.stop()
            manager.clear_done()
        elif button.id == "transfers_show":
            event.stop()
            self.post_message(self.ShowToggled(self))
        elif button.has_class("transfer-cancel"):
            event.stop()
            row = self._row_of(button)
            if row is not None:
                manager.cancel(row.item_id)
        elif button.has_class("transfer-retry"):
            event.stop()
            row = self._row_of(button)
            if row is not None:
                manager.retry(row.item_id)
        elif button.has_class("transfer-details"):
            event.stop()
            row = self._row_of(button)
            if row is not None:
                self._show_details(row.item)

    @staticmethod
    def _row_of(button: Button) -> Optional[_TransferRow]:
        rows = [node for node in button.ancestors if isinstance(node, _TransferRow)]
        return rows[0] if rows else None

    def _show_details(self, item: Any) -> None:
        from servonaut.screens.files_dialogs import TransferDetailsModal

        direction = _direction_text(item)
        self.app.push_screen(TransferDetailsModal(
            file=item.name, direction=direction,
            destination=item.destination_path, error=item.error_details or item.error,
        ))
