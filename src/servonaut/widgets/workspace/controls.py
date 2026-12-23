"""Permanent controls outside the panes they open and close."""

from __future__ import annotations

import logging
import threading
from typing import Callable, Optional

from textual.app import ComposeResult
from textual.containers import Horizontal
from textual.css.query import NoMatches
from textual.widgets import Button, Static

from servonaut.i18n import tr, trn
from servonaut.widgets.link_button import LinkButton
from servonaut.widgets.sidebar import Sidebar


logger = logging.getLogger(__name__)


class WorkspaceControls(Horizontal):
    """Mouse access to the same workspace actions exposed by keyboard."""

    def __init__(self, context: str) -> None:
        super().__init__()
        self._workspace_context = context

    def compose(self) -> ComposeResult:
        navigation = LinkButton(tr("Hide navigation"), id="workspace_navigation")
        navigation.can_focus = False
        yield navigation
        yield Static(self._workspace_context, id="workspace_context", markup=False)
        transfers = LinkButton(tr("Transfers"), id="workspace_transfers")
        transfers.can_focus = False
        transfers.display = False
        yield transfers
        chat = LinkButton(tr("Open chat"), id="workspace_chat")
        chat.can_focus = False
        yield chat
        end = LinkButton(
            tr("End chat"), id="workspace_chat_end", tooltip=tr("End chat and stop its reply · F3")
        )
        end.can_focus = False
        end.disabled = True
        yield end

    def on_mount(self) -> None:
        self._unsubscribe_transfers: Optional[Callable[[], None]] = None
        manager = getattr(self.app, "transfer_manager", None)
        if manager is not None:
            self._unsubscribe_transfers = manager.subscribe(self._on_transfers_changed)
        self.sync_state()

    def on_unmount(self) -> None:
        unsubscribe = getattr(self, "_unsubscribe_transfers", None)
        self._unsubscribe_transfers = None
        if unsubscribe is not None:
            unsubscribe()

    def _on_transfers_changed(self) -> None:
        # The manager may notify from a worker thread.
        try:
            if threading.get_ident() == self.app._thread_id:
                self.sync_state()
            else:
                self.app.call_from_thread(self.sync_state)
        except Exception:  # noqa: BLE001 - app may be shutting down
            logger.debug("Transfer indicator refresh skipped")

    def _sync_transfers(self) -> None:
        try:
            button = self.query_one("#workspace_transfers", Button)
        except NoMatches:
            return
        manager = getattr(self.app, "transfer_manager", None)
        active = manager is not None and manager.has_active()
        on_files = type(self.screen).__name__ == "FilesScreen"
        button.display = active and not on_files
        if not button.display:
            return
        label = transfers_label(manager.summary())
        if button.label.plain != label:
            button.label = label
        button.tooltip = tr("Open Files with the transfer queue")

    def set_context(self, context: str) -> None:
        """Refresh the literal screen context without replacing its controls."""
        self._workspace_context = context
        self.sync_state()

    def sync_state(self) -> None:
        """Read actual panes; collapse and explicit End have separate actions."""
        if not self.is_attached:
            return
        self._sync_transfers()
        try:
            sidebar = self.screen.query_one(Sidebar)
            navigation = self.query_one("#workspace_navigation", Button)
            chat = self.query_one("#workspace_chat", Button)
            end = self.query_one("#workspace_chat_end", Button)
            context = self.query_one("#workspace_context", Static)
        except NoMatches:
            return  # A sibling may still be mounting, or children are leaving.
        if sidebar.display:
            navigation_action = tr("Hide navigation")
            navigation_hint = tr("Hide navigation · Shift+F6 to focus")
        else:
            navigation_action = tr("Show navigation")
            navigation_hint = tr("Show navigation · Shift+F6 to focus")
        if navigation.label.plain != navigation_action:
            navigation.label = navigation_action
        navigation.set_class(sidebar.display, "--pane-open")
        navigation.tooltip = navigation_hint
        panel = next(iter(self.screen.query("#chat-panel")), None)
        chat_open = panel is not None and not panel._collapsed
        if not panel:
            chat_action, chat_hint = tr("Open chat"), tr("Open chat · F2 / Ctrl+G")
        elif chat_open:
            chat_action, chat_hint = tr("Collapse chat"), tr("Collapse chat · F2 / Ctrl+G")
        else:
            chat_action, chat_hint = tr("Restore chat"), tr("Restore chat · F2 / Ctrl+G")
        if chat.label.plain != chat_action:
            chat.label = chat_action
        chat.set_class(chat_open, "--pane-open")
        chat.tooltip = chat_hint
        end.disabled = panel is None
        end.styles.visibility = "visible" if panel is not None else "hidden"
        context.update(
            tr("{context} · Chat replying…", context=self._workspace_context)
            if panel is not None and panel._thinking else self._workspace_context
        )

    def on_button_pressed(self, event: Button.Pressed) -> None:
        event.stop()
        if event.button.id == "workspace_navigation":
            self.app.action_toggle_navigation()
        elif event.button.id == "workspace_transfers":
            self._open_transfers()
        elif event.button.id == "workspace_chat":
            self.app.action_toggle_chat()
        elif event.button.id == "workspace_chat_end":
            self.app.action_end_chat()

    def _open_transfers(self) -> None:
        from servonaut.screens.server_tools import open_files

        instance = self.app.transfer_manager.latest_active_instance()
        if instance is not None:
            open_files(self.app, instance, show_transfers=True)


_ARROWS = {
    "upload": "↑", "download": "↓", "mixed": "↕", "relay": "⇄", "in_place": "⇄",
}


def transfers_label(summary) -> str:
    """'↑ 2 transfers · 71%  Show' for the status control."""
    count = summary.running + summary.queued
    arrow = _ARROWS.get(summary.direction or "mixed", "↕")
    percent = summary.percent
    held = getattr(summary, "paused", False) and summary.queued
    if percent is None and not held:
        return trn(
            "{arrow} {count} transfer  Show", "{arrow} {count} transfers  Show",
            count=count, arrow=arrow,
        )
    if percent is None:
        return trn(
            "{arrow} {count} transfer · paused  Show",
            "{arrow} {count} transfers · paused  Show",
            count=count, arrow=arrow,
        )
    if not held:
        return trn(
            "{arrow} {count} transfer · {percent}%  Show",
            "{arrow} {count} transfers · {percent}%  Show",
            count=count, arrow=arrow, percent=percent,
        )
    return trn(
        "{arrow} {count} transfer · {percent}% · paused  Show",
        "{arrow} {count} transfers · {percent}% · paused  Show",
        count=count, arrow=arrow, percent=percent,
    )
