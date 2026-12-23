"""Embedded pane widgets for FleetMemoryScreen's TabbedContent."""

from __future__ import annotations

import logging
from typing import Any, List, Optional

from textual.app import ComposeResult
from textual.containers import Vertical
from textual.css.query import NoMatches
from textual.widgets import Button, DataTable

from servonaut.i18n import tr
from servonaut.screens._busy_work import BusyWork
from servonaut.screens.memory_drift import _MemoryDriftContentMixin, compose_drift_container
from servonaut.screens.memory_export import _MemoryExportContentMixin
from servonaut.utils.theme_text import rebuild_keeping_cursor

logger = logging.getLogger(__name__)


class MemoryDriftPane(_MemoryDriftContentMixin, Vertical):
    """Embedded Drift tab pane inside FleetMemoryScreen."""

    def __init__(self, *, busy: Optional[BusyWork] = None, id: str | None = None) -> None:
        super().__init__(id=id)
        self._read_loading = busy if busy is not None else BusyWork(self, "#read_loading")
        self._show_unack_only: bool = False
        self._events: List[Any] = []
        self._loaded_once: bool = False
        self._drift_load_gen: int = 0
        self._loading_drift: bool = False
        self._focus_table_after_load: bool = True
        self._drift_target_cache: dict[tuple[str, bool], tuple[Optional[dict], Optional[dict], str]] = {}
        self._last_rendered_sync_configured: Optional[bool] = None

    def compose(self) -> ComposeResult:
        yield from compose_drift_container(include_busy=False)

    def on_mount(self) -> None:
        self.app.theme_changed_signal.subscribe(self, self._restyle_rows)
        table = self.query_one("#drift-table", DataTable)
        table.cursor_type = "row"
        table.add_column(tr("When"), key="when")
        table.add_column(tr("Instance"), key="instance")
        table.add_column(tr("Module"), key="module")
        table.add_column(tr("Severity"), key="severity")
        table.add_column(tr("Status"), key="status")

    def _restyle_rows(self, _theme: Any = None) -> None:
        if not self.is_attached or not self._loaded_once:
            return
        self.call_after_refresh(
            rebuild_keeping_cursor,
            self.query_one("#drift-table", DataTable),
            self._render_table,
        )

    def _render_table(self) -> None:
        sync_svc = getattr(self.app, "memory_sync_service", None)
        self._last_rendered_sync_configured = bool(
            sync_svc and getattr(sync_svc, "is_configured", False)
        )
        super()._render_table()
        if self._focus_table_after_load:
            self._focus_table_if_active()

    def _focus_table_if_active(self) -> None:
        if not self.is_attached:
            return
        active = getattr(self.screen, "_active_tab_key", "")
        nav_focused = bool(getattr(self.screen, "navigation_focused", False))
        if active != "drift" or nav_focused:
            return
        try:
            table = self.query_one("#drift-table", DataTable)
        except NoMatches:
            return
        if table.row_count > 0 and table.cursor_row < 0:
            table.move_cursor(row=0)
            self._sync_target_buttons()
        if table.focusable:
            self.screen.set_focus(table, scroll_visible=False)
        else:
            table.focus(scroll_visible=False)

    def activate(self, *, force_refresh: bool = False, focus_table: bool = True) -> None:
        """Gate check, load events when Drift opens, and focus the table."""
        self._sync_open_sync_button()
        self._sync_target_buttons()
        auth = getattr(self.app, "auth_service", None)
        if auth and not auth.has_feature("memory_drift"):
            from servonaut.widgets.upsell_modal import UpsellModal

            self.app.push_screen(UpsellModal("memory_drift"))
            return
        sync_svc = getattr(self.app, "memory_sync_service", None)
        sync_unconfigured = (
            sync_svc is not None and not getattr(sync_svc, "is_configured", False)
        )
        if sync_unconfigured and not self._events:
            self._render_table()
        self._focus_table_after_load = focus_table
        if sync_unconfigured:
            return
        if self._is_loading_drift() and not force_refresh:
            if focus_table:
                self._focus_table_if_active()
                self.call_after_refresh(self._focus_table_if_active)
            return
        if force_refresh or not self._loaded_once:
            if focus_table:
                self._focus_table_if_active()
                self.call_after_refresh(self._focus_table_if_active)
            self._load_drift_events()
        elif focus_table:
            self._focus_table_if_active()
            self.call_after_refresh(self._focus_table_if_active)

    def refresh_after_demo_toggle(self) -> None:
        self.invalidate_target_cache()
        if self._events and self.is_attached:
            try:
                table = self.query_one("#drift-table", DataTable)
            except NoMatches:
                return
            rebuild_keeping_cursor(table, self._render_table)
        else:
            self._sync_target_buttons()

    def action_refresh(self) -> None:
        self._load_drift_events()
        self.app.notify(tr("Refreshing drift events…"))

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if self._handle_drift_button(event.button.id):
            event.stop()


class MemoryExportPane(_MemoryExportContentMixin, Vertical):
    """Embedded Compliance Export tab pane inside FleetMemoryScreen."""

    DEFAULT_CSS = """
    MemoryExportPane #export-presets {
        width: 100%;
        height: auto;
        margin-bottom: 1;
    }
    """

    def compose(self) -> ComposeResult:
        yield from self._compose_export_body(show_back=False)

    def activate(self) -> None:
        """Enforce entitlement only when the user actually opens Export."""
        self._sync_open_sync_button()
        auth = getattr(self.app, "auth_service", None)
        if auth and not auth.has_feature("memory_compliance_export"):
            from servonaut.widgets.upsell_modal import UpsellModal

            self.app.push_screen(UpsellModal("memory_compliance_export"))

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if self._handle_export_button(event.button.id):
            event.stop()
