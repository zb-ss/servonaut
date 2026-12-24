"""Fleet Memory screen — fleet-wide overview of server memory status.

Discoverability surface for the server-memory subsystem.  Users land here
from the sidebar ("Fleet Memory") and can see every managed instance at
a glance: whether memory has been built, how stale it is, and bulk-run
actions (Scan All / Refresh Stale / Clear) without needing to drill into
individual servers.

Failure UX: after a bulk scan any instance whose probe produced zero
modules is surfaced in a post-scan summary modal so operators don't have
to hunt row-by-row for failures.
"""

from __future__ import annotations

import asyncio
import dataclasses
import logging
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, FrozenSet, List, Optional, TYPE_CHECKING, Union

from servonaut.i18n import tr, trc, trn
from servonaut.screens._busy_work import BusyWork
from servonaut.widgets.busy_indicator import BusyIndicator
from servonaut.styles import CSS_FILES as _APP_CSS_FILES

from rich.cells import cell_len
from rich.text import Text
from textual import events
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Container, Horizontal, Vertical, VerticalScroll
from textual.coordinate import Coordinate
from textual.css.query import NoMatches
from textual.screen import ModalScreen
from textual.widgets import Button, DataTable, Footer, Static, TabPane, TabbedContent, Tabs

from servonaut.screens._binding_guard import check_action_passthrough
from servonaut.screens._demo_resolve import connection_instance, real_instance_id
from servonaut.screens._button_keys import ButtonKeysMixin
from servonaut.widgets.action_button import ActionButton, ActionRow
from servonaut.widgets.safe_header import SafeHeader
from servonaut.widgets.workspace import WorkspaceControls, WorkspaceScreen
from servonaut.widgets.dialogs import DialogActions, DialogFrame, DialogNotificationSpace
from servonaut.services.memory.fleet_scan_service import row_reason_text
from servonaut.services.memory.provider import instance_provider
from servonaut.services.memory.team_fold import folded_share_ids, memory_fleet_rows
from servonaut.utils.instance_resolver import display_name
from servonaut.utils.markup import escape_markup as escape, message_content
from servonaut.utils.text_fit import cut, cut_id
from servonaut.utils.theme_text import follow_theme, themed_text

# Status constants and classifier live in the dependency-free service module
# so that both the fleet scan service and this screen share one implementation.
# Re-exported here so existing importers (widgets/instance_table, tests, …)
# that do ``from servonaut.screens.fleet_memory import STATUS_*`` keep working.
from servonaut.services.memory.status import (
    STATUS_FRESH,
    STATUS_STALE,
    STATUS_NONE,
    STATUS_OPT_OUT,
    compute_memory_status,
    snapshot_age_seconds,
    _latest_probed_at,
    _resolve_stale_threshold,
)
from servonaut.widgets.redrawn_table import RedrawnTable

if TYPE_CHECKING:  # pragma: no cover
    from servonaut.app import ServonautApp

logger = logging.getLogger(__name__)

#: Status of a team's shared server that has no local record: its age and
#: module count come from the team's list. Local to this screen, because it
#: is not a state the scan service produces.
STATUS_SHARED = "shared"

# Table cells as (text, theme colour); drawn by ``_styled_cell`` because a
# table cell cannot resolve a theme token itself.
_STATUS_CELL: Dict[str, tuple[str, str]] = {
    STATUS_FRESH: (tr("● Fresh"), "$text-success"),
    STATUS_STALE: (tr("● Stale"), "$text-warning"),
    STATUS_NONE: (tr("○ Not probed"), "dim"),
    STATUS_OPT_OUT: (tr("⛔ Opted-out"), "$text-error"),
    # A server a team shares, read from the team's copy (read-only).
    STATUS_SHARED: (tr("● Shared"), "$text-accent"),
}
_SOURCE_CELL: Dict[str, tuple[str, str]] = {
    "local": (trc("memory source", "local"), "dim"),
    "remote": (trc("memory source", "cloud"), "$text-accent"),
    "merged": (trc("memory source", "synced"), "$text-success"),
    "team": (trc("memory source", "team"), "$text-accent"),
}


# Cap on parallel probes during a fleet-wide scan.  Each probe opens its
# own SSH session, so we keep the ceiling well below the per-instance
# semaphore (8) in MemoryService to avoid hammering shared bastions.
_MAX_PARALLEL_FLEET_PROBES = 4

_EMPTY_TEXT = tr(
    "Fleet memory keeps a cached set of facts about each server (operating "
    "system, services, containers, web stack and log paths), so the chat "
    "panel and MCP clients can answer without a live SSH round-trip."
)
_NO_SERVERS_TEXT = tr("Add a server first; Fleet memory then scans it from here.")
_BANNER_TEXT = tr(
    "No server memory cached yet. Fleet memory keeps facts about each server "
    "so the chat panel and MCP clients can answer without a live SSH round-trip."
)
_BANNER_SHORT_TEXT = tr("No memory cached yet")
# Below this many columns the banner is one line, so the table keeps its rows.
_BANNER_WIDE_COLUMNS = 140
# Actions that act on the selected row; with no row there is nothing to act on.
_ROW_ACTIONS = frozenset({
    "open_selected", "share_selected", "clear_selected", "toggle_mark", "mark_all",
})
_ROW_BUTTONS = ("btn_open", "btn_share", "btn_clear")
_MAX_WRAPPED_LINES = 3
# How often an onboarding card looks for servers listed since it appeared.
_CARD_RECHECK_SECONDS = 2.0
# Cell widths whose text is cut with an ellipsis, never silently.
_ID_CAP = 20
_SHARED_WIDTH = 14
_REASON_WIDTH = 20
# Columns of fixed words grow with a longer translation instead of cutting it.
_SOURCE_WIDTH = max(8, *(cell_len(word) for word, _ in _SOURCE_CELL.values()))
_STATUS_WIDTH = max(16, *(cell_len(word) for word, _ in _STATUS_CELL.values()))


# ---------------------------------------------------------------------------
# Helpers (formatting — screen-local only)
# ---------------------------------------------------------------------------


def _human_age(probed_at_str: str) -> str:
    """Return a short age string like ``5m ago`` / ``3d ago`` for UI display."""
    if not probed_at_str:
        return "—"
    try:
        probed_at = datetime.fromisoformat(probed_at_str.rstrip("Z"))
        if not probed_at.tzinfo:
            probed_at = probed_at.replace(tzinfo=timezone.utc)
        age = (datetime.now(tz=timezone.utc) - probed_at).total_seconds()
        if age < 60:
            return tr("{seconds}s ago", seconds=int(age))
        if age < 3600:
            return tr("{minutes}m ago", minutes=int(age // 60))
        if age < 86400:
            return tr("{hours}h ago", hours=int(age // 3600))
        return tr("{days}d ago", days=int(age // 86400))
    except (ValueError, TypeError):
        return "—"


# ---------------------------------------------------------------------------
# Post-scan summary modal
# ---------------------------------------------------------------------------


class FleetScanSummaryModal(ModalScreen[None]):
    """Summary of a fleet-wide scan: ``X succeeded, Y failed — view details``.

    Option (b) from the UX brief: one aggregate modal instead of per-row
    popups, so the fleet table stays scannable even when a handful of
    probes fail.
    """

    DEFAULT_CSS = """
    FleetScanSummaryModal {
        align: center middle;
    }
    FleetScanSummaryModal #fleet-scan-modal {
        width: 80;
        max-width: 90%;
        height: auto;
        max-height: 80%;
        padding: 1 2;
        background: $surface;
        border: round $primary;
    }
    FleetScanSummaryModal #fleet-scan-title {
        text-style: bold;
        margin-bottom: 1;
    }
    FleetScanSummaryModal #fleet-scan-failures {
        height: auto;
        max-height: 20;
        margin-bottom: 1;
    }
    FleetScanSummaryModal Button {
        margin-left: 1;
    }
    """

    BINDINGS = [Binding("escape", "cancel", tr("Close"), show=False)]

    # Nothing skipped unless the summary says so: a modal built without the
    # argument (or by an older caller) still renders.
    _skipped: List[str] = []

    def __init__(
        self,
        succeeded: List[str],
        failed: List[Dict[str, Any]],
        skipped: Optional[List[str]] = None,
    ) -> None:
        """Initialise the summary.

        Args:
            succeeded: Instance identifiers whose scan produced ≥1 module.
            failed: ``[{"instance": <name>, "reason": <code>, "failures":
                [{module, reason, message}, …]}]`` for failed scans.
            skipped: Servers not probed because they are stopped.
        """
        super().__init__(classes="dialog-screen")
        self._succeeded = succeeded
        self._failed = failed
        self._skipped = skipped or []

    def compose(self) -> ComposeResult:
        total = len(self._succeeded) + len(self._failed) + len(self._skipped)
        if self._skipped:
            title = tr(
                "[bold $text-accent]Fleet scan complete[/bold $text-accent] — "
                "[$text-success]{succeeded} succeeded[/$text-success], "
                "[$text-error]{failed} failed[/$text-error], "
                "[dim]{skipped} skipped: stopped[/dim] ({total} total)",
                succeeded=len(self._succeeded),
                failed=len(self._failed),
                skipped=len(self._skipped),
                total=total,
            )
        else:
            title = tr(
                "[bold $text-accent]Fleet scan complete[/bold $text-accent] — "
                "[$text-success]{succeeded} succeeded[/$text-success], "
                "[$text-error]{failed} failed[/$text-error] ({total} total)",
                succeeded=len(self._succeeded),
                failed=len(self._failed),
                total=total,
            )
        yield DialogNotificationSpace()
        yield DialogFrame(
            heading=Static(title, id="fleet-scan-title"),
            body=VerticalScroll(
                Static(self._render_body(), id="fleet-scan-body"),
                id="fleet-scan-failures",
            ),
            actions=DialogActions(
                Button(tr("OK"), id="btn_close", variant="primary"),
            ),
            id="fleet-scan-modal",
            size="standard",
        )

    def _render_body(self) -> str:
        """Format succeeded + failed lists for the modal body."""
        # _s: scrub PII (IPs, hostnames, paths) from exception messages BEFORE
        # escape() so malformed IPs are never visible in demo recordings.
        # Order: scrub → escape → embed (avoids Rich-markup injection).
        def _s(x: str) -> str:
            try:
                if self.app.demo_mode and self.app.redaction_service:
                    return self.app.redaction_service.scrub_stream(x)
            except Exception:
                pass
            return x

        lines: List[str] = []
        if self._succeeded:
            lines.append(tr("[$text-success]Succeeded[/$text-success]:"))
            for name in self._succeeded:
                lines.append(f"  • {escape(name)}")
            lines.append("")
        if self._failed:
            lines.append(tr("[$text-error]Failed[/$text-error]:"))
            for entry in self._failed:
                reason = _s(entry.get("reason", "unknown"))
                note = tr("[dim](reason: {reason})[/dim]", reason=escape(reason))
                lines.append(f"  • {escape(entry['instance'])}  {note}")
                for failure in entry.get("failures", [])[:3]:
                    msg = _s(failure.get("message", ""))
                    lines.append(
                        f"      ↳ {escape(failure.get('module', ''))}: "
                        f"{escape(msg)}"
                    )
                extra = len(entry.get("failures", [])) - 3
                if extra > 0:
                    more = trn(
                        "[dim]… and {count} more[/dim]", "[dim]… and {count} more[/dim]",
                        count=extra,
                    )
                    lines.append(f"      {more}")
        if self._skipped:
            lines.append("")
            lines.append(tr("[dim]Skipped: stopped[/dim]:"))
            for name in self._skipped:
                lines.append(f"  • {escape(name)}")
        if not lines:
            lines.append(tr("[dim]No activity.[/dim]"))
        return "\n".join(lines)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "btn_close":
            self.dismiss(None)

    def action_cancel(self) -> None:
        """Close only this summary (a binding is consumed; a key handler is not)."""
        self.dismiss(None)


class _FleetTabbedContent(TabbedContent):
    """TabbedContent hardened against stale mount and focus events from inactive tabs."""

    def _on_tabs_tab_activated(self, event: Tabs.TabActivated) -> None:
        if self._is_associated_tabs(event.tabs) and event.tab.id != event.tabs.active:
            event.prevent_default()
            event.stop()

    def _on_tab_pane_focused(self, event: TabPane.Focused) -> None:
        focused = self.screen.focused
        if (
            not event.tab_pane.display
            or focused is None
            or event.tab_pane not in (focused, *focused.ancestors)
        ):
            event.prevent_default()
            event.stop()


# ---------------------------------------------------------------------------
# Fleet Memory screen
# ---------------------------------------------------------------------------


class _FleetActionRow(ActionRow):
    """An action row that keeps its key hints while the wrapped lines remain few."""

    def _apply(self, buttons: List[ActionButton], *, short: bool, hint: bool, wrap: bool) -> None:
        if wrap:
            hint = self._lines(buttons, True) <= _MAX_WRAPPED_LINES
        super()._apply(buttons, short=short, hint=hint, wrap=wrap)

    def _lines(self, buttons: List[ActionButton], hint: bool) -> int:
        return -(-len(buttons) // self.wrapped_columns(buttons, hint=hint))


class FleetMemoryScreen(ButtonKeysMixin, WorkspaceScreen):
    """Fleet-wide view of memory status + bulk memory operations.

    Discoverability tier 1: a dedicated sidebar entry that makes the memory
    feature visible without needing to drill into a server.  All rows are
    linked to the per-instance :class:`MemoryScreen` via ``enter``.
    """

    DEFAULT_CSS = """
    FleetMemoryScreen #memory-container {
        height: 1fr;
    }
    FleetMemoryScreen .workspace-content > BusyIndicator.read-loading {
        dock: top;
        height: 1;
    }
    FleetMemoryScreen #memory_tabs {
        height: 1fr;
    }
    FleetMemoryScreen #mem_tab_fleet,
    FleetMemoryScreen #mem_tab_drift,
    FleetMemoryScreen #mem_tab_export {
        height: 1fr;
        padding: 0;
    }
    FleetMemoryScreen #memory_drift_pane,
    FleetMemoryScreen #memory_export_pane {
        width: 1fr;
        height: 1fr;
    }
    FleetMemoryScreen #fleet-memory-status,
    FleetMemoryScreen #fleet-auto-scan-status,
    FleetMemoryScreen #fleet-memory-progress {
        height: auto;
    }
    FleetMemoryScreen #fleet-memory-table {
        height: 1fr;
    }
    """

    # Set initial focus on mount without scrolling the fleet summary away.
    AUTO_FOCUS = ""

    CHAT_REFLOW = True
    CHAT_MIN_CONTENT_WIDTH = 120
    CONTENT_NARROW_WIDTH = 140

    CSS_PATH = [*_APP_CSS_FILES, Path(__file__).parent.parent / "memory_screen.tcss"]

    _TAB_IDS = {
        "fleet": "mem_tab_fleet",
        "drift": "mem_tab_drift",
        "export": "mem_tab_export",
    }
    _TAB_BY_PANE = {pane: key for key, pane in _TAB_IDS.items()}
    _FLEET_TAB_ACTIONS = frozenset({
        "scan_all",
        "share_selected",
        "toggle_mark",
        "mark_all",
        "refresh_stale",
        "open_selected",
        "clear_selected",
        "toggle_auto_scan",
    })

    BINDINGS = [
        Binding("escape", "back", tr("Back"), show=True),
        Binding("r", "refresh_view", tr("Refresh view"), show=True),
        Binding("s", "scan_all", tr("Scan all"), show=True),
        Binding("S", "share_selected", tr("Share"), show=True),
        Binding("space", "toggle_mark", trc("verb", "Mark"), show=True),
        Binding("m", "mark_all", tr("Mark all"), show=True),
        Binding("f", "refresh_stale", tr("Refresh stale"), show=True),
        Binding("enter", "open_selected", trc("verb", "Open"), show=True),
        Binding("x", "clear_selected", trc("verb", "Clear"), show=True),
        Binding("a", "toggle_auto_scan", tr("Toggle auto-scan"), show=True),
        # TRANSLATORS: short for "acknowledge" a drift event.
        Binding("a", "drift_ack", tr("Ack"), show=True),
        Binding("u", "drift_unack", tr("Unacknowledged only"), show=True),
        # TRANSLATORS: show the differences of a drift event.
        Binding("enter", "drift_view_diff", tr("Diff"), show=True),
        Binding("o", "drift_open_server", tr("Open server"), show=True),
        Binding("m", "drift_open_memory", tr("Open memory"), show=True),
        Binding("ctrl+s", "export_start", tr("Export"), show=True),
        # One key for the Open Memory Sync button of whichever tab is open: the
        # mixin skips the binding whose button is on the other tab.
        Binding("y", "press_button('btn-drift-open-sync')", tr("Memory Sync"), show=True),
        Binding("y", "press_button('btn-export-open-sync')", tr("Memory Sync"), show=True),
        Binding("1", "press_button('btn-export-preset-7d')", tr("Last 7d"), show=False),
        Binding("2", "press_button('btn-export-preset-30d')", tr("Last 30d"), show=False),
        Binding("3", "press_button('btn-export-preset-90d')", tr("Last 90d"), show=False),
        Binding("4", "press_button('btn-export-preset-all')", tr("All time"), show=False),
    ]

    # Row keys (see _row_key) of the servers marked to share together. Kept
    # immutable and replaced on change, so a screen built without __init__
    # (as some tests do) still reads "nothing marked".
    _marked: FrozenSet[str] = frozenset()
    _initial_tab: str = "fleet"
    _active_tab_key: str = "fleet"
    _programmatic_tab_target: Optional[str] = None
    _tab_strip_key_nav: bool = False
    _tab_gates_deferred: bool = False

    @property
    def app(self) -> "ServonautApp":  # type: ignore[override]
        return super().app  # type: ignore

    def check_action(self, action: str, parameters: tuple) -> bool | None:
        if action == "press_button":
            return super().check_action(action, parameters)
        tab = getattr(self, "_active_tab_key", "fleet")
        drift_only = ("drift_ack", "drift_unack", "drift_view_diff", "drift_open_server", "drift_open_memory")
        if action in drift_only and tab != "drift":
            return False
        if action in ("drift_open_server", "drift_open_memory"):
            try:
                from servonaut.widgets.memory_panes import MemoryDriftPane

                pane = self.query_one("#memory_drift_pane", MemoryDriftPane)
            except NoMatches:
                return False
            inv, mem = pane._cursor_drift_targets()
            if action == "drift_open_server" and inv is None:
                return False
            if action == "drift_open_memory" and mem is None:
                return False
        if action == "export_start" and tab != "export":
            return False
        if action == "refresh_view" and tab not in {"fleet", "drift"}:
            return False
        if action in self._FLEET_TAB_ACTIONS and tab != "fleet":
            return False
        if action in _ROW_ACTIONS and not getattr(self, "_rows", None):
            return False
        if self.navigation_focused:
            return super().check_action(action, parameters)
        return check_action_passthrough(self, action, parameters)

    def __init__(self, initial_tab: str = "fleet") -> None:
        super().__init__()
        self._initial_tab = initial_tab if initial_tab in self._TAB_IDS else "fleet"
        self._active_tab_key = self._initial_tab
        self._read_loading = BusyWork(self, "#read_loading")
        self._rows: List[Dict[str, Any]] = []
        self._scanning = False
        self._marked = frozenset()

    # ------------------------------------------------------------------
    # Compose / mount
    # ------------------------------------------------------------------

    def compose(self) -> ComposeResult:
        from servonaut.widgets.memory_panes import (
            MemoryDriftPane,
            MemoryExportPane,
        )

        yield SafeHeader()
        yield WorkspaceControls(tr("Fleet memory"))
        with Horizontal(id="main-layout", classes="workspace-chat-layout"):
            yield self.workspace_sidebar()
            with Container(id="memory-container", classes="workspace-content"):
                yield BusyIndicator(id="read_loading", classes="read-loading")
                yield Container(
                    Static(tr("[bold]Fleet memory[/bold]"), id="memory-title"),
                    Static(
                        tr("AI-queryable server memory across your fleet."),
                        id="memory-subtitle",
                    ),
                    id="fleet-memory-context",
                )
                with _FleetTabbedContent(
                    initial=self._TAB_IDS[self._initial_tab],
                    id="memory_tabs",
                ):
                    # TRANSLATORS: tab listing all servers.
                    with TabPane(tr("Fleet"), id="mem_tab_fleet"):
                        yield Static("", id="fleet-memory-status")
                        yield Static("", id="fleet-auto-scan-status")
                        # Live progress line for bulk scans — hidden when idle so
                        # it never competes with the status summary above.
                        yield Static("", id="fleet-memory-progress", classes="hidden")
                        yield self._toolbar()
                        yield self._banner()
                        # The table's card also holds the empty state, so the space
                        # the table would take is never left blank.
                        yield Container(
                            RedrawnTable(id="fleet-memory-table"),
                            self._empty_state(),
                            id="fleet-memory-table-card",
                        )
                    # TRANSLATORS: tab listing changes found on servers.
                    with TabPane(tr("Drift"), id="mem_tab_drift"):
                        yield MemoryDriftPane(busy=self._read_loading, id="memory_drift_pane")
                    with TabPane(trc("tab title", "Export"), id="mem_tab_export"):
                        yield MemoryExportPane(id="memory_export_pane")
        yield Footer()

    @staticmethod
    def _toolbar() -> ActionRow:
        """Every fleet action in one row that shortens itself instead of clipping."""
        return _FleetActionRow(
            ActionButton(
                tr("Scan all servers"), "s", short=tr("Scan all"), role="primary", id="btn_scan_all",
            ),
            ActionButton(
                tr("Refresh stale"), "f",
                short=trc("short button label", "Stale"), id="btn_refresh_stale",
            ),
            ActionButton(tr("Auto-scan: off"), "a", short=tr("Auto: off"), id="btn_toggle_auto_scan"),
            ActionButton(tr("Refresh view"), "r", short=tr("Refresh"), id="btn_refresh_view"),
            ActionButton(trc("verb", "Open"), "enter", id="btn_open"),
            ActionButton(tr("Share"), "S", id="btn_share"),
            ActionButton(trc("verb", "Clear"), "x", role="error", id="btn_clear"),
            id="memory-actions",
        )

    @staticmethod
    def _empty_state() -> Vertical:
        """What Fleet Memory is, in place of a table with no rows (hidden until loaded)."""
        return Vertical(
            Static(tr("No server memory cached yet"), id="fleet-empty-title"),
            Static(_EMPTY_TEXT, id="fleet-empty-text"),
            ActionButton(tr("Scan all servers now"), role="primary", id="btn_empty_scan"),
            id="fleet-memory-empty",
            classes="hidden",
        )

    @staticmethod
    def _banner() -> Horizontal:
        """The same offer above a table whose servers have no memory yet (hidden until loaded)."""
        return Horizontal(
            Static(_BANNER_TEXT, id="fleet-banner-text"),
            ActionButton(tr("Scan all servers now"), role="primary", id="btn_banner_scan"),
            id="fleet-memory-banner",
            classes="hidden",
        )

    def on_mount(self) -> None:
        if self.is_being_dismantled():
            return
        follow_theme(self, "#fleet-memory-table", self._redraw_table)
        table = self.query_one("#fleet-memory-table", DataTable)
        table.cursor_type = "row"
        table.add_column(tr("Name"), key="name")
        table.add_column(tr("ID"), key="id")
        table.add_column(tr("Provider"), key="provider", width=10)
        table.add_column(
            trc("memory source", "Source"), key="source", width=_SOURCE_WIDTH
        )
        table.add_column(tr("Memory"), key="status", width=_STATUS_WIDTH)
        table.add_column(tr("Shared with"), key="shared_with", width=_SHARED_WIDTH)
        table.add_column(tr("Modules"), key="modules", width=10)
        table.add_column(tr("Drift 7d"), key="drift_7d", width=6)
        table.add_column(tr("Last probed"), key="age", width=14)
        table.add_column(tr("Last scan"), key="reason", width=_REASON_WIDTH)
        self._refresh_auto_scan_status()
        self._sync_compact_buttons()
        self.call_after_refresh(self._sync_compact_buttons)
        self.set_interval(_CARD_RECHECK_SECONDS, self._recheck_card)
        self._launch_populate()
        # Memory Sync unlock is offered HERE (on entering a memory section),
        # not on app boot — a passphrase modal on startup is too intrusive.
        # The app method is a no-op for free users, the unentitled, those who
        # never enrolled, and anyone who declined the prompt this session.
        # Run it as an app-owned worker so the modal survives navigating away
        # from this screen.
        prompt_unlock = getattr(self.app, "prompt_memory_sync_unlock", None)
        if prompt_unlock is not None:
            async def _unlock_then_refresh() -> None:
                was_configured = self._sync_is_configured()
                await prompt_unlock()
                if self.is_attached:
                    self.refresh_tab_gates()
                    if not was_configured and self._sync_is_configured():
                        self.on_memory_sync_unlocked()

            self.app.run_worker(
                _unlock_then_refresh(),
                name="memory_sync_unlock_prompt",
                group="memory_reactivate",
                exclusive=True,
                exit_on_error=False,
            )
        # If an app-owned manual scan is still running (e.g. the user left
        # this panel mid-scan and came back), surface it — the scan keeps
        # going in the background and routes progress here while mounted.
        if getattr(self.app, "_fleet_manual_scan_in_progress", False):
            self._scanning = True
            self._set_progress(
                tr("[$text-accent]Fleet scan in progress…[/$text-accent]"),
                note=tr("Fleet scan in progress…"),
            )
        self.refresh_tab_gates()
        if self._initial_tab == "fleet":
            table.focus(scroll_visible=False)
        else:
            self.call_after_refresh(self.activate_tab, self._initial_tab)

    def _invalidate_drift_target_cache(self) -> None:
        try:
            from servonaut.widgets.memory_panes import MemoryDriftPane

            self.query_one("#memory_drift_pane", MemoryDriftPane).invalidate_target_cache()
        except NoMatches:
            pass
        except Exception:
            logger.debug("Could not invalidate Drift target cache", exc_info=True)

    def _refresh_child_pane_sync_state(self, *, load_drift: bool = False) -> None:
        try:
            from servonaut.utils.theme_text import rebuild_keeping_cursor
            from servonaut.widgets.memory_panes import MemoryDriftPane

            drift_pane = self.query_one("#memory_drift_pane", MemoryDriftPane)
            drift_pane.invalidate_target_cache()
            drift_pane._sync_open_sync_button()
            configured = self._sync_is_configured()
            if getattr(drift_pane, "_last_rendered_sync_configured", None) != configured:
                if drift_pane._events:
                    rebuild_keeping_cursor(
                        drift_pane.query_one("#drift-table", DataTable),
                        drift_pane._render_table,
                    )
                else:
                    drift_pane._render_table()
            drift_pane._sync_target_buttons()
            if load_drift and not drift_pane._loaded_once and not drift_pane._is_loading_drift():
                drift_pane._load_drift_events()
        except NoMatches:
            pass
        except Exception:
            logger.debug("Could not refresh Drift pane sync state", exc_info=True)
        try:
            from servonaut.widgets.memory_panes import MemoryExportPane

            export_pane = self.query_one("#memory_export_pane", MemoryExportPane)
            export_pane._sync_open_sync_button()
        except NoMatches:
            pass
        except Exception:
            logger.debug("Could not refresh Export pane sync state", exc_info=True)
        self._sync_compact_buttons()

    def on_memory_sync_unlocked(self) -> None:
        """Refresh tab gates and reload merged fleet rows after Memory Sync unlocks."""
        if not self.is_attached:
            return
        self.refresh_tab_gates()
        self._refresh_child_pane_sync_state(
            load_drift=self._active_tab_key == "drift" and self._sync_is_configured(),
        )
        if not getattr(self, "_scanning", False):
            self._launch_populate()

    def _sync_is_configured(self) -> bool:
        sync_svc = getattr(self.app, "memory_sync_service", None)
        return bool(sync_svc and getattr(sync_svc, "is_configured", False))

    def _defer_tab_gates(self) -> None:
        if not getattr(self, "_tab_gates_deferred", False):
            self._tab_gates_deferred = True
            self.call_after_refresh(self._run_deferred_tab_gates)

    def _run_deferred_tab_gates(self) -> None:
        self._tab_gates_deferred = False
        if not self.is_being_dismantled() and self.is_attached:
            self.refresh_tab_gates()

    def refresh_tab_gates(self) -> None:
        """Show Drift and Export tabs only when entitled."""
        if self.is_being_dismantled() or not self.is_attached:
            return
        try:
            tabs = self.query_one("#memory_tabs", TabbedContent)
        except NoMatches:
            if not self.is_mounted:
                self._defer_tab_gates()
            return
        if not self.is_mounted and getattr(tabs, "is_mounted", False) is not True:
            self._defer_tab_gates()
            return
        auth = getattr(self.app, "auth_service", None)
        show_drift = bool(auth and auth.has_feature("memory_drift"))
        show_export = bool(auth and auth.has_feature("memory_compliance_export"))
        for pane_id, visible in (("mem_tab_drift", show_drift), ("mem_tab_export", show_export)):
            try:
                tabs.get_tab(pane_id)
            except (NoMatches, Tabs.TabError, ValueError):
                if not self.is_mounted:
                    self._defer_tab_gates()
                continue
            try:
                if visible:
                    tabs.show_tab(pane_id)
                    continue
                if tabs.active == pane_id:
                    self._active_tab_key = "fleet"
                    self._programmatic_tab_target = "fleet"
                    tabs.active = "mem_tab_fleet"
                    self.refresh_bindings()
                tabs.hide_tab(pane_id)
            except Tabs.TabError:
                continue

    def activate_tab(self, tab_key: str) -> None:
        """Switch to *tab_key* (``fleet`` | ``drift`` | ``export``)."""
        if self.is_being_dismantled() or (
            isinstance(getattr(self.app, "screen_stack", None), list) and not self.is_attached
        ):
            return
        key = tab_key if tab_key in self._TAB_IDS else "fleet"
        self.refresh_tab_gates()
        auth = getattr(self.app, "auth_service", None)
        if key == "drift":
            if auth and not auth.has_feature("memory_drift"):
                from servonaut.widgets.upsell_modal import UpsellModal

                self.app.push_screen(UpsellModal("memory_drift"))
                return
        elif key == "export":
            if auth and not auth.has_feature("memory_compliance_export"):
                from servonaut.widgets.upsell_modal import UpsellModal

                self.app.push_screen(UpsellModal("memory_compliance_export"))
                return
        pane_id = self._TAB_IDS[key]
        try:
            tabs = self.query_one("#memory_tabs", TabbedContent)
            pane = tabs.query_one(f"#{pane_id}", TabPane)
        except NoMatches:
            return
        if (
            not self.navigation_focused
            and self.focused is not None
            and pane not in (self.focused, *self.focused.ancestors)
        ):
            self.set_focus(None)
        try:
            tabs.show_tab(pane_id)
        except Tabs.TabError:
            return
        if tabs.active == pane_id:
            self._activate_pane(key, focus_content=True)
            self._focus_tab_target(tabs, key)
        else:
            self._programmatic_tab_target = key
            tabs.active = pane_id

    def _open_memory_sync_setup(self) -> None:
        open_sync = getattr(self.app, "open_memory_sync", None)
        if callable(open_sync):
            open_sync(push=True)
            return
        from servonaut.screens.memory_sync_setup import MemorySyncSetupScreen

        self.app.push_screen(MemorySyncSetupScreen())

    def _focus_tab_target(self, tabs: TabbedContent, key: str) -> None:
        if self.navigation_focused:
            return
        pane_id = self._TAB_IDS.get(key)
        if not pane_id:
            return
        try:
            pane = tabs.query_one(f"#{pane_id}", TabPane)
        except NoMatches:
            return
        focused = self.focused
        if focused is not None and (pane in focused.ancestors or focused is pane):
            return
        if key == "fleet":
            try:
                target: Any = self.query_one("#fleet-memory-table", DataTable)
                if not target.display:
                    offer = self.query_one("#btn_empty_scan", ActionButton)
                    if offer.display and not offer.disabled:
                        target = offer
                target.focus(scroll_visible=False)
            except NoMatches:
                return
            return
        if key == "drift":
            try:
                self.query_one("#drift-table", DataTable).focus(scroll_visible=False)
            except NoMatches:
                pass
            return
        for candidate in pane.query("Button, Input, Select, DataTable, TextArea"):
            if candidate.display and not candidate.disabled and candidate.focusable:
                candidate.focus(scroll_visible=False)
                return
        from textual.widgets._tabbed_content import ContentTabs

        try:
            tabs.get_child_by_type(ContentTabs).focus(scroll_visible=False)
        except NoMatches:
            pass

    def _activate_pane(self, key: str, *, focus_content: bool = True) -> None:
        self._active_tab_key = key
        self.refresh_bindings()
        if key == "fleet":
            if focus_content and not self.navigation_focused:
                try:
                    table = self.query_one("#fleet-memory-table", DataTable)
                    self.call_after_refresh(
                        lambda: table.focus(scroll_visible=False)
                        if self._active_tab_key == "fleet" and not self.navigation_focused
                        else None
                    )
                except NoMatches:
                    pass
        elif key == "drift":
            try:
                from servonaut.widgets.memory_panes import MemoryDriftPane

                self.query_one("#memory_drift_pane", MemoryDriftPane).activate(focus_table=focus_content)
                self._sync_compact_buttons()
            except NoMatches:
                pass
            except Exception:
                logger.debug("Could not activate Drift pane", exc_info=True)
        elif key == "export":
            try:
                from servonaut.widgets.memory_panes import MemoryExportPane

                self.query_one("#memory_export_pane", MemoryExportPane).activate()
                self._sync_compact_buttons()
                if focus_content:
                    self._focus_tab_target(self.query_one("#memory_tabs", TabbedContent), "export")
            except NoMatches:
                pass
            except Exception:
                logger.debug("Could not activate Export pane", exc_info=True)

    def _is_tab_strip_focused(self) -> bool:
        from textual.widgets._tabbed_content import ContentTabs

        focused = self.focused
        if focused is None:
            return False
        try:
            tabs = self.query_one("#memory_tabs", TabbedContent)
            strip = tabs.get_child_by_type(ContentTabs)
        except NoMatches:
            return False
        return focused is strip or strip in focused.ancestors

    def on_key(self, event: events.Key) -> None:
        self._tab_strip_key_nav = (
            event.key in ("left", "right") and self._is_tab_strip_focused()
        )

    def on_mouse_down(self, _event: events.MouseDown) -> None:
        self._tab_strip_key_nav = False

    def on_tabbed_content_tab_activated(self, event: TabbedContent.TabActivated) -> None:
        pane_id = (
            event.pane.id
            if event.pane is not None
            else (event.tab.id or "").removeprefix("--content-tab-")
        )
        key = self._TAB_BY_PANE.get(pane_id or "", "fleet")
        programmatic = self._programmatic_tab_target == key
        self._programmatic_tab_target = None
        keep_strip_focus = not programmatic and self._tab_strip_key_nav
        self._tab_strip_key_nav = False
        self._activate_pane(key, focus_content=not keep_strip_focus)

    def refresh_memory_sync_progress(self, _message: Optional[str]) -> None:
        """Keep Fleet/Drift/Export tab gates synced with Memory Sync transitions."""
        if self.is_being_dismantled() or not self.is_attached:
            return
        self.refresh_tab_gates()

    def on_screen_resume(self) -> None:
        super().on_screen_resume()
        self.refresh_tab_gates()
        self._refresh_child_pane_sync_state(
            load_drift=self._active_tab_key == "drift" and self._sync_is_configured(),
        )
        if self._reread_shares and self._rows:
            self._reread_shares = False
            self._start_shared_prefetch()

    # ------------------------------------------------------------------
    # Data / populate
    # ------------------------------------------------------------------

    def refresh_after_demo_toggle(self) -> None:
        """Re-populate the fleet rows and active panes so names follow demo mode."""
        self._launch_populate()
        for pane_id in ("#memory_drift_pane",):
            try:
                pane = self.query_one(pane_id)
                refresh = getattr(pane, "refresh_after_demo_toggle", None)
                if callable(refresh):
                    refresh()
            except NoMatches:
                pass
            except Exception:
                logger.debug("Could not refresh %s after demo toggle", pane_id, exc_info=True)

    _SHARED_KEYS = ("source", "status", "modules", "age")

    def _shared_fields(self, row: Dict[str, Any]) -> Dict[str, Any]:
        """Row fields from a team's list, for a shared server with no local record.

        Reads only what the reader already holds: a redraw never asks the
        service. Empty when the server has a local record or no team lists it.
        """
        inst = row.get("instance") or {}
        reader = getattr(self.app, "shared_memory_reader", None)
        if reader is None or row.get("status") in (STATUS_FRESH, STATUS_STALE):
            return {}
        candidates = row.get("grant_candidates") or []
        if not candidates and (own := self._share_candidate(inst)) is not None:
            candidates = [own]
        listings = [
            found for c in candidates
            if (found := reader.cached_listing(c.team_slug, c.instance_id)) is not None
        ]
        if not listings:
            return {}
        # Every grant adds what it covers: count each module once.
        names = {m for found in listings for m in found.modules}
        count = len(names) if names else max(found.module_count for found in listings)
        newest = max((found.last_probe_at for found in listings), default="")
        return {
            "source": "team",
            "status": STATUS_SHARED,
            "modules": count,
            "age": _human_age(newest) if newest else "—",
        }

    def _share_candidate(self, inst: Dict[str, Any]) -> Any:
        """The team and owner's instance id behind a shared row, else None."""
        from servonaut.services.memory.shared_view import share_candidates

        real = connection_instance(self.app, inst)
        if not isinstance(real, dict) or real.get("is_shared") is not True:
            return None
        found = share_candidates(real, [])
        return found[0] if found else None

    async def _prefetch_shared_listings(self) -> None:
        """Ask once per team what it shares, then bring the rows in line.

        Runs when the screen fills or refreshes, never on a redraw; the
        service call is reused for ``memory.team_memory_cache_seconds``.
        """
        reader = getattr(self.app, "shared_memory_reader", None)
        if reader is None:
            return
        slugs = {
            c.team_slug
            for row in self._rows
            if not row.get("memory_only")
            and (c := self._share_candidate(row.get("instance") or {})) is not None
        }
        await reader.prefetch_all(extra_slugs=sorted(slugs))
        self._sync_shared_rows()

    def _sync_shared_rows(self) -> None:
        """Make the rows match the reader's listings, revocations included.

        Existing rows gain, update or lose their shared look; a grant with no
        row of its own gets a read-only, memory-only row; there is one row
        per server however many teams list it.
        """
        reader = getattr(self.app, "shared_memory_reader", None)
        if reader is None:
            return
        from servonaut.services.memory.shared_view import ShareCandidate

        listings = reader.cached_listings()
        by_id: Dict[str, List[Any]] = {}
        for (_slug, instance_id), listing in sorted(listings.items()):
            if instance_id:
                by_id.setdefault(instance_id, []).append(ShareCandidate(
                    listing.team_slug, listing.team_name, instance_id))
        self._rows = [r for r in self._rows if not r.get("memory_only")]
        seen: set = set()
        for row in self._rows:
            inst = row.get("instance") or {}
            own = self._share_candidate(inst)
            ids = {str(row.get("raw_id") or ""), str(inst.get("instance_id") or "")}
            if own is not None:
                ids.add(own.instance_id)
            # Every grant that covers this server stays on its one row.
            found = [c for i in sorted(ids) for c in by_id.get(i, [])]
            # Under its real id: demo mode lists stand-ins.
            real = connection_instance(self.app, inst)
            real_id = str(real.get("id") or "") if isinstance(real, dict) else ""
            row["shared_with"] = [
                listing.team_name or listing.team_slug
                for listing in reader.shared_by(self._caller_user_id(), ids | {real_id})
            ]
            if found:
                row["grant_candidates"] = found
            else:
                row.pop("grant_candidates", None)
            self._decorate_shared(row)
            seen.update(i for i in ids if i)
        for instance_id, candidates in by_id.items():
            if instance_id not in seen:
                first = listings[(candidates[0].team_slug, instance_id)]
                self._rows.append(self._memory_only_row(first, candidates))
        self._redraw_table()

    def _decorate_shared(self, row: Dict[str, Any]) -> None:
        """Give *row* its shared look, or take it away, keeping its own fields.

        The row's own fields are captured before the first decoration, so a
        revoked share restores what the row really was (local or cloud).
        """
        fields = self._shared_fields(row)
        if fields:
            row.setdefault("_before_share", {k: row.get(k) for k in self._SHARED_KEYS})
            for key, value in fields.items():
                row[key] = value
        elif "_before_share" in row:
            for key, value in row.pop("_before_share").items():
                row[key] = value

    def _memory_only_row(self, listing: Any, candidates: List[Any]) -> Dict[str, Any]:
        """A read-only row for a server a team shares that the user does not list."""
        from servonaut.services.memory.shared_view import apply_display_names

        real_id = listing.instance_id
        instance: Dict[str, Any] = {
            "is_shared": True, "state": "shared", "memory_only": True,
            # The real values; what is shown is derived from them (and from
            # demo mode) by apply_display_names, also while a screen is open.
            "real_id": real_id,
            "real_name": str(listing.instance.get("display_name") or real_id),
            "real_provider": str(listing.instance.get("provider") or "shared"),
            "team_slug": listing.team_slug, "team_name": listing.team_name,
            "instance_id": real_id, "grant_candidates": list(candidates),
        }
        apply_display_names(instance, self.app)
        shown_id, name, provider = instance["id"], instance["name"], instance["provider"]
        return {
            "grant_candidates": list(candidates),
            "instance": instance, "id": shown_id, "name": name, "provider": provider,
            "raw_id": real_id, "raw_provider": "shared", "source": "team",
            "status": STATUS_SHARED,
            "modules": len({m for c in candidates
                            if (found := self.app.shared_memory_reader.cached_listing(
                                c.team_slug, c.instance_id)) is not None
                            for m in found.modules}) or listing.module_count,
            "drift_7d": 0,
            "age": _human_age(listing.last_probe_at) if listing.last_probe_at else "—",
            "reason": "—", "memory_only": True,
        }

    def _redraw_table(self) -> None:
        """Draw ``self._rows`` again (cursor kept), without rebuilding them."""
        self._prune_marks()
        try:
            table = self.query_one("#fleet-memory-table", DataTable)
            cursor = table.cursor_row
            table.clear()
            for row in self._rows:
                table.add_row(*self._row_cells(row))
            if self._rows and cursor is not None:
                table.move_cursor(row=min(cursor, len(self._rows) - 1))
            self.query_one("#fleet-memory-status", Static).update(self._status_line())
            self._sync_chrome()
        except Exception:  # noqa: BLE001 — the screen was left meanwhile
            return

    def _launch_populate(self) -> None:
        """Launch async populate if fleet_service is available; else sync fallback."""
        fleet_service = getattr(self.app, "fleet_service", None)
        if fleet_service is not None:
            self.run_worker(
                self._load_fleet_async(),
                name="fleet_memory_populate",
                group="memory_fleet",
                exclusive=True,
            )
        else:
            self._populate_table()

    async def _load_fleet_async(self) -> None:
        """Worker: fetch merged fleet and populate table rows.

        Falls back to local-only populate on BackendMaintenance or UpsellRequired.
        """
        from servonaut.services.memory.interfaces import BackendMaintenance, UpsellRequired
        fleet_service = getattr(self.app, "fleet_service", None)
        if fleet_service is None:
            self._populate_table()
            return

        with self._read_loading.running(tr('Loading fleet memory…')):
            try:
                merged = await fleet_service.get_merged_fleet(
                    hidden_ids=folded_share_ids(self.app)
                )
            except BackendMaintenance:
                self.app.notify(
                    tr("Memory cloud sync is in maintenance — showing local data only."),
                    severity="warning",
                )
                self._populate_table()
                return
            except UpsellRequired:
                self.app.notify(
                    tr("Memory cloud sync requires a paid plan — showing local data only."),
                    severity="information",
                )
                self._populate_table()
                return
            except Exception as exc:
                logger.warning("Fleet async load failed: %s", exc)
                self._populate_table()
                return

            self._populate_table_from_merged(merged)

    def _reason_cell(self, raw_id: str) -> Text | str:
        """Cell text for why the row's latest scan did not succeed, or ``—``.

        The reason stays on the scan service until that row is probed again,
        so it survives table rebuilds and leaving the panel.
        """
        scan_service = getattr(self.app, "fleet_scan_service", None)
        reasons = getattr(scan_service, "last_reasons", None)
        if not isinstance(reasons, dict):
            return "—"
        # The scan files a reason under the id of the row it probed, which in
        # demo mode is a stand-in; the merged table asks with the real id.
        # Both are compared by their real id, so no path needs the other's.
        wanted = real_instance_id(self.app, raw_id)
        code = reasons.get(raw_id, "") or next(
            (
                value for key, value in reasons.items()
                if real_instance_id(self.app, key) == wanted
            ),
            "",
        )
        text = row_reason_text(code)
        return themed_text(self.app, cut(text, _REASON_WIDTH), "$text-error") if text else "—"

    def _cannot_populate_table(self) -> bool:
        """True when the screen is being dismantled or is detached from a live app."""
        if self.is_being_dismantled() or getattr(self, "_pruning", False):
            return True
        # Match WorkspaceScreen.is_being_dismantled: only real apps carry a list
        # screen_stack, so object.__new__ stub screens without DOM linkage still work.
        if isinstance(getattr(self.app, "screen_stack", None), list) and not self.is_attached:
            return True
        return False

    def _populate_table_from_merged(self, merged: List[Dict[str, Any]]) -> None:
        """Populate the table from get_merged_fleet() rows."""
        if self._cannot_populate_table():
            return
        self._invalidate_drift_target_cache()
        memory_service = getattr(self.app, "memory_service", None)
        instances = self.app.instances or []

        # Build a lookup of instances by id for memory status
        inst_by_id = {
            (inst.get("id") or inst.get("name", "")): inst
            for inst in instances
        }

        # Demo-mode redaction helper for remote rows (which are NOT in-place
        # redacted by on_mount unlike self.app.instances). Use the same typed
        # primitives as the local _populate_table path for consistency.
        _rs = getattr(self.app, "redaction_service", None)
        _demo = self.app.demo_mode and _rs is not None

        def _rname(v: str) -> str:
            return _rs.redact_name(v) if _demo else v

        def _rid(v: str) -> str:
            return _rs.redact_instance_id(v) if _demo else v

        def _rprovider(v: str) -> str:
            return _rs.redact_provider(v) if _demo else v

        self._rows = []

        for fleet_row in merged:
            # Keep raw values for internal lookups (inst_by_id, memory_service)
            # where redacted IDs would fail to resolve. Apply redaction only to
            # the display values stored in _rows and rendered in the table.
            raw_iid = fleet_row.get("id", "")
            raw_iname = fleet_row.get("name", raw_iid)
            raw_provider = fleet_row.get("provider", "custom")

            iid = _rid(raw_iid)
            iname = _rname(raw_iname)
            provider = _rprovider(raw_provider)
            source = fleet_row.get("source", "local")
            drift_7d = fleet_row.get("drift_7d", 0)

            # Find the matching instance for memory status computation using
            # the raw ID (inst_by_id keys are redacted by on_mount for local
            # instances, but remote rows need raw key for the fallback dict).
            inst = inst_by_id.get(iid) or inst_by_id.get(raw_iid, {
                "id": iid, "name": iname, "provider": provider,
            })
            if inst.get("account_qualified"):
                # A listed server of a provider with several accounts.
                iname = display_name(inst)
            status = compute_memory_status(inst, memory_service)

            modules_count = fleet_row.get("modules", 0)
            age_text = "—"
            if memory_service is not None and status in (STATUS_FRESH, STATUS_STALE):
                try:
                    # Use raw_iid and raw_provider for memory store lookups:
                    # memory keys are stored under the real (un-redacted) IDs.
                    mods = memory_service.get_all_modules(raw_iid, raw_provider)
                except Exception:
                    mods = {}
                if mods:
                    modules_count = len(mods)
                    age_text = _human_age(_latest_probed_at(mods))

            row = {
                "instance": inst,
                "id": iid,
                "name": iname,
                "provider": provider,
                # raw_id / raw_provider preserve the un-redacted keys for
                # memory-store lookups and for matching incoming progress
                # events (which carry the real instance_id).
                "raw_id": raw_iid,
                "raw_provider": raw_provider,
                "source": source,
                "status": status,
                "modules": modules_count,
                "drift_7d": drift_7d,
                "age": age_text,
                "reason": self._reason_cell(raw_iid),
            }
            self._decorate_shared(row)
            self._rows.append(row)

        self._prune_marks()
        table = self.query_one("#fleet-memory-table", DataTable)
        table.clear()
        for row in self._rows:
            table.add_row(*self._row_cells(row))

        self.query_one("#fleet-memory-status", Static).update(self._status_line())
        self._loaded = True
        self._sync_chrome()
        self._start_shared_prefetch()

    def sync_workspace_controls(self) -> None:
        if self.is_being_dismantled():
            return
        super().sync_workspace_controls()
        self._sync_compact_buttons()
        if self._loaded:
            self._sync_chrome()

    def _sync_compact_buttons(self) -> None:
        """One-row borderless buttons whenever the layout is narrow."""
        compact = self.has_class("-narrow") or self.has_class("-content-narrow")
        for button in self.query(ActionButton):
            button.compact = compact
        for row in self.query(ActionRow):
            row.fit()

    # False until the first fill, so a fleet still loading is never shown as empty.
    _loaded = False

    # What the onboarding offer last showed ("card", "banner" or None), whether
    # a scan is running, and its progress; all read before the first fill, and
    # by screens built without __init__ (as some tests do).
    _shown_kind: Optional[str] = None
    _scanning = False
    _scan_note = ""

    def _sync_chrome(self) -> None:
        """Bring the toolbar, the onboarding offer and the row actions in line with the rows."""
        count = len(self._eligible_instances(False, getattr(self.app, "memory_service", None)))
        self._set_scan_labels(count)
        kind = self._onboarding_kind(count)
        self._shown_kind = kind
        self.query_one("#fleet-memory-empty").set_class(kind != "card", "hidden")
        self.query_one("#fleet-memory-banner").set_class(kind != "banner", "hidden")
        self.query_one("#fleet-memory-table", DataTable).set_class(kind == "card", "hidden")
        self._sync_onboarding_text(kind, count)
        self._sync_row_actions()
        self._after_layout(self._sync_focus, kind)

    def _onboarding_kind(self, scannable: int) -> Optional[str]:
        """Which offer to show: a card with no rows, a banner over rows with no memory.

        A banner already showing stays while a scan runs, so it does not flip
        away as the first servers finish; rows are never hidden.
        """
        if not self._loaded:
            return None
        if not self._rows:
            return "card"
        cached = (STATUS_FRESH, STATUS_STALE, STATUS_SHARED)
        nothing_cached = scannable > 0 and not any(r.get("status") in cached for r in self._rows)
        if nothing_cached or (self._scanning and self._shown_kind is not None):
            return "banner"
        return None

    def _sync_onboarding_text(self, kind: Optional[str], count: int) -> None:
        """The offer's words: the scan's progress while one runs, else what the screen is."""
        scanning = self._scanning and bool(self._scan_note)
        default = {
            "card": _EMPTY_TEXT if count else _NO_SERVERS_TEXT,
            "banner": self._banner_text() if kind == "banner" else "",
        }.get(kind or "", "")
        text = self._scan_note if scanning else default
        self.query_one("#fleet-empty-text", Static).update(text)
        self.query_one("#fleet-banner-text", Static).update(text)
        self.query_one("#btn_empty_scan").display = bool(count)
        for button_id in ("btn_empty_scan", "btn_banner_scan"):
            self.query_one(f"#{button_id}", ActionButton).disabled = self._scanning

    def _banner_text(self) -> str:
        """The banner's words: the full sentence when there is room, else a short line."""
        try:
            width = self.size.width
        except AttributeError:  # not laid out yet: there is no width to be short of
            return _BANNER_TEXT
        return _BANNER_TEXT if width >= _BANNER_WIDE_COLUMNS else _BANNER_SHORT_TEXT

    def _sync_row_actions(self) -> None:
        """Enable the row buttons only while there are rows, saying why when not.

        With rows the table always has a selected one, so rows are all it takes.
        """
        enabled = bool(self._rows)
        reason = None if enabled else tr("No servers have memory yet: scan the fleet first.")
        for button_id in _ROW_BUTTONS:
            button = self.query_one(f"#{button_id}", ActionButton)
            button.disabled = not enabled
            button.tooltip = reason

    def _after_layout(self, callback: Any, *args: Any) -> None:
        """Run *callback* once the next layout is done, if the screen is running."""
        if getattr(self, "_running", False):
            self.call_after_refresh(callback, *args)

    def _sync_focus(self, kind: Optional[str]) -> None:
        """Focus the card's button while it is the only thing to do; leave it when it goes."""
        if getattr(self, "_active_tab_key", "fleet") != "fleet":
            return
        try:
            offer = self.query_one("#btn_empty_scan", ActionButton)
            table = self.query_one("#fleet-memory-table", DataTable)
        except Exception:  # noqa: BLE001 — the screen was left meanwhile
            return
        if kind == "card" and offer.display and not offer.disabled:
            offer.focus()
        elif kind != "card" and self.focused in (offer, None):
            table.focus(scroll_visible=False)

    def _set_scan_labels(self, count: int) -> None:
        """Show how many servers a scan would probe, on the toolbar's scan button."""
        if count:
            words = trn("Scan all servers ({count})", "Scan all servers ({count})", count=count)
            short = trn("Scan all ({count})", "Scan all ({count})", count=count)
        else:
            words, short = tr("Scan all servers"), tr("Scan all")
        self.query_one("#btn_scan_all", ActionButton).set_text(words, short=short)
        # A longer label may need another layout of the row.
        self._refit_actions()

    def _refit_actions(self) -> None:
        """Lay the action row out again: a label changed width."""
        self._after_layout(self.query_one("#memory-actions", ActionRow).fit)

    def _recheck_card(self) -> None:
        """Pick up servers listed since the card appeared, so its words never go stale."""
        if self._shown_kind == "card" and not self.is_being_dismantled():
            self._sync_chrome()

    # Set when a share form opens: coming back, what is shared may have changed.
    _reread_shares = False

    def _start_shared_prefetch(self) -> None:
        """Look up the team-shared rows without blocking the table."""
        if getattr(self.app, "shared_memory_reader", None) is None:
            return
        self.run_worker(
            self._prefetch_shared_listings(),
            name="fleet_memory_shared",
            group="memory_shared_listing",
            exclusive=True,
        )

    def _populate_table(self) -> None:
        """Rebuild table rows + status footer from local app state (no remote)."""
        if self._cannot_populate_table():
            return
        self._invalidate_drift_target_cache()
        memory_service = getattr(self.app, "memory_service", None)
        instances = memory_fleet_rows(self.app)

        self._rows = []
        for inst in instances:
            iid = inst.get("id") or inst.get("name", "")
            iname = display_name(inst) if inst.get("account_qualified") else inst.get("name", iid)
            provider = instance_provider(inst)
            status = compute_memory_status(inst, memory_service)

            modules_count = 0
            age_text = "—"
            if memory_service is not None and status in (STATUS_FRESH, STATUS_STALE):
                try:
                    modules = memory_service.get_all_modules(iid, provider)
                except Exception:
                    modules = {}
                modules_count = len(modules)
                age_text = _human_age(_latest_probed_at(modules))

            row = {
                "instance": inst,
                "id": iid,
                "name": iname,
                "provider": provider,
                # raw_id / raw_provider are the un-redacted keys used for
                # memory-store lookups (keyed by real IDs, not display IDs).
                # In the local path the instance dict is never redacted in-
                # place, so raw == display; we record them explicitly so the
                # live-update helper can always use the right key regardless
                # of which populate path populated the row.
                "raw_id": iid,
                "raw_provider": provider,
                "source": "local",
                "status": status,
                "modules": modules_count,
                "drift_7d": 0,
                "age": age_text,
                "reason": self._reason_cell(iid),
            }
            self._decorate_shared(row)
            self._rows.append(row)

        self._prune_marks()
        table = self.query_one("#fleet-memory-table", DataTable)
        table.clear()
        for row in self._rows:
            table.add_row(*self._row_cells(row))

        # Status footer — one glance tells the operator where to act.
        self.query_one("#fleet-memory-status", Static).update(self._status_line())
        self._loaded = True
        self._sync_chrome()
        self._start_shared_prefetch()

    # ------------------------------------------------------------------
    # Summary helpers (shared between populate paths and live updater)
    # ------------------------------------------------------------------

    @staticmethod
    def _summary_line_from_rows(rows: List[Dict[str, Any]]) -> str:
        """Return the Rich-markup summary footer from the current ``_rows`` list.

        Counts statuses directly from the rows so the live-update path and
        the post-populate path can't drift.
        """
        fresh = stale = none_count = opt_out = shared = 0
        for row in rows:
            s = row.get("status", STATUS_NONE)
            if s == STATUS_SHARED:
                shared += 1
            elif s == STATUS_FRESH:
                fresh += 1
            elif s == STATUS_STALE:
                stale += 1
            elif s == STATUS_OPT_OUT:
                opt_out += 1
            else:
                none_count += 1
        total = len(rows)
        # Early in the line: a narrow terminal cuts its end.
        yours = sum(1 for row in rows if row.get("shared_with"))
        parts = [trn("{count} instance", "{count} instances", count=total)]
        if yours:
            parts.append(trn(
                "[$text-accent]{count} shared with a team[/$text-accent]",
                "[$text-accent]{count} shared with a team[/$text-accent]",
                count=yours,
            ))
        parts += [
            trn(
                "[$text-success]{count} fresh[/$text-success]",
                "[$text-success]{count} fresh[/$text-success]",
                count=fresh,
            ),
            trn(
                "[$text-warning]{count} stale[/$text-warning]",
                "[$text-warning]{count} stale[/$text-warning]",
                count=stale,
            ),
            trn("{count} not probed", "{count} not probed", count=none_count),
            trn(
                "[$text-error]{count} opted-out[/$text-error]",
                "[$text-error]{count} opted-out[/$text-error]",
                count=opt_out,
            ),
        ]
        if shared:
            parts.append(trn("{count} shared by a team", "{count} shared by a team", count=shared))
        return f"[dim]{'  ·  '.join(parts)}[/dim]"

    def _selected_row(self) -> Optional[Dict[str, Any]]:
        table = self.query_one("#fleet-memory-table", DataTable)
        cursor = table.cursor_row
        if cursor is None or cursor < 0 or cursor >= len(self._rows):
            return None
        return self._rows[cursor]

    # ------------------------------------------------------------------
    # Marks: the user's own servers picked to share together
    # ------------------------------------------------------------------

    def _row_key(self, row: Dict[str, Any]) -> str:
        """What a mark is kept under: the row's real id.

        Real, not as listed: demo mode lists stand-ins, and a mark must
        survive it being turned on or off.
        """
        listed = str(row.get("raw_id") or row.get("id") or "")
        return str(real_instance_id(self.app, listed) or listed)

    def _is_markable(self, row: Dict[str, Any]) -> bool:
        """Only the user's own servers: a team's shared server is read-only."""
        from servonaut.services.shared_servers import is_shared_row

        if row.get("memory_only") or self._only_a_teams_copy(row):
            return False
        inst = row.get("instance") or {}
        real = connection_instance(self.app, inst)
        return not (is_shared_row(inst) or (isinstance(real, dict) and is_shared_row(real)))

    def _only_a_teams_copy(self, row: Dict[str, Any]) -> bool:
        """True for a row shown only from teams' lists, none of them the user's own share.

        Such a row has no memory of the user's on this computer (its status is
        the team's), and someone else shared it, so there is nothing of the
        user's to share. A share the user made, shown the same way because
        its memory is on the service only, stays the user's.
        """
        if row.get("status") != STATUS_SHARED:
            return False
        reader = getattr(self.app, "shared_memory_reader", None)
        candidates = row.get("grant_candidates") or []
        if reader is None or not candidates:
            return False
        caller = self._caller_user_id()
        granters = {
            listing.granted_by_user_id for c in candidates
            if (listing := reader.cached_listing(c.team_slug, c.instance_id)) is not None
        }
        return caller is None or caller not in granters

    def _caller_user_id(self) -> Optional[int]:
        """The signed-in user, as the team memory service knows them, or None."""
        service = getattr(self.app, "team_memory_service", None)
        getter = getattr(service, "caller_user_id", None)
        try:
            caller = getter() if callable(getter) else None
        except Exception:  # noqa: BLE001 — unknown: the row stays read-only
            return None
        return caller if isinstance(caller, int) and not isinstance(caller, bool) else None

    def marked_ids(self) -> List[str]:
        """The keys of the marked rows, in table order."""
        return [key for row in self._rows if (key := self._row_key(row)) in self._marked]

    def _prune_marks(self) -> None:
        """Drop marks whose row is gone or can no longer be marked."""
        if not self._marked:
            return
        keep = {self._row_key(row) for row in self._rows if self._is_markable(row)}
        self._marked = self._marked & keep

    def _row_cells(self, row: Dict[str, Any]) -> tuple:
        """The table cells of *row*, in column order."""
        return (
            self._name_cell(row),
            escape(cut_id(str(row["id"]), _ID_CAP)),
            escape(str(row["provider"])),
            self._styled_cell(_SOURCE_CELL.get(row.get("source", "local"), _SOURCE_CELL["local"])),
            self._styled_cell(_STATUS_CELL.get(row["status"], ("—", "dim"))),
            self._shared_with_cell(row),
            str(row["modules"]) if row["modules"] else "—",
            str(row["drift_7d"]) if row.get("drift_7d") else "—",
            row["age"],
            row["reason"],
        )

    def _styled_cell(self, cell: tuple[str, str]) -> Text:
        """A table cell for fixed *text* in the theme colour named by its token."""
        text, token = cell
        return themed_text(self.app, text, token)

    def _shared_with_cell(self, row: Dict[str, Any]) -> Text:
        """The teams the user shares this server's memory with (stand-ins in demo mode)."""
        teams = list(row.get("shared_with") or [])
        if not teams:
            return themed_text(self.app, "—", "dim")
        redaction = getattr(self.app, "redaction_service", None)
        if getattr(self.app, "demo_mode", False) and redaction is not None:
            teams = [redaction.redact_name(team) for team in teams]
        more = f" +{len(teams) - 1}" if len(teams) > 1 else ""
        return themed_text(self.app, cut(f"{teams[0]}{more}", _SHARED_WIDTH), "$text-accent")

    def _name_cell(self, row: Dict[str, Any]) -> str:
        name = escape(str(row["name"]))
        if self._marked and self._row_key(row) in self._marked:
            return f"[bold]✓[/bold] {name}"
        return name

    def _status_line(self) -> str:
        """The status summary, led by the mark count while servers are marked.

        The count comes first: the line is one row high, and a narrow
        terminal cuts its end.
        """
        line = self._summary_line_from_rows(self._rows)
        count = len(self.marked_ids())
        if not count:
            return line
        marked = trn(
            "[bold $text-accent]{count} marked[/bold $text-accent]",
            "[bold $text-accent]{count} marked[/bold $text-accent]",
            count=count,
        )
        hint = tr("({key} shares them)", key="S")
        return f"{marked}[dim] {hint}  ·  [/dim]{line}"

    def action_toggle_mark(self) -> None:
        """Mark or unmark the selected server, then move to the next row."""
        row = self._selected_row()
        if not row:
            self.app.notify(tr("Select a row first."), severity="warning")
            return
        if not self._is_markable(row):
            self.app.notify(
                tr("This server is shared by a team and is read-only."), severity="warning"
            )
            return
        key = self._row_key(row)
        self._marked = self._marked - {key} if key in self._marked else self._marked | {key}
        table = self.query_one("#fleet-memory-table", DataTable)
        index = table.cursor_row
        table.update_cell_at(Coordinate(index, 0), self._name_cell(row), update_width=True)
        self.query_one("#fleet-memory-status", Static).update(self._status_line())
        if index < len(self._rows) - 1:
            table.move_cursor(row=index + 1)

    def action_mark_all(self) -> None:
        """Mark every server of the user's own; when all are marked, clear the marks."""
        keys = {self._row_key(row) for row in self._rows if self._is_markable(row)}
        if not keys:
            self.app.notify(tr("There is no server of your own to mark."), severity="warning")
            return
        self._marked = frozenset() if keys <= self._marked else self._marked | keys
        self._redraw_table()

    def _share_target(self, row: Dict[str, Any]) -> Any:
        """The batch's view of one marked row: the real id and name behind it."""
        from servonaut.services.memory.bulk_share import ShareTarget

        inst = row.get("instance") or {}
        real = connection_instance(self.app, inst)
        real = real if isinstance(real, dict) else inst
        instance_id = str(real.get("id") or real.get("name") or "")
        name = display_name(real) if real.get("account_qualified") else str(real.get("name") or "")
        # A row shown as a team's copy keeps its own status underneath, but a
        # scan since then writes the row's status itself.
        status = row.get("status")
        if status == STATUS_SHARED:
            status = (row.get("_before_share") or {}).get("status", status)
        return ShareTarget(
            instance_id=instance_id,
            label=name or instance_id,
            probed=status in (STATUS_FRESH, STATUS_STALE),
            memory_off=status == STATUS_OPT_OUT,
            resolved=self._has_real_record(inst),
        )

    def _has_real_record(self, inst: Dict[str, Any]) -> bool:
        """False when demo mode cannot name the real server (or cannot tell)."""
        check = getattr(self.app, "has_real_record", None)
        if not callable(check):
            return True
        try:
            return check(inst) is not False
        except Exception:  # noqa: BLE001 — unsure: never send a stand-in's id
            return False

    def _share_marked(self, rows: List[Dict[str, Any]]) -> None:
        from servonaut.screens.memory_bulk_share import BulkShareScreen

        targets = [self._share_target(row) for row in rows]
        self.app.push_screen(BulkShareScreen(targets), self._after_bulk_share)

    def _after_bulk_share(self, ran: Optional[bool]) -> None:
        """Clear the marks once the batch ran; a cancelled form keeps them."""
        if not ran:
            return
        self._marked = frozenset()
        self._launch_populate()

    # ------------------------------------------------------------------
    # Actions
    # ------------------------------------------------------------------

    def action_back(self) -> None:
        self.app.pop_screen()

    def action_refresh_view(self) -> None:
        """Refresh whichever memory tab is currently active."""
        tab = getattr(self, "_active_tab_key", "fleet")
        if tab == "drift":
            try:
                from servonaut.widgets.memory_panes import MemoryDriftPane

                self.query_one("#memory_drift_pane", MemoryDriftPane).action_refresh()
            except NoMatches:
                pass
            except Exception:
                logger.debug("Could not refresh Drift pane", exc_info=True)
            return
        self._refresh_auto_scan_status()
        self._launch_populate()
        self.app.notify(tr("Fleet memory view refreshed."))

    def action_drift_ack(self) -> None:
        try:
            from servonaut.widgets.memory_panes import MemoryDriftPane

            self.query_one("#memory_drift_pane", MemoryDriftPane).action_ack_selected()
        except NoMatches:
            pass
        except Exception:
            logger.debug("Could not acknowledge drift event", exc_info=True)

    def action_drift_unack(self) -> None:
        try:
            from servonaut.widgets.memory_panes import MemoryDriftPane

            self.query_one("#memory_drift_pane", MemoryDriftPane).action_toggle_unack()
        except NoMatches:
            pass
        except Exception:
            logger.debug("Could not toggle unacknowledged filter", exc_info=True)

    def action_drift_view_diff(self) -> None:
        # The table and the buttons take Enter themselves; this is the key
        # for every other focus on the tab.
        try:
            from servonaut.widgets.memory_panes import MemoryDriftPane

            self.query_one("#memory_drift_pane", MemoryDriftPane).action_view_diff()
        except NoMatches:
            pass
        except Exception:
            logger.debug("Could not open drift diff", exc_info=True)

    def action_drift_open_server(self) -> None:
        try:
            from servonaut.widgets.memory_panes import MemoryDriftPane

            self.query_one("#memory_drift_pane", MemoryDriftPane).action_open_server()
        except NoMatches:
            pass
        except Exception:
            logger.debug("Could not open drifted server", exc_info=True)

    def action_drift_open_memory(self) -> None:
        try:
            from servonaut.widgets.memory_panes import MemoryDriftPane

            self.query_one("#memory_drift_pane", MemoryDriftPane).action_open_memory()
        except NoMatches:
            pass
        except Exception:
            logger.debug("Could not open drifted server memory", exc_info=True)

    def action_export_start(self) -> None:
        try:
            from servonaut.widgets.memory_panes import MemoryExportPane

            self.query_one("#memory_export_pane", MemoryExportPane).action_start_export()
        except NoMatches:
            pass
        except Exception:
            logger.debug("Could not start memory export", exc_info=True)

    def action_open_selected(self) -> None:
        row = self._selected_row()
        if not row:
            self.app.notify(tr("Select a row first."), severity="warning")
            return
        from servonaut.screens.memory import MemoryScreen
        # The app's own record, so demo mode keeps redacting what the screen
        # shows; the grants found for it ride along separately.
        self.app.push_screen(
            MemoryScreen(row["instance"], grant_candidates=row.get("grant_candidates"))
        )

    def action_share_selected(self) -> None:
        """Share the marked servers together, or else the selected one."""
        marked = [row for row in self._rows if self._row_key(row) in self._marked]
        row = self._selected_row()
        if not marked and not row:
            self.app.notify(tr("Select a row first."), severity="warning")
            return
        if not marked and (row.get("memory_only") or self._only_a_teams_copy(row)):
            self.app.notify(
                tr("This server is shared by a team and is read-only."), severity="warning"
            )
            return
        auth = getattr(self.app, "auth_service", None)
        if auth is None or not auth.has_feature("memory_team_share"):
            from servonaut.widgets.upsell_modal import UpsellModal
            self.app.push_screen(UpsellModal("memory_team_share"))
            return
        if marked:
            self._share_marked(marked)
            return
        from servonaut.screens.memory_share import ShareInstanceScreen
        self._reread_shares = True
        self.app.push_screen(ShareInstanceScreen(row["instance"]))

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        """Open the per-instance Memory screen on row-activate (Enter / click).

        DataTable consumes the ``enter`` key to fire its own RowSelected
        event, so the screen-level binding would never reach
        :meth:`action_open_selected` on its own.  Handling the event
        explicitly here is the idiomatic Textual path and also handles
        mouse activation for free.
        """
        if event.data_table.id != "fleet-memory-table":
            return
        event.stop()
        self.action_open_selected()

    def action_clear_selected(self) -> None:
        row = self._selected_row()
        if not row:
            self.app.notify(tr("Select a row first."), severity="warning")
            return
        if row.get("memory_only"):
            self.app.notify(
                tr("This server is shared by a team and is read-only."), severity="warning"
            )
            return
        from servonaut.screens.memory import SimpleConfirmModal

        question = message_content(
            tr(
                "Clear the cached memory and notes for [bold]{server}[/bold]? "
                "This cannot be undone.",
                server="${server}",
            ),
            server=str(row["name"]),
        )
        self.app.push_screen(
            SimpleConfirmModal(question), lambda yes: self._clear_confirmed(yes, row)
        )

    def _clear_confirmed(self, confirmed: Optional[bool], row: Dict[str, Any]) -> None:
        """Delete *row*'s cached memory once the user has said yes."""
        if not confirmed:
            return
        memory_service = getattr(self.app, "memory_service", None)
        if memory_service is None:
            self.app.notify(tr("Memory subsystem not wired."), severity="error")
            return
        try:
            memory_service.clear(row["id"], provider=row["provider"])
        except Exception as exc:  # noqa: BLE001 — UI helper, always recover
            self.app.notify(
                tr("Clear failed: {error}", error=str(exc)), severity="error", markup=False,
            )
            return
        self.app.notify(tr("Cleared memory for {server}.", server=row["name"]), markup=False)
        self._populate_table()

    def action_scan_all(self) -> None:
        self._launch_bulk_scan(stale_only=False)

    def action_refresh_stale(self) -> None:
        self._launch_bulk_scan(stale_only=True)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        mapping = {
            "btn_scan_all": self.action_scan_all,
            "btn_refresh_stale": self.action_refresh_stale,
            "btn_refresh_view": self.action_refresh_view,
            "btn_open": self.action_open_selected,
            "btn_share": self.action_share_selected,
            "btn_empty_scan": self.action_scan_all,
            "btn_banner_scan": self.action_scan_all,
            "btn_clear": self.action_clear_selected,
            "btn_toggle_auto_scan": self.action_toggle_auto_scan,
        }
        handler = mapping.get(event.button.id or "")
        if handler:
            event.stop()
            handler()

    # ------------------------------------------------------------------
    # Bulk scan worker (C6: delegates to FleetScanService)
    # ------------------------------------------------------------------

    def _eligible_instances(
        self, stale_only: bool, memory_service: Any
    ) -> List[Dict[str, Any]]:
        """Return instances the scan should actually probe.

        Delegates to ``FleetScanService.eligible_instances`` when the service
        is available so the screen and service can't diverge on eligibility
        rules.  Falls back to an inline computation (same logic) when the
        service is not wired — used by pre-scan count display and legacy paths.
        """
        fleet_scan_service = getattr(self.app, "fleet_scan_service", None)
        instances = memory_fleet_rows(self.app)
        if fleet_scan_service is not None:
            return fleet_scan_service.eligible_instances(
                instances, stale_only=stale_only
            )
        # Inline fallback that mirrors the service logic.
        eligible: List[Dict[str, Any]] = []
        for inst in instances:
            status = compute_memory_status(inst, memory_service)
            if status == STATUS_OPT_OUT:
                continue
            if stale_only and status != STATUS_STALE:
                continue
            eligible.append(inst)
        return eligible

    def _only_stopped_candidates(self, stale_only: bool) -> bool:
        """True when the fleet has servers the scan would skip as stopped."""
        scan_service = getattr(self.app, "fleet_scan_service", None)
        skipped = getattr(scan_service, "skipped_instances", None)
        if not callable(skipped):
            return False
        return bool(skipped(memory_fleet_rows(self.app), stale_only=stale_only))

    def _launch_bulk_scan(self, stale_only: bool) -> None:
        memory_service = getattr(self.app, "memory_service", None)
        if memory_service is None:
            self.app.notify(tr("Memory subsystem not wired."), severity="error")
            return
        if getattr(self.app, "_fleet_manual_scan_in_progress", False):
            self.app.notify(tr("A fleet scan is already in progress."), severity="warning")
            return

        # Show a pre-scan count using eligible_instances so the user knows
        # what is about to be probed before the worker starts.
        # NOTE: start_fleet_manual_scan → fleet_scan_service.scan() will
        # call eligible_instances() a second time internally.  The double
        # pass is intentional: the count here is purely for the notification
        # toast; avoiding it would require passing the pre-filtered list
        # through start_fleet_manual_scan's interface, which adds API surface
        # for a minor optimisation (disk reads, not SSH).  If this becomes
        # measurable on very large fleets, hoist the list and thread it through.
        instances = self._eligible_instances(stale_only, memory_service)
        if not instances and self._only_stopped_candidates(stale_only):
            # Nothing to probe, but the scan still records which servers it
            # skipped and why; it starts no connection.
            self._scanning = self.app.start_fleet_manual_scan(
                memory_fleet_rows(self.app), stale_only=stale_only
            )
            return
        if not instances:
            msg = (
                tr("No stale memory to refresh.")
                if stale_only
                else tr("No instances available to scan.")
            )
            self.app.notify(msg, markup=False)
            return

        scanning = tr(
            "[$text-accent]Scanning {done} / {total}[/$text-accent]", done=0, total=len(instances),
        )
        parallel = tr("[dim](parallel: {limit})[/dim]", limit=_MAX_PARALLEL_FLEET_PROBES)
        self._set_progress(
            f"{scanning}  {parallel}",
            note=tr("Scanning {done} of {total}…", done=0, total=len(instances)),
        )
        logger.info("Fleet scan launched: %d instance(s), stale_only=%s",
                    len(instances), stale_only)
        # The scan is APP-owned (group "memory_manual_scan") so it SURVIVES
        # leaving this panel and finishes in the background; progress and the
        # completion hook are routed back to whichever Fleet Memory screen is
        # mounted via the app's _fleet_manual_scan_progress / on_fleet_manual_scan_done.
        started = self.app.start_fleet_manual_scan(
            memory_fleet_rows(self.app), stale_only=stale_only
        )
        if not started:
            self._set_progress("")
            self.app.notify(tr("A fleet scan is already in progress."), severity="warning")
            return
        self._scanning = True
        if self._loaded:
            self._sync_chrome()
        self.app.notify(trn(
            "Scanning {count} instance in the background — "
            "you can leave this panel and it will finish.",
            "Scanning {count} instances in the background — "
            "you can leave this panel and it will finish.",
            count=len(instances),
        ))

    def _set_progress(self, markup: str, note: str = "") -> None:
        """Update the in-screen progress line; empty markup hides the row.

        *note* is the same progress in plain words, shown in the onboarding offer.
        """
        self._scan_note = note
        if self._loaded:
            self._sync_chrome()
        try:
            widget = self.query_one("#fleet-memory-progress", Static)
        except Exception:
            return
        if not markup:
            widget.add_class("hidden")
            widget.update("")
        else:
            widget.remove_class("hidden")
            widget.update(markup)

    def _on_scan_progress(
        self,
        progress: Any,  # FleetScanProgress from fleet_scan_service
    ) -> None:
        """Progress callback fired by FleetScanService after each probe.

        Applies demo-mode name redaction (the service uses raw names; redaction
        is a UI concern), updates the in-page progress line, and triggers a
        live cell update for the completed instance's row.
        """
        name = progress.instance_name
        # Demo-mode: scrub the instance name before displaying it.
        if self.app.demo_mode and self.app.redaction_service:
            try:
                name = self.app.redaction_service.redact_name(name)
            except Exception:
                pass
        scanning = tr(
            "[$text-accent]Scanning {done} / {total}[/$text-accent]",
            done=progress.completed,
            total=progress.total,
        )
        if progress.succeeded:
            last = tr("[$text-success]last: {server} ✓[/$text-success]", server=escape(name))
        else:
            last = tr("[$text-error]last: {server} ✗[/$text-error]", server=escape(name))
        self._set_progress(
            f"{scanning}  ·  {last}",
            note=tr("Scanning {done} of {total}…", done=progress.completed, total=progress.total),
        )
        # Live row update — flip Memory/Modules/Age cells for the just-probed
        # instance without waiting for the full scan to complete.
        self._update_row_for_instance(progress.instance_id)

    def _update_row_for_instance(self, instance_id: str) -> None:
        """Recompute and live-update the table cells for one instance's row.

        Called from :meth:`_on_scan_progress` after each probe completes so
        the Memory status column flips from Stale→Fresh (or Not probed→Fresh)
        in real time rather than waiting for the full scan to rebuild the table.

        Args:
            instance_id: The raw ``id`` value emitted by :class:`FleetScanProgress`.
                If empty or not found in ``_rows``, the method is a no-op.
        """
        if not instance_id or not self._rows:
            return

        # Find the row index whose raw_id matches the completed instance.
        # raw_id is stored un-redacted so matching against the service's
        # instance_id (also un-redacted) is always correct.
        # ASSUMPTION: raw_id is unique across rows.  Two custom servers with
        # no id and the same name would both have raw_id == name and only the
        # first would receive the live update.  The instance-list enforces
        # unique IDs (AWS: instance-id; custom: user-assigned name), so this
        # degenerate case should never arise in practice.
        row_index: Optional[int] = None
        for i, row in enumerate(self._rows):
            if row.get("raw_id", row.get("id", "")) == instance_id:
                row_index = i
                break
        if row_index is None:
            return

        memory_service = getattr(self.app, "memory_service", None)
        row = self._rows[row_index]
        inst = row.get("instance") or {"id": instance_id}
        raw_id = row.get("raw_id", row.get("id", instance_id))
        raw_provider = row.get("raw_provider", row.get("provider", "custom"))

        # Recompute status using the same helper as the populate paths.
        new_status = compute_memory_status(inst, memory_service)
        if row.get("status") == STATUS_SHARED and new_status not in (STATUS_FRESH, STATUS_STALE):
            return  # still only the team's copy: nothing new to show

        new_modules: Any = row.get("modules", 0)
        new_age: str = row.get("age", "—")
        if memory_service is not None and new_status in (STATUS_FRESH, STATUS_STALE):
            try:
                mods = memory_service.get_all_modules(raw_id, raw_provider)
            except Exception:
                mods = {}
            if mods:
                new_modules = len(mods)
                new_age = _human_age(_latest_probed_at(mods))

        # Update the in-memory row dict so subsequent summary recomputes and
        # a later action_refresh_view see the current state.
        row["status"] = new_status
        row["modules"] = new_modules
        row["age"] = new_age
        row["reason"] = self._reason_cell(raw_id)

        # Update the visible cells: status, modules, age and last scan.
        try:
            table = self.query_one("#fleet-memory-table", DataTable)
            for key, value in (
                ("status", self._styled_cell(_STATUS_CELL.get(new_status, ("—", "dim")))),
                ("modules", str(new_modules) if new_modules else "—"),
                ("age", new_age),
                ("reason", row["reason"]),
            ):
                table.update_cell_at(Coordinate(row_index, table.get_column_index(key)), value)
        except Exception:
            # Widget may be gone (screen navigated away during scan) — ignore.
            pass

        # Recompute the summary count line so fresh/stale totals track live.
        try:
            self.query_one("#fleet-memory-status", Static).update(self._status_line())
        except Exception:  # noqa: BLE001 — screen may leave while scan progress updates
            pass

    async def _do_bulk_scan(self, stale_only: bool, *_legacy_args: Any) -> None:
        """Delegate the fleet probe to FleetScanService (screen-scoped variant).

        NOTE: the production "Scan all" path is now app-owned via
        ``ServonautApp.start_fleet_manual_scan`` (so it survives navigation);
        this method is retained because the demo-mode redaction coverage test
        drives it directly to exercise the ``_on_scan_progress`` redaction path.

        The service handles concurrency (semaphore) and per-instance error
        recovery.  This method owns the screen lifecycle around the scan:
        progress display, scanning flag, post-scan modal, and table refresh.

        ``*_legacy_args`` is accepted but ignored.  It exists solely so that
        existing unit tests written against an earlier signature (which took
        ``instances`` and ``memory_service`` as positional args) continue to
        pass after the scanning logic was extracted into
        :class:`~servonaut.services.memory.fleet_scan_service.FleetScanService`.
        """
        fleet_scan_service = getattr(self.app, "fleet_scan_service", None)
        if fleet_scan_service is None:
            self._scanning = False
            self.app.notify(tr("Fleet scan service not available."), severity="error")
            return

        try:
            result = await fleet_scan_service.scan(
                memory_fleet_rows(self.app),
                stale_only=stale_only,
                on_progress=self._on_scan_progress,
            )
        except asyncio.CancelledError:
            logger.info("Fleet scan cancelled")
            self._set_progress("")
            self._scanning = False
            self.app.notify(tr("Fleet scan cancelled."), severity="warning")
            return
        except Exception as exc:  # noqa: BLE001 — worker must not disappear
            logger.exception("Fleet scan crashed")
            self._set_progress("")
            self._scanning = False
            self.app.notify(
                tr("Fleet scan crashed: {error}", error=str(exc)),
                severity="error",
                markup=False,
            )
            return
        finally:
            # Even if a rogue exception slips past, unstick the screen.
            if self._scanning:
                self._scanning = False

        self._set_progress("")
        self._refresh_auto_scan_status()
        self._launch_populate()
        self.app.notify(
            tr("Fleet scan done: {summary}.", summary=result.summary_text()),
            markup=False,
        )
        if result.failed:
            self.app.push_screen(
                FleetScanSummaryModal(
                    result.succeeded, result.failed, getattr(result, "skipped", None)
                )
            )

    def on_fleet_auto_scan_done(self, result: Any) -> None:
        """Quiet completion hook for a background auto-scan cycle.

        Called (duck-typed) by ``app._refresh_fleet_panels_after_scan`` when a
        background cycle finishes and this screen is mounted.  Unlike
        :meth:`on_fleet_manual_scan_done` it never pushes the summary modal — a
        background cycle must not interrupt the user with a dialog — it only
        clears the progress line, updates the auto-scan status line (so the
        countdown reflects the just-completed run), and repopulates the table.
        """
        self._set_progress("")
        self._refresh_auto_scan_status()
        self._launch_populate()

    def on_fleet_manual_scan_done(self, result: Any) -> None:
        """Completion hook invoked by the app-owned manual scan worker.

        The app calls this (duck-typed) when an app-owned manual fleet scan
        finishes AND this screen is the one currently mounted — so a scan the
        user launched then navigated away from still updates the table when
        they return.  The app already emits the "scan done" toast; this only
        refreshes the view and surfaces the failure summary.
        """
        self._scanning = False
        self._set_progress("")
        self._refresh_auto_scan_status()
        self._launch_populate()
        if getattr(result, "failed", None):
            self.app.push_screen(
                FleetScanSummaryModal(
                    result.succeeded, result.failed, getattr(result, "skipped", None)
                )
            )

    # ------------------------------------------------------------------
    # C5: Auto-scan status indicator + quick toggle
    # ------------------------------------------------------------------

    def _auto_scan_status_text(self) -> str:
        """Return the markup string describing current auto-scan state.

        ON:  ``[$text-success]● Auto-scan on · next in ~Xh[/$text-success]``
             (or ``· scheduled`` when never run).
        OFF: ``[dim]○ Auto-scan off[/dim]``.

        No live-ticking timer — recomputed on mount, after refresh-view,
        and after a manual scan.
        """
        config_manager = getattr(self.app, "config_manager", None)
        if config_manager is None:
            return tr("[dim]○ Auto-scan off[/dim]")
        cfg = config_manager.get()
        memory_cfg = getattr(cfg, "memory", None)
        if memory_cfg is None or not memory_cfg.enabled or not memory_cfg.auto_scan_enabled:
            return tr("[dim]○ Auto-scan off[/dim]")

        last_run = getattr(self.app, "_fleet_auto_scan_last_run", 0.0)
        interval = getattr(memory_cfg, "auto_scan_interval_seconds", 86400)

        if last_run == 0.0:
            return tr("[$text-success]● Auto-scan on · scheduled[/$text-success]")

        seconds_until = max(0.0, (last_run + interval) - time.time())
        hours_until = int(seconds_until // 3600)
        return tr(
            "[$text-success]● Auto-scan on · next in ~{hours}h[/$text-success]", hours=hours_until,
        )

    def _refresh_auto_scan_status(self) -> None:
        """Update the ``#fleet-auto-scan-status`` widget with current state."""
        try:
            widget = self.query_one("#fleet-auto-scan-status", Static)
        except Exception:
            return
        widget.update(self._auto_scan_status_text())
        if self._auto_scan_enabled():
            words, short = tr("Auto-scan: on"), tr("Auto: on")
        else:
            words, short = tr("Auto-scan: off"), tr("Auto: off")
        self.query_one("#btn_toggle_auto_scan", ActionButton).set_text(words, short=short)
        self._refit_actions()

    def _auto_scan_enabled(self) -> bool:
        """Whether the background fleet scan is switched on."""
        config_manager = getattr(self.app, "config_manager", None)
        if config_manager is None:
            return False
        memory_cfg = getattr(config_manager.get(), "memory", None)
        return bool(memory_cfg and memory_cfg.enabled and memory_cfg.auto_scan_enabled)

    def action_toggle_auto_scan(self) -> None:
        """Flip ``config.memory.auto_scan_enabled`` and persist.

        On enable: calls ``app._refresh_fleet_auto_scan_loop()`` which spawns
        the loop worker (idempotent via exclusive=True group).
        On disable: calls ``app._refresh_fleet_auto_scan_loop()`` which cancels
        the ``memory_auto_scan`` worker group promptly.
        """
        config_manager = getattr(self.app, "config_manager", None)
        if config_manager is None:
            self.app.notify(tr("Configuration not available."), severity="error")
            return

        cfg = config_manager.get()
        memory_cfg = getattr(cfg, "memory", None)
        if memory_cfg is None:
            self.app.notify(tr("Memory config not available."), severity="error")
            return

        new_enabled = not memory_cfg.auto_scan_enabled
        updated_memory = dataclasses.replace(
            memory_cfg, auto_scan_enabled=new_enabled
        )
        try:
            config_manager.update(memory=updated_memory)
        except Exception as exc:  # noqa: BLE001
            self.app.notify(
                tr("Failed to save config: {error}", error=str(exc)),
                severity="error",
                markup=False,
            )
            return

        if new_enabled:
            interval_h = max(1, getattr(updated_memory, "auto_scan_interval_seconds", 86400) // 3600)
            self.app.notify(tr("Auto-scan enabled — runs every ~{hours}h.", hours=interval_h))
        else:
            self.app.notify(tr("Auto-scan disabled."))

        # Start or cancel the loop promptly based on the new flag.
        refresh_loop = getattr(self.app, "_refresh_fleet_auto_scan_loop", None)
        if refresh_loop is not None:
            refresh_loop()

        self._refresh_auto_scan_status()
