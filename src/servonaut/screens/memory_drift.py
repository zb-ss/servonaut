"""Memory Drift screen — fleet-wide drift event list and diff viewer.

Shows configuration drift events across all synced server instances.
Tier-gated on ``memory_drift`` entitlement.
"""

from __future__ import annotations

import logging
from typing import Any, Callable, Dict, List, Optional

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Container, Horizontal, VerticalScroll
from textual.content import Content
from textual.screen import ModalScreen
from textual.widgets import Button, DataTable, Footer, Static
from textual.widgets.data_table import CellDoesNotExist

from servonaut.screens._busy_work import BusyWork
from servonaut.widgets.busy_indicator import BusyIndicator
from servonaut.screens._binding_guard import check_action_passthrough
from servonaut.utils.markup import literal
from servonaut.utils.theme_text import rebuild_keeping_cursor, themed_text
from servonaut.widgets.action_button import ActionButton, ActionRow
from servonaut.widgets.safe_header import SafeHeader
from servonaut.widgets.workspace import WorkspaceControls, WorkspaceScreen
from servonaut.widgets.dialogs import DialogActions, DialogFrame, DialogNotificationSpace

logger = logging.getLogger(__name__)

_SEVERITY_STYLE: Dict[str, str] = {
    "high": "bold $text-error",
    "medium": "$text-warning",
    "low": "dim",
}


class DriftDiffScreen(ModalScreen[None]):
    """Modal showing a unified diff of the old vs. new envelope payload.

    Args:
        drift_event: DriftEvent dict with at least ``old_payload`` and
            ``new_payload`` keys (both are plain dicts).
    """

    DEFAULT_CSS = """
    DriftDiffScreen {
        align: center middle;
    }

    #drift-diff-container {
        width: 90%;
        height: 80%;
        border: round $primary;
        background: $surface;
        padding: 1 2;
    }

    #drift-diff-title {
        text-style: bold;
        margin-bottom: 1;
    }

    #drift-diff-body {
        height: 1fr;
        overflow: auto;
        border: round $panel;
        padding: 0 1;
    }

    #drift-diff-close-row {
        height: auto;
        align: right middle;
        margin-top: 1;
    }
    """

    BINDINGS = [
        Binding("escape", "close", "Close", show=True),
    ]

    def __init__(self, drift_event: Any, retrieval_service: Any = None) -> None:
        super().__init__(classes="dialog-screen")
        self._event = drift_event
        self._retrieval_service = retrieval_service

    def compose(self) -> ComposeResult:
        instance_id = str(getattr(self._event, "instance_id", "?"))
        if self.app.demo_mode and self.app.redaction_service:
            instance_id = self.app.redaction_service.redact_instance_id(instance_id)
        module = str(getattr(self._event, "module", "?"))
        old_hash = str(getattr(self._event, "old_hash", "") or "")[:12]
        new_hash = str(getattr(self._event, "new_hash", "") or "")[:12]
        header = Content.assemble(
            literal(f"Drift diff: {instance_id} / {module}", "bold $text-accent"),
            "\n",
            literal(f"old: {old_hash} → new: {new_hash}", "dim"),
        )
        yield DialogNotificationSpace()
        yield DialogFrame(
            heading=Static(header, id="drift-diff-title"),
            body=VerticalScroll(
                Static("[dim]Loading snapshot diff…[/dim]", id="drift-diff-content"),
                id="drift-diff-body",
            ),
            actions=DialogActions(
                Button("Close", variant="default", id="drift-diff-close"),
                id="drift-diff-close-row",
            ),
            id="drift-diff-container",
            size="fill",
        )

    def on_mount(self) -> None:
        self.run_worker(self._fetch_and_render(), group="memory_drift")

    async def _fetch_and_render(self) -> None:
        content = self.query_one("#drift-diff-content", Static)
        if self._retrieval_service is None:
            content.update("[$text-error]Retrieval service unavailable — cannot fetch snapshots.[/$text-error]")
            return
        try:
            instance_id = getattr(self._event, "instance_id", "")
            module = getattr(self._event, "module", "")
            old_id = getattr(self._event, "old_envelope_id", None)
            new_id = getattr(self._event, "new_envelope_id", None)
            if not new_id:
                content.update("[$text-error]Drift event missing new_envelope_id.[/$text-error]")
                return
            old_env = None
            if old_id:
                try:
                    old_env = await self._retrieval_service.get_snapshot(
                        instance_id, module, old_id,
                    )
                except Exception as exc:
                    logger.warning("Could not fetch old snapshot %s: %s", old_id, exc)
            new_env = await self._retrieval_service.get_snapshot(
                instance_id, module, new_id,
            )
            # Scrub the raw JSON payload diff — it may contain hostnames,
            # paths, ports, package versions, and account IDs.
            scrubber = None
            if self.app.demo_mode and self.app.redaction_service:
                scrubber = self.app.redaction_service.scrub_stream
            content.update(self._build_diff_text(old_env, new_env, scrubber))
        except Exception as exc:
            logger.exception("Drift diff fetch failed: %s", exc)
            content.update(literal(f"Diff fetch failed: {exc}", "$text-error"))

    def _build_diff_text(
        self, old_env: Any, new_env: Any, scrubber: Optional[Callable[[str], str]] = None,
    ) -> Content:
        import json
        import difflib
        old_payload = getattr(old_env, "plaintext", {}) if old_env is not None else {}
        new_payload = getattr(new_env, "plaintext", {}) if new_env is not None else {}
        old_lines = json.dumps(old_payload, indent=2, sort_keys=True).splitlines()
        new_lines = json.dumps(new_payload, indent=2, sort_keys=True).splitlines()
        diff = list(difflib.unified_diff(old_lines, new_lines, lineterm=""))
        if not diff:
            return Content.styled("(no textual differences)", "dim")
        parts: List[Content] = []
        for line in diff:
            if scrubber is not None:
                line = scrubber(line)
            if line.startswith("+") and not line.startswith("+++"):
                parts.append(literal(line, "$text-success"))
            elif line.startswith("-") and not line.startswith("---"):
                parts.append(literal(line, "$text-error"))
            elif line.startswith("@@"):
                parts.append(literal(line, "$text-accent"))
            else:
                parts.append(literal(line))
        return Content("\n").join(parts)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss()

    def action_close(self) -> None:
        self.dismiss()


def compose_drift_container(*, include_busy: bool = True, extra_classes: str = "") -> ComposeResult:
    """Yield the Drift events body container, shared by screen and tabbed pane."""
    children: list = []
    if include_busy:
        children.append(BusyIndicator(id="read_loading", classes="read-loading"))
    children.extend(
        [
            Container(
                Static(
                    "[bold]Memory drift events[/bold]",
                    id="drift-title",
                    classes="screen-title",
                ),
                Static("", id="drift-filter-label"),
                id="drift-context",
            ),
            Container(
                Static("Event actions", classes="memory-secondary-heading"),
                ActionRow(
                    ActionButton("Refresh", "r", id="btn-drift-refresh"),
                    ActionButton("View diff", "enter", id="btn-drift-diff"),
                    ActionButton("Acknowledge", "a", short="Ack", id="btn-drift-ack"),
                    ActionButton("Unacknowledged only", "u", short="Unack only", id="btn-drift-unack"),
                    id="drift-actions",
                ),
                id="drift-tools",
            ),
            Container(
                Static("Configuration changes · Enter opens the diff", classes="memory-secondary-heading"),
                Static("", id="drift-empty-state", classes="hidden"),
                DataTable(id="drift-table", zebra_stripes=True),
                id="drift-records",
            ),
        ]
    )
    container_kwargs = {"classes": extra_classes} if extra_classes else {}
    yield Container(*children, id="drift-container", **container_kwargs)


class _MemoryDriftContentMixin:
    """Shared Drift event table logic used by MemoryDriftScreen and MemoryDriftPane."""

    _drift_load_gen: int = 0
    _loading_drift: bool = False

    def _is_loading_drift(self) -> bool:
        return bool(
            self._loading_drift
            or any(
                w.node is self and w.name == "drift_load" and w.is_running
                for w in self.workers
            )
        )

    def _load_drift_events(self) -> None:
        self._drift_load_gen += 1
        gen = self._drift_load_gen
        self._loading_drift = True
        self.run_worker(
            self._do_load(gen),
            group="memory_drift",
            name="drift_load",
            exclusive=True,
        )

    async def _do_load(self, gen: Optional[int] = None) -> None:
        try:
            drift_service = getattr(self.app, "drift_service", None)
            if drift_service is None:
                self.app.notify("Drift service not available.", severity="warning")
                return
            with self._read_loading.running('Loading drift events…'):
                try:
                    events = await drift_service.list_drift()
                except Exception as exc:
                    logger.error("Failed to load drift events: %s", exc)
                    self.app.notify(f"Drift load failed: {exc}", severity="error", markup=False)
                    return
                self._events = events
                self._loaded_once = True
                self._render_table()
        finally:
            if gen is not None and gen == self._drift_load_gen:
                self._loading_drift = False

    def _render_table(self) -> None:
        table = self.query_one("#drift-table", DataTable)
        table.clear()
        label = self.query_one("#drift-filter-label", Static)
        label.update(
            "[dim]Showing: unacknowledged only[/dim]"
            if self._show_unack_only
            else "[dim]Showing: all events[/dim]"
        )
        # Row keys index ``self._events`` (the unfiltered list) so a row still
        # maps to its own event while the unack-only filter hides others.
        for idx, evt in enumerate(self._events):
            if self._show_unack_only and getattr(evt, "acknowledged_at", None) is not None:
                continue
            raw_instance_id = str(getattr(evt, "instance_id", "?"))
            # Use the sharper redact_instance_id primitive — instance IDs are
            # more identifying than freeform text and deserve precise masking.
            if self.app.demo_mode and self.app.redaction_service:
                raw_instance_id = self.app.redaction_service.redact_instance_id(
                    raw_instance_id
                )
            instance_id = themed_text(self.app, raw_instance_id)
            module = themed_text(self.app, str(getattr(evt, "module", "?")))
            severity = str(getattr(evt, "severity", "low"))
            status = "acknowledged" if getattr(evt, "acknowledged_at", None) else "open"
            status = themed_text(self.app, status)
            detected_at = str(getattr(evt, "detected_at", ""))[:19].replace("T", " ")
            severity_cell = themed_text(self.app, severity, _SEVERITY_STYLE.get(severity, ""))
            table.add_row(
                detected_at,
                instance_id,
                module,
                severity_cell,
                status,
                key=str(idx),
            )

        empty = self.query_one("#drift-empty-state", Static)
        empty.update(
            "No unacknowledged drift events."
            if self._show_unack_only
            else "No drift events captured yet. Refresh to check for changes."
        )
        empty.set_class(table.row_count > 0, "hidden")

    def action_refresh(self) -> None:
        self._load_drift_events()

    def _event_for_row_key(self, row_key_value: Optional[str]) -> Optional[Any]:
        """Map a table row key (an index into ``self._events``) to its event."""
        try:
            idx = int(row_key_value) if row_key_value is not None else -1
        except ValueError:
            return None
        if idx < 0 or idx >= len(self._events):
            return None
        return self._events[idx]

    def _event_at_cursor(self) -> Optional[Any]:
        """Return the event under the table cursor, or ``None``."""
        table = self.query_one("#drift-table", DataTable)
        try:
            cell_key = table.coordinate_to_cell_key(table.cursor_coordinate)
        except CellDoesNotExist:
            return None
        return self._event_for_row_key(cell_key.row_key.value)

    def action_ack_selected(self) -> None:
        table = self.query_one("#drift-table", DataTable)
        if table.row_count == 0:
            self.app.notify("No events to acknowledge.", severity="warning")
            return
        evt = self._event_at_cursor()
        if evt is None:
            self.app.notify("Select an event row first.", severity="warning")
            return
        self.run_worker(
            self._do_ack(evt),
            group="memory_drift",
            name="drift_ack",
        )

    async def _do_ack(self, evt: Any) -> None:
        drift_service = getattr(self.app, "drift_service", None)
        if drift_service is None:
            return
        try:
            drift_id = getattr(evt, "id", None)
            await drift_service.acknowledge_drift(drift_id)
            self.app.notify("Drift event acknowledged.")
            await self._do_load()
        except Exception as exc:
            logger.error("Acknowledge failed: %s", exc)
            self.app.notify(f"Acknowledge failed: {exc}", severity="error", markup=False)

    def action_toggle_unack(self) -> None:
        self._show_unack_only = not self._show_unack_only
        self._render_table()

    def action_view_diff(self) -> None:
        evt = self._event_at_cursor()
        if evt is not None:
            self._open_diff(evt)

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        """Enter (or a click) on a focused row opens that event's diff.

        The focused DataTable consumes Enter for its own ``select_cursor``
        binding, so the screen-level ``enter`` binding never fires while the
        table has focus; the table reports the choice as ``RowSelected``.
        """
        event.stop()
        evt = self._event_for_row_key(event.row_key.value)
        if evt is not None:
            self._open_diff(evt)

    def _open_diff(self, evt: Any) -> None:
        retrieval = getattr(self.app, "memory_retrieval_service", None)
        self.app.push_screen(DriftDiffScreen(evt, retrieval_service=retrieval))


class MemoryDriftScreen(_MemoryDriftContentMixin, WorkspaceScreen):
    """Screen for viewing and managing memory drift events.

    Lists drift events from the ``DriftService`` with columns:
    When, Instance, Module, Severity, Hash Delta, Status.

    Tier-gated on ``memory_drift`` — pushes ``UpsellModal`` on mount if
    the entitlement is missing.
    """

    DEFAULT_CSS = """
    MemoryDriftScreen .workspace-content > BusyIndicator.read-loading {
        dock: top;
        height: 1;
    }
    """

    AUTO_FOCUS = "#drift-table"

    CHAT_REFLOW = True
    CHAT_MIN_CONTENT_WIDTH = 64
    CONTENT_NARROW_WIDTH = 96

    BINDINGS = [
        Binding("escape", "back", "Back", show=True),
        Binding("r", "refresh", "Refresh", show=True),
        Binding("a", "ack_selected", "Ack", show=True),
        Binding("u", "toggle_unack", "Unacknowledged only", show=True),
        Binding("enter", "view_diff", "Diff", show=True),
    ]

    def check_action(self, action: str, parameters: tuple) -> bool | None:
        if self.navigation_focused:
            return super().check_action(action, parameters)
        return check_action_passthrough(self, action)

    def __init__(self) -> None:
        super().__init__()
        self._read_loading = BusyWork(self, "#read_loading")
        self._show_unack_only: bool = False
        self._events: List[Any] = []
        self._loaded_once: bool = False

    # ------------------------------------------------------------------
    # Compose
    # ------------------------------------------------------------------

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield WorkspaceControls("Memory drift")
        with Horizontal(id="main-layout", classes="workspace-chat-layout"):
            yield self.workspace_sidebar()
            yield from compose_drift_container(include_busy=True, extra_classes="workspace-content")
        yield Footer()

    # ------------------------------------------------------------------
    # Mount
    # ------------------------------------------------------------------

    def _restyle_rows(self, _theme: Any = None) -> None:
        """Cells carry theme colours fixed at add time: rebuild on a theme change."""
        self.call_after_refresh(
            rebuild_keeping_cursor,
            self.query_one("#drift-table", DataTable),
            self._render_table,
        )

    def on_mount(self) -> None:
        self.app.theme_changed_signal.subscribe(self, self._restyle_rows)
        auth = getattr(self.app, "auth_service", None)
        if auth and not auth.has_feature("memory_drift"):
            from servonaut.widgets.upsell_modal import UpsellModal
            self.app.push_screen(UpsellModal("memory_drift"))
            return
        table = self.query_one("#drift-table", DataTable)
        table.cursor_type = "row"
        table.add_column("When", key="when")
        table.add_column("Instance", key="instance")
        table.add_column("Module", key="module")
        table.add_column("Severity", key="severity")
        table.add_column("Status", key="status")
        self._load_drift_events()

    # ------------------------------------------------------------------
    # Navigation & buttons
    # ------------------------------------------------------------------

    def action_back(self) -> None:
        self.app.pop_screen()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        btn_map = {
            "btn-drift-refresh": self.action_refresh,
            "btn-drift-diff": self.action_view_diff,
            "btn-drift-ack": self.action_ack_selected,
            "btn-drift-unack": self.action_toggle_unack,
        }
        handler = btn_map.get(event.button.id)
        if handler:
            handler()
