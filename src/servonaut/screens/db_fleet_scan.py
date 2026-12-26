"""DbFleetScanScreen — fleet / bulk DB-credential scan review (Layer B3).

Drives :class:`DbFleetScanService`: scan the fleet (concurrency-bounded)
into ONE review table with an "already-vaulted?" column, then commit all
committable rows (or the selected one). Skips already-vaulted instances
and isolates per-box failures — one bad box never aborts the batch.

Only ``redact()`` previews (masked passwords) are ever rendered; plaintext
stays server-side in staging, committed by token via ``db_setup_save``.
"""
from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

from servonaut.utils.markup import escape_markup as escape
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Container, Horizontal, VerticalScroll
from textual.widgets import Button, DataTable, Footer, Static

from servonaut.i18n import tr, trc, trn
from servonaut.screens._button_keys import ButtonKeysMixin
from servonaut.services.db_fleet_scan_service import (
    DbFleetScanService,
    FleetDbScanResult,
    FleetDbScanRow,
)
from servonaut.widgets.action_button import action_label
from servonaut.widgets.safe_header import SafeHeader
from servonaut.widgets.workspace import WorkspaceControls, WorkspaceScreen
from servonaut.widgets.redrawn_table import RedrawnTable

logger = logging.getLogger(__name__)

# Screen wording for the fixed status values of a scan row.
_STATUS_WORDS = {
    "vaulted": trc("database scan result", "vaulted"),
    "error": trc("database scan result", "not scanned"),
    "none found": trc("database scan result", "none found"),
}


def _status_text(row: FleetDbScanRow) -> str:
    """The status of a scan row as the table shows it."""
    total = len(row.candidates)
    if row.status == f"{total} found":
        return trn("{count} found", "{count} found", count=total)
    return _STATUS_WORDS.get(row.status, row.status)


class DbFleetScanScreen(ButtonKeysMixin, WorkspaceScreen):
    """Bulk-scan the fleet for DB credentials and commit them to the vault."""

    CHAT_REFLOW = True
    # Body padding and scrollbar plus the candidate table and the
    # commit button row at the global button minimum.
    CHAT_MIN_CONTENT_WIDTH = 66
    CONTENT_NARROW_WIDTH = 84
    # The arrow keys walk the servers, and the reason below follows them.
    AUTO_FOCUS = "#fleet_db_table"

    BINDINGS = [
        Binding("escape", "back", tr("Back"), show=True),
        Binding("s", "rescan", tr("Rescan"), show=True),
        Binding("a", "commit_all", tr("Commit all"), show=True),
        Binding("c", "press_button('fleet_commit_selected')", tr("Commit selected"), show=True),
    ]

    def __init__(self, instances: List[Dict[str, Any]]) -> None:
        super().__init__()
        self._instances = instances
        self._result: Optional[FleetDbScanResult] = None
        self._rows_by_id: Dict[str, FleetDbScanRow] = {}

    # ------------------------------------------------------------------
    # Compose
    # ------------------------------------------------------------------

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield WorkspaceControls(tr("DB fleet scan"))
        with Horizontal(id="main-layout", classes="workspace-chat-layout"):
            yield self.workspace_sidebar()
            yield VerticalScroll(
                Container(
                    Static(tr("Fleet database scan"), id="fleet_db_title"),
                    Static(
                        tr(
                            "Read-only discovery across {total} instance(s). "
                            "Review masked credentials before storing them. "
                            "Commit all skips servers already in the vault.",
                            total=len(self._instances),
                        ),
                        id="fleet_db_subtitle",
                    ),
                    classes="db-view-heading",
                ),
                Horizontal(
                    VerticalScroll(
                        Static(tr("Review and store"), classes="db-section-title"),
                        Static(tr("Scanning…"), id="fleet_db_status", classes="db-status-band"),
                        Horizontal(
                            Button(action_label(tr("Commit selected"), "c"), id="fleet_commit_selected"),
                            Button(tr("Commit all"), id="fleet_commit_all", variant="success"),
                            Button(tr("Rescan"), id="fleet_rescan"),
                            id="fleet_db_buttons",
                            classes="db-action-row",
                        ),
                        id="fleet_db_review",
                        classes="db-review-tools",
                    ),
                    Container(
                        Static(tr("Scanning…"), id="fleet_db_empty"),
                        RedrawnTable(id="fleet_db_table", cursor_type="row", zebra_stripes=True),
                        Static("", id="fleet_db_reason"),
                        id="fleet_db_body",
                        classes="db-records",
                    ),
                    id="fleet_db_workspace",
                    classes="db-review-workspace",
                ),
                id="fleet_db_container",
                classes="workspace-content",
            )
        yield Footer()

    def on_mount(self) -> None:
        self.query_one("#fleet_db_body", Container).border_title = tr("Scan results")
        table = self.query_one("#fleet_db_table", DataTable)
        table.add_columns(
            tr("Server"), trc("database engine", "Engine"), tr("User"),
            trc("column title: database name", "DB"), tr("Password"),
            tr("Status"),
        )
        self._show_reason()
        self._start_scan()

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _set_status(self, message: str, *, error: bool = False) -> None:
        # Demo mode: scrub IP/host/path identifiers from the status line.
        if self.app.demo_mode and self.app.redaction_service:
            message = self.app.redaction_service.scrub_stream(message)
        colour = "$text-error" if error else ""
        markup = f"[{colour}]{escape(message)}[/{colour}]" if colour else escape(message)
        try:
            self.query_one("#fleet_db_status", Static).update(markup)
            self.query_one("#fleet_db_status").set_class(error, "-error")
            empty = self.query_one("#fleet_db_empty", Static)
            empty.update(markup)
            empty.display = self._result is None or not self._result.rows
        except Exception:  # noqa: BLE001
            pass

    def _show_reason(self) -> None:
        """Say why the server under the cursor could not be scanned."""
        row = self._rows_by_id.get(self._selected_instance_id() or "")
        line = self.query_one("#fleet_db_reason", Static)
        reason = row.reason if row is not None and not row.already_vaulted else ""
        line.display = bool(reason)
        if not reason:
            return
        name = row.instance_name
        if self.app.demo_mode and self.app.redaction_service:
            name = self.app.redaction_service.redact_name(name)
            reason = self.app.redaction_service.scrub_stream(reason)
        line.update(escape(tr("{server}: {reason}", server=name, reason=reason)))

    def _service(self) -> Optional[DbFleetScanService]:
        tools = getattr(self.app, "servonaut_tools", None)
        cm = getattr(self.app, "config_manager", None)
        if tools is None or cm is None:
            return None
        return DbFleetScanService(tools, cm)

    def _repaint_table(self) -> None:
        table = self.query_one("#fleet_db_table", DataTable)
        table.clear()
        self._rows_by_id = {}
        if self._result is None:
            return
        demo = self.app.demo_mode and self.app.redaction_service
        for row in self._result.rows:
            top = row.top_candidate or {}
            self._rows_by_id[row.instance_id] = row
            # Demo mode: server names + on-box hosts are workspace identifiers
            # — redact them before they land in the review table.
            name = row.instance_name
            host = str(top.get("host", "")) if top else ""
            if demo:
                name = self.app.redaction_service.redact_name(name)
                host = self.app.redaction_service.scrub_stream(host)
            table.add_row(
                escape(name),
                escape(str(top.get("engine", "—"))) if top else "—",
                escape(str(top.get("user", "—"))) if top else "—",
                escape(str(top.get("database", "—") or "—")) if top else "—",
                escape(str(top.get("password_preview", "—"))) if top else "—",
                escape(_status_text(row)),
                key=row.instance_id,
            )

    # ------------------------------------------------------------------
    # Workers
    # ------------------------------------------------------------------

    def _start_scan(self) -> None:
        self.run_worker(
            self._scan_worker(),
            group="db_fleet_scan", exclusive=True, name="db_fleet_scan",
        )

    async def _scan_worker(self) -> None:
        svc = self._service()
        if svc is None:
            self._set_status(
                tr(
                    "DB tooling unavailable — sign in (secret store is a "
                    "Solo/Teams feature) and retry."
                ),
                error=True,
            )
            return
        self._set_status(tr("Scanning {total} instance(s)…", total=len(self._instances)))

        def _progress(done: int, total: int, name: str) -> None:
            # Called from the worker's own task — safe to touch the widget.
            self._set_status(
                tr("Scanning… {done}/{total} ({name})", done=done, total=total, name=name)
            )

        self._result = await svc.scan(self._instances, on_progress=_progress)
        self._repaint_table()
        n_found = len(self._result.committable)
        n_vaulted = sum(1 for r in self._result.rows if r.already_vaulted)
        n_not_scanned = len(self._result.not_scanned)
        if n_not_scanned:
            self._set_status(tr(
                "Done. {found} instance(s) with new credentials, "
                "{vaulted} already vaulted, {not_scanned} not scanned.",
                found=n_found,
                vaulted=n_vaulted,
                not_scanned=n_not_scanned,
            ))
            return
        self._set_status(tr(
            "Done. {found} instance(s) with new credentials, "
            "{vaulted} already vaulted.",
            found=n_found,
            vaulted=n_vaulted,
        ))

    async def _commit_all_worker(self) -> None:
        if self._result is None:
            return
        svc = self._service()
        if svc is None:
            self._set_status(tr("DB tooling unavailable."), error=True)
            return
        self._set_status(tr("Committing all…"))
        summary = await svc.commit_all(self._result)
        self._repaint_table()
        msg = tr(
            "Committed {stored}, skipped {skipped}, failed {failed}.",
            stored=summary.stored,
            skipped=summary.skipped,
            failed=summary.failed,
        )
        self._set_status(msg, error=summary.failed > 0)
        self.notify(msg, severity="information", markup=False)

    async def _commit_selected_worker(self, instance_id: str) -> None:
        row = self._rows_by_id.get(instance_id)
        if row is None:
            return
        svc = self._service()
        if svc is None:
            self._set_status(tr("DB tooling unavailable."), error=True)
            return
        ok, why = await svc.commit_row(row)
        if ok:
            self._repaint_table()
            self._set_status(tr("Stored credential for {server}.", server=row.instance_name))
            self.notify(
                tr("Stored {name}.", name=row.instance_name),
                severity="information", markup=False,
            )
        else:
            self._set_status(f"{row.instance_name}: {why}", error=True)

    # ------------------------------------------------------------------
    # Events
    # ------------------------------------------------------------------

    def _selected_instance_id(self) -> Optional[str]:
        table = self.query_one("#fleet_db_table", DataTable)
        if table.row_count == 0 or table.cursor_row is None:
            return None
        try:
            row_key = table.coordinate_to_cell_key((table.cursor_row, 0)).row_key
            return row_key.value
        except Exception:  # noqa: BLE001
            return None

    def on_data_table_row_highlighted(self, _event: DataTable.RowHighlighted) -> None:
        self._show_reason()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "fleet_commit_all":
            self.run_worker(
                self._commit_all_worker(),
                group="db_fleet_scan", exclusive=True, name="db_fleet_commit",
            )
        elif event.button.id == "fleet_commit_selected":
            iid = self._selected_instance_id()
            if not iid:
                self._set_status(tr("Select a row first."), error=True)
                return
            self.run_worker(
                self._commit_selected_worker(iid),
                group="db_fleet_scan", exclusive=True, name="db_fleet_commit_one",
            )
        elif event.button.id == "fleet_rescan":
            self._start_scan()

    def action_commit_all(self) -> None:
        self.run_worker(
            self._commit_all_worker(),
            group="db_fleet_scan", exclusive=True, name="db_fleet_commit",
        )

    def action_rescan(self) -> None:
        self._start_scan()

    def action_back(self) -> None:
        self.app.pop_screen()
