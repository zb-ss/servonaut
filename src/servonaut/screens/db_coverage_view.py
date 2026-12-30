"""DbCoverageScreen — DB-vault coverage + search (Layer B4).

Scale-management view: across hundreds of instances, which have a stored
DB credential (a DBProfile whose secret exists in the active store) and
which are GAPS. A search box filters by server / secret name. Read-only —
lists NAMES only (``list_secrets``), never values.
"""
from __future__ import annotations

import logging
from typing import List, Optional

from servonaut.utils.markup import escape_markup as escape
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Container, Horizontal, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import (
    Button, Checkbox, DataTable, Footer, Input, Static,
)

from servonaut.i18n import tr, trc
from servonaut.screens._binding_guard import check_action_passthrough
from servonaut.screens._demo_resolve import connection_instance
from servonaut.services.db_coverage import (
    DbCoverageRow,
    compute_db_coverage,
    coverage_summary,
    filter_coverage,
)
from servonaut.widgets.dialogs import (
    DialogActions,
    DialogBody,
    DialogFrame,
    DialogNotificationSpace,
)
from servonaut.widgets.safe_header import SafeHeader
from servonaut.widgets.tick_boxes import TickBox
from servonaut.widgets.workspace import WorkspaceControls, WorkspaceScreen
from servonaut.widgets.redrawn_table import RedrawnTable

logger = logging.getLogger(__name__)

# Screen wording for the service's status values (the service keeps its own).
_STATUS_LABELS = {
    "covered": tr("credentials stored"),
    "no profile": tr("no database set up"),
    "secret missing": tr("credentials missing"),
}


class ConfirmDbRemoveModal(ModalScreen[Optional[bool]]):
    """Confirm removal of one stored DB credential.

    Dismisses with ``None`` on cancel, or a bool = "also delete the secret from
    the vault" (checkbox) on confirm. Kept separate from a plain yes/no confirm
    because the vault-delete is a second, independently-consequential choice.
    """

    DEFAULT_CLASSES = "dialog-screen"

    BINDINGS = [Binding("escape", "cancel", tr("Cancel"), show=True)]

    def __init__(self, *, site: str, has_secret: bool) -> None:
        super().__init__()
        self._site = site
        self._has_secret = has_secret

    def compose(self) -> ComposeResult:
        question = tr(
            "Remove the stored DB credential for [b]{name}[/b]?",
            name=escape(self._site),
        )
        consequence = tr(
            "This deletes the connection profile from your config so "
            "{processlist} / {top_queries} can no longer resolve it by name.",
            processlist="db_processlist",  # not-ui: tool name
            top_queries="db_top_queries",  # not-ui: tool name
        )
        body = f"{question}\n\n{consequence}"
        yield DialogNotificationSpace()
        yield DialogFrame(
            heading=Static(tr("[bold]Remove DB credential[/bold]"), id="db_remove_modal_title"),
            body=DialogBody(Static(body, id="db_remove_modal_body")),
            # The second, independent choice stays beside the actions.
            status=TickBox(
                tr("Also delete the secret from the vault"),
                value=self._has_secret,
                id="db_remove_delete_secret",
                # No secret in the store → nothing to delete; disable the toggle.
                disabled=not self._has_secret,
            ),
            actions=DialogActions(
                Button(tr("Remove"), variant="error", id="btn_db_remove_confirm"),
                Button(tr("Cancel"), id="btn_db_remove_cancel"),
                id="db_remove_buttons",
            ),
            id="db_remove_modal_container",
            size="compact",
            severity="danger",
        )

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "btn_db_remove_confirm":
            delete_secret = self.query_one(
                "#db_remove_delete_secret", Checkbox,
            ).value
            self.dismiss(bool(delete_secret))
        else:
            self.dismiss(None)

    def action_cancel(self) -> None:
        self.dismiss(None)


class DbCoverageScreen(WorkspaceScreen):
    """Coverage table: which instances have a vaulted DB credential, which don't."""

    AUTO_FOCUS = "#db_cov_filter"
    CHAT_REFLOW = True
    # Body padding and scrollbar plus the server / secret coverage
    # table columns beside the chat column.
    CHAT_MIN_CONTENT_WIDTH = 64
    CONTENT_NARROW_WIDTH = 80

    BINDINGS = [
        Binding("escape", "back", tr("Back"), show=True),
        Binding("r", "refresh", tr("Refresh"), show=True),
        Binding("s", "scan_selected", tr("Scan selected"), show=True),
        Binding("f", "scan_fleet", tr("Scan fleet"), show=True),
        Binding("d", "remove", tr("Remove"), show=True),
    ]

    def __init__(self) -> None:
        super().__init__()
        self._rows: List[DbCoverageRow] = []
        self._refresh_on_resume = False

    def check_action(self, action: str, parameters: tuple) -> bool | None:
        if self.navigation_focused:
            return super().check_action(action, parameters)
        return check_action_passthrough(self, action, parameters)

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield WorkspaceControls(tr("DB coverage"))
        with Horizontal(id="main-layout", classes="workspace-chat-layout"):
            yield self.workspace_sidebar()
            yield Container(
                Container(
                    Static(tr("Database coverage"), id="db_cov_title"),
                    Static(
                        tr(
                            "Find stored credentials and gaps across your servers. "
                            "Only names are shown; secret values stay hidden."
                        ),
                        id="db_cov_subtitle",
                    ),
                    classes="db-view-heading",
                ),
                Horizontal(
                    VerticalScroll(
                        Static(tr("Find and manage"), classes="db-section-title"),
                        Horizontal(
                            Input(placeholder=tr("Filter by server or secret…"), id="db_cov_filter"),
                            Button(tr("Refresh"), id="db_cov_refresh"),
                            classes="db-filter-row",
                        ),
                        Static("", id="db_cov_summary", classes="db-status-band"),
                        Static(
                            tr("Select a stored credential to rescan or remove its profile."),
                            classes="db-action-hint",
                        ),
                        Horizontal(
                            Button(tr("Scan selected"), id="db_cov_scan_one", variant="primary"),
                            Button(tr("Scan fleet"), id="db_cov_scan_fleet"),
                            Button(tr("Remove selected"), id="db_cov_remove", variant="error"),
                            classes="db-action-row",
                        ),
                        id="db_cov_review",
                        classes="db-review-tools",
                    ),
                    Container(
                        Static(tr("Loading credential coverage…"), id="db_cov_empty"),
                        RedrawnTable(id="db_cov_table", cursor_type="row", zebra_stripes=True),
                        id="db_cov_body",
                        classes="db-records",
                    ),
                    id="db_cov_workspace",
                    classes="db-review-workspace",
                ),
                id="db_cov_container",
                classes="workspace-content",
            )
        yield Footer()

    def on_mount(self) -> None:
        self.query_one("#db_cov_body", Container).border_title = tr("Stored credentials and gaps")
        table = self.query_one("#db_cov_table", DataTable)
        table.add_columns(
            tr("Server"), tr("Status"), trc("website", "Site"),
            trc("database connection profile", "Profile"),
            trc("stored password", "Secret"), tr("In store"),
        )
        self._set_summary(tr("[dim]Loading…[/dim]"))
        self.run_worker(
            self._load_worker(), group="db_coverage", exclusive=True,
        )

    def _set_summary(self, text: str) -> None:
        # Single write point for the summary line; demo mode scrubs any
        # IP/host/path that reached a status/error string.
        if self.app.demo_mode and self.app.redaction_service:
            text = self.app.redaction_service.scrub_stream(text)
        try:
            self.query_one("#db_cov_summary", Static).update(text)
            if not self._rows:
                self.query_one("#db_cov_empty", Static).update(text)
        except Exception:  # noqa: BLE001
            pass

    def action_back(self) -> None:
        self.app.pop_screen()

    def action_refresh(self) -> None:
        self._set_summary(tr("[dim]Loading…[/dim]"))
        self.run_worker(
            self._load_worker(), group="db_coverage", exclusive=True,
        )

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id == "db_cov_filter":
            self._repaint()

    def on_screen_resume(self) -> None:
        if getattr(self, "_refresh_on_resume", False):
            self._refresh_on_resume = False
            self.action_refresh()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "db_cov_refresh":
            self.action_refresh()
        elif event.button.id == "db_cov_scan_one":
            self.action_scan_selected()
        elif event.button.id == "db_cov_scan_fleet":
            self.action_scan_fleet()
        elif event.button.id == "db_cov_remove":
            self.action_remove()

    def _instance_for_row(self, row: DbCoverageRow) -> Optional[dict]:
        instances = [
            inst for inst in list(getattr(self.app, "instances", None) or [])
            if isinstance(inst, dict)
        ]
        target_id = str(row.instance_id or "")
        if target_id:
            id_matches: list[dict] = []
            for inst in instances:
                real = connection_instance(self.app, inst) or inst
                if (
                    str(inst.get("id") or inst.get("name") or "") == target_id
                    or str(real.get("id") or real.get("name") or "") == target_id
                ):
                    id_matches.append(inst)
            return id_matches[0] if len(id_matches) == 1 else None

        target_name = str(row.instance_name or "")
        if target_name:
            name_matches: list[dict] = []
            for inst in instances:
                real = connection_instance(self.app, inst) or inst
                if (
                    str(real.get("name") or "") == target_name
                    or str(inst.get("name") or "") == target_name
                ):
                    name_matches.append(inst)
            if len(name_matches) == 1:
                return name_matches[0]
        return None

    def action_scan_selected(self) -> None:
        """Scan DB credentials on the highlighted server."""
        row = self._selected_row()
        if row is None:
            self.notify(tr("Select a server row first."), severity="warning")
            return
        instance = self._instance_for_row(row)
        if instance is None:
            self.notify(
                tr("Cannot scan: server is missing or ambiguous in the current fleet. Refresh Instances first."),
                severity="warning",
                markup=False,
            )
            return
        from servonaut.screens.db_credential_scan import DbCredentialScanScreen

        self._refresh_on_resume = True
        self.app.push_screen(DbCredentialScanScreen(instance))

    def action_scan_fleet(self) -> None:
        """Open the fleet DB-credential scan over all known instances."""
        instances = list(getattr(self.app, "instances", None) or [])
        if not instances:
            self.notify(tr("No instances to scan."), severity="warning")
            return
        from servonaut.screens.db_fleet_scan import DbFleetScanScreen

        self._refresh_on_resume = True
        self.app.push_screen(DbFleetScanScreen(instances))

    # ------------------------------------------------------------------
    # Remove a stored credential
    # ------------------------------------------------------------------

    def _selected_row(self) -> Optional[DbCoverageRow]:
        """The DbCoverageRow under the cursor, resolved via the composite key."""
        table = self.query_one("#db_cov_table", DataTable)
        if table.row_count == 0 or table.cursor_row is None:
            return None
        try:
            key = table.coordinate_to_cell_key((table.cursor_row, 0)).row_key.value
        except Exception:  # noqa: BLE001
            return None
        instance_id, _, label = (key or "").partition("\0")
        return next(
            (r for r in self._rows
             if r.instance_id == instance_id and r.label == label),
            None,
        )

    def action_remove(self) -> None:
        row = self._selected_row()
        if row is None or not row.has_profile:
            self.notify(
                tr("No stored DB credential on this row to remove."),
                severity="warning",
            )
            return
        site = row.label or row.instance_id

        def _after(delete_secret: Optional[bool]) -> None:
            if delete_secret is None:
                return  # cancelled
            self.run_worker(
                self._do_remove(row.instance_id, row.label, bool(delete_secret)),
                group="db_coverage", exclusive=True,
            )

        self.app.push_screen(
            ConfirmDbRemoveModal(
                site=site, has_secret=row.secret_present,
            ),
            _after,
        )

    async def _do_remove(
        self, instance_id: str, label: str, delete_secret: bool,
    ) -> None:
        tools = getattr(self.app, "servonaut_tools", None)
        if tools is None:
            self.notify(tr("DB tooling unavailable."), severity="error")
            return
        try:
            out = await tools.db_setup_remove(
                instance_id, app=label, delete_secret=delete_secret,
            )
        except Exception as exc:  # noqa: BLE001
            logger.exception("db_setup_remove failed: %s", exc)
            self.notify(tr("Remove failed: {error}", error=exc), severity="error", markup=False)
            return
        ok = isinstance(out, str) and out.startswith("Removed db_profile")
        self.notify(
            str(out), severity="information" if ok else "warning", markup=False,
        )
        # Reflect the mutation — re-read config + secret names and repaint.
        await self._load_worker()

    # ------------------------------------------------------------------
    # Worker + render
    # ------------------------------------------------------------------

    async def _load_worker(self) -> None:
        auth = getattr(self.app, "auth_service", None)
        guard = getattr(self.app, "entitlement_guard", None)
        cm = getattr(self.app, "config_manager", None)
        if auth is None or guard is None or cm is None:
            self._set_summary(tr("[$text-error]Not ready — sign in first.[/$text-error]"))
            return
        names: List[str] = []
        try:
            from servonaut.services.secret_provider_resolver import (
                resolve_secret_provider,
            )
            provider = resolve_secret_provider(auth, guard)
            if provider is not None:
                names = await provider.list_secrets()
        except Exception as exc:  # noqa: BLE001
            # A provider read failure shouldn't hide the profile side of
            # coverage — surface it but still render "secret missing" rows.
            logger.warning("Coverage: list_secrets failed: %s", exc)
        instances = list(getattr(self.app, "instances", []) or [])
        config = cm.get()
        self._rows = compute_db_coverage(instances, config, names)
        self._repaint()

    def _current_filter(self) -> str:
        try:
            value = self.query_one("#db_cov_filter", Input).value
        except Exception:  # noqa: BLE001
            return ""
        return value if isinstance(value, str) else ""

    def _repaint(self) -> None:
        table = self.query_one("#db_cov_table", DataTable)
        table.clear()
        rows = filter_coverage(self._rows, self._current_filter())
        demo = self.app.demo_mode and self.app.redaction_service
        for r in rows:
            # Demo mode: server + secret names AND the per-site label are all
            # workspace identifiers (site labels are hostnames/domains), so the
            # Site column is scrubbed alongside Server and Secret.
            name = r.instance_name
            secret_label = r.secret_name or "—"
            site_label = r.label
            if demo:
                name = self.app.redaction_service.redact_name(name)
                if r.secret_name:
                    secret_label = self.app.redaction_service.redact_name(r.secret_name)
                if r.label:
                    site_label = self.app.redaction_service.redact_name(r.label)
            table.add_row(
                escape(name),
                # Status sits next to Server so it stays readable on a
                # narrow terminal instead of being cut off at the right edge.
                escape(_STATUS_LABELS.get(r.status, r.status)),
                escape(site_label) or "—",
                trc("answer", "yes") if r.has_profile else "—",
                escape(secret_label),
                trc("answer", "yes") if r.secret_present else "—",
                # One instance now yields multiple rows (one per site); a
                # bare instance_id key would collide, so compose with label.
                key=f"{r.instance_id}\0{r.label}",
            )
        s = coverage_summary(self._rows)
        shown = len(rows)
        if shown != s["total"]:
            summary = tr(
                "[bold]{covered}[/bold] with stored credentials · "
                "[bold]{missing}[/bold] missing · {total} total (showing {shown})",
                covered=s["covered"], missing=s["gap"], total=s["total"], shown=shown,
            )
        else:
            summary = tr(
                "[bold]{covered}[/bold] with stored credentials · "
                "[bold]{missing}[/bold] missing · {total} total",
                covered=s["covered"], missing=s["gap"], total=s["total"],
            )
        self._set_summary(summary)
        empty = self.query_one("#db_cov_empty", Static)
        empty.display = not rows
        empty.update(
            tr("No servers or credentials match this filter.")
            if self._current_filter()
            else tr("No servers are available for credential coverage.")
        )
