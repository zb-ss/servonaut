"""Scan results screen for Servonaut v2.0."""

from __future__ import annotations
from typing import List

from rich.text import Text
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Container, Horizontal, Vertical
from textual.widgets import Footer, Static, Button, DataTable, TextArea
from textual.worker import Worker, WorkerState

from servonaut.i18n import tr, trn
from servonaut.utils.markup import escape_markup as escape, inert_text
from servonaut.widgets.safe_header import SafeHeader
from servonaut.widgets.workspace import WorkspaceControls, WorkspaceScreen
from servonaut.screens._demo_resolve import connection_instance, real_instance_id
from servonaut.services.scan_service import ScanConnectionError, is_scannable
from servonaut.utils.instance_resolver import display_name
from servonaut.widgets.redrawn_table import RedrawnTable


class ScanResultsScreen(WorkspaceScreen):
    """Screen for displaying keyword scan results.

    Shows cached scan results or allows triggering a new scan.
    """

    BINDINGS = [
        Binding("escape", "back", tr("Back"), show=True),
        Binding("s", "scan_now", tr("Scan now"), show=True),
    ]

    AUTO_FOCUS = "#scan_button"
    CHAT_REFLOW = True
    CHAT_MIN_CONTENT_WIDTH = 48
    CONTENT_NARROW_WIDTH = 80

    def __init__(self, instance: dict) -> None:
        """Initialize scan results screen.

        Args:
            instance: Instance dictionary with scan configuration.
        """
        super().__init__()
        self._instance = instance
        self._results: List[dict] = []

    def compose(self) -> ComposeResult:
        """Compose the scan results and complete selected-match reader."""
        yield SafeHeader()
        yield WorkspaceControls(tr("Keyword scan"))
        with Horizontal(id="main-layout", classes="workspace-chat-layout"):
            yield self.workspace_sidebar()
            with Container(id="scan_container", classes="workspace-content"):
                yield Static(
                    tr(
                        "[bold $text-accent]Scan Results[/bold $text-accent]\n"
                        "Instance: {instance}",
                        instance=escape(str(display_name(self._instance) or self._instance.get('id'))),
                    ),
                    id="scan_banner"
                )
                with Vertical(id="results_container"):
                    yield Horizontal(
                        Button(tr("Trigger new scan"), variant="primary", id="scan_button"),
                        Static("", id="scan_status"),
                        id="scan_controls",
                    )
                    with Horizontal(id="scan_match_workspace"):
                        yield Container(
                            RedrawnTable(id="results_table"),
                            id="scan_results_panel",
                        )
                        yield TextArea(
                            tr("Select a keyword match to read its complete content."),
                            read_only=True,
                            soft_wrap=True,
                            id="scan_match_detail",
                        )
        yield Footer()

    def on_mount(self) -> None:
        """Load cached scan results when mounted."""
        self.query_one("#scan_results_panel").border_title = tr("Keyword matches")
        self.query_one("#scan_match_detail", TextArea).border_title = tr(
            "Selected match · complete text"
        )
        self._setup_table()
        self._load_cached_results()

    def _setup_table(self) -> None:
        """Setup DataTable columns and styling."""
        table = self.query_one("#results_table", DataTable)
        table.add_columns(tr("Source"), tr("Content"), tr("Timestamp"))
        table.cursor_type = "row"

    def _load_cached_results(self) -> None:
        """Load cached scan results from keyword store."""
        instance_id = self._store_key()
        if not instance_id:
            self.app.notify(tr("Invalid instance ID"), severity="error")
            return

        self._results = self.app.keyword_store.get_results(instance_id)

        if self._results:
            self._populate_table()
            status = self.query_one("#scan_status", Static)
            status.update(trn(
                "[$text-success]Loaded {count} cached result[/$text-success]",
                "[$text-success]Loaded {count} cached results[/$text-success]",
                count=len(self._results),
            ))
        else:
            status = self.query_one("#scan_status", Static)
            status.update(tr("[$text-warning]No scan results. Run a scan first.[/$text-warning]"))

    def _populate_table(self) -> None:
        """Populate DataTable with scan results."""
        table = self.query_one("#results_table", DataTable)
        table.clear()

        def _s(x: str) -> str:
            if self.app.demo_mode and self.app.redaction_service:
                return self.app.redaction_service.scrub_stream(x)
            return x

        for result in self._results:
            source = _s(result.get('source', tr('Unknown')))
            content = result.get('content', '')
            timestamp = result.get('timestamp', '')

            # Truncate long content for display
            if len(content) > 100:
                content_display = content[:97] + "..."
            else:
                content_display = content

            # Replace newlines with spaces for table display
            content_display = _s(content_display.replace('\n', ' '))

            table.add_row(
                Text(inert_text(source)),
                Text(inert_text(content_display)),
                Text(inert_text(str(timestamp))),
            )
        self._show_match(table.cursor_row)

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        if event.data_table.id == "results_table":
            self._show_match(event.cursor_row)

    def _show_match(self, index: int) -> None:
        """Keep the complete selected result selectable without table truncation."""
        detail = self.query_one("#scan_match_detail", TextArea)
        if not 0 <= index < len(self._results):
            detail.load_text(tr("Select a keyword match to read its complete content."))
            return
        match = self._results[index]
        source = str(match.get("source", tr("Unknown")))
        timestamp = str(match.get("timestamp", ""))
        content = str(match.get("content", ""))
        document = inert_text(tr(
            "Source: {source}\nTimestamp: {timestamp}\n\n{content}",
            source=source, timestamp=timestamp, content=content,
        ))
        if self.app.demo_mode and self.app.redaction_service:
            document = self.app.redaction_service.scrub_stream(document)
        detail.load_text(document)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        """Handle button press events.

        Args:
            event: Button pressed event.
        """
        if event.button.id == "scan_button":
            self.action_scan_now()

    def action_scan_now(self) -> None:
        """Trigger a new scan for this instance."""
        status = self.query_one("#scan_status", Static)
        if not is_scannable(self._instance):
            state = self._instance.get('state')
            if state:
                status.update(tr(
                    "[$text-warning]Instance is {state}; only running servers can be scanned."
                    "[/$text-warning]",
                    state=escape(str(state)),
                ))
            else:
                status.update(tr(
                    "[$text-warning]Instance is not running; only running servers can be scanned."
                    "[/$text-warning]"
                ))
            return
        status.update(tr("[$text-warning]Scanning server...[/$text-warning]"))
        self.app.notify(tr("Starting server scan..."), severity="information")

        # exit_on_error=False: an unreachable server is reported in
        # on_worker_state_changed, it must not take the app down.
        self.run_worker(
            self.app.scan_service.scan_server(
                connection_instance(self.app, self._instance),
                self.app.ssh_service,
                self.app.connection_service
            ),
            name="scan_server",
            exclusive=True,
            exit_on_error=False,
        )

    def _store_key(self) -> str:
        """Keyword-store key: the real instance id, also in demo mode.

        The row's id is a stand-in in demo mode; "scan all" saves under the
        real one, so this screen must read and write the same key.
        """
        return real_instance_id(self.app, self._instance.get('id'))

    def _scrub(self, text: str) -> str:
        """Demo-mode scrub for text rendered outside ``app.notify``."""
        if self.app.demo_mode and self.app.redaction_service:
            return self.app.redaction_service.scrub_stream(text)
        return text

    def on_worker_state_changed(self, event: Worker.StateChanged) -> None:
        """Handle worker state changes.

        Args:
            event: Worker state changed event.
        """
        if event.worker.name == "scan_server":
            # The event's own state, not the worker's: a quick scan is already
            # finished when its first events arrive, and a scan replaced by a
            # newer one (cancelled) has nothing to report.
            if event.state in (WorkerState.SUCCESS, WorkerState.ERROR):
                status = self.query_one("#scan_status", Static)

                error = event.worker.error
                if error:
                    # The previous results stay cached and on screen.
                    if isinstance(error, ScanConnectionError):
                        # ssh's own message names the real host and user;
                        # demo mode shows only the reason category.
                        error_msg = error.describe(redact=bool(self.app.demo_mode))
                        status.update(tr(
                            "[$text-error]Could not connect:[/$text-error] {error}",
                            error=escape(error_msg),
                        ))
                        message = tr("Could not connect: {error}", error=error_msg)
                        severity = "warning"
                    else:
                        error_msg = self._scrub(str(error))
                        status.update(tr(
                            "[$text-error]Scan failed:[/$text-error] {error}",
                            error=escape(error_msg),
                        ))
                        message = tr("Scan failed: {error}", error=error_msg)
                        severity = "error"
                    self.app.notify(message, severity=severity, markup=False)
                else:
                    results = event.worker.result or []
                    self._results = results

                    # Save results to keyword store
                    instance_id = self._store_key()
                    if instance_id:
                        self.app.keyword_store.save_results(instance_id, results)

                    # Refresh both reading surfaces even when the scan is empty.
                    self._populate_table()
                    if results:
                        status.update(trn(
                            "[$text-success]Scan completed: {count} result found[/$text-success]",
                            "[$text-success]Scan completed: {count} results found[/$text-success]",
                            count=len(results),
                        ))
                        self.app.notify(
                            trn(
                                "Scan completed: {count} result",
                                "Scan completed: {count} results",
                                count=len(results),
                            ),
                            severity="information",
                        )
                    else:
                        status.update(tr(
                            "[$text-warning]Scan completed: No matches found[/$text-warning]"
                        ))
                        self.app.notify(tr("Scan completed: No matches found"), severity="information")

    def action_back(self) -> None:
        """Navigate back to previous screen."""
        self.app.pop_screen()
