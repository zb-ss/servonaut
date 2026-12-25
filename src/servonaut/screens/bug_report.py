"""Bug report screen — collect diagnostics, preview, and submit.

A regular Screen (not modal) so the persistent Sidebar stays visible
during the multi-step flow: consent -> collect -> preview -> submit.

Flow:
  1. on_mount pushes BugReportConsentModal.
  2. Consent returned -> worker collects diagnostics via BugReportService.
  3. Preview rendered into the Static widget; Submit button enabled.
  4. User edits title/description, optionally refreshes preview.
  5. Submit worker calls service.submit(); on success shows receipt.
"""

from __future__ import annotations

import logging
import webbrowser
from typing import Optional

from servonaut.i18n import tr, trc
from servonaut.utils.markup import escape_markup as _esc
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.widgets import Button, Footer, Input, Label, Static, TextArea

from servonaut.screens._binding_guard import check_action_passthrough
from servonaut.screens._demo_resolve import connection_instance
from servonaut.screens.bug_report_consent_modal import BugReportConsentModal
from servonaut.services.bug_report_service import (
    BugReportConsent,
    BugReportPayload,
    BugReportReceipt,
    BugReportSubmissionError,
)
from servonaut.widgets.safe_header import SafeHeader
from servonaut.widgets.workspace import WorkspaceControls, WorkspaceScreen

logger = logging.getLogger(__name__)


class BugReportScreen(WorkspaceScreen):
    """Multi-step screen for filing a bug report.

    Report details and accepted sharing choices sit beside the payload preview.
    Narrow workspaces stack these panes; status and submission actions remain
    outside their scrolling region.
    """

    CHAT_REFLOW = True
    # Content padding (4) plus the Edit consent / Refresh preview / Submit
    # row at the global button minimum with its right margins.
    CHAT_MIN_CONTENT_WIDTH = 58
    CONTENT_NARROW_WIDTH = 100
    AUTO_FOCUS = "#title"

    BINDINGS = [
        Binding("escape", "back", tr("Back"), show=True),
    ]

    DEFAULT_CSS = """
    BugReportScreen #main-layout {
        height: 1fr;
    }

    BugReportScreen #bug-report-content {
        padding: 1 2;
        height: 1fr;
        overflow-y: auto;
    }

    BugReportScreen #bug-title-header {
        height: auto;
        text-style: bold;
        color: $accent;
        margin-bottom: 1;
    }

    BugReportScreen .field-label {
        height: auto;
        text-style: bold;
        color: $accent;
        margin-top: 1;
    }

    BugReportScreen .field-help {
        height: auto;
        color: $text-muted;
        margin-bottom: 1;
    }

    BugReportScreen #title {
        margin-bottom: 1;
    }

    BugReportScreen #description {
        height: 8;
        margin-bottom: 1;
    }

    BugReportScreen #submission-error {
        height: auto;
        color: $error;
        background: $error 10%;
        padding: 1;
        margin-bottom: 1;
        display: none;
    }

    BugReportScreen #submission-error.visible {
        display: block;
    }

    BugReportScreen #diagnostics-status {
        height: auto;
        color: $text-muted;
        margin-bottom: 1;
    }

    BugReportScreen #btn-row {
        height: auto;
        margin-bottom: 1;
    }

    BugReportScreen #btn-row Button {
        margin-right: 1;
    }

    BugReportScreen #redact-warning {
        height: auto;
        color: $warning;
        margin-bottom: 1;
        display: none;
    }

    BugReportScreen #redact-warning.visible {
        display: block;
    }

    BugReportScreen #preview-scroll {
        height: 1fr;
        border: round $primary 50%;
    }

    BugReportScreen #preview {
        height: auto;
        padding: 1;
    }

    BugReportScreen #receipt-row {
        height: auto;
        margin-top: 1;
        display: none;
    }

    BugReportScreen #receipt-row.visible {
        display: block;
    }
    """

    def __init__(self) -> None:
        super().__init__()
        self._consent: Optional[BugReportConsent] = None
        self._payload: Optional[BugReportPayload] = None
        self._receipt: Optional[BugReportReceipt] = None

    def check_action(self, action: str, parameters: tuple) -> bool | None:
        if self.navigation_focused:
            return super().check_action(action, parameters)
        return check_action_passthrough(self, action, parameters)

    # ------------------------------------------------------------------
    # Compose
    # ------------------------------------------------------------------

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield WorkspaceControls(tr("Report a bug"))
        with Horizontal(id="main-layout", classes="workspace-chat-layout"):
            yield self.workspace_sidebar()
            with VerticalScroll(id="bug-report-content", classes="workspace-content"):
                yield Static(tr("Report a bug"), id="bug-title-header")
                yield Static(
                    tr("Describe the problem, check your sharing choices, then review the exact report."),
                    id="bug-report-intro",
                )
                with VerticalScroll(id="bug-report-workflow"):
                    with Horizontal(id="bug-report-panes"):
                        with Vertical(id="bug-report-form"):
                            yield Static(tr("Your report"), classes="bug-report-section-title")
                            yield Label(tr("Title"), classes="field-label")
                            yield Static(
                                tr("One sentence describing the problem (5-200 chars)."),
                                classes="field-help",
                            )
                            yield Input(
                                placeholder=tr("e.g. Crash when opening a log"),
                                id="title",
                            )
                            yield Label(tr("Description"), classes="field-label")
                            yield Static(
                                tr(
                                    "Include steps to reproduce, the expected result and what happened. "
                                    "Review attached diagnostics in the preview rather than pasting logs here."
                                ),
                                classes="field-help",
                            )
                            yield TextArea("", id="description")
                        with Vertical(id="bug-report-preview-panel"):
                            with Horizontal(classes="bug-report-review-heading"):
                                yield Static(tr("Sharing choices"), classes="bug-report-section-title")
                                yield Button(tr("Edit consent"), id="edit-consent", variant="default")
                            yield Static(
                                tr("Choose what to include in the consent dialog."),
                                id="consent-summary", markup=False,
                            )
                            with Horizontal(classes="bug-report-review-heading"):
                                yield Static(tr("Exact report preview"), classes="bug-report-section-title")
                                yield Button(tr("Refresh preview"), id="refresh-preview", variant="default")
                            yield Static(
                                tr("Refresh after editing your title or description."),
                                classes="field-help",
                            )
                            with VerticalScroll(id="preview-scroll"):
                                yield Static("", id="preview", markup=False)
                with Vertical(id="bug-report-submit-bar"):
                    with VerticalScroll(id="bug-report-feedback"):
                        yield Static(tr("Diagnostics: not collected yet"), id="diagnostics-status")
                        yield Static("", id="submission-error")
                        yield Static("", id="redact-warning")
                        yield Static("", id="receipt-row")
                    with Horizontal(id="btn-row"):
                        yield Static(tr("Review this report before submitting."), id="bug-report-submit-note")
                        yield Button(tr("Submit"), id="submit", variant="primary", disabled=True)
        yield Footer()

    # ------------------------------------------------------------------
    # Mount — immediately push consent modal
    # ------------------------------------------------------------------

    def on_mount(self) -> None:
        self.app.push_screen(
            BugReportConsentModal(),
            callback=self._on_consent_returned,
        )

    # ------------------------------------------------------------------
    # Consent callback
    # ------------------------------------------------------------------

    def _on_consent_returned(self, consent: Optional[BugReportConsent]) -> None:
        if consent is None:
            self.app.notify(tr("Bug report cancelled"), markup=False)
            self.app.pop_screen()
            return
        self._consent = consent
        self._render_consent_summary()
        self._start_collect()

    def _render_consent_summary(self) -> None:
        """Show the choices already accepted without changing their authority."""
        consent = self._consent
        if consent is None:
            return
        lines = (
            tr("Logs: included") if consent.include_logs else tr("Logs: excluded"),
            tr("Configuration: included")
            if consent.include_config else tr("Configuration: excluded"),
            tr("Anonymous provider counts: included")
            if consent.include_anonymous_telemetry
            else tr("Anonymous provider counts: excluded"),
            tr("Destination: GitHub issue draft")
            if consent.channel == "github" else tr("Destination: Servonaut support"),
        )
        self.query_one("#consent-summary", Static).update("\n".join(lines))

    # ------------------------------------------------------------------
    # Diagnostics collection
    # ------------------------------------------------------------------

    def _start_collect(self) -> None:
        status = self.query_one("#diagnostics-status", Static)
        status.update(tr("Diagnostics: collecting..."))
        self.run_worker(
            self._do_collect(),
            group="bug_report",
            name="collect_diagnostics",
        )

    async def _do_collect(self) -> None:
        service = getattr(self.app, "bug_report_service", None)
        status = self.query_one("#diagnostics-status", Static)
        if service is None:
            status.update(f"[$text-error]{tr('Bug report service not available.')}[/$text-error]")
            return
        try:
            # The real records: the service replaces every identifier they
            # hold, which it cannot do from demo-mode stand-ins.
            instances = [
                connection_instance(self.app, instance)
                for instance in getattr(self.app, "instances", None) or []
            ]
            dns = getattr(self.app, "ovh_dns_service", None)
            registry = getattr(self.app, "accounts", None)
            payload = service.collect_diagnostics(
                consent=self._consent,
                instances=instances,
                known_hosts=sorted(getattr(dns, "known_zones", None) or ()),
                accounts=registry.registered_account_labels() if registry is not None else (),
            )
            self._payload = payload

            # Warn about redacted categories
            redact_warning = self.query_one("#redact-warning", Static)
            if payload.redacted_categories_found:
                cats = trc("between items of a list", ", ").join(payload.redacted_categories_found)
                redact_warning.update(tr(
                    "WARNING: Detected and redacted: {categories} — "
                    "review preview to confirm before submitting.",
                    categories=cats,
                ))
                redact_warning.add_class("visible")
            else:
                redact_warning.remove_class("visible")

            status.update(tr("Diagnostics: collected — review the preview below."))
            self._refresh_preview()
            submit_btn = self.query_one("#submit", Button)
            submit_btn.disabled = False
        except Exception as exc:
            logger.error("Failed to collect diagnostics: %s", exc)
            failed = tr("Collection failed: {error}", error=_esc(str(exc)))
            status.update(f"[$text-error]{failed}[/$text-error]")

    # ------------------------------------------------------------------
    # Preview rendering
    # ------------------------------------------------------------------

    def _refresh_preview(self) -> None:
        """Re-render preview from current title/description without re-collecting."""
        service = getattr(self.app, "bug_report_service", None)
        if service is None or self._payload is None:
            return
        title = self.query_one("#title", Input).value
        description = self.query_one("#description", TextArea).text
        try:
            markdown = service.render_preview(
                payload=self._payload,
                title=title,
                description=description,
            )
            preview = self.query_one("#preview", Static)
            preview.update(markdown)
        except Exception as exc:
            logger.error("Failed to render preview: %s", exc)
            self.app.notify(
                tr("Preview render failed: {error}", error=exc),
                severity="warning",
                markup=False,
            )

    # ------------------------------------------------------------------
    # Submit
    # ------------------------------------------------------------------

    async def _do_submit(self) -> None:
        service = getattr(self.app, "bug_report_service", None)
        if service is None:
            self.app.notify(tr("Bug report service not available."), severity="error", markup=False)
            return

        title = self.query_one("#title", Input).value.strip()
        if not title:
            self.app.notify(tr("Title is required"), severity="warning", markup=False)
            return

        description = self.query_one("#description", TextArea).text

        status = self.query_one("#diagnostics-status", Static)
        status.update(tr("Submitting..."))
        self._clear_submission_error()

        # Disable submit to prevent double-clicks
        submit_btn = self.query_one("#submit", Button)
        submit_btn.disabled = True

        try:
            receipt = await service.submit(
                payload=self._payload,
                consent=self._consent,
                title=title,
                description=description,
            )
            self._receipt = receipt
            self._show_receipt(receipt)
        except BugReportSubmissionError as exc:
            logger.error("Bug report submission error: %s", exc)
            status.update(tr("Diagnostics: collected — submission failed, try again."))
            submit_btn.disabled = False
            self._show_submission_error(str(exc))
        except Exception as exc:
            logger.error("Unexpected submission error: %s", exc)
            status.update(tr("Diagnostics: collected — submission failed, try again."))
            submit_btn.disabled = False
            self._show_submission_error(tr("Submission failed: {error}", error=exc))

    def _show_submission_error(self, message: str) -> None:
        """Pin the error message inline AND surface a toast.

        The toast fades; the inline panel stays so the user can read /
        copy the reason after they look back at the screen.
        """
        try:
            err = self.query_one("#submission-error", Static)
            err.update(_esc(message))
            err.add_class("visible")
        except Exception:  # pragma: no cover — defensive query
            pass
        self.app.notify(message, severity="error", markup=False, timeout=10)

    def _clear_submission_error(self) -> None:
        try:
            err = self.query_one("#submission-error", Static)
            err.remove_class("visible")
            err.update("")
        except Exception:
            pass

    def _show_receipt(self, receipt: BugReportReceipt) -> None:
        """Swap buttons area to success state and open URL if applicable."""
        status = self.query_one("#diagnostics-status", Static)
        status.update(f"[$text-success]{tr('Bug report submitted.')}[/$text-success]")

        btn_row = self.query_one("#btn-row", Horizontal)
        btn_row.remove()
        self.query("#edit-consent, #refresh-preview").remove()

        receipt_row = self.query_one("#receipt-row", Static)
        receipt_row.add_class("visible")

        if receipt.channel == "github":
            opened = tr("Opened GitHub issue draft in your browser — review and click Submit.")
            receipt_row.update("\n".join((opened, tr("URL: {url}", url=_esc(receipt.url)))))
            webbrowser.open(receipt.url)
            self.app.notify(opened, markup=False)
        else:
            submitted = tr(
                "Submitted as report {report} — {url}",
                report=receipt.report_id,
                url=receipt.url,
            )
            receipt_row.update(_esc(submitted))
            self.app.notify(submitted, markup=False)

        # Mount a Back button below the receipt row
        self.query_one("#bug-report-content", VerticalScroll).mount(
            Button(tr("Back"), id="back", variant="default")
        )

    # ------------------------------------------------------------------
    # Event handlers
    # ------------------------------------------------------------------

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "edit-consent":
            self.app.push_screen(
                BugReportConsentModal(),
                callback=self._on_re_consent,
            )
        elif event.button.id == "refresh-preview":
            self._refresh_preview()
        elif event.button.id == "submit":
            self.run_worker(
                self._do_submit(),
                group="bug_report",
                name="submit_bug_report",
            )
        elif event.button.id == "back":
            self.app.pop_screen()

    def _on_re_consent(self, consent: Optional[BugReportConsent]) -> None:
        """Handle consent returned from the re-open modal."""
        if consent is None:
            # User cancelled re-consent; keep existing consent.
            return
        self._consent = consent
        self._render_consent_summary()
        self._payload = None
        # Disable submit until new diagnostics are collected.
        try:
            submit_btn = self.query_one("#submit", Button)
            submit_btn.disabled = True
        except Exception:
            pass
        self._start_collect()

    # ------------------------------------------------------------------
    # Actions
    # ------------------------------------------------------------------

    def action_back(self) -> None:
        self.app.pop_screen()
