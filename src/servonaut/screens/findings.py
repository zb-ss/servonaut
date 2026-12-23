"""Findings inbox + detail — thin renderer for proactive monitoring.

Two screens:

- :class:`FindingsScreen` — the findings inbox. Fleet-wide when opened
  from the sidebar, instance-scoped when opened from
  :class:`ServerActionsScreen` (pass the instance dict). Lists finding
  cards from the gated API, cycles status/severity filters, and
  triggers manual scans with live SSE progress.
- :class:`FindingDetailScreen` — one finding: description, evidence,
  and remediation options (DISPLAY-ONLY — the CLI never executes a
  remediation; execution is a future server-driven capability), plus
  the triage actions (acknowledge / resolve / suppress).

Pinned invariants:

- The CLI renders cards and calls the API. It never computes, detects,
  or analyses anything — all of that is server-side and must stay out
  of this public repository.
- Findings are server-controlled data: every string is passed through
  ``escape_markup`` before interpolation into Rich markup, and
  ``notify(..., markup=False)`` is used whenever a server string or
  exception is embedded.
- The free tier gets the upgrade card (mirrors the secrets screen),
  driven by the ``proactive_monitoring`` entitlement flag locally and
  by the server's 402 authoritatively.
"""
from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Union

from servonaut.utils.markup import escape_markup as escape
from rich.cells import cell_len
from textual.binding import Binding
from textual.app import ComposeResult
from textual.containers import Container, Horizontal, Vertical, VerticalScroll
from textual.content import Content
from textual.widgets import Button, DataTable, Footer, Static

from servonaut.i18n import tr, trc
from servonaut.screens._binding_guard import check_action_passthrough
from servonaut.screens._button_keys import ButtonKeysMixin
from servonaut.screens._browser import open_browser_url
from servonaut.screens._compact_actions import sync_compact_buttons
from servonaut.screens._demo_resolve import connection_instance
from servonaut.screens._provider_accounts import UnknownAccountError, registry_for
from servonaut.screens._remediation_params import ParamChoiceSpec, choice_spec
from servonaut.services.findings_service import (
    FINDING_SEVERITIES,
    FINDING_STATUSES,
    DEFAULT_PAGE_SIZE,
)
from servonaut.services.plan_labels import PRICING_URL
from servonaut.utils.instance_resolver import (
    AmbiguousInstanceError,
    display_name,
    is_aws_row,
    resolve_unique,
)
from servonaut.utils.markup import literal, message_content
from servonaut.utils.text_fit import cut
from servonaut.widgets.planned_table import PlannedTable, plannable_width
from servonaut.utils.theme_text import rebuild_keeping_cursor, themed_text
from servonaut.widgets.action_button import ActionButton, ActionRow
from servonaut.widgets.safe_header import SafeHeader
from servonaut.widgets.segmented_choice import SegmentedChoice
from servonaut.widgets.workspace import WorkspaceControls, WorkspaceScreen

logger = logging.getLogger(__name__)

# App-level pointers (not per-render strings) — one-line patch if the
# docs page ever moves. The server's 402 payload carries its own
# upgrade_url/doc_url which take precedence when present.
_DOCS_URL = "https://servonaut.dev/docs/proactive-monitoring"

# Severity / status → the theme style they are shown in.
_SEVERITY_STYLE: Dict[str, str] = {
    "critical": "bold $text-error",
    "high": "$text-error",
    "medium": "$text-warning",
    "low": "$text-accent",
    "info": "dim",
}

_STATUS_STYLE: Dict[str, str] = {
    "detected": "$text-warning",
    "acked": "$text-accent",
    "remediating": "$text-primary",
    "resolved": "$text-success",
    "suppressed": "dim",
}

# Severities and states as the screen words them; others are shown as sent.
_SEVERITY_WORDS: Dict[str, str] = {
    "critical": trc("finding severity", "critical"),
    "high": trc("finding severity", "high"),
    "medium": trc("finding severity", "medium"),
    "low": trc("finding severity", "low"),
    "info": trc("finding severity", "info"),
}
_STATUS_WORDS: Dict[str, str] = {
    "detected": trc("finding state", "detected"),
    "acked": trc("finding state", "acked"),
    "remediating": trc("finding state", "remediating"),
    "resolved": trc("finding state", "resolved"),
    "suppressed": trc("finding state", "suppressed"),
}
_MARKED = {
    "detected": tr("Finding marked detected."),
    "acked": tr("Finding marked acked."),
    "remediating": tr("Finding marked remediating."),
    "resolved": tr("Finding marked resolved."),
    "suppressed": tr("Finding marked suppressed."),
}

# Severity order for the summary line, worst first.
_SEVERITY_ORDER = tuple(reversed(FINDING_SEVERITIES))


def redact_demo_text(app, value: str) -> str:
    """Demo-mode scrub for server-authored strings (titles, evidence).

    Findings content describes the user's servers and can carry
    hostnames / IPs — run it through the demo redaction pipeline before
    it reaches the screen when demo mode is on.
    """
    rs = getattr(app, "redaction_service", None)
    if getattr(app, "demo_mode", False) and rs is not None:
        try:
            return rs.scrub_stream(value)
        except Exception:  # noqa: BLE001 — redaction is best-effort
            return value
    return value


def redact_demo_instance(app, value: str) -> str:
    """Demo-mode redaction for instance identifiers."""
    rs = getattr(app, "redaction_service", None)
    if getattr(app, "demo_mode", False) and rs is not None:
        try:
            return rs.redact_instance_id(value)
        except Exception:  # noqa: BLE001 — redaction is best-effort
            return value
    return value


def _instance_label(app, instance_id: str) -> str:
    """Best-effort server name for an instance id from the shared list."""
    for inst in getattr(app, "instances", None) or []:
        if inst.get("id") == instance_id:
            name = display_name(inst)
            if name:
                return name
    return instance_id


def evidence_lines(evidence: Any) -> List[str]:
    """Flatten a finding's evidence payload into display lines.

    The wire contract says bounded strings, but live findings also ship
    dict-shaped evidence (``{key: [lines] | scalar}``) — render both,
    plus a bare scalar, rather than silently dropping the card.
    """
    if isinstance(evidence, list):
        return [str(item) for item in evidence]
    if isinstance(evidence, dict):
        lines: List[str] = []
        for key, value in evidence.items():
            if isinstance(value, list):
                lines.append(f"{key}:")
                lines.extend(f"  {item}" for item in value)
            else:
                lines.append(f"{key}: {value}")
        return lines
    if evidence:
        return [str(evidence)]
    return []


def _recon_note(recon: Any) -> str:
    """Human note for the additive scan ``recon`` block.

    When the server used the box's memory profile to select detectors,
    say so — a thin result then explains itself ("stack-aware" beats
    "why did it only run two detectors?").
    """
    if not isinstance(recon, dict) or not recon.get("profile_used"):
        return ""
    note = tr("stack-aware scan")
    skipped = recon.get("skipped_by_recon")
    if isinstance(skipped, list) and skipped:
        note = tr(
            "stack-aware scan ({total} detector(s) not applicable to this stack)",
            total=len(skipped),
        )
    return f" · {note}"


def _word(words: Dict[str, str], value: str, unknown: str) -> str:
    return words.get(value, value) if value else unknown


def _column_width(width: int, words: Dict[str, str]) -> int:
    """*width*, or more when a translated word needs it."""
    longest = max(map(cell_len, words.values()))
    return max(width, longest) if longest > max(map(len, words)) else width


def _severity_markup(severity: str) -> Content:
    """*severity* in its colour, as literal content (not for a table cell)."""
    word = _word(_SEVERITY_WORDS, severity, trc("finding severity", "unknown"))
    return literal(word, _SEVERITY_STYLE.get(severity, ""))


def _status_markup(status: str) -> Content:
    """*status* in its colour, as literal content (not for a table cell)."""
    word = _word(_STATUS_WORDS, status, trc("finding state", "unknown"))
    return literal(word, _STATUS_STYLE.get(status, ""))


# Below this many cells the inbox drops its detector column and trims the rest.
_NARROW_TABLE_WIDTH = 116


def _undone_since(last_revert: Any, remediation: Dict[str, Any]) -> bool:
    """Whether *last_revert* is a live Undo that succeeded after *remediation*."""
    if not isinstance(last_revert, dict):
        return False
    if last_revert.get("status") != "succeeded" or last_revert.get("dry_run") is True:
        return False
    undone = _instant(last_revert.get("dispatched_at"))
    applied = _instant(remediation.get("dispatched_at"))
    if undone is None or applied is None:
        # An Undo can only follow a remediation, so without both times the
        # succeeded Undo is taken to be of the remediation on record.
        return True
    return undone >= applied


def _instant(value: Any) -> Optional[datetime]:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


class FindingsScreen(ButtonKeysMixin, WorkspaceScreen):
    """Findings inbox — fleet-wide, or scoped to one instance."""

    # The default would be the state body, which is hidden while the table shows.
    AUTO_FOCUS = "#findings_table"
    CHAT_REFLOW = True
    CHAT_MIN_CONTENT_WIDTH = 104
    CONTENT_NARROW_WIDTH = 120

    BINDINGS = [
        Binding("escape", "back", tr("Back"), show=True),
        Binding("r", "refresh", tr("Refresh"), show=True),
        Binding("s", "scan_now", tr("Scan now"), show=True),
        Binding("enter", "open_selected", trc("verb", "Open"), show=True),
        Binding("f", "cycle_status", tr("Status filter"), show=True),
        Binding("v", "cycle_severity", tr("Severity filter"), show=True),
        Binding("n", "next_page", tr("Next page"), show=False),
        Binding("p", "prev_page", tr("Previous page"), show=False),
        Binding("u", "open_upgrade", tr("Upgrade"), show=False),
        Binding("o", "open_docs", tr("Docs"), show=False),
        Binding("l", "open_login", tr("Sign in"), show=False),
        # The relay bridge row is hidden unless the relay is down; the keys follow it.
        Binding("c", "press_button('btn_findings_reconnect_relay')", tr("Reconnect relay"), show=True),
        Binding("t", "press_button('btn_findings_relay_settings')", tr("Relay settings"), show=True),
    ]

    # Actions that only make sense when the findings table is active —
    # hidden from the footer (and inert) on the sign-in / upgrade /
    # unavailable cards so the UI never advertises a dead key.
    _DATA_ACTIONS = frozenset({
        "scan_now", "cycle_status", "cycle_severity", "open_selected",
        "next_page", "prev_page",
    })

    def check_action(self, action: str, parameters: tuple) -> bool | None:
        if action == "press_button":
            return super().check_action(action, parameters)
        if action in self._DATA_ACTIONS and self._gate_state != "active":
            return False
        if action == "open_upgrade" and self._gate_state != "upgrade":
            return False
        if action == "open_login" and self._gate_state != "unauth":
            return False
        if self.navigation_focused:
            return super().check_action(action, parameters)
        return check_action_passthrough(self, action, parameters)

    def __init__(self, instance: Optional[dict] = None) -> None:
        """``instance``: scope the inbox to one server (from
        ServerActionsScreen); ``None`` renders the fleet-wide inbox."""
        super().__init__()
        # Which state the gate resolved to: loading | unauth | upgrade |
        # unavailable | active. Drives check_action's binding gating.
        self._gate_state = "loading"
        self._instance = instance
        self._rows: List[Dict[str, Any]] = []
        self._total = 0
        self._offset = 0
        # None = no filter; cycled via ``f`` / ``v``.
        self._status_filter: Optional[str] = None
        self._severity_filter: Optional[str] = None
        self._scanning = False
        # Server-supplied upgrade URL from a 402 (takes precedence over
        # the static pricing pointer when present).
        self._upgrade_url_override: Optional[str] = None

    # ------------------------------------------------------------------
    # Compose / mount
    # ------------------------------------------------------------------

    def compose(self) -> ComposeResult:
        scope = Content("")
        if self._instance is not None:
            name = self._display_name(self._instance)
            scope = Content.assemble(" — ", literal(name, "dim"))
        yield SafeHeader()
        yield WorkspaceControls(tr("Findings"))
        with Horizontal(id="main-layout", classes="workspace-chat-layout"):
            yield self.workspace_sidebar()
            with Container(id="findings_container", classes="workspace-content"):
                yield Horizontal(
                    Static(
                        Content.assemble(literal(tr("Monitoring findings"), "bold"), scope),
                        id="findings_title",
                        classes="screen-title",
                    ),
                    Static("", id="findings_status_pill"),
                    id="findings_heading",
                )
                yield Static(
                    tr(
                        "Scans run in the Servonaut cloud over your connected relay. "
                        "Review evidence and triage findings for this server."
                    )
                    if self._instance is not None else
                    tr(
                        "Scans run in the Servonaut cloud over your connected relay. "
                        "Review evidence and triage findings across your servers."
                    ),
                    id="findings_subtitle",
                )
                yield Static("", id="findings_progress", classes="hidden")
                yield VerticalScroll(id="findings_state_body", classes="hidden")
                yield ActionRow(
                    ActionButton(tr("Reconnect relay"), "c", short=trc("short button label", "Reconnect"), role="primary", id="btn_findings_reconnect_relay"),
                    ActionButton(tr("Relay settings"), "t", short=tr("Relay"), id="btn_findings_relay_settings"),
                    id="findings_relay_bridge",
                    classes="hidden",
                )
                with Horizontal(id="findings_triage_workspace"):
                    yield ActionRow(
                        ActionButton(tr("Scan now"), "s", role="primary", id="btn_findings_scan"),
                        ActionButton(tr("Refresh"), "r", id="btn_findings_refresh"),
                        ActionButton(trc("verb", "Open"), "enter", id="btn_findings_open"),
                        ActionButton(tr("Status filter"), "f", short=tr("Status"), id="btn_findings_status_filter"),
                        ActionButton(tr("Severity filter"), "v", short=tr("Severity"), id="btn_findings_severity_filter"),
                        id="findings_actions",
                    )
                    yield Container(
                        Static("", id="findings_filter_line"),
                        PlannedTable(id="findings_table"),
                        id="findings_table_card",
                    )
        yield Footer()

    def _add_columns(self, table: DataTable, *, narrow: bool) -> None:
        """The inbox columns; a narrow content area drops the detector and trims the rest."""
        table.add_column(
            tr("Severity"), key="severity",
            width=_column_width(9 if narrow else 10, _SEVERITY_WORDS),
        )
        table.add_column(
            tr("Status"), key="status",
            width=_column_width(10 if narrow else 12, _STATUS_WORDS),
        )
        if self._instance is None:
            table.add_column(tr("Instance"), key="instance", width=16 if narrow else 22)
        if not narrow:
            table.add_column(tr("Detector"), key="detector", width=18)
        table.add_column(tr("Title"), key="title", width=28 if narrow else None)
        table.add_column(tr("Detected"), key="detected", width=10 if narrow else 16)

    def _sync_columns(self) -> None:
        """Choose the columns from the table's own width; rebuild only on a change."""
        table = self.query_one("#findings_table", DataTable)
        narrow = 0 < plannable_width(table) < _NARROW_TABLE_WIDTH
        if narrow == getattr(self, "_narrow_columns", False):
            return
        self._narrow_columns = narrow
        table = self.query_one("#findings_table", DataTable)
        table.clear(columns=True)
        self._add_columns(table, narrow=narrow)
        if self._rows:
            self._populate_table()

    def _restyle_rows(self, _theme: Any = None) -> None:
        """Cells carry theme colours fixed at add time: rebuild on a theme change."""
        if self._rows:
            self.call_after_refresh(
                rebuild_keeping_cursor,
                self.query_one("#findings_table", DataTable),
                self._populate_table,
            )

    def on_mount(self) -> None:
        self.app.theme_changed_signal.subscribe(self, self._restyle_rows)
        self.query_one("#findings_table_card").border_title = tr("Findings inbox")
        table = self.query_one("#findings_table", DataTable)
        table.cursor_type = "row"
        self._narrow_columns = False
        self._add_columns(table, narrow=False)
        table.set_plan_handler(self._sync_columns)
        self._render_gate()

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _display_name(instance: dict) -> str:
        return str(
            instance.get("name") or instance.get("id") or trc("unnamed server", "unknown")
        )

    @property
    def _instance_id(self) -> Optional[str]:
        """Real id of the scoped server; the row may carry demo-mode fakes."""
        if self._instance is None:
            return None
        real = connection_instance(self.app, self._instance)
        return str(real.get("id") or real.get("name") or "")

    def _instance_label(self, instance_id: str) -> str:
        """Best-effort name for an instance id from the shared list."""
        return _instance_label(self.app, instance_id)

    def _card(
        self,
        title: str,
        *children,
        primary: bool = False,
        warning: bool = False,
    ) -> Container:
        classes = "findings_card"
        if primary:
            classes += " findings_card_primary"
        elif warning:
            classes += " findings_card_warning"
        return Container(
            Static(title, classes="findings_card_title"),
            Vertical(*children, classes="findings_card_body"),
            classes=classes,
        )

    def sync_workspace_controls(self) -> None:
        super().sync_workspace_controls()
        sync_compact_buttons(self)

    def _set_relay_bridge(self, show: bool) -> None:
        bridge = self.query_one("#findings_relay_bridge", ActionRow)
        bridge.set_class(not show, "hidden")
        if show:
            sync_compact_buttons(self)
        self.refresh_bindings()

    def _show_state_body(self, show: bool) -> None:
        """Toggle between the state-card body and the findings table."""
        state = self.query_one("#findings_state_body", VerticalScroll)
        table_card = self.query_one("#findings_table_card", Container)
        actions = self.query_one("#findings_actions", Horizontal)
        state.set_class(not show, "hidden")
        table_card.display = not show
        actions.display = not show
        self.query_one("#findings_triage_workspace").display = not show
        if show:
            state.remove_children()
        self.call_after_refresh(self._refocus_shown_part)

    def _refocus_shown_part(self) -> None:
        """Rescue a focus that is lost or hidden; leave a visible choice alone."""
        focused = self.focused
        if focused is not None and all(
            node.display for node in focused.ancestors_with_self
        ):
            return
        shown = "#findings_state_body" if self._gate_state != "active" else "#findings_table"
        self.query_one(shown).focus()

    # ------------------------------------------------------------------
    # Gate + state cards
    # ------------------------------------------------------------------

    def _render_gate(self) -> None:
        """Decide which state to render, then load if entitled.

        Local entitlement knowledge is the fast path; the server's 402
        stays authoritative (a stale cache that says "entitled" just
        means one API call that lands on the upgrade card anyway).
        """
        pill = self.query_one("#findings_status_pill", Static)
        auth = getattr(self.app, "auth_service", None)
        svc = getattr(self.app, "findings_service", None)

        if auth is None or not getattr(auth, "is_authenticated", False):
            self._set_gate_state("unauth")
            self._render_unauthenticated(pill)
            return
        if not auth.has_feature("proactive_monitoring"):
            self._set_gate_state("upgrade")
            self._render_upgrade(pill, reason=None)
            return
        if svc is None:
            self._set_gate_state("unavailable")
            pill.update(tr("[bold $text-error]✕ Unavailable[/bold $text-error]"))
            self._show_state_body(True)
            self.query_one("#findings_state_body", VerticalScroll).mount(
                self._card(
                    tr("Unavailable"),
                    Static(
                        tr(
                            "Findings need the API client (httpx). Install "
                            "with: {command} and sign in.",
                            command=escape("pip install 'servonaut[pro]'"),  # not-ui: command
                        ),
                    ),
                    warning=True,
                ),
            )
            return
        self._set_gate_state("active")
        self._set_relay_bridge(False)
        self._show_state_body(False)
        self.action_refresh()

    def _set_gate_state(self, state: str) -> None:
        """Record the gate state and re-evaluate footer bindings."""
        self._gate_state = state
        self.refresh_bindings()

    def _render_unauthenticated(self, pill: Static) -> None:
        pill.update(tr("[bold $text-warning]⚪ Not signed in[/bold $text-warning]"))
        self._show_state_body(True)
        body = self.query_one("#findings_state_body", VerticalScroll)
        body.mount(self._card(
            tr("Sign in required"),
            Static(
                tr(
                    "Sign in to your Servonaut account to see proactive "
                    "monitoring findings for your fleet."
                ),
            ),
            primary=True,
        ))
        body.mount(self._card(
            tr("Actions"),
            ActionRow(
                ActionButton(tr("Open login"), "l", role="primary", id="btn_findings_login"),
                ActionButton(tr("Open docs"), "o", id="btn_findings_docs"),
            ),
        ))
        sync_compact_buttons(self)

    def _render_upgrade(self, pill: Static, reason: Optional[str]) -> None:
        """Free-tier empty state — mirrors the secrets upgrade card."""
        pill.update(tr("[bold $text-warning]⚠ Upgrade required[/bold $text-warning]"))
        self._show_state_body(True)
        body = self.query_one("#findings_state_body", VerticalScroll)
        detectors = tr(
            "Server-side detectors scan your fleet over your "
            "connected relay."
        )
        cards = tr(
            "Findings arrive as triageable cards with suggested "
            "remediations."
        )
        children = [
            Static(
                tr(
                    "Proactive monitoring is available on the Solo and "
                    "Teams plans."
                ),
            ),
            Static(f"  • {detectors}"),
            Static(f"  • {cards}"),
        ]
        if reason:
            children.append(Static(
                literal(reason, "dim"),
                classes="findings_card_note",
            ))
        body.mount(self._card(tr("Upgrade required"), *children, primary=True))
        body.mount(self._card(
            tr("Actions"),
            ActionRow(
                ActionButton(tr("Open pricing"), "u", role="primary", id="btn_findings_upgrade"),
                ActionButton(tr("Open docs"), "o", id="btn_findings_docs"),
            ),
        ))
        sync_compact_buttons(self)

    def _handle_payment_required(self, exc: Any) -> None:
        """Server said 402 — authoritative upgrade card."""
        self._upgrade_url_override = getattr(exc, "upgrade_url", "") or None
        self._set_gate_state("upgrade")
        pill = self.query_one("#findings_status_pill", Static)
        self._render_upgrade(pill, reason=str(exc))

    # ------------------------------------------------------------------
    # Load / populate
    # ------------------------------------------------------------------

    def action_refresh(self) -> None:
        if self._gate_state != "active":
            # From a card state, refresh re-evaluates the whole gate —
            # sign-in or a plan upgrade takes effect without leaving
            # and re-entering the screen.
            self._render_gate()
            return
        self.run_worker(
            self._load_worker(),
            name="findings_load",
            group="findings_load",
            exclusive=True,
        )

    async def _load_worker(self) -> None:
        from servonaut.services.api_client import APIError, PaymentRequiredError

        svc = getattr(self.app, "findings_service", None)
        if svc is None:
            return
        pill = self.query_one("#findings_status_pill", Static)
        pill.update(tr("[dim]Loading findings…[/dim]"))
        try:
            payload = await svc.list_findings(
                instance=self._instance_id,
                status=self._status_filter,
                severity=self._severity_filter,
                limit=DEFAULT_PAGE_SIZE,
                offset=self._offset,
            )
        except PaymentRequiredError as exc:
            self._handle_payment_required(exc)
            return
        except APIError as exc:
            pill.update(tr("[bold $text-error]✕ Load failed[/bold $text-error]"))
            self.app.notify(
                tr("Could not load findings: {error}", error=exc),
                severity="error", markup=False,
            )
            return
        except Exception as exc:  # noqa: BLE001 — network layer surprises
            logger.exception("Findings load failed: %s", exc)
            pill.update(tr("[bold $text-error]✕ Load failed[/bold $text-error]"))
            self.app.notify(
                tr("Could not load findings: {error}", error=exc),
                severity="error", markup=False,
            )
            return

        self._set_relay_bridge(False)
        self._show_state_body(False)
        self._rows = list(payload.get("findings") or [])
        try:
            self._total = int(payload.get("total") or len(self._rows))
        except (TypeError, ValueError):
            self._total = len(self._rows)
        self._populate_table()

    def refresh_after_demo_toggle(self) -> None:
        """Redraw the fetched findings for the new demo-mode state."""
        if self._rows:
            self._populate_table()

    def _populate_table(self) -> None:
        table = self.query_one("#findings_table", DataTable)
        table.clear()
        for finding in self._rows:
            severity = str(finding.get("severity") or "")
            status = str(finding.get("status") or "")
            detector = themed_text(self.app, cut(str(finding.get("detector") or ""), 18))
            title = themed_text(self.app, redact_demo_text(
                self.app, str(finding.get("title") or tr("(untitled)")),
            ))
            narrow = getattr(self, "_narrow_columns", False)
            stamp = str(finding.get("detected_at") or "")
            detected = themed_text(self.app, stamp[:10] if narrow else stamp[:16].replace("T", " "))
            if narrow and len(title.plain) > 28:
                title = themed_text(self.app, title.plain[:27] + "…")
            row = [
                themed_text(
                    self.app,
                    _word(_SEVERITY_WORDS, severity, trc("finding severity", "unknown")),
                    _SEVERITY_STYLE.get(severity, ""),
                ),
                themed_text(
                    self.app,
                    _word(_STATUS_WORDS, status, trc("finding state", "unknown")),
                    _STATUS_STYLE.get(status, ""),
                ),
            ]
            if self._instance is None:
                instance_id = str(finding.get("instance_id") or "")
                label = redact_demo_instance(
                    self.app, self._instance_label(instance_id),
                )
                row.append(themed_text(
                    self.app, cut(label, 16 if getattr(self, "_narrow_columns", False) else 22),
                ))
            row.extend([title, detected] if getattr(self, "_narrow_columns", False) else [detector, title, detected])
            table.add_row(*row)
        self._update_pill()
        self._update_filter_line()

    def _update_pill(self) -> None:
        pill = self.query_one("#findings_status_pill", Static)
        if not self._rows:
            pill.update(tr("[$text-success]● No findings — all clear[/$text-success]"))
            return
        counts: Dict[str, int] = {}
        for finding in self._rows:
            sev = str(finding.get("severity") or "unknown")
            counts[sev] = counts.get(sev, 0) + 1
        parts = [
            Content.assemble(_severity_markup(sev), f" {counts[sev]}")
            for sev in _SEVERITY_ORDER if sev in counts
        ]
        for sev in counts:
            if sev not in FINDING_SEVERITIES:
                parts.append(Content.assemble(literal(sev), f" {counts[sev]}"))
        pill.update(Content.assemble(
            Content("  ").join(parts),
            literal(f"  · {tr('{total} total', total=self._total)}", "dim"),
        ))

    def _update_filter_line(self) -> None:
        line = self.query_one("#findings_filter_line", Static)
        every = trc("finding filter", "all")
        status = _word(_STATUS_WORDS, self._status_filter or "", every)
        severity = _word(_SEVERITY_WORDS, self._severity_filter or "", every)
        shown = len(self._rows)
        start = self._offset + 1 if shown else 0
        end = self._offset + shown
        line.update(tr(
            "[dim]status: [b]{status}[/b] · severity: "
            "[b]{severity}[/b] · showing {start}–{end} of "
            "{total} ([b]{status_key}[/b]/[b]{severity_key}[/b] filter, "
            "[b]{next_key}[/b]/[b]{previous_key}[/b] page)[/dim]",
            status=escape(status), severity=escape(severity),
            start=start, end=end, total=self._total,
            status_key="f", severity_key="v", next_key="n", previous_key="p",
        ))

    # ------------------------------------------------------------------
    # Filters + paging
    # ------------------------------------------------------------------

    def action_cycle_status(self) -> None:
        cycle: List[Optional[str]] = [None, *FINDING_STATUSES]
        idx = cycle.index(self._status_filter)
        self._status_filter = cycle[(idx + 1) % len(cycle)]
        self._offset = 0
        self.action_refresh()

    def action_cycle_severity(self) -> None:
        cycle: List[Optional[str]] = [None, *reversed(FINDING_SEVERITIES)]
        idx = cycle.index(self._severity_filter)
        self._severity_filter = cycle[(idx + 1) % len(cycle)]
        self._offset = 0
        self.action_refresh()

    def action_next_page(self) -> None:
        if self._offset + DEFAULT_PAGE_SIZE < self._total:
            self._offset += DEFAULT_PAGE_SIZE
            self.action_refresh()

    def action_prev_page(self) -> None:
        if self._offset > 0:
            self._offset = max(0, self._offset - DEFAULT_PAGE_SIZE)
            self.action_refresh()

    # ------------------------------------------------------------------
    # Scan now (+ SSE progress)
    # ------------------------------------------------------------------

    def action_scan_now(self) -> None:
        if self._scanning:
            self.app.notify(tr("A scan is already running."), severity="warning")
            return
        self.run_worker(
            self._scan_worker(),
            name="findings_scan",
            group="findings_scan",
            exclusive=True,
        )

    def _set_progress(self, markup: Union[str, Content, None]) -> None:
        progress = self.query_one("#findings_progress", Static)
        if markup is None:
            progress.update("")
            progress.add_class("hidden")
        else:
            progress.update(markup)
            progress.remove_class("hidden")

    async def _scan_worker(self) -> None:
        from servonaut.services.api_client import APIError, PaymentRequiredError
        from servonaut.services.ai_sse import SSEStreamDead, SSEStreamError

        svc = getattr(self.app, "findings_service", None)
        if svc is None:
            return
        self._scanning = True
        self._set_relay_bridge(False)
        self._set_progress(tr("[$text-accent]Scan requested…[/$text-accent]"))
        # CONTRACT: GET /scan/stream is the SSE VARIANT of the scan —
        # opening it STARTS a scan and streams that scan's own progress.
        # It is NOT a passive observer, so scan-now uses the stream XOR
        # the buffered POST — never both (two calls would launch two
        # scans, take two concurrency slots, and spend budget twice).
        try:
            try:
                await self._scan_via_stream(svc)
            except RuntimeError:
                # SSE machinery unavailable (httpx-sse not installed) —
                # run the buffered POST variant instead.
                await self._scan_via_post(svc)
        except PaymentRequiredError as exc:
            # 402 on the scan path can also mean "monitoring budget
            # exhausted" — notify rather than replacing a working list
            # with the upgrade card.
            self.app.notify(str(exc), severity="warning", markup=False)
        except (SSEStreamError, APIError) as exc:
            code = getattr(exc, "code", "")
            message = getattr(exc, "message", "") or str(exc)
            if code == "cli_not_connected":
                self._set_relay_bridge(True)
                self.app.notify(
                    message
                    or tr(
                        "Connect your CLI ({command}) to enable monitoring.",
                        command="servonaut connect",  # not-ui: command
                    ),
                    severity="warning", markup=False,
                )
            else:
                self.app.notify(
                    tr("Scan failed: {error}", error=message),
                    severity="error", markup=False,
                )
        except SSEStreamDead:
            self.app.notify(
                tr(
                    "Scan stream went silent — the scan may still be running "
                    "server-side. Refresh in a minute to see its findings."
                ),
                severity="warning",
            )
        except Exception as exc:  # noqa: BLE001
            logger.exception("Findings scan failed: %s", exc)
            self.app.notify(
                tr("Scan failed: {error}", error=exc), severity="error", markup=False,
            )
        finally:
            self._scanning = False
            self._set_progress(None)

    async def _scan_via_stream(self, svc) -> None:
        """Run the scan through its SSE variant, narrating live progress."""
        detected = 0
        probes_failed = 0
        completed = False
        async for event in svc.stream_scan(instance=self._instance_id):
            name = event.get("event")
            data = event.get("data") or {}
            if name == "scan.started":
                self._set_progress(tr("[$text-accent]Scan started…[/$text-accent]"))
            elif name == "probe.started":
                detector = str(data.get("detector") or "")
                self._set_progress(message_content(
                    tr("[$text-accent]Probing:[/$text-accent] {detector}…", detector="${detector}"),
                    detector=detector,
                ))
            elif name == "probe.completed":
                if data.get("ok") is False:
                    probes_failed += 1
            elif name == "finding.detected":
                detected += 1
                self._set_progress(tr(
                    "[$text-warning]{total} finding(s) so far…[/$text-warning]",
                    total=detected,
                ))
            elif name == "scan.completed":
                completed = True
                count = data.get("findings_count", detected)
                summary = tr("Scan complete — {total} finding(s)", total=count)
                if probes_failed:
                    failed = tr("{total} probe(s) returned no data", total=probes_failed)
                    summary = f"{summary}, {failed}"
                summary += _recon_note(data.get("recon"))
                if data.get("partial"):
                    partial = tr("partial — some detectors did not finish")
                    summary = f"{summary} ({partial})"
                self.app.notify(summary, severity="information", markup=False)
                break
        if not completed:
            # Graceful close without a terminal event — the findings
            # list is the source of truth either way.
            self.app.notify(
                tr(
                    "Scan stream ended without a completion event — "
                    "refreshing the list."
                ),
                severity="warning",
            )
        self._offset = 0
        self.action_refresh()

    async def _scan_via_post(self, svc) -> None:
        """Buffered POST variant — fallback when SSE is unavailable."""
        result = await svc.scan(instance_id=self._instance_id)
        findings = list(result.get("findings") or [])
        skipped = list(result.get("skipped") or [])
        summary = tr("Scan complete — {total} finding(s)", total=len(findings))
        if skipped:
            # Surface WHY detectors were skipped (e.g. "no db configured",
            # dockerized workload) — a bare count reads as "all clear"
            # when coverage was actually thin.
            reasons = trc("between list items that hold commas", "; ").join(
                f"{s.get('detector', '?')}: {s.get('reason', '?')}"
                for s in skipped[:4] if isinstance(s, dict)
            )
            if len(skipped) > 4:
                reasons = trc("between list items that hold commas", "; ").join(
                    (reasons, tr("+{total} more", total=len(skipped) - 4))
                )
            left_out = tr(
                "Skipped {total} detector(s) — {reasons}",
                total=len(skipped), reasons=reasons,
            )
            summary = f"{summary}. {left_out}"
        summary += _recon_note(result.get("recon"))
        self.app.notify(summary, severity="information", markup=False)
        self._offset = 0
        self.action_refresh()

    # ------------------------------------------------------------------
    # Navigation / actions
    # ------------------------------------------------------------------

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        event.stop()
        self.action_open_selected()

    def action_open_selected(self) -> None:
        table = self.query_one("#findings_table", DataTable)
        row = table.cursor_row
        if row is None or not (0 <= row < len(self._rows)):
            return
        finding = self._rows[row]
        self.app.push_screen(
            FindingDetailScreen(finding),
            self._on_detail_closed,
        )

    def _on_detail_closed(self, changed: Optional[bool]) -> None:
        if changed:
            self.action_refresh()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        button_id = event.button.id
        if button_id == "btn_findings_scan":
            self.action_scan_now()
        elif button_id == "btn_findings_refresh":
            self.action_refresh()
        elif button_id == "btn_findings_open":
            self.action_open_selected()
        elif button_id == "btn_findings_status_filter":
            self.action_cycle_status()
        elif button_id == "btn_findings_severity_filter":
            self.action_cycle_severity()
        elif button_id == "btn_findings_login":
            self.action_open_login()
        elif button_id == "btn_findings_upgrade":
            self.action_open_upgrade()
        elif button_id == "btn_findings_docs":
            self.action_open_docs()
        elif button_id == "btn_findings_reconnect_relay":
            self._reconnect_relay()
        elif button_id == "btn_findings_relay_settings":
            self._open_relay_settings()

    def _reconnect_relay(self) -> None:
        from servonaut.widgets.relay_indicator import _restart_relay, open_relay_status

        mgr = getattr(self.app, "relay_manager", None)
        if mgr is None:
            open_relay_status(self.app)
            return
        self._set_relay_bridge(False)
        self.app.run_worker(
            _restart_relay(self.app, mgr),
            exclusive=True,
            group="findings_relay_reconnect",
            name="findings_relay_reconnect",
            exit_on_error=False,
        )

    def _open_relay_settings(self) -> None:
        opener = getattr(self.app, "open_settings_screen", None)
        if callable(opener):
            opener("relay")
            return
        from servonaut.widgets.relay_indicator import open_relay_status

        open_relay_status(self.app)

    def action_back(self) -> None:
        self.app.pop_screen()

    def action_open_upgrade(self) -> None:
        # The override comes from the server's 402 payload — only trust
        # it into webbrowser.open when it is a plain https URL.
        url = self._upgrade_url_override or PRICING_URL
        if not url.startswith("https://"):
            url = PRICING_URL
        open_browser_url(self.notify, url)

    def action_open_docs(self) -> None:
        open_browser_url(self.notify, _DOCS_URL)

    def action_open_login(self) -> None:
        from servonaut.screens.login import LoginScreen
        self.app.switch_screen(LoginScreen())


class FindingDetailScreen(ButtonKeysMixin, WorkspaceScreen):
    """One finding, full detail + triage + guarded remediation.

    Dismisses with ``True`` when a triage or remediation changed the
    finding so the inbox can refresh. Remediation execution is strictly
    two-step and server-signed: the CLI fetches a preview (the exact
    structured command plus a confirm token signed over it), renders it
    byte-for-byte, and only POSTs the execute call after the user types
    the confirmation phrase. The CLI never composes or chooses a
    command client-side.
    """

    # Open on the text: arrows scroll it, and Enter cannot triage by accident.
    AUTO_FOCUS = "#finding_detail_body"
    CHAT_REFLOW = True
    CHAT_MIN_CONTENT_WIDTH = 80
    CONTENT_NARROW_WIDTH = 96

    BINDINGS = [
        Binding("escape", "back", tr("Back"), show=True),
        Binding("a", "ack", tr("Acknowledge"), show=True),
        Binding("r", "resolve", tr("Resolve"), show=True),
        Binding("x", "suppress", tr("Suppress"), show=True),
        # Run options are numbered in the order shown; e is the first one.
        Binding("e", "run_option(1)", tr("Run"), show=True),
        *(
            Binding(str(n), f"run_option({n})", tr("Run {number}", number=n), show=False)
            for n in range(1, 10)
        ),
        Binding("u", "press_button('btn_finding_revert')", tr("Undo"), show=True),
        Binding("i", "press_button('btn_finding_open_ip_ban')", tr("IP ban"), show=True),
        Binding("pageup", "body_page(-1)", tr("Scroll"), show=False),
        Binding("pagedown", "body_page(1)", tr("Scroll"), show=False),
        Binding("home", "body_home", tr("Top"), show=False),
        Binding("end", "body_end", tr("Bottom"), show=False),
    ]

    def check_action(self, action: str, parameters: tuple) -> bool | None:
        if action == "press_button":
            return super().check_action(action, parameters)
        if action == "run_option":
            position = parameters[0] if parameters else 0
            if position > len(self._remediation_buttons):
                return False
        if self.navigation_focused:
            return super().check_action(action, parameters)
        return check_action_passthrough(self, action, parameters)

    def __init__(self, finding: Dict[str, Any]) -> None:
        super().__init__()
        # Raw server dict — additive-only wire contract, .get() access.
        self._finding = dict(finding)
        self._changed = False
        # button_id -> remediation dict, rebuilt on every render.
        self._remediation_buttons: Dict[str, Dict[str, Any]] = {}
        # button_id -> parameter name -> the choice shown above that button.
        self._param_pickers: Dict[str, Dict[str, SegmentedChoice]] = {}
        # (button_id, parameter name) -> what the user picked, so a re-render
        # (after a dry run, say) does not put the default back.
        self._picked_params: Dict[tuple, str] = {}
        # True while a mutating remediation execute worker is in flight —
        # blocks a second launch from cancelling it (shared worker group).
        self._remediating = False
        # Same guard for the revert (Undo) execute worker — a separate flag
        # and worker group so revert and remediation never cancel each other.
        self._reverting = False

    # ------------------------------------------------------------------
    # Compose
    # ------------------------------------------------------------------

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield WorkspaceControls(tr("Finding detail"))
        with Horizontal(id="main-layout", classes="workspace-chat-layout"):
            yield self.workspace_sidebar()
            with Container(id="finding_detail_container", classes="workspace-content"):
                yield Vertical(
                    Static("", id="finding_detail_title"),
                    Static("", id="finding_detail_pill"),
                    id="finding_detail_context",
                )
                with Horizontal(id="finding_detail_workspace"):
                    yield ActionRow(
                        ActionButton(tr("Acknowledge"), "a", short=tr("Ack"), role="primary", id="btn_finding_ack"),
                        ActionButton(tr("Resolve"), "r", id="btn_finding_resolve"),
                        ActionButton(tr("Suppress"), "x", id="btn_finding_suppress"),
                        ActionButton(tr("Back"), "esc", id="btn_finding_back"),
                        id="finding_detail_actions",
                    )
                    yield ActionRow(
                        ActionButton(tr("Configure IP ban"), "i", short=tr("IP ban"), role="primary", id="btn_finding_open_ip_ban"),
                        id="finding_remediation_bridge",
                        classes="hidden",
                    )
                    yield VerticalScroll(id="finding_detail_body")
        yield Footer()

    def sync_workspace_controls(self) -> None:
        super().sync_workspace_controls()
        sync_compact_buttons(self)

    def on_mount(self) -> None:
        self.query_one("#finding_detail_body").border_title = tr("Evidence and remediation")
        self._render_finding()

    def _card(self, title: str, *children, warning: bool = False) -> Container:
        classes = "findings_card"
        if warning:
            classes += " findings_card_warning"
        return Container(
            Static(title, classes="findings_card_title"),
            Vertical(*children, classes="findings_card_body"),
            classes=classes,
        )

    def _render_finding(self) -> None:
        f = self._finding
        title = self.query_one("#finding_detail_title", Static)
        pill = self.query_one("#finding_detail_pill", Static)
        self.query_one("#finding_remediation_bridge", ActionRow).add_class("hidden")
        cards: list = []
        # Rebuilt below alongside the DOM buttons — clear here so a
        # re-render with no remediations can't leave a stale mapping.
        self._remediation_buttons = {}
        self._param_pickers = {}

        shown_title = redact_demo_text(self.app, str(f.get("title") or tr("(untitled)")))
        title.update(Content.assemble("🛡 ", literal(shown_title, "bold")))
        severity = str(f.get("severity") or "")
        status = str(f.get("status") or "")
        scope = (
            trc("finding scope", "team") if f.get("team_scoped")
            else trc("finding scope", "personal")
        )
        pill.update(Content.assemble(
            _severity_markup(severity), " · ", _status_markup(status), " · ",
            literal(scope, "dim"),
        ))

        instance_id = str(f.get("instance_id") or "")
        instance_text = (
            _instance_label(self.app, instance_id) if instance_id else "—"
        )
        rows = [
            (tr("Instance"), literal(redact_demo_instance(self.app, instance_text))),
            (tr("Detector"), literal(str(f.get("detector") or "—"))),
            (trc("finding detail field", "Rule"), literal(str(f.get("rule") or "—"))),
            (tr("Detected"), literal(str(f.get("detected_at") or "—"))),
            (tr("Last seen"), literal(str(f.get("last_seen_at") or "—"))),
            (tr("Finding id"), literal(str(f.get("id") or "—"), "dim")),
        ]
        cards.append(self._card(
            tr("Details"),
            Vertical(
                *[
                    Horizontal(
                        Static(label, classes="findings_kv_label"),
                        Static(value, classes="findings_kv_value"),
                        classes="findings_kv_row",
                    )
                    for label, value in rows
                ],
                classes="findings_kv_grid",
            ),
        ))

        description = str(f.get("description") or "")
        if description:
            cards.append(self._card(
                tr("Description"),
                Static(literal(redact_demo_text(self.app, description))),
            ))

        lines = evidence_lines(f.get("evidence"))
        if lines:
            cards.append(self._card(
                tr("Evidence"),
                *[
                    Static(
                        literal(redact_demo_text(self.app, line), "dim"),
                        classes="finding_evidence_line",
                    )
                    for line in lines
                ],
            ))

        remediations = f.get("remediations") or []
        if isinstance(remediations, list) and remediations:
            can_remediate = (
                str(f.get("status") or "") in ("detected", "acked")
                and getattr(self.app, "findings_service", None) is not None
            )
            children = []
            any_runnable = False
            for index, rem in enumerate(remediations):
                if not isinstance(rem, dict):
                    continue
                label = str(rem.get("label") or tr("(unnamed)"))
                desc = str(rem.get("description") or "")
                action = str(rem.get("action") or "")
                risk = str(rem.get("risk_tier") or "")
                if not risk:
                    risk_line = (
                        tr("unknown risk · reversible") if rem.get("reversible")
                        else tr("unknown risk · not reversible")
                    )
                elif rem.get("reversible"):
                    risk_line = tr("{risk} risk · reversible", risk=risk)
                else:
                    risk_line = tr("{risk} risk · not reversible", risk=risk)
                children.append(Static(
                    Content.assemble(
                        literal(label, "bold"), "  ",
                        literal(f"({risk_line})", "dim"),
                    ),
                    classes="finding_remediation_label",
                ))
                if desc:
                    children.append(Static(
                        Content.assemble("  ", literal(desc)),
                        classes="finding_remediation_desc",
                    ))
                if action:
                    children.append(Static(
                        Content.assemble("  ", literal(action, "dim")),
                        classes="finding_remediation_action",
                    ))
                # "investigate" is advisory prose — there is nothing to
                # execute. The server marks each option automatable (an
                # authored command exists); absent means true so older
                # payloads keep their Run buttons. Non-automatable
                # options render as manual guidance instead of a Run
                # button that would dead-end in a 422 at preview.
                automatable = rem.get("automatable")
                is_automatable = True if automatable is None else bool(automatable)
                if (can_remediate and action and action != "investigate"
                        and not is_automatable):
                    manual = tr(
                        "[dim]Manual action — no automated command is "
                        "available for this option yet.[/dim]"
                    )
                    children.append(Static(
                        f"  {manual}",
                        classes="finding_remediation_manual",
                    ))
                # A Run button for an option that needs a value this screen
                # cannot supply (one the offer lists no choices for) would
                # only fail at preview, so it is offered as manual guidance.
                unfillable = self._unfillable_params(rem)
                if (can_remediate and action and action != "investigate"
                        and is_automatable and unfillable):
                    if len(unfillable) == 1:
                        needed = tr(
                            "Manual action — this option needs a {name} value "
                            "that Servonaut can't set yet.",
                            name=unfillable[0],
                        )
                    else:
                        others = trc("between items of a list", ", ").join(unfillable[:-1])
                        needed = tr(
                            "Manual action — this option needs a {names} and "
                            "{last} value that Servonaut can't set yet.",
                            names=others,
                            last=unfillable[-1],
                        )
                    children.append(Static(
                        Content.assemble("  ", literal(needed, "dim")),
                        classes="finding_remediation_manual",
                    ))
                    is_automatable = False
                # Every other playbook action gets a Run button that
                # starts the server-signed preview → confirm flow; the
                # server enforces the risk-tier allowlist on its end.
                if (can_remediate and action and action != "investigate"
                        and is_automatable):
                    button_id = f"btn_finding_remediate_{index}"
                    self._remediation_buttons[button_id] = dict(rem)
                    position = len(self._remediation_buttons)
                    children.extend(self._param_rows(button_id, rem))
                    # ActionButton labels are literal, so the server-authored
                    # text needs no escaping.
                    run_label = str(rem.get("label") or action)[:40]
                    children.append(ActionButton(
                        tr("Run: {action}…", action=run_label),
                        # e runs the first option, a digit the Nth.
                        "e" if position == 1 else (str(position) if position < 10 else None),
                        id=button_id,
                        classes="finding_remediation_run",
                        role="warning",
                    ))
                    any_runnable = True
            if any_runnable:
                note = (
                    tr(
                        "[dim]Run… fetches a server-signed preview of the exact "
                        "command. Nothing executes until you confirm it.[/dim]"
                    )
                )
            else:
                note = (
                    tr(
                        "[dim]Suggested remediations are shown for reference — "
                        "run them manually or via a supported Run action.[/dim]"
                    )
                )
            children.append(Static(note, classes="findings_card_note"))
            cards.append(self._card(tr("Suggested remediations"), *children))

        # Undo (revert): offered when the server reports this finding's
        # applied remediation is revertible AND a real handle was captured.
        # Handle-gated server-side (true only after a successful block_ip),
        # so we render the button purely on that flag — the server re-checks
        # and 409s if the state has moved on since.
        if self._can_undo(f):
            cards.append(self._card(
                tr("Undo"),
                Static(
                    tr("This finding's remediation can be reverted."),
                    classes="finding_revert_desc",
                ),
                ActionButton(
                    tr("Undo remediation…"),
                    "u",
                    id="btn_finding_revert",
                    classes="finding_remediation_run",
                    role="warning",
                ),
                Static(
                    tr(
                        "[dim]Undo… fetches a server-signed preview of the exact "
                        "reversal command. Nothing changes until you confirm "
                        "it.[/dim]"
                    ),
                    classes="findings_card_note",
                ),
            ))
        self._show_cards(cards)

    def _param_rows(self, button_id: str, remediation: Dict[str, Any]) -> list:
        """One choice row per value the user picks for this offer's Run."""
        rows = []
        pickers: Dict[str, SegmentedChoice] = {}
        for spec in self._param_choices(remediation):
            picked = self._picked_params.get((button_id, spec.name))
            picker = SegmentedChoice(
                spec.values,
                picked if picked in spec.values else spec.default,
                id=f"{button_id}_{spec.name}",
                classes="finding_param_choice",
            )
            pickers[spec.name] = picker
            rows.append(Horizontal(
                Static(literal(spec.label), classes="finding_param_label"),
                picker,
                Static(literal(spec.unit, "dim"), classes="finding_param_unit"),
                classes="finding_param_row",
            ))
        self._param_pickers[button_id] = pickers
        return rows

    def on_segmented_choice_changed(self, event: SegmentedChoice.Changed) -> None:
        for button_id, pickers in self._param_pickers.items():
            for name, picker in pickers.items():
                if picker is event.choice:
                    self._picked_params[(button_id, name)] = picker.value

    def _show_cards(self, cards: list) -> None:
        """Replace the detail's cards in one screen update.

        Removing the old cards and mounting the new ones as separate steps
        let the screen draw an empty detail in between: a visible blank
        after every run, undo or triage change.
        """
        body = self.query_one("#finding_detail_body", VerticalScroll)

        async def swap() -> None:
            async with body.batch():
                await body.remove_children()
                await body.mount_all(cards)
            # The footer lists the keys of the buttons that now exist.
            self.refresh_bindings()

        self.call_next(swap)

    @staticmethod
    def _can_undo(finding: Dict[str, Any]) -> bool:
        """Whether to render the Undo button for *finding*.

        The server accepts an Undo only while the finding is resolved and
        its remediation left a revert handle (``last_remediation.revert.
        executable``). It keeps that handle after an Undo succeeds, so the
        button also goes once a live Undo has run since that remediation:
        a second one would only repeat it. Defensive against missing or
        oddly typed nesting, so a malformed payload never raises from the
        render path.
        """
        if str(finding.get("status") or "") != "resolved":
            return False
        last = finding.get("last_remediation")
        if not isinstance(last, dict):
            return False
        revert = last.get("revert")
        if not isinstance(revert, dict) or revert.get("executable") is not True:
            return False
        return not _undone_since(finding.get("last_revert"), last)

    # ------------------------------------------------------------------
    # Triage
    # ------------------------------------------------------------------

    def action_ack(self) -> None:
        self._launch_triage("ack")

    def action_resolve(self) -> None:
        self._launch_triage("resolve")

    def action_suppress(self) -> None:
        self._launch_triage("suppress")

    # Scrolling: the body is last in the focus chain, so the screen scrolls
    # it for the user wherever focus is.
    def action_body_page(self, delta: int) -> None:
        body = self.query_one("#finding_detail_body", VerticalScroll)
        body.scroll_relative(y=delta * max(1, body.size.height - 1), animate=False)

    def action_body_home(self) -> None:
        self.query_one("#finding_detail_body", VerticalScroll).scroll_home(animate=False)

    def action_body_end(self) -> None:
        self.query_one("#finding_detail_body", VerticalScroll).scroll_end(animate=False)

    def _launch_triage(self, action: str) -> None:
        self.run_worker(
            self._triage_worker(action),
            name=f"finding_triage_{action}",
            group="findings_triage",
            exclusive=True,
        )

    async def _triage_worker(self, action: str) -> None:
        from servonaut.services.api_client import APIError, NotFoundError

        svc = getattr(self.app, "findings_service", None)
        if svc is None:
            self.app.notify(
                tr("Triage unavailable — sign in first."), severity="warning",
            )
            return
        finding_id = str(self._finding.get("id") or "")
        try:
            if action == "ack":
                result = await svc.acknowledge(finding_id)
            elif action == "resolve":
                result = await svc.resolve(finding_id)
            else:
                result = await svc.suppress(finding_id)
        except NotFoundError:
            self.app.notify(tr("Finding not found."), severity="warning")
            return
        except (APIError, ValueError) as exc:
            self.app.notify(
                tr("Triage failed: {error}", error=exc), severity="error", markup=False,
            )
            return
        new_status = str(result.get("status") or "")
        if new_status:
            self._finding["status"] = new_status
        self._changed = True
        self.app.notify(
            _MARKED.get(new_status)
            or tr("Finding marked {status}.", status=new_status or action),
            severity="information", markup=False,
        )
        self._render_finding()

    def action_run_option(self, position: int) -> None:
        """Press the Nth Run button (in the order shown), as a click on it would."""
        for button_id in list(self._remediation_buttons)[position - 1:position]:
            for button in self.query(f"#{button_id}").results(Button):
                self.press_if_pressable(button)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        button_id = event.button.id
        if button_id == "btn_finding_ack":
            self.action_ack()
        elif button_id == "btn_finding_resolve":
            self.action_resolve()
        elif button_id == "btn_finding_suppress":
            self.action_suppress()
        elif button_id == "btn_finding_back":
            self.action_back()
        elif button_id == "btn_finding_open_ip_ban":
            self._open_ip_ban_settings()
        elif button_id == "btn_finding_revert":
            self._launch_revert(dry_run=False)
        elif button_id in self._remediation_buttons:
            pickers = self._param_pickers.get(button_id, {})
            self._launch_remediation(
                self._remediation_buttons[button_id], dry_run=False,
                params={name: picker.value for name, picker in pickers.items()},
            )

    # ------------------------------------------------------------------
    # Remediation (Phase 3): preview → typed confirm → execute
    # ------------------------------------------------------------------

    #: Remediation actions the CALLER parameterises — the server needs
    #: the extra field to build the command + confirm-token hash. block_ip
    #: and ban_ip (the fleet WAF detector's name for the same ban) need
    #: ``method`` (which IP-ban plane); the ip is derived server-side from
    #: the finding, never sent by us. An offer that declares its ``params``
    #: is read from those instead; this set covers offers that do not.
    _ACTIONS_REQUIRING_METHOD = frozenset({"block_ip", "ban_ip"})

    #: Declared parameters this screen fills in itself. Any other required
    #: one needs a value a person chooses from the ones the offer lists.
    _FILLABLE_PARAMS = frozenset({"method"})

    def _find_finding_instance(self) -> Optional[Dict[str, Any]]:
        """Locate the finding's instance in the merged fleet list.

        The finding names the real server, so it is matched against the
        real records (the listed rows carry stand-ins in demo mode). An
        instance id always wins; a name must name exactly one server.

        Raises:
            AmbiguousInstanceError: The finding names a server by a name
                that servers in several accounts share.
        """
        instance_id = str(self._finding.get("instance_id") or "")
        if not instance_id:
            return None
        listed = getattr(self.app, "instances", None) or []
        return resolve_unique(
            instance_id, [connection_instance(self.app, row) for row in listed],
        )

    def _ban_configs_for(self, instance: Optional[Dict[str, Any]], configs: list) -> tuple:
        """``(configs, account)``: the IP-ban configs that shield *instance*.

        Each ban config acts in one AWS account (its ``account``; empty is
        the default account). With several AWS accounts only the configs
        of the server's own account can shield it, and *account* names it
        for the message shown when none does. With one account, or a
        server missing from the list, every config qualifies as before.

        Raises:
            UnknownAccountError: The server's account no longer exists.
        """
        registry = registry_for(self.app, "aws")
        if registry is None or not registry.is_multi("aws") or instance is None:
            return list(configs), ""
        owner = registry.account_for(instance)
        in_account = self.app.ip_ban_service.configs_for_account(owner.label)
        return [c for c in configs if c in in_account], owner.label

    @staticmethod
    def _is_aws_instance(instance: Optional[Dict[str, Any]]) -> bool:
        """Whether AWS control-plane banning can shield this instance.

        A provider flag wins over ``provider``: a custom server the user
        happened to label "aws" is still a box we hold no EC2 handle on
        (no instance id or region to resolve a WAF/SG/NACL against), so
        it belongs on the on-box path.
        """
        return isinstance(instance, dict) and is_aws_row(instance)

    @staticmethod
    def _declared_params(remediation: Dict[str, Any]) -> List[Dict[str, Any]]:
        """The offer's ``params`` entries that name a parameter."""
        params = remediation.get("params")
        if not isinstance(params, list):
            return []
        return [
            param for param in params
            if isinstance(param, dict) and isinstance(param.get("name"), str)
        ]

    @classmethod
    def _param_choices(cls, remediation: Dict[str, Any]) -> List[ParamChoiceSpec]:
        """Required parameters of *remediation* the user picks a value for."""
        action = str(remediation.get("action") or "")
        choices: Dict[str, ParamChoiceSpec] = {}
        for param in cls._declared_params(remediation):
            spec = choice_spec(action, param) if param.get("required") else None
            if spec is not None:
                choices.setdefault(spec.name, spec)
        return list(choices.values())

    @classmethod
    def _unfillable_params(cls, remediation: Dict[str, Any]) -> List[str]:
        """Required parameters of *remediation* this screen cannot supply."""
        supplied = cls._FILLABLE_PARAMS | {
            spec.name for spec in cls._param_choices(remediation)
        }
        return sorted({
            param["name"] for param in cls._declared_params(remediation)
            if param.get("required") and param["name"] not in supplied
        })

    @classmethod
    def _needs_method(cls, remediation: Dict[str, Any]) -> bool:
        """Whether the server builds *remediation*'s command from a ``method``."""
        if any(
            param["name"] == "method" and param.get("required")
            for param in cls._declared_params(remediation)
        ):
            return True
        return str(remediation.get("action") or "") in cls._ACTIONS_REQUIRING_METHOD

    @classmethod
    def _allowed_methods(cls, remediation: Dict[str, Any]) -> Optional[List[str]]:
        """The methods the offer accepts, or ``None`` when it does not say."""
        for param in cls._declared_params(remediation):
            if param["name"] == "method" and isinstance(param.get("enum"), list):
                return [str(value) for value in param["enum"]]
        return None

    async def _resolve_block_ip_method(
        self, allowed: Optional[List[str]] = None,
    ) -> tuple:
        """Return ``(method, error)`` for a block_ip remediation.

        AWS instances ban at the control plane — the method comes from a
        configured IP-ban plane (WAF/SG/NACL). Every other provider
        (custom, OVH, Hetzner, bare metal) can't be shielded by AWS WAF,
        so we SSH-detect the box's active firewall and ban ON the box
        (nftables/ufw/firewalld). Either way the confirm modal renders
        the server's ``ban <ip> via <method>`` string and gates on a
        typed confirmation, so the chosen plane is always visible and
        cancellable. A resolution failure returns a slug-style error the
        caller surfaces instead of calling preview. *allowed* is the
        offer's list of accepted methods, when it declares one.

        An instance missing from the fleet list keeps the control-plane
        path: it is the only branch that needs nothing but the user's
        IP-ban config, so an AWS finding raised before the fleet list
        loads still resolves.
        """
        try:
            instance = self._find_finding_instance()
        except AmbiguousInstanceError as exc:
            return None, str(exc)

        if instance is None or self._is_aws_instance(instance):
            svc = getattr(self.app, "ip_ban_service", None)
            configs = svc.get_configs() if svc is not None else []
            try:
                configs, account = self._ban_configs_for(instance, configs)
            except UnknownAccountError as exc:
                return None, str(exc)
            methods = sorted({
                c.method for c in configs if getattr(c, "method", None)
            })
            if not methods and account:
                return None, (
                    tr(
                        "No IP-ban configuration acts in AWS account "
                        "{account} — add one for it under Settings ▸ IP ban "
                        "before blocking an address.",
                        account=repr(account),
                    )
                )
            if not methods:
                return None, (
                    tr(
                        "No IP-ban configuration found — add one under "
                        "Settings ▸ IP ban before blocking an address."
                    )
                )
            usable = [m for m in methods if allowed is None or m in allowed]
            if not usable:
                accepted = trc("between items of a list", ", ").join(allowed or ())
                return None, (
                    tr(
                        "This finding can only be blocked via "
                        "{methods}, and no IP-ban configuration "
                        "uses one of those — add one under Settings ▸ IP ban.",
                        methods=accepted,
                    )
                )
            return usable[0], None

        # On-box: detect the active firewall on the target.
        tools = getattr(self.app, "servonaut_tools", None)
        if tools is None or not hasattr(tools, "detect_onbox_firewall"):
            return None, (
                tr(
                    "Can't detect the box's firewall in this session — "
                    "on-box blocking is unavailable here."
                )
            )
        # The server's own id: unique even when its name is shared by
        # servers of other accounts.
        instance_id = str(instance.get("id") or self._finding.get("instance_id") or "")
        detected = await tools.detect_onbox_firewall(instance_id)
        if detected in ("nftables", "ufw", "firewalld"):
            if allowed is not None and detected not in allowed:
                accepted = trc("between items of a list", ", ").join(allowed)
                return None, (
                    tr(
                        "This finding can only be blocked via "
                        "{methods}, and this box's firewall is "
                        "{firewall}.",
                        methods=accepted,
                        firewall=detected,
                    )
                )
            return detected, None
        if detected == "none":
            return None, (
                tr(
                    "No active firewall found on this box (ufw/firewalld/"
                    "nftables) — can't apply an on-box IP ban."
                )
            )
        return None, (
            tr(
                "Couldn't reach the box to detect its firewall — check the "
                "connection and try again."
            )
        )

    def _show_remediation_bridge(self) -> None:
        try:
            bridge = self.query_one("#finding_remediation_bridge", ActionRow)
        except Exception:  # noqa: BLE001
            return
        bridge.remove_class("hidden")
        sync_compact_buttons(self)
        self.refresh_bindings()

    def _open_ip_ban_settings(self) -> None:
        from servonaut.screens.settings import SettingsScreen

        self.app.push_screen(SettingsScreen(initial_panel="ip_ban"))

    def _launch_remediation(
        self, remediation: Dict[str, Any], *, dry_run: bool,
        params: Optional[Dict[str, str]] = None,
    ) -> None:
        # A mutating execute worker shares this group and would be
        # cancelled by a new exclusive launch — refuse while one is live.
        if self._remediating:
            self.app.notify(
                tr(
                    "A remediation is already running — wait for it to finish."
                ),
                severity="warning",
            )
            return
        self.run_worker(
            self._remediation_preview_worker(remediation, dry_run, params or {}),
            name="finding_remediation_preview",
            group="findings_remediation",
            exclusive=True,
        )

    async def _remediation_preview_worker(
        self, remediation: Dict[str, Any], dry_run: bool,
        params: Dict[str, str],
    ) -> None:
        from servonaut.services.api_client import (
            APIError, NotFoundError, PaymentRequiredError,
        )

        svc = getattr(self.app, "findings_service", None)
        if svc is None:
            self.app.notify(
                tr("Remediation unavailable — sign in first."), severity="warning",
            )
            return
        finding_id = str(self._finding.get("id") or "")
        action = str(remediation.get("action") or "")

        # Caller-parameterised verbs need an extra field the server folds
        # into the command hash. Resolve it BEFORE preview so a config gap
        # is a clear message, not a server 422.
        method: Optional[str] = None
        if self._needs_method(remediation):
            method, method_error = await self._resolve_block_ip_method(
                self._allowed_methods(remediation),
            )
            if method_error:
                self._show_remediation_bridge()
                self.app.notify(
                    method_error, severity="warning", markup=False,
                )
                return

        try:
            preview = await svc.remediate_preview(
                finding_id, action, dry_run=dry_run, method=method, **params,
            )
        except NotFoundError:
            self.app.notify(
                tr(
                    "Remediation execution isn't available on the server yet."
                ),
                severity="warning",
            )
            return
        except PaymentRequiredError as exc:
            self.app.notify(
                tr("Remediation requires an upgraded plan: {error}", error=exc),
                severity="warning", markup=False,
            )
            return
        except (APIError, ValueError) as exc:
            self.app.notify(
                tr("Preview failed: {error}", error=exc), severity="error", markup=False,
            )
            return

        # The confirm modal's "DRY RUN" vs "LIVE EXECUTION" banner must
        # reflect what the server actually built, not what we asked for —
        # trusting the local request echo here would let a stale/odd
        # preview response show a safe-looking banner for a command whose
        # confirm_token is actually bound to a live run (or vice versa).
        server_dry_run = bool(preview.get("dry_run", dry_run))
        if server_dry_run != dry_run:
            logger.warning(
                "Remediation preview dry_run mismatch for %s/%s: "
                "requested=%s server=%s — refusing to render a "
                "possibly misleading confirmation",
                finding_id, action, dry_run, server_dry_run,
            )
            self.app.notify(
                tr(
                    "Remediation preview didn't match the requested mode — "
                    "refusing to show a possibly misleading confirmation. "
                    "Try again."
                ),
                severity="error",
            )
            return

        from servonaut.screens.remediation_confirm import (
            RemediationConfirmModal,
        )

        def _on_decision(decision: Optional[str]) -> None:
            if decision == "confirm":
                token = str(preview.get("confirm_token") or "")
                self.run_worker(
                    self._remediation_execute_worker(
                        finding_id, action, token,
                        dry_run=dry_run, method=method, params=params,
                    ),
                    name="finding_remediation_execute",
                    group="findings_remediation",
                    exclusive=True,
                )
            elif decision == "dry_run":
                self._launch_remediation(remediation, dry_run=True, params=params)

        # The preview envelope carries the raw verb, never a label, so the
        # header would read "block_ip". We already hold the playbook
        # option's wording — hand it to the modal.
        self.app.push_screen(
            RemediationConfirmModal(
                preview, dry_run=dry_run,
                label=str(remediation.get("label") or "") or None,
            ),
            _on_decision,
        )

    async def _remediation_execute_worker(
        self, finding_id: str, action: str, confirm_token: str,
        *, dry_run: bool, method: Optional[str] = None,
        params: Dict[str, str],
    ) -> None:
        from servonaut.services.api_client import APIError, NotFoundError

        svc = getattr(self.app, "findings_service", None)
        if svc is None or not confirm_token:
            self.app.notify(
                tr(
                    "Remediation preview expired — re-open the preview."
                ),
                severity="warning",
            )
            return
        self.app.notify(
            (tr("Starting the dry-run test on the server…") if dry_run else
             tr("Dispatching remediation to your connected CLI…")),
            severity="information",
        )
        # Guard the whole async round-trip (POST 202 + poll): a concurrent
        # launch in the shared worker group must not cancel it (ISSUE-2).
        self._remediating = True
        try:
            # POST is now async — 202 {accepted, status:"remediating"};
            # the outcome settles in a server-side worker (off the HTTP
            # edge timeout) and is read back by polling the finding.
            await svc.remediate(
                finding_id, action, confirm_token,
                dry_run=dry_run, method=method, **params,
            )
            self.app.notify(
                tr(
                    "Remediation is running server-side — waiting for the "
                    "outcome…"
                ),
                severity="information",
            )
            finding = await svc.await_remediation_outcome(
                finding_id,
                instance=str(self._finding.get("instance_id") or "") or None,
            )
        except NotFoundError:
            self.app.notify(tr("Finding not found."), severity="warning")
            return
        except APIError as exc:
            code = getattr(exc, "code", "")
            if code == "remediation_token_used":
                # Single-use confirm token already spent (409). A fresh
                # preview is required — re-opening the finding fetches one.
                self.app.notify(
                    tr(
                        "This remediation preview was already used. Re-open the "
                        "finding to start a fresh preview."
                    ),
                    severity="warning",
                )
            elif code == "remediation_dispatch_error" or (
                getattr(exc, "is_retryable", False)
            ):
                # A relay/infra failure (transient) — the server leaves the
                # finding unchanged, so it's safe to retry.
                self.app.notify(
                    tr(
                        "Remediation couldn't be dispatched (transient): {error}. "
                        "The finding is unchanged — try again.",
                        error=exc,
                    ),
                    severity="warning", markup=False,
                )
            else:
                self.app.notify(
                    tr("Remediation failed: {error}", error=exc),
                    severity="error", markup=False,
                )
            return
        except ValueError as exc:
            self.app.notify(
                tr("Remediation failed: {error}", error=exc), severity="error", markup=False,
            )
            return
        finally:
            self._remediating = False

        new_status = str(finding.get("status") or "")
        last = finding.get("last_remediation")
        last = last if isinstance(last, dict) else {}
        # last_remediation.status ∈ succeeded | failed | dry_run_passed |
        # dry_run_failed | dispatch_error. slug/exit_code carry the detail.
        outcome = str(last.get("status") or "")
        slug = str(last.get("slug") or "")

        if new_status == "remediating":
            # Still running past the poll ceiling — the worker will settle
            # it eventually; don't claim an outcome we don't have.
            self.app.notify(
                tr(
                    "Remediation is still running — check back in a moment "
                    "and refresh the finding."
                ),
                severity="information",
            )
            return

        # Adopt the settled finding status (dry runs are restored to the
        # prior status, so this is a no-op for them).
        if new_status:
            if new_status != str(self._finding.get("status") or ""):
                self._changed = True
            self._finding["status"] = new_status
        self._finding["last_remediation"] = last or None

        if outcome == "succeeded":
            message = tr("Remediation succeeded — finding resolved.")
            severity = "information"
        elif outcome == "dry_run_passed":
            message = tr(
                "Dry run passed — the live remediation should work. "
                "Nothing changed on the box."
            )
            severity = "information"
        elif outcome == "dry_run_failed":
            message = (
                tr("Dry run failed: {reason}", reason=slug) if slug
                else tr("Dry run failed: see server evidence")
            )
            severity = "warning"
        elif outcome == "dispatch_error":
            message = tr(
                "Remediation couldn't be dispatched (transient) — the "
                "finding is unchanged, try again."
            )
            severity = "warning"
        elif outcome == "failed":
            message = (
                tr("Remediation did not resolve the finding: {reason}", reason=slug) if slug
                else tr(
                    "Remediation did not resolve the finding: "
                    "the server re-check still sees the issue"
                )
            )
            severity = "warning"
        else:
            message = tr(
                "Remediation finished but the server didn't report a "
                "clear outcome — refresh the finding."
            )
            severity = "information"
        self.app.notify(message, severity=severity, markup=False)
        self._render_finding()

    # ------------------------------------------------------------------
    # Revert (Undo): preview → typed confirm → execute
    # ------------------------------------------------------------------
    #
    # Mirrors the remediation flow above, but revert is PARAMETER-FREE: there
    # is one revert per finding and the server derives the verb/ip/method from
    # the captured handle, so there is no action/method resolution. The
    # settled outcome is read from the additive ``last_revert`` block; the
    # finding status stays ``resolved`` throughout (undoing a ban is a
    # recorded correction, not a re-arming), so ``last_revert.status`` — not
    # the finding status — carries success/failure.

    def _launch_revert(self, *, dry_run: bool) -> None:
        if self._reverting:
            self.app.notify(
                tr(
                    "An undo is already running — wait for it to finish."
                ),
                severity="warning",
            )
            return
        self.run_worker(
            self._revert_preview_worker(dry_run),
            name="finding_revert_preview",
            group="findings_revert",
            exclusive=True,
        )

    async def _revert_preview_worker(self, dry_run: bool) -> None:
        from servonaut.services.api_client import (
            APIError, NotFoundError, PaymentRequiredError,
        )

        svc = getattr(self.app, "findings_service", None)
        if svc is None:
            self.app.notify(
                tr("Undo unavailable — sign in first."), severity="warning",
            )
            return
        finding_id = str(self._finding.get("id") or "")

        try:
            preview = await svc.revert_preview(finding_id, dry_run=dry_run)
        except NotFoundError:
            self.app.notify(
                tr("Undo isn't available on the server yet."), severity="warning",
            )
            return
        except PaymentRequiredError as exc:
            self.app.notify(
                tr("Undo requires an upgraded plan: {error}", error=exc),
                severity="warning", markup=False,
            )
            return
        except (APIError, ValueError) as exc:
            self.app.notify(
                tr("Undo preview failed: {error}", error=exc), severity="error", markup=False,
            )
            return

        # Same guard as remediation: the confirm banner must reflect what the
        # server actually built, not what we requested, so a mismatched
        # preview can't show a safe-looking banner for a live-bound token.
        server_dry_run = bool(preview.get("dry_run", dry_run))
        if server_dry_run != dry_run:
            logger.warning(
                "Revert preview dry_run mismatch for %s: requested=%s "
                "server=%s — refusing a possibly misleading confirmation",
                finding_id, dry_run, server_dry_run,
            )
            self.app.notify(
                tr(
                    "Undo preview didn't match the requested mode — refusing to "
                    "show a possibly misleading confirmation. Try again."
                ),
                severity="error",
            )
            return

        from servonaut.screens.remediation_confirm import (
            RemediationConfirmModal,
        )

        def _on_decision(decision: Optional[str]) -> None:
            if decision == "confirm":
                token = str(preview.get("confirm_token") or "")
                self.run_worker(
                    self._revert_execute_worker(
                        finding_id, token, dry_run=dry_run,
                    ),
                    name="finding_revert_execute",
                    group="findings_revert",
                    exclusive=True,
                )
            elif decision == "dry_run":
                self._launch_revert(dry_run=True)

        # The revert preview has no label (its verb key is ``verb``), so
        # title the modal explicitly rather than letting the header fall
        # back to the raw verb. command.human still renders verbatim.
        self.app.push_screen(
            RemediationConfirmModal(
                preview, dry_run=dry_run, label=tr("Undo remediation"),
            ),
            _on_decision,
        )

    async def _revert_execute_worker(
        self, finding_id: str, confirm_token: str, *, dry_run: bool,
    ) -> None:
        from servonaut.services.api_client import APIError, NotFoundError

        svc = getattr(self.app, "findings_service", None)
        if svc is None or not confirm_token:
            self.app.notify(
                tr(
                    "Undo preview expired — re-open the preview."
                ),
                severity="warning",
            )
            return
        self.app.notify(
            (tr("Starting the dry-run undo test on the server…") if dry_run else
             tr("Dispatching the undo to your connected CLI…")),
            severity="information",
        )
        self._reverting = True
        try:
            await svc.revert(finding_id, confirm_token, dry_run=dry_run)
            self.app.notify(
                tr("Undo is running server-side — waiting for the outcome…"),
                severity="information",
            )
            finding = await svc.await_revert_outcome(
                finding_id,
                instance=str(self._finding.get("instance_id") or "") or None,
            )
        except NotFoundError:
            self.app.notify(tr("Finding not found."), severity="warning")
            return
        except APIError as exc:
            code = getattr(exc, "code", "")
            if code == "remediation_token_used":
                self.app.notify(
                    tr(
                        "This undo preview was already used. Re-open the finding "
                        "to start a fresh preview."
                    ),
                    severity="warning",
                )
            elif code == "remediation_dispatch_error" or (
                getattr(exc, "is_retryable", False)
            ):
                self.app.notify(
                    tr(
                        "Undo couldn't be dispatched (transient): {error}. The "
                        "finding is unchanged — try again.",
                        error=exc,
                    ),
                    severity="warning", markup=False,
                )
            else:
                self.app.notify(
                    tr("Undo failed: {error}", error=exc), severity="error", markup=False,
                )
            return
        except ValueError as exc:
            self.app.notify(
                tr("Undo failed: {error}", error=exc), severity="error", markup=False,
            )
            return
        finally:
            self._reverting = False

        status = str(finding.get("status") or "")
        if status == "remediating":
            # Still running past the poll ceiling — don't claim an outcome.
            self.app.notify(
                tr(
                    "Undo is still running — check back in a moment and refresh "
                    "the finding."
                ),
                severity="information",
            )
            return

        last = finding.get("last_revert")
        last = last if isinstance(last, dict) else {}
        # last_revert.status ∈ succeeded | failed | dry_run_passed |
        # dry_run_failed | revert_dispatch_error. slug carries the detail.
        outcome = str(last.get("status") or "")
        slug = str(last.get("slug") or "")
        # Only the additive last_revert block moves: the server keeps
        # last_remediation (and its revert handle) as it was, and _can_undo
        # drops the Undo card once a live undo has succeeded.
        self._finding["last_revert"] = last or None

        if outcome == "succeeded":
            fresh = finding.get("last_remediation")
            if isinstance(fresh, dict):
                self._finding["last_remediation"] = fresh
            message = tr(
                "Undo succeeded — the IP is no longer blocked. The finding "
                "stays resolved; if the issue comes back, a new detection "
                "reopens it."
            )
            severity = "information"
            self._changed = True  # inbox should re-fetch the updated finding
        elif outcome == "dry_run_passed":
            message = tr(
                "Dry run passed — the undo should work. Nothing "
                "changed."
            )
            severity = "information"
        elif outcome == "dry_run_failed":
            message = (
                tr("Dry-run undo failed: {reason}", reason=slug) if slug
                else tr("Dry-run undo failed: see server evidence")
            )
            severity = "warning"
        elif outcome == "revert_dispatch_error":
            message = tr(
                "Undo couldn't be dispatched (transient) — the finding "
                "is unchanged, try again."
            )
            severity = "warning"
        elif outcome == "failed":
            message = (
                tr("Undo did not complete: {reason}", reason=slug) if slug
                else tr("Undo did not complete: the server reported no clear reason")
            )
            severity = "warning"
        else:
            message = tr(
                "Undo finished but the server didn't report a clear "
                "outcome — refresh the finding."
            )
            severity = "information"
        self.app.notify(message, severity=severity, markup=False)
        self._render_finding()

    def action_back(self) -> None:
        self.dismiss(self._changed)
