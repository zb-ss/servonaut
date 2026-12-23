"""Server Memory screen for Servonaut.

Displays stored memory modules for a server instance and provides
keyboard actions to refresh, pin, clear, annotate, and export memory.
"""

from __future__ import annotations

import asyncio
import getpass
import hashlib
import inspect
import logging
import os
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from rich.text import Text
from textual.content import Content
from typing import Any, Dict, List, Optional, Tuple

from servonaut.utils.formatting import format_utc_timestamp, value_text
from servonaut.utils.text_fit import cut
from servonaut.i18n import tr, trc, trn
from servonaut.utils.markup import cell, inert_text, literal as literal_text, message_content
from servonaut.utils.theme_text import themed_text
from servonaut.styles import CSS_FILES as _APP_CSS_FILES

from textual.app import ComposeResult, SuspendNotSupported
from textual.binding import Binding
from textual.containers import Container, Horizontal
from textual.css.query import NoMatches
from textual.screen import ModalScreen
from textual.widget import Widget
from textual.widgets import Button, DataTable, Footer, Input, Static, TextArea

from servonaut.screens._binding_guard import check_action_passthrough
from servonaut.screens._button_keys import ButtonKeysMixin
from servonaut.screens._demo_resolve import connection_instance, real_fleet_rows
from servonaut.services.shared_servers import own_twin
from servonaut.services.memory.private_address import (
    ShareMatches,
    WithheldTeam,
    resolve_shares,
    save_answer,
)
from servonaut.services.memory.shared_view import (
    apply_display_names,
    combine_shared,
    has_team_authored,
    labels_of_teams,
    unreadable_notices,
    merge_team,
    shared_source_text,
    shared_with_text,
    team_finding_items,
    team_notes,
)
from servonaut.screens.same_server_modal import SAME, Shown, ask_same_server, notice_content
from servonaut.screens.memory_authored import (
    AUTHORED_MODULES,
    MemoryFindingScreen,
    Redact,
    display_record,
    finding_rows,
    findings_heading,
    notes_renderable,
)
from servonaut.services.memory.ai_summary_service import summary_error_message
from servonaut.services.memory.notes import notes_template
from servonaut.services.memory.trust_notices import FINDINGS_READER_NOTICE
from servonaut.services.memory.provider import instance_provider
from servonaut.services.memory.store import RecordLockTimeout
from servonaut.services.memory.status import (
    STATUS_FRESH,
    STATUS_NONE,
    STATUS_OPT_OUT,
    STATUS_STALE,
    compute_memory_status,
)
from servonaut.widgets.action_button import ActionButton, ActionRow, action_label
from servonaut.widgets.safe_header import SafeHeader
from servonaut.widgets.same_server_notices import SameServerNotices
from servonaut.widgets.sidebar import Sidebar
from servonaut.widgets.dialogs import (
    DialogActions,
    DialogBody,
    DialogFrame,
    DialogNotificationSpace,
)
from servonaut.widgets.workspace import WorkspaceControls, WorkspaceScreen
from servonaut.utils.instance_resolver import display_name
from servonaut.utils.editor import editor_argv
from servonaut.widgets.redrawn_table import RedrawnTable

logger = logging.getLogger(__name__)


def _sync_status_label(sync_service: Any) -> str:
    """Return a compact Rich markup string describing the sync status."""
    if sync_service is None:
        return tr("[dim]Cloud sync: unavailable[/dim]")
    try:
        status = sync_service.status
        state = status.state
        pending = status.pending_envelopes
        last = (status.last_sync_at or "")[:19].replace("T", " ")
        if state == "running":
            return tr(
                "[$text-accent]Cloud sync: running[/$text-accent] · {pending} pending",
                pending=pending,
            )
        if state == "halted":
            return _halted_sync_label(status.halted_reason, pending)
        if state == "error":
            if not last:
                return tr("[$text-error]Cloud sync: error[/$text-error] · last: never")
            return tr(
                "[$text-error]Cloud sync: error[/$text-error] · last: {last}", last=last
            )
        return _settled_sync_label(state, last, pending)
    except Exception:
        return tr("[dim]Cloud sync: unknown[/dim]")


def _halted_sync_label(reason: Optional[str], pending: Any) -> str:
    """The label of a halted sync; *reason* is the service's code, if any."""
    if not reason:
        return tr(
            "[$text-error]Cloud sync: halted (unknown)[/$text-error] · {pending} pending",
            pending=pending,
        )
    return tr(
        "[$text-error]Cloud sync: halted ({reason})[/$text-error] · {pending} pending",
        reason=reason,
        pending=pending,
    )


def _settled_sync_label(state: str, last: str, pending: Any) -> str:
    """The label of a sync that is neither running, halted nor failed."""
    if state == "idle":
        if not last:
            return tr(
                "[$text-success]Cloud sync: idle[/$text-success] · last: never · "
                "{pending} pending",
                pending=pending,
            )
        return tr(
            "[$text-success]Cloud sync: idle[/$text-success] · last: {last} · "
            "{pending} pending",
            last=last,
            pending=pending,
        )
    # A state with no words of its own is shown as the service names it.
    if not last:
        return tr(
            "[$text-success]Cloud sync: {state}[/$text-success] · last: never · "
            "{pending} pending",
            state=state,
            pending=pending,
        )
    return tr(
        "[$text-success]Cloud sync: {state}[/$text-success] · last: {last} · "
        "{pending} pending",
        state=state,
        last=last,
        pending=pending,
    )


def _enhancement_error_detail(exc: Exception) -> str:
    """Return a safe, actionable detail from a typed API error."""
    details = getattr(exc, "details", None)
    if isinstance(details, dict):
        detail = details.get("detail")
        if isinstance(detail, str) and detail.strip():
            return detail.strip()
    return str(exc)


# ---------------------------------------------------------------------------
# Helper: human-readable age string
# ---------------------------------------------------------------------------


def _human_age(probed_at_str: str) -> str:
    """Return a human-readable age string for a probed_at ISO timestamp.

    Args:
        probed_at_str: ISO-8601 UTC timestamp from stored module JSON.

    Returns:
        Age string, e.g. "5m ago", "2h ago", "3d ago", or "?" on error.
    """
    age = _age_of(probed_at_str)
    if age is None:
        return "?"
    unit, number = age
    return _AGE_TEXT[unit](number)


def _age_of(probed_at_str: str) -> Optional[Tuple[str, int]]:
    """How long ago *probed_at_str* was, as ``(unit, number)``; None on error."""
    if not probed_at_str:
        return None
    try:
        probed_at = datetime.fromisoformat(probed_at_str.rstrip("Z"))
        if not probed_at.tzinfo:
            probed_at = probed_at.replace(tzinfo=timezone.utc)
        age_seconds = (datetime.now(tz=timezone.utc) - probed_at).total_seconds()
        if age_seconds < 60:
            return "s", int(age_seconds)
        if age_seconds < 3600:
            return "m", int(age_seconds // 60)
        if age_seconds < 86400:
            return "h", int(age_seconds // 3600)
        return "d", int(age_seconds // 86400)
    except (ValueError, TypeError):
        return None


_AGE_TEXT = {
    "s": lambda number: tr("{seconds}s ago", seconds=number),
    "m": lambda number: tr("{minutes}m ago", minutes=number),
    "h": lambda number: tr("{hours}h ago", hours=number),
    "d": lambda number: tr("{days}d ago", days=number),
}

_LAST_PROBE_TEXT = {
    "s": lambda number: tr("last probe {number}s ago", number=number),
    "m": lambda number: tr("last probe {number}m ago", number=number),
    "h": lambda number: tr("last probe {number}h ago", number=number),
    "d": lambda number: tr("last probe {number}d ago", number=number),
}


def _last_probe_text(probed_at_str: str) -> str:
    """When the server was last probed, as one whole phrase."""
    age = _age_of(probed_at_str)
    if age is None:
        return tr("last probe ?")
    unit, number = age
    return _LAST_PROBE_TEXT[unit](number)


_MEMORY_STATUS_LABELS = {
    STATUS_FRESH: tr("[bold]Memory scan:[/bold] [$text-success]● Fresh[/$text-success]"),
    STATUS_STALE: tr("[bold]Memory scan:[/bold] [$text-warning]● Stale[/$text-warning]"),
    STATUS_NONE: tr("[bold]Memory scan:[/bold] [dim]○ Not probed[/dim]"),
    STATUS_OPT_OUT: tr(
        "[bold]Memory scan:[/bold] [$text-error]⛔ Opted-out[/$text-error]"
    ),
}


def _memory_scan_status_label(instance: Dict[str, Any], memory_service: Any) -> str:
    """Return the current local scan status using the fleet-wide classifier."""
    if memory_service is None:
        return tr("[dim]Memory scan: unavailable[/dim]")

    status = compute_memory_status(instance, memory_service)
    label = _MEMORY_STATUS_LABELS.get(status) or tr(
        "[bold]Memory scan:[/bold] [dim]unknown[/dim]"
    )
    if status not in (STATUS_FRESH, STATUS_STALE):
        return label

    instance_id = instance.get("id") or instance.get("name", "")
    provider = instance_provider(instance)
    try:
        modules = memory_service.get_all_modules(instance_id, provider)
    except Exception as exc:  # noqa: BLE001
        logger.debug(
            "Could not load memory scan details for %s: %s",
            instance_id,
            exc,
        )
        return label

    module_count = len(modules)
    details = [trn("{count} module", "{count} modules", count=module_count)]
    latest_probed_at = max(
        (
            module.get("probed_at", "")
            for module in modules.values()
            if isinstance(module, dict)
        ),
        default="",
    )
    if latest_probed_at:
        details.append(_last_probe_text(latest_probed_at))
    return f"{label} · {' · '.join(details)}"


def _hosted_waiting_text(status: str) -> str:
    """The status line while a queued hosted summary is being made."""
    waiting = {
        "queued": tr("[$text-accent]● Hosted summary · Queued — waiting[/$text-accent]"),
        "pending": tr("[$text-accent]● Hosted summary · Pending — waiting[/$text-accent]"),
        "processing": tr(
            "[$text-accent]● Hosted summary · Processing — waiting[/$text-accent]"
        ),
    }
    return waiting.get(status) or tr(
        "[$text-accent]● Hosted summary · {status} — waiting[/$text-accent]",
        status=status.title(),
    )


# What a finished manual sync says, by what else it refreshed.
_SYNCED_TEXT = {
    (): lambda number, server: tr(
        "Synced {number} envelope(s) for {server}.", number=number, server=server
    ),
    ("annotations",): lambda number, server: tr(
        "Synced {number} envelope(s) for {server} · annotations refreshed.",
        number=number, server=server,
    ),
    ("findings",): lambda number, server: tr(
        "Synced {number} envelope(s) for {server} · findings refreshed.",
        number=number, server=server,
    ),
    ("annotations", "findings"): lambda number, server: tr(
        "Synced {number} envelope(s) for {server} · annotations and findings refreshed.",
        number=number, server=server,
    ),
}

_SYNCED_REJECTED_TEXT = {
    (): lambda number, server, rejected: tr(
        "Synced {number} envelope(s) for {server}; {rejected} rejected.",
        number=number, server=server, rejected=rejected,
    ),
    ("annotations",): lambda number, server, rejected: tr(
        "Synced {number} envelope(s) for {server}; {rejected} rejected · "
        "annotations refreshed.",
        number=number, server=server, rejected=rejected,
    ),
    ("findings",): lambda number, server, rejected: tr(
        "Synced {number} envelope(s) for {server}; {rejected} rejected · "
        "findings refreshed.",
        number=number, server=server, rejected=rejected,
    ),
    ("annotations", "findings"): lambda number, server, rejected: tr(
        "Synced {number} envelope(s) for {server}; {rejected} rejected · "
        "annotations and findings refreshed.",
        number=number, server=server, rejected=rejected,
    ),
}

_UP_TO_DATE_TEXT = {
    ("annotations",): lambda server: tr(
        "{server} is up to date · annotations refreshed.", server=server
    ),
    ("findings",): lambda server: tr(
        "{server} is up to date · findings refreshed.", server=server
    ),
    ("annotations", "findings"): lambda server: tr(
        "{server} is up to date · annotations and findings refreshed.", server=server
    ),
}


def _still_queued_text(number: int, server: str, reason: Optional[str]) -> str:
    """What to say when envelopes are left in the queue."""
    if not reason:
        return tr(
            "{number} envelope(s) for {server} remain queued — see logs.",
            number=number, server=server,
        )
    return tr(
        "{number} envelope(s) for {server} remain queued — {reason}.",
        number=number, server=server, reason=reason,
    )


# ---------------------------------------------------------------------------
# PinKeyModal
# ---------------------------------------------------------------------------


# Cells of an observed or declared value in the memory table.
_VALUE_CELL_WIDTH = 48


# Kept under its old name for the callers and tests that import it from here.
_value_text = value_text


def _observed_value_text(data: Optional[Dict[str, Any]], key: str) -> str:
    """The observed value of *key* as the table shows it ("" when missing)."""
    if not data:
        return ""
    return _value_text(data.get("observed", {}).get(key, ""))


class PinKeyModal(ButtonKeysMixin, ModalScreen[Optional[str]]):
    """Modal for pinning a declared value for a memory field.

    Args:
        module: Module name.
        key: Field key to pin.
        current_value: Current observed value (shown as placeholder).

    Returns via dismiss():
        The user-entered value string, or ``None`` on cancel.
    """

    DEFAULT_CLASSES = "dialog-screen"

    DEFAULT_CSS = """
    PinKeyModal #pin_modal_field {
        margin-bottom: 1;
    }

    PinKeyModal #pin_value_input {
        margin-bottom: 1;
    }

    """

    BINDINGS = [
        Binding("escape", "cancel", tr("Cancel"), show=True),
        # ctrl+s: the value field has focus, so a printable key would be typed.
        Binding("ctrl+s", "press_button('pin_btn_confirm')", tr("Pin"), show=False),
    ]

    def __init__(self, module: str, key: str, current_value: str = "") -> None:
        super().__init__()
        self._module = module
        self._key = key
        self._current_value = current_value

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield DialogNotificationSpace()
        current_display = (
            literal_text(str(self._current_value))
            if self._current_value else Content.styled(tr("(none)"), "dim")
        )
        yield DialogFrame(
            heading=Static(
                message_content(
                    tr(
                        "[bold $text-accent]Pin value for [/]"
                        "[bold $text-warning]{module}[/][bold $text-accent].[/]"
                        "[bold $text-warning]{key}[/]",
                        module="${module}",
                        key="${key}",
                    ),
                    module=self._module,
                    key=self._key,
                ),
                id="pin_modal_title",
            ),
            body=DialogBody(
                Static(
                    Content.assemble(
                        Content.styled(tr("Current observed value:"), "dim"), " ", current_display,
                    ),
                    id="pin_modal_field",
                ),
            ),
            status=Input(
                placeholder=tr("Enter pinned value…"),
                value="",
                id="pin_value_input",
            ),
            actions=DialogActions(
                Button(tr("Cancel"), variant="default", id="pin_btn_cancel"),
                Button(action_label(tr("Pin"), "ctrl+s"), variant="primary", id="pin_btn_confirm"),
                id="pin_btn_row",
            ),
            id="pin_modal_container",
            size="compact",
        )
        yield Footer()

    def on_mount(self) -> None:
        self.query_one("#pin_value_input", Input).focus()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "pin_btn_confirm":
            value = self.query_one("#pin_value_input", Input).value.strip()
            self.dismiss(value if value else None)
        elif event.button.id == "pin_btn_cancel":
            self.dismiss(None)

    def action_cancel(self) -> None:
        self.dismiss(None)


# ---------------------------------------------------------------------------
# SimpleConfirmModal
# ---------------------------------------------------------------------------


class _SummaryCancelled(Exception):
    """The user closed the passphrase dialog of the hosted-summary fall-back."""


class SimpleConfirmModal(ButtonKeysMixin, ModalScreen[bool]):
    """Lightweight confirm modal that asks a yes/no question.

    Args:
        message: The question to display.

    Returns via dismiss():
        ``True`` if confirmed, ``False`` on cancel.
    """

    DEFAULT_CLASSES = "dialog-screen"

    DEFAULT_CSS = """
    SimpleConfirmModal #confirm_heading {
        display: none;
    }

    SimpleConfirmModal #confirm_message {
        margin-bottom: 1;
    }

    """

    BINDINGS = [
        Binding("escape", "cancel", tr("Cancel"), show=True),
        # No stays first and focused: Enter on arrival never confirms.
        Binding("y", "press_button('confirm_yes_btn')", tr("Yes"), show=False),
    ]

    def __init__(self, message: str | Text | Content) -> None:
        super().__init__()
        self._message = message

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield DialogNotificationSpace()
        yield DialogFrame(
            heading=Static("", id="confirm_heading"),
            body=DialogBody(Static(self._message, id="confirm_message")),
            actions=DialogActions(
                Button(tr("No"), variant="default", id="confirm_no_btn"),
                Button(action_label(tr("Yes"), "y"), variant="warning", id="confirm_yes_btn"),
                id="confirm_btn_row",
            ),
            id="confirm_container",
            size="compact",
            severity="warning",
        )
        yield Footer()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "confirm_yes_btn":
            self.dismiss(True)
        else:
            self.dismiss(False)

    def action_cancel(self) -> None:
        self.dismiss(False)


# ---------------------------------------------------------------------------
# MemoryScreen
# ---------------------------------------------------------------------------



async def _keep_busy_draft(
    instance_id: str, provider: str, memory_service: Any, text: str
) -> Tuple[str, str]:
    """Keep *text* in a draft when another process holds the notes' lock.

    Returns the message to show and its severity.
    """
    try:
        draft = await asyncio.to_thread(
            memory_service.write_annotation_draft, instance_id, text, provider
        )
    except Exception as exc:
        return tr("Could not save annotations: {error}", error=exc), "error"
    return (
        tr(
            "Another Servonaut window is saving this server's notes, so nothing was "
            "overwritten. Your text is kept in {file} next to the notes: open the "
            "notes again and copy in what you need from it.",
            file=draft.name,
        ),
        "warning",
    )


class MemoryScreen(ButtonKeysMixin, WorkspaceScreen):
    """Screen for viewing and managing server memory modules.

    Displays observed + declared data per module, supports in-place probing
    refreshes, value pinning, module clearing, annotation editing (drop to
    ``$EDITOR``), and Markdown export.

    Args:
        instance: Instance dict with ``id``, ``name``, ``provider`` keys.
    """

    CSS_PATH = [*_APP_CSS_FILES, Path(__file__).parent.parent / "memory_screen.tcss"]

    CHAT_REFLOW = True
    CHAT_MIN_CONTENT_WIDTH = 69
    CONTENT_NARROW_WIDTH = 95

    # Content-width rules wrap actions independently of the terminal width.
    HORIZONTAL_BREAKPOINTS = [(0, "-narrow"), (120, "-wide")]

    # Initial focus is set in ``_focus_initial_control``. Left to the
    # default, it would land on the first focusable widget, the Memory Sync
    # banner's button: an upsell must never be what Enter does on arrival.
    AUTO_FOCUS = ""

    BINDINGS = [
        Binding("escape", "back", tr("Back"), show=True),
        Binding("r", "refresh_all", tr("Refresh all"), show=True),
        Binding("m", "refresh_module", tr("Refresh module"), show=True),
        Binding("p", "pin_key", tr("Pin"), show=True),
        Binding("c", "clear_module", trc("verb", "Clear"), show=True),
        Binding("a", "annotate", tr("Annotate"), show=True),
        Binding("e", "export", tr("Export"), show=True),
        Binding("v", "view_summary", tr("View summary"), show=True),
        Binding("S", "sync_now", tr("Sync server"), show=True),
        Binding("A", "enhance_with_ai", tr("Enhance local"), show=True),
        Binding("H", "build_ai_summary", tr("Generate hosted"), show=True),
        Binding("f", "toggle_superseded", tr("Superseded"), show=False),
        # The banner is hidden unless Memory Sync needs setting up; the key follows it.
        # Not in the footer: it already lists a dozen keys.
        Binding("u", "press_button('btn_open_memory_sync_setup')", tr("Set up sync"), show=False),
    ]

    # Actions that reach the server itself or change its stored memory.
    _HOST_ACTIONS = frozenset(
        {"refresh_all", "refresh_module", "pin_key", "clear_module", "sync_now", "annotate"}
    )
    _HOST_BUTTONS = (
        "#btn_refresh_all", "#btn_refresh_module", "#btn_pin_key",
        "#btn_clear_module", "#btn_sync_now", "#btn_empty_probe", "#btn_annotate",
    )

    @property
    def _read_only(self) -> bool:
        """True for a server only a team's memory lists: no host to reach."""
        return self._instance.get("memory_only") is True

    # What a team shares of this server (see ``_request_shared``); class
    # defaults so a screen built without ``__init__`` still renders.
    _shared: Any = None
    _shared_requested = False
    # The teams matched to this server by a private address only (asked about)
    # and the ones answered "different server" (see ``_request_shared``).
    _matches: ShareMatches = ShareMatches()
    # Findings panel: superseded findings are hidden until ``f`` shows them;
    # each table row key maps to (record, the list it came from).
    _show_superseded = False
    # The template _prepare_annotations_file wrote on this open, if it did.
    _seeded_notes: Optional[str] = None
    _findings_by_key: Dict[str, Tuple[Dict[str, Any], List[Dict[str, Any]]]] = {}

    def check_action(self, action: str, parameters: tuple) -> bool | None:
        if action == "press_button":
            return super().check_action(action, parameters)
        if self._read_only and action in self._HOST_ACTIONS:
            return False
        if self.navigation_focused:
            return super().check_action(action, parameters)
        return check_action_passthrough(self, action, parameters)

    def __init__(self, instance: dict, grant_candidates: Any = None) -> None:
        """Initialise MemoryScreen.

        Args:
            instance: Instance dict (same format as ``app.instances``).
        """
        super().__init__()
        # The row as displayed: demo-mode stand-ins when demo mode is on.
        # Everything that probes, reads or writes memory uses ``_target``.
        self._instance = instance
        # Grants the fleet screen found for this server, kept apart from the
        # record so the app can keep redacting that record in place.
        self._grant_candidates = list(grant_candidates or [])
        self._has_local_memory = False
        self._record_details: Dict[str, str] = {}

    @property
    def _target(self) -> dict:
        """The real record behind the displayed row (itself outside demo mode).

        A team's copy of a server the user owns stands for the user's own
        row: its notes, findings and probes are the own row's, so nothing
        new lands on the copy.
        """
        if (
            isinstance(self._instance, dict)
            and self._instance.get("memory_only") is True
            and self._instance.get("real_id")
            and self._instance.get("is_shared") is not True
        ):
            return {
                **self._instance,
                "id": str(self._instance["real_id"]),
                "name": str(self._instance.get("real_name") or self._instance["real_id"]),
                "provider": str(
                    self._instance.get("real_provider")
                    or self._instance.get("provider")
                    or "custom"
                ),
            }
        try:
            app = self.app
        except RuntimeError:  # no running app: nothing was redacted either
            return self._instance
        real = connection_instance(app, self._instance)
        if not isinstance(real, dict) or real.get("is_shared") is not True:
            return real
        twin = own_twin(real, real_fleet_rows(app) or [])
        return dict(twin) if twin is not None else real

    # ------------------------------------------------------------------
    # Compose
    # ------------------------------------------------------------------

    def compose(self) -> ComposeResult:
        """Compose the memory screen layout."""
        instance_id = self._instance.get("id") or self._instance.get(
            "name", trc("unnamed server", "unknown")
        )
        instance_name = display_name(self._instance) or instance_id
        yield SafeHeader()
        yield WorkspaceControls(tr("Server memory"))
        with Horizontal(id="main-layout", classes="workspace-chat-layout"):
            yield self.workspace_sidebar()
            yield Container(
                Container(
                    Static(
                        self._title_content(instance_name),
                        id="memory-title",
                    ),
                    Static(
                        tr("[dim]Memory scan: checking…[/dim]"),
                        id="memory-local-status",
                    ),
                    Static("", id="memory-shared-source", classes="hidden"),
                    Static("", id="memory-share-state", classes="hidden"),
                    id="memory-context",
                ),
                Static(
                    tr("[$text-warning]Memory disabled for this server.[/$text-warning]"),
                    id="memory-opt-out-banner",
                    classes="hidden",
                ),
                # T11 empty-state CTA — shown when the DataTable has no rows
                # and the server is not opted out.  Resolves the UAT gap where
                # users couldn't tell they needed to press [r] to probe first.
                Container(
                    Static(
                        tr(
                            "[bold $text-warning]No memory captured yet.[/bold $text-warning]\n\n"
                            "[dim]Press [b]{key}[/b] or click below to probe this server.[/dim]",
                            key="r",
                        ),
                        id="memory-empty-state-label",
                    ),
                    ActionButton(
                        tr("Probe server now"), "r", role="primary", id="btn_empty_probe"
                    ),
                    id="memory-empty-state",
                    classes="hidden",
                ),
                Container(
                    Static(tr("Manage memory"), classes="memory-panel-heading"),
                    ActionRow(
                        ActionButton(tr("Refresh all"), "r", id="btn_refresh_all"),
                        ActionButton(tr("Refresh module"), "m", id="btn_refresh_module"),
                        ActionButton(tr("Pin key"), "p", id="btn_pin_key"),
                        ActionButton(
                            tr("Clear module"), "c", short=trc("verb", "Clear"),
                            id="btn_clear_module",
                        ),
                        ActionButton(tr("Annotate"), "a", id="btn_annotate"),
                        id="memory-actions",
                    ),
                    id="memory-manage-panel",
                ),
                Horizontal(
                    Container(
                        Static(tr("Observed and declared memory"), classes="memory-panel-heading"),
                        RedrawnTable(id="memory-table"),
                        id="memory-records",
                    ),
                    Container(
                        Static(tr("Selected record"), classes="memory-panel-heading"),
                        TextArea(
                            tr("Select a memory record to read its full values."),
                            read_only=True,
                            show_line_numbers=False,
                            soft_wrap=True,
                            id="memory-record-detail",
                        ),
                        id="memory-record-reader",
                    ),
                    id="memory-workbench",
                ),
                SameServerNotices(),
                # Authored text: the operator's notes and agents' findings.
                Container(
                    Static(Text(tr("Notes"), style="bold"), id="memory-notes-heading",
                           classes="memory-section-heading"),
                    Static("", id="memory-notes"),
                    Static("", id="memory-findings-heading", classes="memory-section-heading"),
                    Static(FINDINGS_READER_NOTICE, id="memory-findings-notice", markup=False),
                    RedrawnTable(id="memory-findings-table"),
                    Static("", id="memory-findings-empty", classes="hidden"),
                    id="memory-authored",
                ),
                Container(
                    Horizontal(
                        Static(
                            tr(
                                "[bold]Local summary[/bold]  [dim]Built on this device; "
                                "available without an AI plan.[/dim]"
                            ),
                            id="memory-summary-status",
                        ),
                        ActionRow(
                            ActionButton(
                                tr("View summary"), "v", role="primary", id="btn_view_summary"
                            ),
                            ActionButton(tr("Export"), "e", id="btn_export"),
                            classes="memory-row-buttons",
                        ),
                        id="memory-summary-row",
                    ),
                    Horizontal(
                        Static(
                            tr("[dim]Cloud sync: unavailable[/dim]"), id="memory-sync-status"
                        ),
                        ActionRow(
                            ActionButton(
                                tr("Sync this server"), "S",
                                short=trc("short button label", "Sync"), id="btn_sync_now",
                            ),
                            classes="memory-row-buttons",
                        ),
                        # Kept beside sync tools; setup preserves its tier-aware copy.
                        Container(
                            Static("", id="memory-cloud-banner-text"),
                            ActionButton(
                                tr("Set up"), "u", role="primary", id="btn_open_memory_sync_setup"
                            ),
                            id="memory-cloud-banner",
                            classes="hidden",
                        ),
                        id="memory-sync-row",
                    ),
                    Horizontal(
                        Static(
                            tr("[dim]AI enhancement: optional[/dim]"), id="memory-ai-status"
                        ),
                        ActionRow(
                            ActionButton(
                                tr("Enhance local summary"), "A",
                                short=trc("short button label", "Enhance"), id="btn_enhance_ai",
                            ),
                            ActionButton(
                                tr("Generate from Memory Sync"), "H",
                                short=trc("short button label", "Generate"), id="btn_build_ai",
                            ),
                            classes="memory-row-buttons",
                        ),
                        id="memory-ai-row",
                    ),
                    id="memory-tools",
                ),
                Static(
                    tr("[dim]● Hosted summary · Idle[/dim]"),
                    id="memory-hosted-status",
                ),
                id="memory-container",
                classes="workspace-content",
            )
        yield Footer()

    # ------------------------------------------------------------------
    # Mount
    # ------------------------------------------------------------------

    def _restyle_rows(self, _theme: Any = None) -> None:
        """Cells carry theme colours fixed at add time: rebuild on a theme change."""
        self.call_after_refresh(self._render_modules)

    def on_mount(self) -> None:
        """Set up DataTable columns and populate data on mount."""
        self.app.theme_changed_signal.subscribe(self, self._restyle_rows)
        table = self.query_one("#memory-table", DataTable)
        table.cursor_type = "row"
        table.add_column(tr("Module"), key="module")
        table.add_column(trc("name of a recorded fact", "Key"), key="key")
        table.add_column(tr("Observed"), key="observed")
        table.add_column(tr("Declared"), key="declared")
        # TRANSLATORS: column title: when the server was last probed.
        table.add_column(tr("ProbedAt"), key="probed_at")
        table.add_column(tr("Age"), key="age")
        findings = self.query_one("#memory-findings-table", DataTable)
        findings.cursor_type = "row"
        findings.add_column(tr("Title"), key="title")
        findings.add_column(trc("who recorded a finding", "Source"), key="source")
        findings.add_column(tr("Confidence"), key="confidence")
        findings.add_column(tr("Created"), key="created")
        self._render_table()
        self._apply_read_only()
        self._request_shared()
        self._request_own_shares()
        self._refresh_sync_status()
        self._refresh_ai_status()
        self.set_interval(5, self._refresh_statuses)
        self._focus_initial_control()

    def _focus_initial_control(self) -> None:
        """Start on the memory table, or on the probe button when it is empty.

        The page is not scrolled to the focused widget: it opens at the top,
        with the title and status in view.
        """
        if self.query_one("#memory-empty-state").has_class("hidden"):
            self.query_one("#memory-table", DataTable).focus(scroll_visible=False)
        else:
            self.query_one("#btn_empty_probe", Button).focus(scroll_visible=False)

    def _restore_chat_content_focus(self, previous: Widget | None) -> None:
        """Return from a retired empty-state probe to the newly populated table."""
        if (self.is_attached and previous is self.query_one("#btn_empty_probe")
                and self.query_one("#memory-empty-state").has_class("hidden")):
            previous = self.query_one("#memory-table", DataTable)
        if (
            self.is_attached and self.app.screen_stack and self.app.screen is self
            and isinstance(previous, DataTable) and previous.id == "memory-table"
            and previous.is_attached and previous.screen is self
            and previous.focusable and Sidebar._in_layout(previous)
            and not any(rail.navigation_mode for rail in self.query(Sidebar))
        ):
            # Returning to the record must retain the page's reading position,
            # just as initial table focus does; row selection is unchanged.
            previous.focus(scroll_visible=False)
            return
        super()._restore_chat_content_focus(previous)

    def refresh_after_demo_toggle(self) -> None:
        """Redraw the title and the observed/declared values for the new mode.

        The displayed row is redacted or restored in place by the app, so
        the title only needs redrawing.
        """
        if self._read_only:
            apply_display_names(self._instance, self.app)
        self._render_title()
        self._render_table()
        self._show_same_server()

    @staticmethod
    def _title_content(name: object) -> Content:
        """The heading; the server name is outside text and stays literal."""
        return literal_text(
            tr("Server memory: {name}", name=str(name)), "bold $text-accent"
        )

    def _render_title(self) -> None:
        name = (
            display_name(self._instance)
            or self._instance.get("id")
            or trc("unnamed server", "unknown")
        )
        self.query_one("#memory-title", Static).update(self._title_content(name))

    # ------------------------------------------------------------------
    # Table rendering
    # ------------------------------------------------------------------

    def _render_table(self) -> None:
        """Redraw the module table and the notes and findings panels."""
        self._render_modules()
        self._render_authored()

    def _render_modules(self) -> None:
        """Populate the DataTable with stored memory module data.

        Checks opt-out first; shows the banner and clears the table if
        memory is disabled for this instance.  Stale rows are coloured
        yellow via Rich markup.
        """
        self._refresh_local_memory_status()
        table = self.query_one("#memory-table", DataTable)
        banner = self.query_one("#memory-opt-out-banner", Static)
        selected = "::".join(self._get_cursor_module_key())
        scroll = table.scroll_offset
        self._record_details = {}

        instance_id = self._target.get("id") or self._target.get("name", "")
        provider = instance_provider(self._target)

        # Opt-out check
        memory_service = getattr(self.app, "memory_service", None)
        if memory_service is not None and self._is_opted_out(
            instance_id, memory_service
        ):
            banner.remove_class("hidden")
            table.clear()
            self._set_empty_state_visible(False)
            self._set_summary_actions_enabled(False)
            self._update_record_detail()
            return

        banner.add_class("hidden")
        table.clear()

        if memory_service is None:
            self._set_empty_state_visible(False)
            self._set_summary_actions_enabled(False)
            self._update_record_detail()
            return

        # Load all stored modules
        try:
            all_modules: Dict[str, Dict[str, Any]] = memory_service.get_all_modules(
                instance_id, provider
            )
        except Exception as exc:
            logger.warning("Could not load memory modules for %s: %s", instance_id, exc)
            self._set_empty_state_visible(False)
            self._set_summary_actions_enabled(False)
            self._update_record_detail()
            return

        local_modules = all_modules
        merge = merge_team(local_modules, self._shared)
        # Notes and findings have their own panels (see _render_authored).
        all_modules = {
            name: module for name, module in merge.modules.items()
            if name not in AUTHORED_MODULES
        }
        # Modules shown from the team's copy: their text is the owner's, so
        # it is drawn literally (never as markup). The user's own pinned
        # values on one stay the user's (``merge.pinned``).
        shared_names = set(merge.from_team) & set(all_modules)
        in_use = bool(shared_names)
        self._show_shared_source(self._shared, shared_names)

        if not all_modules:
            # Empty: show the CTA so users know how to populate memory (a
            # read-only row cannot be probed, so it gets none).
            self._set_empty_state_visible(not self._read_only)
            self._set_summary_actions_enabled(False)
            self._update_record_detail()
            return
        self._set_empty_state_visible(False)
        # The summary is built from this device's own memory only.
        self._set_summary_actions_enabled(bool(local_modules))

        # Determine stale modules
        try:
            stale_names = set(memory_service.stale_modules(instance_id, provider))
        except Exception as exc:  # noqa: BLE001
            logger.debug("stale_modules failed for %s: %s", instance_id, exc)
            stale_names = set()

        for module_name in sorted(all_modules.keys()):
            data = all_modules[module_name]
            observed: Dict[str, Any] = data.get("observed", {})
            declared: Dict[str, Any] = data.get("declared", {})
            probed_at_str: str = data.get("probed_at", "")
            probed_at_display = (
                probed_at_str[:19].replace("T", " ") if probed_at_str else ""
            )
            age_display = _human_age(probed_at_str)
            # The detail pane reads as prose; the raw ISO form carries
            # microseconds and an offset nobody needs there.
            probed_at_detail = (
                format_utc_timestamp(probed_at_str) if probed_at_str else "—"
            )
            is_stale = module_name in stale_names

            if is_stale:
                age_display = themed_text(self.app, age_display, "$text-warning")

            if not observed:
                # Show a placeholder row for modules with no observed keys
                self._record_details[f"{module_name}::__empty__"] = (
                    f"{module_name}\n\n"
                    f"{tr('No observed keys in this module.')}\n\n"
                    f"{tr('Last probed')}\n{probed_at_detail}"
                )
                table.add_row(
                    cell(module_name),
                    "",
                    "",
                    "",
                    probed_at_display,
                    age_display,
                    key=f"{module_name}::__empty__",
                )
                continue

            for key, obs_value in observed.items():
                decl_entry = declared.get(key)
                decl_value = (
                    decl_entry.get("value", "") if isinstance(decl_entry, dict) else ""
                )
                obs_str = _value_text(obs_value)
                decl_str = _value_text(decl_value)
                # Scrub observed and declared values (highest-value memory wire).
                # module_name and key are taxonomy — do NOT scrub.
                if (
                    getattr(self.app, "demo_mode", False)
                    and getattr(self.app, "redaction_service", None) is not None
                ):
                    obs_str = self.app.redaction_service.scrub_stream(obs_str)
                    decl_str = self.app.redaction_service.scrub_stream(decl_str)

                literal = module_name in shared_names
                if not literal:
                    source = tr("This device")
                elif key in merge.pinned.get(module_name, {}):
                    source = tr("Team-shared memory (the declared value is your own pin)")
                else:
                    source = tr("Team-shared memory")
                self._record_details[f"{module_name}::{key}"] = (
                    f"{module_name} / {key}\n\n"
                    f"{tr('Observed')}\n{inert_text(obs_str)}\n\n"
                    f"{tr('Declared')}\n{inert_text(decl_str)}\n\n"
                    f"{tr('Last probed')}\n{probed_at_detail}\n\n"
                    f"{trc('memory source', 'Source')}\n{source}"
                )
                # The table shows one line of each value, ended with an ellipsis
                # when cut; the detail pane below has the whole value.
                obs_cell = cut(" ".join(obs_str.split()), _VALUE_CELL_WIDTH)
                decl_cell = cut(" ".join(decl_str.split()), _VALUE_CELL_WIDTH)
                table.add_row(
                    cell(module_name),
                    cell(key),
                    cell(obs_cell),
                    cell(decl_cell),
                    probed_at_display,
                    age_display,
                    key=f"{module_name}::{key}",
                )

        if selected in self._record_details:
            table.move_cursor(row=table.get_row_index(selected), scroll=False)
        table.scroll_to(x=scroll.x, y=scroll.y, animate=False, force=True)
        self._update_record_detail()

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        """Read the displayed row without another service call or changing focus."""
        if event.data_table.id == "memory-table":
            self._update_record_detail()

    def _update_record_detail(self) -> None:
        """Keep full values literal, using the same demo-scrubbed data as the table."""
        readers = self.query("#memory-record-detail")
        if not readers:
            return
        detail = readers.first(TextArea)
        module, key = self._get_cursor_module_key()
        document = self._record_details.get(
            f"{module}::{key}",
            tr("Select a memory record to read its full values."),
        )
        if detail.text != document:
            detail.load_text(document)

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _render_authored(self) -> None:
        """Fill the Notes and Agent findings panels.

        The user's own notes and findings come first; a team's shared copy
        is added (read-only, labelled) only where the share includes them.
        Hidden when memory is off for this server.
        """
        section = self.query_one("#memory-authored")
        memory_service = getattr(self.app, "memory_service", None)
        instance_id = self._target.get("id") or self._target.get("name", "")
        provider = instance_provider(self._target)
        if memory_service is None or self._is_opted_out(instance_id, memory_service):
            section.add_class("hidden")
            return
        section.remove_class("hidden")
        own_notes, own_findings = self._read_own_authored(memory_service, instance_id, provider)
        redact = Redact.for_app(self.app)
        # Every team's notes, each labelled; a copy of the user's own text is
        # left out (see shared_view.team_notes).
        shared_notes = [
            (copy.labels, copy.text) for copy in team_notes(self._shared, own_notes)
        ]
        private_labels = labels_of_teams(self._shared, (m.team_slug for m in self._matches.private))
        self.query_one("#memory-notes", Static).update(notes_renderable(
            own_notes,
            preview_lines=int(self._memory_setting("notes_preview_lines", 12)),
            can_edit=not self._read_only,
            redact=redact,
            team_notes=shared_notes,
            private_labels=private_labels,
            notices=(
                () if self._shared is None
                else self._shared.notices if has_team_authored(self._shared)
                else unreadable_notices(self._shared.notices)
            ),
        ))
        own_ids = {record["id"] for record in own_findings if record["id"]}
        team_findings = [
            record for record in (
                display_record(raw, team=label)
                for label, raw in team_finding_items(self._shared, own_ids)
            )
            if record is not None
        ]
        self._render_findings(own_findings, team_findings, redact, private_labels)

    def _render_findings(
        self,
        own: List[Dict[str, Any]],
        shared: List[Dict[str, Any]],
        redact: Redact,
        private_labels: Any = (),
    ) -> None:
        threshold = float(self._memory_setting("findings_confidence_threshold", 0.6))
        table = self.query_one("#memory-findings-table", DataTable)
        table.clear()
        self._findings_by_key = {}
        everything = [*own, *shared]
        superseded = sum(1 for record in everything if record["superseded_by"])
        for origin_name, origin in (("own", own), ("shared", shared)):
            rows = finding_rows(
                origin, threshold=threshold, show_superseded=self._show_superseded, redact=redact,
                private_labels=private_labels,
            )
            for position, row in enumerate(rows):
                # Positional keys: a team's copy may repeat an id, and a
                # duplicate DataTable key would raise.
                key = f"{origin_name}:{position}"
                table.add_row(*row.cells, key=key)
                self._findings_by_key[key] = (row.record, origin)
        self.query_one("#memory-findings-heading", Static).update(
            findings_heading(len(everything) - superseded, superseded, self._show_superseded)
        )
        empty = self.query_one("#memory-findings-empty", Static)
        has_rows = bool(self._findings_by_key)
        table.display = has_rows
        self.query_one("#memory-findings-notice").display = has_rows
        empty.set_class(has_rows, "hidden")
        if not has_rows:
            empty.update(Text(
                tr(
                    "No findings recorded yet. AI agents save what they learn about "
                    "this server here."
                ),
                style="dim",
            ))

    def _read_own_authored(
        self, memory_service: Any, instance_id: str, provider: str
    ) -> Tuple[str, List[Dict[str, Any]]]:
        """This device's notes and findings for the server (empty when unreadable)."""
        notes: Any = ""
        findings: Any = []
        try:
            notes = memory_service.read_annotations(instance_id, provider)
            findings = memory_service.list_findings(
                instance_id, provider, include_superseded=True,
            )
        except Exception as exc:  # noqa: BLE001 - a damaged record must not break the screen
            logger.warning("Could not read notes or findings for %s: %s", instance_id, exc)
        notes = notes if isinstance(notes, str) else ""
        records = findings if isinstance(findings, list) else []
        shown = (display_record(record) for record in records)
        return notes, [record for record in shown if record is not None]

    def _memory_setting(self, name: str, default: Any) -> Any:
        """A ``memory`` setting, or *default* when unset or of another type."""
        config_manager = getattr(self.app, "config_manager", None)
        try:
            value = getattr(config_manager.get().memory, name)
        except AttributeError:
            return default
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            return default
        return value

    def action_toggle_superseded(self) -> None:
        """Show or hide the findings later ones replaced."""
        self._show_superseded = not self._show_superseded
        self._render_authored()

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        """Enter on a finding opens it in full."""
        if event.data_table.id != "memory-findings-table":
            return
        event.stop()
        entry = self._findings_by_key.get(str(event.row_key.value))
        if entry is None:
            return
        record, origin = entry
        self.app.push_screen(MemoryFindingScreen(
            record, origin,
            instance=self._instance,
            threshold=float(self._memory_setting("findings_confidence_threshold", 0.6)),
        ))

    def _request_shared(self) -> None:
        """Once per screen, look for memory a team shares of this server.

        Runs on opening only (never on a redraw), and the reader reuses its
        answer for ``memory.team_memory_cache_seconds`` across screens.
        """
        reader = getattr(self.app, "shared_memory_reader", None)
        if reader is None or self._shared_requested:
            return
        self._shared_requested = True
        # Grants the fleet screen found for this server (an own row, or a
        # memory-only row several teams share).
        extra = [*self._grant_candidates, *(self._instance.get("grant_candidates") or [])]
        # The saved "same server?" answers decide which teams count (one
        # place, shared with every other reader of team memory).
        answers, readable = self._saved_answers()
        self._matches = resolve_shares(
            self._target, real_fleet_rows(self.app) or [], answers, extra, readable,
        )
        self._show_same_server()
        # An earlier read may still be running for teams that no longer
        # count (an answer was just saved): it must not draw them.
        self.workers.cancel_group(self, "memory_shared_read")
        if not self._matches.candidates:
            return
        self.run_worker(
            self._load_shared(reader, list(self._matches.candidates)),
            group="memory_shared_read",
            name="memory_shared_read",
            exclusive=True,
        )

    def _saved_answers(self) -> Tuple[List[Any], bool]:
        """The saved answers, and whether they could be read."""
        try:
            return self.app.config_manager.get().memory.team_server_answer_list(), True
        except Exception:  # noqa: BLE001 — what may say "different" is not guessed open
            return [], False

    def _show_same_server(self) -> None:
        """Draw the notice and the "different server" lines of this server's teams."""
        shown = Shown(self.app)
        try:
            notices = self.query_one(SameServerNotices)
        except NoMatches:
            return
        notices.show(
            self._matches.private, self._matches.withheld,
            lambda match: notice_content(shown, match), shown.name,
        )

    def on_same_server_notices_ask(self, message: SameServerNotices.Ask) -> None:
        """"Same server?": ask, with both servers and what was probed of each."""
        message.stop()
        match = message.match
        memory_service = getattr(self.app, "memory_service", None)
        own = self._target
        try:
            own_modules = memory_service.get_all_modules(
                own.get("id") or own.get("name", ""), instance_provider(own),
            ) if memory_service is not None else {}
        except Exception:  # noqa: BLE001 — the summary is optional
            own_modules = {}
        team_modules = self._modules_of_team(match.team_slug)
        ask_same_server(
            self.app, match, own_modules, team_modules,
            lambda answer, match=match: self._answered(match, answer),
        )

    def _modules_of_team(self, team_slug: str) -> Dict[str, Any]:
        """The probed modules of the combined team memory that came from *team_slug*."""
        shared = self._shared
        if shared is None:
            return {}
        names = {match.team_name for match in self._matches.private if match.team_slug == team_slug}
        return {
            name: module for name, module in shared.modules.items()
            if shared.sources.get(name, shared.team_name) in names
        }

    def on_same_server_notices_undo(self, message: SameServerNotices.Undo) -> None:
        """Take back "different server": the team's memory is used again."""
        message.stop()
        team: WithheldTeam = message.team
        self._answered(team, None, undo=True)

    def _answered(self, subject: Any, answer: Optional[str], undo: bool = False) -> None:
        """Save the answer (``None`` and not *undo*: decide later, nothing saved) and redraw."""
        if answer is None and not undo:
            return
        try:
            save_answer(self.app.config_manager, subject, None if undo else answer == SAME)
        except Exception as exc:  # noqa: BLE001 — say it, keep the screen
            logger.warning("Same-server answer not saved: %s", type(exc).__name__)
            self.notify(tr("Could not save your answer."), severity="error", markup=False)
            return
        # Read again with the new answer: the teams that count may change.
        self.workers.cancel_group(self, "memory_shared_read")
        self._shared = None
        self._shared_requested = False
        self._request_shared()
        self._render_table()

    async def _load_shared(self, reader: Any, candidates: List[Any]) -> None:
        found = []
        for candidate in candidates:
            try:
                found.append(await reader.read(
                    candidate.team_slug, candidate.team_name, candidate.instance_id
                ))
            except Exception as exc:  # noqa: BLE001 — a fallback must never break the screen
                logger.warning("Could not read shared memory: %s", exc)
        if [c for c in candidates] != list(self._matches.candidates):
            return  # the answers changed while reading: this result is stale
        combined = combine_shared(found)
        if combined is not None:
            self._shared = combined
            self._render_table()

    def _request_own_shares(self) -> None:
        """Once per screen, find the teams the user shares this server's memory with.

        Only for a server of the user's own, on a plan with team sharing; the
        team lists are reused for ``memory.team_memory_cache_seconds``.
        """
        reader = getattr(self.app, "shared_memory_reader", None)
        team = getattr(self.app, "team_memory_service", None)
        auth = getattr(self.app, "auth_service", None)
        if reader is None or team is None or self._read_only:
            return
        if auth is None or not auth.has_feature("memory_team_share"):
            return
        self.run_worker(
            self._load_own_shares(reader, team),
            group="memory_own_shares",
            name="memory_own_shares",
            exclusive=True,
        )

    async def _load_own_shares(self, reader: Any, team: Any) -> None:
        try:
            await reader.prefetch_all()
            caller = team.caller_user_id()
        except Exception as exc:  # noqa: BLE001 — the line is optional
            logger.debug("Own shares not listed: %s", type(exc).__name__)
            return
        target = self._target
        ids = {str(target.get("id") or target.get("name") or ""), str(target.get("instance_id") or "")}
        self._show_own_shares(reader.shared_by(caller, ids))

    def _show_own_shares(self, listings: List[Any]) -> None:
        """Say which teams the user shares this server with (nothing when none)."""
        # Cached team lists can answer before the screen's own mount finishes
        # (so "mounted" is not the test) or while it is being torn down, with
        # the line already removed; either way a missing line means closed.
        try:
            label = self.query_one("#memory-share-state", Static)
        except NoMatches:
            return
        redaction = getattr(self.app, "redaction_service", None)
        demo = getattr(self.app, "demo_mode", False) and redaction is not None
        text = shared_with_text(listings, redaction.redact_name if demo else (lambda name: name))
        if not text:
            label.add_class("hidden")
            return
        hint = tr("To change it, select the server in Fleet memory and press {key}.", key="S")
        label.update(Text.assemble((text, ""), (f"\n{hint}", "dim")))
        label.remove_class("hidden")

    def _apply_read_only(self) -> None:
        """Turn off what needs a host when the server only has shared memory."""
        if not self._read_only:
            return
        for selector in self._HOST_BUTTONS:
            try:
                self.query_one(selector, Button).disabled = True
            except Exception:  # noqa: BLE001 - not every control is mounted
                pass

    def _show_shared_source(self, shared: Any, shown: Any) -> None:
        """Say which team the rows that are not local come from."""
        label = self.query_one("#memory-shared-source", Static)
        lines = []
        if shared is not None and shown:
            redaction = getattr(self.app, "redaction_service", None)
            demo = getattr(self.app, "demo_mode", False) and redaction is not None

            def redact(team: str) -> str:
                return redaction.redact_name(team) if demo else team

            lines.append(shared_source_text(shared, shared.team_name, redact, shown))
        if self._read_only:
            lines.append(
                tr(
                    "Read-only: this server has no connection of its own, so it "
                    "cannot be probed, refreshed or cleared."
                )
            )
        if not lines:
            label.add_class("hidden")
            return
        label.update(literal_text("\n".join(lines), "dim"))
        label.remove_class("hidden")

    def _set_empty_state_visible(self, visible: bool) -> None:
        """Show or hide the T11 empty-state CTA."""
        try:
            cta = self.query_one("#memory-empty-state")
        except Exception:  # noqa: BLE001 — container not mounted yet is fine
            return
        if visible:
            cta.remove_class("hidden")
        else:
            cta.add_class("hidden")
        self.query_one("#memory-workbench").set_class(visible, "hidden")

    def _set_summary_actions_enabled(self, enabled: bool) -> None:
        """Enable summary actions only when local memory exists."""
        self._has_local_memory = enabled
        for button_id in ("#btn_view_summary", "#btn_export"):
            try:
                self.query_one(button_id, Button).disabled = not enabled
            except Exception:  # noqa: BLE001 - compose may not have mounted yet
                pass
        self._refresh_ai_status()

    def _refresh_ai_status(self) -> None:
        """Describe configured enhancement providers without choosing one."""
        provider_names: list[str] = []
        ai_service = getattr(self.app, "ai_analysis_service", None)
        if ai_service is not None:
            try:
                provider_names = list(ai_service.available_memory_summary_providers())
            except Exception as exc:  # noqa: BLE001
                logger.debug("Could not resolve Memory-summary providers: %s", exc)

        try:
            status = self.query_one("#memory-ai-status", Static)
            enhance_button = self.query_one("#btn_enhance_ai", Button)
            enhance_button.disabled = not (self._has_local_memory and provider_names)
            if provider_names:
                status.update(
                    tr(
                        "[dim]AI summaries · Enhance the local view or generate "
                        "from synced memory[/dim]"
                    )
                )
            else:
                status.update(
                    tr(
                        "[dim]AI enhancement: optional · configure a provider in "
                        "Settings to enable[/dim]"
                    )
                )
        except Exception:  # noqa: BLE001 - screen may not have mounted yet
            pass

    def _scrub_summary_for_demo(self, summary: str) -> str:
        """Scrub summary text before rendering in demo mode."""
        if not getattr(self.app, "demo_mode", False):
            return summary
        redaction_service = getattr(self.app, "redaction_service", None)
        if redaction_service is None:
            return summary
        try:
            return redaction_service.scrub_stream(summary)
        except Exception as exc:  # noqa: BLE001
            logger.debug("Could not scrub Memory summary for demo mode: %s", exc)
            return summary

    def _is_opted_out(self, instance_id: str, memory_service: Any) -> bool:
        """Return True if memory is disabled for this instance.

        Checks by both cloud id and human-readable name so that
        per_server_overrides keyed by name (not id) are honoured.

        Args:
            instance_id: Instance identifier to check.
            memory_service: The wired MemoryService (may be None).

        Returns:
            True when the global enabled flag is False or when this
            specific instance has been opted out via per_server_overrides.
        """
        instance_name = self._target.get("name", "")
        try:
            return memory_service.is_memory_disabled(instance_id, instance_name)
        except Exception as exc:  # noqa: BLE001
            logger.debug("is_memory_disabled check failed: %s", exc)
            return False

    def _get_cursor_module_key(self) -> tuple[str, str]:
        """Return (module_name, key) for the currently focused DataTable row.

        Returns:
            Tuple of (module_name, key) strings; both empty strings when
            no valid row is selected.
        """
        table = self.query_one("#memory-table", DataTable)
        if table.row_count == 0:
            return "", ""
        try:
            row_key = table.coordinate_to_cell_key(table.cursor_coordinate)
            row_id = row_key.row_key.value or ""
            if "::" in row_id:
                module_name, key = row_id.split("::", 1)
                return module_name, key
        except Exception as exc:  # noqa: BLE001
            logger.debug("_get_cursor_module_key failed: %s", exc)
        return "", ""

    # ------------------------------------------------------------------
    # Button handler
    # ------------------------------------------------------------------

    def on_button_pressed(self, event: Button.Pressed) -> None:
        """Map button presses to actions."""
        btn_map = {
            "btn_refresh_all": self.action_refresh_all,
            "btn_refresh_module": self.action_refresh_module,
            "btn_pin_key": self.action_pin_key,
            "btn_clear_module": self.action_clear_module,
            "btn_annotate": self.action_annotate,
            "btn_export": self.action_export,
            "btn_view_summary": self.action_view_summary,
            # T11: CTA in the empty-state dispatches the same refresh-all flow.
            "btn_empty_probe": self.action_refresh_all,
            "btn_sync_now": self.action_sync_now,
            "btn_enhance_ai": self.action_enhance_with_ai,
            "btn_build_ai": self.action_build_ai_summary,
            "btn_open_memory_sync_setup": self.action_open_memory_sync_setup,
        }
        handler = btn_map.get(event.button.id)
        if handler:
            handler()

    # ------------------------------------------------------------------
    # Actions
    # ------------------------------------------------------------------

    def action_back(self) -> None:
        """Pop this screen and return to the previous one."""
        self.app.pop_screen()

    def action_refresh_all(self) -> None:
        """Refresh all memory modules for this instance."""
        instance_id = self._target.get("id") or self._target.get("name", "")
        memory_service = getattr(self.app, "memory_service", None)
        if memory_service is None:
            self.app.notify(tr("Memory service not available."), severity="error")
            return
        if self._is_opted_out(instance_id, memory_service):
            self.app.notify(tr("Memory disabled for this server."), severity="warning")
            return
        self.run_worker(
            self._do_refresh_all(),
            exclusive=True,
            group="memory_refresh",
            name="memory_refresh_all",
        )

    async def _do_refresh_all(self) -> None:
        """Worker: probe all modules and re-render the table."""
        memory_service = getattr(self.app, "memory_service", None)
        if memory_service is None:
            return
        self.app.notify(tr("Probing all modules…"))
        try:
            notice = await self._refresh_notice(memory_service)
            self._render_table()
            if notice:
                self._notify_refresh_problem(*notice)
            else:
                self.app.notify(tr("Memory refreshed."))
        except Exception as exc:
            logger.error("Memory refresh failed: %s", exc, exc_info=True)
            self.app.notify(tr("Refresh failed: {error}", error=exc), severity="error", markup=False)

    async def _refresh_notice(
        self, memory_service: Any, modules: Optional[list] = None,
    ) -> Optional[tuple[str, str]]:
        """Re-probe, returning ``(message, severity)`` when the refresh fell short.

        An error when the server could not be reached (a refused host key or a
        failed SSH connection: nothing was probed and the stored memory is
        unchanged); a warning when probed modules were not saved because
        another process was changing the record.

        Uses the reporting API when the service provides it; services that
        expose only the dict-returning ``refresh`` report nothing.
        """
        refresh_report = getattr(memory_service, "refresh_report", None)
        # Probe the real server: in demo mode the row shows stand-ins.
        target = self._target
        if not inspect.iscoroutinefunction(refresh_report):
            if modules is None:
                await memory_service.refresh(target)
            else:
                await memory_service.refresh(target, modules=modules)
            return None
        report = await refresh_report(target, modules)
        if report.unreached_message:
            return report.unreached_message, "error"
        if report.unsaved_message:
            return report.unsaved_message, "warning"
        return None

    def _notify_refresh_problem(self, message: str, severity: str) -> None:
        """Show why a refresh fell short (a host-key refusal names "[host]:port")."""
        self.app.notify(message, severity=severity, markup=False, timeout=20)

    def action_refresh_module(self) -> None:
        """Refresh the module at the cursor row."""
        instance_id = self._target.get("id") or self._target.get("name", "")
        memory_service = getattr(self.app, "memory_service", None)
        if memory_service is None:
            self.app.notify(tr("Memory service not available."), severity="error")
            return
        if self._is_opted_out(instance_id, memory_service):
            self.app.notify(tr("Memory disabled for this server."), severity="warning")
            return
        module_name, _ = self._get_cursor_module_key()
        if not module_name:
            self.app.notify(tr("Select a row first."), severity="warning")
            return
        self.run_worker(
            self._do_refresh_module(module_name),
            exclusive=True,
            group="memory_refresh",
            name=f"memory_refresh_{module_name}",
        )

    async def _do_refresh_module(self, module_name: str) -> None:
        """Worker: probe a single module and re-render."""
        memory_service = getattr(self.app, "memory_service", None)
        if memory_service is None:
            return
        self.app.notify(tr("Probing {module}…", module=module_name), markup=False)
        try:
            notice = await self._refresh_notice(
                memory_service, modules=[module_name],
            )
            self._render_table()
            if notice:
                self._notify_refresh_problem(*notice)
            else:
                self.app.notify(
                    tr("Module '{module}' refreshed.", module=module_name), markup=False
                )
        except Exception as exc:
            logger.error("Module refresh failed: %s", exc, exc_info=True)
            self.app.notify(tr("Refresh failed: {error}", error=exc), severity="error", markup=False)

    def action_pin_key(self) -> None:
        """Push PinKeyModal to pin a declared value for the cursor key."""
        instance_id = self._target.get("id") or self._target.get("name", "")
        memory_service = getattr(self.app, "memory_service", None)
        if memory_service is None:
            self.app.notify(tr("Memory service not available."), severity="error")
            return
        if self._is_opted_out(instance_id, memory_service):
            self.app.notify(tr("Memory disabled for this server."), severity="warning")
            return
        module_name, key = self._get_cursor_module_key()
        if not module_name or not key or key == "__empty__":
            self.app.notify(tr("Select a key row first."), severity="warning")
            return

        # Look up the current observed value for the placeholder text
        provider = instance_provider(self._target)
        try:
            data = memory_service.get(instance_id, module_name, provider)
            current_value = _observed_value_text(data, key)
        except Exception as exc:  # noqa: BLE001
            logger.debug(
                "Could not read current value for %s.%s: %s", module_name, key, exc
            )
            current_value = ""

        def _on_dismiss(value: Optional[str]) -> None:
            if value is None:
                return
            self.run_worker(
                self._do_pin(instance_id, module_name, key, value),
                exclusive=False,
                group="memory_mutation",
                name=f"memory_pin_{module_name}_{key}",
            )

        self.app.push_screen(PinKeyModal(module_name, key, current_value), _on_dismiss)

    async def _do_pin(
        self,
        instance_id: str,
        module_name: str,
        key: str,
        value: str,
    ) -> None:
        """Worker: call MemoryService.pin and re-render."""
        memory_service = getattr(self.app, "memory_service", None)
        if memory_service is None:
            return
        provider = instance_provider(self._target)
        try:
            await memory_service.pin(
                instance_id,
                module_name,
                key,
                value,
                pinned_by=getpass.getuser(),
                provider=provider,
            )
            self._render_table()
            self.app.notify(
                tr("Pinned {module}.{key} = {value}", module=module_name, key=key, value=repr(value)),
                markup=False,
            )
        except Exception as exc:
            logger.error("Pin failed: %s", exc, exc_info=True)
            self.app.notify(tr("Pin failed: {error}", error=exc), severity="error", markup=False)

    def action_clear_module(self) -> None:
        """Clear the module at the cursor row after confirmation."""
        instance_id = self._target.get("id") or self._target.get("name", "")
        memory_service = getattr(self.app, "memory_service", None)
        if memory_service is None:
            self.app.notify(tr("Memory service not available."), severity="error")
            return
        if self._is_opted_out(instance_id, memory_service):
            self.app.notify(tr("Memory disabled for this server."), severity="warning")
            return
        module_name, _ = self._get_cursor_module_key()
        if not module_name:
            self.app.notify(tr("Select a row first."), severity="warning")
            return

        def _on_confirmed(confirmed: bool) -> None:
            if not confirmed:
                return
            # Re-check opt-out at action time
            if self._is_opted_out(instance_id, memory_service):
                self.app.notify(tr("Memory disabled for this server."), severity="warning")
                return
            provider = instance_provider(self._target)
            try:
                memory_service.clear(
                    instance_id, modules=[module_name], provider=provider
                )
                self._render_table()
                self.app.notify(
                    tr("Module '{module}' cleared.", module=module_name), markup=False
                )
            except Exception as exc:
                logger.error("Clear failed: %s", exc, exc_info=True)
                self.app.notify(
                    tr("Clear failed: {error}", error=exc), severity="error", markup=False
                )

        question = message_content(
            tr("Clear module [bold]{module}[/bold]?", module="${module}"), module=module_name
        )
        self.app.push_screen(SimpleConfirmModal(question), _on_confirmed)

    def _annotation_template(self, instance_id: str) -> str:
        """Return the seed content for a fresh ``annotations.md`` file.

        First-time users open this via the ``a`` key and expect to see
        the server's existing memory — but annotations are a separate
        free-form notes file.  Seeding a short template makes that
        distinction obvious without fighting the data-table surface.
        """
        name = self._target.get("name") or instance_id
        return notes_template(name, instance_id, instance_provider(self._target))

    def action_annotate(self) -> None:
        """Edit this server's free-form notes (``annotations.md``).

        Opens ``$VISUAL`` / ``$EDITOR`` in the terminal via
        ``self.app.suspend()``. Where the app cannot suspend (the headless
        driver, web drivers) it falls back to an in-app editor, so annotating
        works everywhere. The table re-renders after either.
        """
        instance_id = self._target.get("id") or self._target.get("name", "")
        memory_service = getattr(self.app, "memory_service", None)
        if memory_service is None:
            self.app.notify(tr("Memory service not available."), severity="error")
            return
        if self._is_opted_out(instance_id, memory_service):
            self.app.notify(tr("Memory disabled for this server."), severity="warning")
            return

        provider = instance_provider(self._target)
        path = self._prepare_annotations_file(instance_id, provider, memory_service)
        if path is None:
            return

        argv = self._editor_argv(path)
        logger.info("Opening annotations editor: argv=%r path=%s", argv, path)
        try:
            proc = self._run_external_editor(argv)
        except SuspendNotSupported:
            logger.info("Terminal cannot be suspended; using the in-app editor")
            self._open_in_app_annotation_editor(instance_id, provider, memory_service)
            return
        except FileNotFoundError:
            self.app.notify(
                tr(
                    "Editor not found: {editor}. Set $EDITOR or $VISUAL to an "
                    "installed command (e.g. 'vi', 'nano').",
                    editor=argv[0],
                ),
                severity="error",
                markup=False,
            )
            return
        except OSError as exc:
            self.app.notify(
                tr("Could not launch editor: {error}", error=exc),
                severity="error",
                markup=False,
            )
            return

        self._report_editor_problems(argv, proc)
        self.run_worker(
            self._finish_external_edit(
                instance_id, provider, memory_service, self._seeded_notes,
            ),
            exclusive=False,
            group="memory_mutation",
            name="memory_annotations_record",
        )

    def _prepare_annotations_file(
        self, instance_id: str, provider: str, memory_service: Any
    ) -> Optional[Path]:
        """Resolve ``annotations.md``, seeding the template on first open.

        Returns ``None`` (after notifying) when the file cannot be prepared.
        """
        try:
            path = memory_service.get_annotations_path(instance_id, provider)
        except Exception as exc:
            self.app.notify(
                tr("Could not resolve annotations path: {error}", error=exc), severity="error",
                markup=False,
            )
            return None

        # Seed a short template on first open so operators understand what
        # goes here (free-form notes) vs. what is machine-probed (the table
        # on this screen).  Also treat zero-byte files as "first open" —
        # an earlier crash or an interrupted first annotate left some users
        # with an empty annotations.md that was never seeded.
        try:
            needs_seed = (not path.exists()) or path.stat().st_size == 0
        except OSError:
            needs_seed = True
        self._seeded_notes = None
        if needs_seed:
            template = self._annotation_template(instance_id)
            try:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.touch(mode=0o600)
                path.write_text(template, encoding="utf-8")
                self._seeded_notes = template
            except OSError as exc:
                self.app.notify(
                    tr("Could not create annotations file: {error}", error=exc), severity="error",
                    markup=False,
                )
                return None
        return path

    @staticmethod
    def _editor_argv(path: Path) -> List[str]:
        """Build the editor argv from ``$VISUAL`` / ``$EDITOR`` (default ``vi``)."""
        return editor_argv(path)

    def _run_external_editor(self, argv: List[str]) -> Optional[subprocess.CompletedProcess]:
        """Run the editor in the real terminal while the app is suspended.

        Raises:
            SuspendNotSupported: the driver cannot hand the terminal over.
                Raised on entering ``suspend()``, before anything is launched.
        """
        with self.app.suspend():
            # Only stderr is captured, so a non-zero exit (e.g. emacsclient
            # can't reach a daemon) can be surfaced. stdout must stay the
            # terminal: a terminal editor draws its screen there, and
            # capturing it leaves the user typing into an invisible editor.
            return subprocess.run(  # noqa: S603
                argv,
                check=False,
                stderr=subprocess.PIPE,
                text=True,
                errors="replace",
            )

    def _report_editor_problems(
        self, argv: List[str], proc: Optional[subprocess.CompletedProcess]
    ) -> None:
        """Explain common editor misconfigurations and non-zero exits."""
        # Heuristic: catch the common "$EDITOR=emacs -c -a emacs" typo.  Those
        # flags are emacsclient-specific; plain emacs treats them as filenames
        # and opens buffers named -c / -a / emacs alongside the real file,
        # which users perceive as "emacs opened but not my file".
        editor_binary = os.path.basename(argv[0])
        if editor_binary == "emacs" and any(
            flag in argv[1:-1] for flag in ("-c", "-a", "--alternate-editor")
        ):
            self.app.notify(
                tr(
                    "Your $EDITOR is 'emacs' but uses emacsclient flags (-c / -a). "
                    "Plain emacs treats those as filenames, so the wrong buffer "
                    "is focused. Set $EDITOR='emacsclient -c -a emacs' or "
                    "just 'emacs', not both."
                ),
                severity="warning",
                timeout=10,
            )

        if proc is None or proc.returncode == 0:
            return
        stderr_snippet = (proc.stderr or "").strip().splitlines()
        last_err = stderr_snippet[-1] if stderr_snippet else ""
        logger.warning(
            "Editor exited non-zero: argv=%r rc=%d stderr=%r",
            argv,
            proc.returncode,
            proc.stderr,
        )
        # emacsclient is a common trip-wire: it only opens a frame when
        # an emacs daemon is running, and "emacsclient -c -a emacs"
        # falls back to GUI emacs which needs DISPLAY.  Hint at the fix
        # rather than just showing a bare exit code.
        msg = self._editor_exit_message(
            proc.returncode, last_err, "emacsclient" in argv[0]
        )
        self.app.notify(msg, severity="warning", markup=False)

    @staticmethod
    def _editor_exit_message(code: int, last_err: str, is_emacsclient: bool) -> str:
        """What to say when the editor exited with an error."""
        if is_emacsclient and last_err:
            return tr(
                "Editor exited with code {code}: {error} — try 'emacsclient -t' "
                "(terminal frame) or start an emacs daemon with 'emacs --daemon'.",
                code=code,
                error=last_err,
            )
        if is_emacsclient:
            return tr(
                "Editor exited with code {code} — try 'emacsclient -t' "
                "(terminal frame) or start an emacs daemon with 'emacs --daemon'.",
                code=code,
            )
        if last_err:
            return tr("Editor exited with code {code}: {error}", code=code, error=last_err)
        return tr("Editor exited with code {code}", code=code)

    def _open_in_app_annotation_editor(
        self, instance_id: str, provider: str, memory_service: Any
    ) -> None:
        """Edit the annotations in a modal TextArea; save them in a worker."""
        from servonaut.screens.text_editor_modal import TextEditorModal

        try:
            content = memory_service.read_annotations(instance_id, provider)
        except Exception as exc:
            self.app.notify(
                tr("Could not read annotations: {error}", error=exc),
                severity="error",
                markup=False,
            )
            return

        def _on_close(result: Optional[str]) -> None:
            if result is None or result == content:
                return
            self.run_worker(
                self._save_annotations(
                    instance_id, provider, memory_service, result, expected=content
                ),
                exclusive=False,
                group="memory_mutation",
                name="memory_annotations_save",
            )

        name = self._instance.get("name") or instance_id
        self.app.push_screen(
            TextEditorModal(
                content,
                title=tr("Notes — {name}", name=name),
                hint=tr("Free-form notes for this server (Markdown)"),
                check=self._secret_warning,
            ),
            _on_close,
        )

    @staticmethod
    def _write_unless_changed(
        memory_service: Any,
        instance_id: str,
        provider: str,
        text: str,
        expected: Optional[str],
        modified_at: Optional[str] = None,
    ) -> Optional[Path]:
        """Write *text* unless the notes differ from *expected*.

        Returns None when the notes were written, else the draft the text was
        kept in. The editor holds the notes as they were when it opened. A
        merge or another editor may have changed the file since, and writing
        the editor's text would drop that. The text is then kept beside the
        notes as a new private ``annotations.unsaved-<time>.md`` file and
        nothing is overwritten. The comparison and the write are one step
        under the store's annotation lock, so a merge cannot slip in between.
        With *modified_at* the notes' hash and time are recorded in that same
        step, so a pull never judges the new text by the old bookkeeping.
        """
        if expected is None:
            memory_service.write_annotations(
                instance_id, text, provider, modified_at=modified_at
            )
            return None
        digest = hashlib.sha256(expected.encode("utf-8")).hexdigest()
        if memory_service.write_annotations_if_unchanged(
            instance_id, digest, text, provider, modified_at=modified_at
        ):
            return None
        return memory_service.write_annotation_draft(instance_id, text, provider)

    async def _save_annotations(
        self,
        instance_id: str,
        provider: str,
        memory_service: Any,
        text: str,
        expected: Optional[str] = None,
    ) -> None:
        """Worker: write the notes off the UI thread, then record the change."""
        modified_at = datetime.now(timezone.utc).isoformat()
        try:
            draft = await asyncio.to_thread(
                self._write_unless_changed,
                memory_service, instance_id, provider, text, expected, modified_at,
            )
        except RecordLockTimeout:
            message, severity = await _keep_busy_draft(instance_id, provider, memory_service, text)
            self.app.notify(message, severity=severity, markup=False)
            return
        except Exception as exc:
            self.app.notify(
                tr("Could not save annotations: {error}", error=exc),
                severity="error",
                markup=False,
            )
            return
        if draft is not None:
            # Only the file name: its folder names the server, which demo mode hides.
            self.app.notify(
                tr(
                    "The notes changed while you were editing (a team merge or another "
                    "edit), so nothing was overwritten. Your text is kept in {file} "
                    "next to the notes: open the notes again and copy in what you need "
                    "from it.",
                    file=draft.name,
                ),
                severity="warning",
                markup=False,
            )
            return
        self.app.notify(tr("Annotations saved."), severity="information")
        self._enqueue_saved_notes(text, modified_at)
        self._render_table()

    def _enqueue_saved_notes(self, content: str, modified_at: str) -> None:
        """Queue just-saved notes for sync; stays on the loop that drains the queue."""
        sync = getattr(self.app, "memory_sync_service", None)
        if sync is None:
            return
        try:
            sync.enqueue_annotations(self._target, content, probed_at=modified_at)
        except Exception as exc:
            logger.warning("Could not enqueue annotations after edit: %s", exc)

    async def _finish_external_edit(
        self, instance_id: str, provider: str, memory_service: Any,
        seeded: Optional[str] = None,
    ) -> None:
        """Worker: record what ``$EDITOR`` saved; warn if it looks like a secret.

        *seeded* is the template written just before the editor opened, if
        any: closing the editor with it untouched records nothing.
        """
        content = await self._record_annotations_edit(
            instance_id, provider, memory_service, seeded
        )
        warning = self._secret_warning(content) if content is not None else None
        if warning:
            kept = tr(
                "They were saved as written; remove them if that was not intended."
            )
            self.app.notify(
                f"{warning} {kept}",
                severity="warning",
                timeout=10,
                markup=False,
            )

    async def _record_annotations_edit(
        self, instance_id: str, provider: str, memory_service: Any,
        seeded: Optional[str] = None,
    ) -> Optional[str]:
        """Store a changed annotations hash, queue the notes for sync, re-render.

        The file read and metadata write run off the UI thread. The sync
        enqueue stays on the event loop, which is where the sync queue is
        drained, so the two never touch the queue at the same time.

        Returns:
            The new content when it changed, else ``None``.
        """
        content: Optional[str] = None
        try:
            changed = await asyncio.to_thread(
                self._store_annotations_hash, instance_id, provider, memory_service, seeded
            )
            if changed is not None:
                content, modified_at = changed
                sync = getattr(self.app, "memory_sync_service", None)
                if sync is not None:
                    sync.enqueue_annotations(
                        self._target, content, probed_at=modified_at
                    )
        except Exception as exc:
            logger.warning("Could not enqueue annotations after edit: %s", exc)

        self._render_table()
        return content

    @staticmethod
    def _store_annotations_hash(
        instance_id: str, provider: str, memory_service: Any,
        seeded: Optional[str] = None,
    ) -> Optional[Tuple[str, str]]:
        """Blocking: when the notes changed, store their new hash.

        Notes still equal to the template seeded for this edit (*seeded*)
        are not a change: nothing is recorded or synced for them.

        Returns:
            ``(content, modified_at)`` when they changed, else ``None``.
        """
        content = memory_service.read_annotations(instance_id, provider)
        new_hash = hashlib.sha256(content.encode("utf-8")).hexdigest()
        prior_hash = memory_service.get_annotations_meta(instance_id).get(
            "annotations_hash", ""
        )
        if new_hash == prior_hash:
            return None
        if seeded is not None and content == seeded:
            return None
        now_iso = datetime.now(timezone.utc).isoformat()
        memory_service.set_annotations_meta(
            instance_id,
            annotations_hash=new_hash,
            annotations_modified_at=now_iso,
        )
        return content, now_iso

    @staticmethod
    def _secret_warning(content: str) -> Optional[str]:
        """A warning when the notes look like they hold a secret, else ``None``.

        Notes are never blocked or scrubbed: the user may have pasted a
        placeholder on purpose.
        """
        from servonaut.services.memory.redaction import scan_for_secrets

        categories = scan_for_secrets(content)
        if not categories:
            return None
        separator = trc("between items of a list", ", ")
        return tr(
            "These notes appear to contain secrets ({categories}).",
            categories=separator.join(dict.fromkeys(categories)),
        )

    def action_view_summary(self) -> None:
        """Render the deterministic local summary without an entitlement gate."""
        instance_id = self._target.get("id") or self._target.get("name", "")
        memory_service = getattr(self.app, "memory_service", None)
        if memory_service is None:
            self.app.notify(tr("Memory service not available."), severity="error")
            return
        if self._is_opted_out(instance_id, memory_service):
            self.app.notify(tr("Memory disabled for this server."), severity="warning")
            return
        if not self._has_local_memory:
            self.app.notify(
                tr("No local memory exists yet. Probe this server first."),
                severity="warning",
            )
            return
        self.run_worker(
            self._do_view_summary(),
            exclusive=False,
            group="memory_io",
            name="memory_view_summary",
        )

    async def _do_view_summary(self) -> None:
        """Build and open the local Markdown summary reader."""
        memory_service = getattr(self.app, "memory_service", None)
        if memory_service is None:
            return
        try:
            summary = await memory_service.get_summary(self._target)
            summary = self._scrub_summary_for_demo(summary)
            from servonaut.screens.memory_summary import MemorySummaryScreen

            instance_name = (
                self._instance.get("name")
                or self._instance.get("id")
                or trc("unnamed server", "Server")
            )
            self.app.push_screen(
                MemorySummaryScreen(
                    title=tr("Memory summary: {name}", name=instance_name),
                    summary=summary,
                    source_label=tr(
                        "Local · deterministic · built on this device · "
                        "no AI entitlement required"
                    ),
                )
            )
        except Exception as exc:
            logger.error("Local summary failed: %s", exc, exc_info=True)
            self.app.notify(
                tr("Could not build local summary: {error}", error=exc),
                severity="error",
                markup=False,
            )

    def action_enhance_with_ai(self) -> None:
        """Ask the user to select and consent to one configured provider."""
        if not self._has_local_memory:
            self.app.notify(
                tr("No local memory exists yet. Probe this server first."),
                severity="warning",
            )
            return
        ai_service = getattr(self.app, "ai_analysis_service", None)
        if ai_service is None:
            self.app.notify(tr("AI analysis service not available."), severity="warning")
            return
        try:
            providers = ai_service.available_memory_summary_providers()
        except Exception as exc:  # noqa: BLE001
            logger.error("Could not list AI providers: %s", exc)
            self.app.notify(
                tr("Could not list configured AI providers: {error}", error=exc),
                severity="error",
                markup=False,
            )
            return
        if not providers:
            self.app.notify(
                tr("Configure an AI provider in Settings before enhancing a summary."),
                severity="warning",
            )
            return

        from servonaut.screens.memory_summary import AIEnhanceConsentModal

        def _after_consent(provider_name: Optional[str]) -> None:
            if not provider_name:
                return
            self.run_worker(
                self._do_enhance_with_ai(provider_name),
                exclusive=False,
                group="memory_ai_summary",
                name="memory_ai_enhance",
            )

        self.app.push_screen(
            AIEnhanceConsentModal(providers),
            _after_consent,
        )

    async def _do_enhance_with_ai(self, provider_name: str) -> None:
        """Send the local summary to exactly the consented provider."""
        memory_service = getattr(self.app, "memory_service", None)
        ai_service = getattr(self.app, "ai_analysis_service", None)
        config_manager = getattr(self.app, "config_manager", None)
        if memory_service is None or ai_service is None or config_manager is None:
            self.app.notify(
                tr("AI enhancement services are not available."),
                severity="error",
            )
            return
        try:
            local_summary = await memory_service.get_summary(self._target)
            prompt = config_manager.get().memory.ai_enhancement_prompt
            from servonaut.screens.memory_summary import (
                MemorySummaryScreen,
                provider_label,
            )

            label = provider_label(provider_name)
            self.app.notify(
                tr("Sending the local summary to {provider} with tools disabled…", provider=label),
                markup=False,
            )
            result = await ai_service.enhance_memory_summary(
                local_summary,
                provider_name,
                prompt,
            )
            enhanced_summary = self._scrub_summary_for_demo(result["content"])
            instance_name = (
                self._instance.get("name")
                or self._instance.get("id")
                or trc("unnamed server", "Server")
            )
            self.app.push_screen(
                MemorySummaryScreen(
                    title=tr("AI-enhanced Summary: {name}", name=instance_name),
                    summary=enhanced_summary,
                    source_label=tr(
                        "AI-enhanced with {provider} · summary-only request · "
                        "tools disabled · no fallback",
                        provider=label,
                    ),
                )
            )
        except Exception as exc:
            logger.error("AI summary enhancement failed: %s", exc, exc_info=True)
            self.app.notify(
                tr("AI enhancement failed: {error}", error=_enhancement_error_detail(exc)),
                severity="error",
                markup=False,
            )

    def action_export(self) -> None:
        """Export memory summary to a Markdown file."""
        instance_id = self._target.get("id") or self._target.get("name", "")
        memory_service = getattr(self.app, "memory_service", None)
        if memory_service is None:
            self.app.notify(tr("Memory service not available."), severity="error")
            return
        if self._is_opted_out(instance_id, memory_service):
            self.app.notify(tr("Memory disabled for this server."), severity="warning")
            return
        self.run_worker(
            self._do_export(),
            exclusive=False,
            group="memory_io",
            name="memory_export",
        )

    async def _do_export(self) -> None:
        """Worker: write summary.md and notify with the path."""
        memory_service = getattr(self.app, "memory_service", None)
        if memory_service is None:
            return
        try:
            path = await memory_service.write_summary(self._target)
            self.app.notify(tr("Exported to {path}", path=path), markup=False)
        except Exception as exc:
            logger.error("Export failed: %s", exc, exc_info=True)
            self.app.notify(tr("Export failed: {error}", error=exc), severity="error", markup=False)

    # ------------------------------------------------------------------
    # Cloud sync actions (S binding)
    # ------------------------------------------------------------------

    def _refresh_statuses(self) -> None:
        """Refresh local scan freshness and cloud-sync state."""
        self._refresh_local_memory_status()
        self._refresh_sync_status()
        self._refresh_ai_status()

    def _refresh_local_memory_status(self) -> None:
        """Update the local scan label from the latest stored modules."""
        memory_service = getattr(self.app, "memory_service", None)
        label = _memory_scan_status_label(self._target, memory_service)
        try:
            self.query_one("#memory-local-status", Static).update(label)
        except Exception:  # noqa: BLE001
            pass

    def refresh_memory_status(self) -> None:
        """Reload local memory after an app-owned fleet scan completes.

        ``ServonautApp._refresh_fleet_panels_after_scan`` calls this hook on
        whichever screen is active. This keeps the badge and module rows aligned
        with the Fleet Memory screen immediately.
        """
        try:
            self._render_table()
        except Exception:  # noqa: BLE001
            logger.debug(
                "Could not refresh per-instance memory status",
                exc_info=True,
            )

    def _refresh_sync_status(self) -> None:
        """Poll the sync service status and update the status label.

        Also drives the inline "Memory Sync is off — set up" banner: shown
        when the user hasn't enrolled their keypair yet (Free tier or Solo
        not yet configured), hidden once sync is active.
        """
        sync_service = getattr(self.app, "memory_sync_service", None)
        configured = bool(
            sync_service and getattr(sync_service, "is_configured", False)
        )
        label = _sync_status_label(sync_service)
        try:
            self.query_one("#memory-sync-status", Static).update(label)
        except Exception:
            pass
        # Cloud-banner copy is tier-aware so Free users get a "Solo unlocks"
        # message and Solo users get a "Finish setup" message — both route to
        # MemorySyncSetupScreen which adapts to whichever state applies.
        try:
            banner = self.query_one("#memory-cloud-banner")
            text = self.query_one("#memory-cloud-banner-text", Static)
            if configured:
                banner.add_class("hidden")
            else:
                banner.remove_class("hidden")
                auth = getattr(self.app, "auth_service", None)
                if auth and auth.has_feature("memory_sync"):
                    text.update(
                        tr(
                            "[bold]🔒 Memory Sync is off[/bold]  "
                            "[dim]— local data stays on this machine. "
                            "Set up to back up encrypted snapshots to your account.[/dim]"
                        )
                    )
                else:
                    text.update(
                        tr(
                            "[bold]🔒 Memory Sync is off[/bold]  "
                            "[dim]— available with the Solo plan. "
                            "Encrypted backup, drift detection, and AI-queryable history.[/dim]"
                        )
                    )
        except Exception:
            pass

    def action_open_memory_sync_setup(self) -> None:
        open_sync = getattr(self.app, "open_memory_sync", None)
        if callable(open_sync):
            open_sync(push=True)
            return
        from servonaut.screens.memory_sync_setup import MemorySyncSetupScreen

        self.app.push_screen(MemorySyncSetupScreen())

    def action_sync_now(self) -> None:
        """Queue this server's local memory and sync it in the background."""
        sync_service = getattr(self.app, "memory_sync_service", None)
        if sync_service is None:
            self.app.notify(tr("Memory sync service not available."), severity="warning")
            return
        if not getattr(sync_service, "is_configured", False):
            self.app.notify(
                tr("Memory Sync is locked — open Memory Sync to unlock it first."),
                severity="warning",
            )
            return
        if getattr(self.app, "_memory_manual_sync_in_progress", False):
            self.app.notify(
                tr("Memory Sync is already running in the background."),
                severity="information",
            )
            return
        server = self._instance.get("name") or trc("unnamed server", "this server")
        self._publish_manual_sync_progress(tr("Preparing {server}…", server=server))
        self.app.run_worker(
            self._run_sync_now_background(sync_service),
            group="memory_sync_manual",
            name="memory_sync_manual",
            exclusive=False,
            exit_on_error=False,
        )

    def refresh_memory_sync_progress(self, message: Optional[str]) -> None:
        """Reflect an app-owned manual sync while this screen is visible."""
        if not self.is_mounted:
            return
        if message is None:
            self._refresh_sync_status()
            return
        redaction = getattr(self.app, "redaction_service", None)
        if getattr(self.app, "demo_mode", False) and redaction is not None:
            message = redaction.scrub_stream(message)
        try:
            self.query_one("#memory-sync-status", Static).update(
                literal_text(tr("Cloud sync: {message}", message=message), "$text-accent")
            )
        except Exception:
            pass

    def _publish_manual_sync_progress(self, message: str) -> None:
        setattr(self.app, "_memory_manual_sync_in_progress", True)
        setattr(self.app, "_memory_manual_sync_message", message)
        self._refresh_visible_sync_screen(message)

    def _finish_manual_sync(self) -> None:
        setattr(self.app, "_memory_manual_sync_in_progress", False)
        setattr(self.app, "_memory_manual_sync_message", "")
        self._refresh_visible_sync_screen(None)

    def _refresh_visible_sync_screen(self, message: Optional[str]) -> None:
        from servonaut.screens.memory_sync_setup import refresh_visible_sync_screen

        refresh_visible_sync_screen(self.app, message)

    async def _run_sync_now_background(self, sync_service: Any) -> None:
        from servonaut.screens.memory_sync_setup import report_manual_sync_error

        try:
            await self._do_sync_now(sync_service)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            report_manual_sync_error(self.app, exc)
        finally:
            try:
                self._finish_manual_sync()
            except Exception:
                logger.exception("Manual Memory Sync cleanup failed")

    @staticmethod
    def _pending_for_instance(sync_service: Any, instance_id: str) -> int:
        try:
            return int(sync_service.pending_count(instance_id))
        except (AttributeError, TypeError, ValueError):
            return int(getattr(sync_service.status, "pending_envelopes", 0))

    _MAX_MANUAL_SYNC_BATCHES = 200

    async def _do_sync_now(self, sync_service: Any) -> None:
        target = self._target
        iid = target.get("id") or target.get("name", "")
        name = target.get("name", "")
        shown = self._instance
        provider = instance_provider(target)
        display_name = (
            shown.get("name") or shown.get("id") or trc("unnamed server", "this server")
        )
        try:
            queued = sync_service.backfill_from_local_store(instance_id=iid)
            pending_before = self._pending_for_instance(sync_service, iid)
            if pending_before:
                self._publish_manual_sync_progress(
                    tr(
                        "{server} · uploading {number} envelope(s)…",
                        server=display_name,
                        number=pending_before,
                    )
                )
            else:
                self._publish_manual_sync_progress(
                    tr("{server} · checking remote changes…", server=display_name)
                )

            total_accepted = 0
            total_rejected = 0
            if pending_before:
                for _ in range(self._MAX_MANUAL_SYNC_BATCHES):
                    result = await sync_service.drain_now(instance_id=iid)
                    batch_accepted = len(getattr(result, "accepted", []) or [])
                    batch_rejected = len(getattr(result, "rejected", []) or [])
                    total_accepted += batch_accepted
                    total_rejected += batch_rejected
                    pending_now = self._pending_for_instance(sync_service, iid)
                    self._publish_manual_sync_progress(
                        tr(
                            "{server} · {uploaded} uploaded · {pending} pending",
                            server=display_name,
                            uploaded=total_accepted,
                            pending=pending_now,
                        )
                    )
                    if batch_accepted == 0 and batch_rejected == 0:
                        break
            else:
                await sync_service.drain_now(instance_id=iid)

            status_after = sync_service.status
            pending_after = self._pending_for_instance(sync_service, iid)
            last_error = getattr(status_after, "last_error", None)
            halted_reason = getattr(status_after, "halted_reason", None)
            self._publish_manual_sync_progress(
                tr("{server} · checking remote annotations and findings…", server=display_name)
            )

            pulled = []
            try:
                result = await sync_service.pull_annotations(iid, name, provider)
                if result == "updated":
                    pulled.append("annotations")
            except Exception:
                pass
            try:
                result = await sync_service.pull_findings(iid, name, provider)
                if result == "updated":
                    pulled.append("findings")
            except Exception:
                pass

            refreshed = tuple(pulled)
            if total_accepted > 0 and total_rejected == 0:
                self.app.notify(
                    _SYNCED_TEXT[refreshed](total_accepted, display_name),
                    markup=False,
                )
            elif total_accepted > 0:
                self.app.notify(
                    _SYNCED_REJECTED_TEXT[refreshed](
                        total_accepted, display_name, total_rejected
                    ),
                    severity="warning",
                    markup=False,
                )
            elif pending_after > 0:
                self.app.notify(
                    _still_queued_text(
                        pending_after, display_name, halted_reason or last_error
                    ),
                    severity="error",
                    markup=False,
                )
            elif total_rejected > 0:
                self.app.notify(
                    tr(
                        "Memory Sync checked {server}; {number} envelope(s) were skipped.",
                        server=display_name,
                        number=total_rejected,
                    ),
                    severity="warning",
                    markup=False,
                )
            elif pulled:
                self.app.notify(
                    _UP_TO_DATE_TEXT[refreshed](display_name),
                    markup=False,
                )
            elif queued:
                self.app.notify(
                    tr(
                        "Memory Sync checked {server}; no envelope was accepted. "
                        "See logs for details.",
                        server=display_name,
                    ),
                    severity="warning",
                    markup=False,
                )
            else:
                self.app.notify(
                    tr(
                        "{server} is already up to date — no local changes were queued.",
                        server=display_name,
                    ),
                    markup=False,
                )
        except Exception as exc:
            logger.error("Sync now failed: %s", exc)
            self.app.notify(tr("Sync failed: {error}", error=exc), severity="error", markup=False)

    # ------------------------------------------------------------------
    # AI summary action (A binding)
    # ------------------------------------------------------------------

    def action_build_ai_summary(self) -> None:
        """Refresh entitlement, then start disclosure → consent → dispatch."""
        ai_service = getattr(self.app, "ai_summary_service", None)
        if ai_service is None:
            self.app.notify(tr("AI summary service not available."), severity="warning")
            return
        self.run_worker(
            self._start_ai_summary_flow(),
            group="memory_ai_summary",
            name="memory_ai_summary",
        )

    async def _start_ai_summary_flow(self) -> None:
        """Recheck server overrides before deciding whether to show an upsell."""
        auth = getattr(self.app, "auth_service", None)
        if auth:
            if not getattr(auth, "is_authenticated", False):
                self.app.notify(
                    tr("Sign in to verify AI summary access."),
                    severity="warning",
                )
                return

            fetch_entitlements = getattr(auth, "fetch_entitlements", None)
            refreshed_entitlements = None
            if callable(fetch_entitlements):
                try:
                    refreshed_entitlements = await fetch_entitlements()
                except Exception as exc:  # noqa: BLE001
                    logger.warning("AI-summary entitlement refresh failed: %s", exc)

            if refreshed_entitlements is None:
                self.app.notify(
                    tr(
                        "Could not verify AI summary access. "
                        "Check your connection and retry."
                    ),
                    severity="warning",
                )
                return

            if not auth.has_feature("memory_ai_summary"):
                from servonaut.widgets.upsell_modal import UpsellModal

                self.app.push_screen(UpsellModal("memory_ai_summary"))
                return

        instance_id = self._target.get("id") or self._target.get("name", "")
        await self._do_ai_summary_flow(instance_id)

    async def _do_ai_summary_flow(self, instance_id: str) -> None:
        """Worker: full AI summary flow per spec §3.6."""
        ai_service = getattr(self.app, "ai_summary_service", None)
        if ai_service is None:
            return
        try:
            # Step 1: fetch provider info (contains retention_text to show verbatim)
            provider_info = await ai_service.get_provider_info()
        except Exception as exc:
            from servonaut.services.memory.interfaces import UpsellRequired

            if isinstance(exc, UpsellRequired):
                logger.error("AI summary API denied the verified entitlement")
                self.app.notify(
                    tr(
                        "AI summary access was accepted locally, but the server denied it. "
                        "Your account entitlement has not reached the summary API yet."
                    ),
                    severity="error",
                    markup=False,
                )
                return
            logger.error("AI provider info failed: %s", exc)
            self.app.notify(
                tr("Could not fetch AI provider info: {error}", error=exc),
                severity="error",
                markup=False,
            )
            return

        # Step 2: show provider disclosure verbatim and ask for confirmation.
        # We push a confirm modal on the main thread; run the rest from its callback.
        from servonaut.screens.memory import SimpleConfirmModal

        disclosure_text = Content.assemble(
            Content.styled(tr("AI Provider:"), "bold"), " ",
            literal_text(provider_info.provider_name), "\n\n",
            literal_text(provider_info.retention_text), "\n\n",
            tr(
                "Servonaut sends the keys for the memory being summarised, not your "
                "Memory Sync key or passphrase."
            ),
            "\n\n",
            tr("Do you consent to submitting server memory data to this provider?"),
        )

        async def _after_consent(confirmed: bool) -> None:
            if not confirmed:
                return
            ai_service.confirm_provider_disclosure_shown(instance_id)

            # Establish a stable baseline before dispatch so an older result can
            # never be shown as if it belonged to this request.
            try:
                previous = await ai_service.get_latest_summary(instance_id)
                previous_id = None
                # A failed or pending answer is a job status, not an envelope.
                if previous is not None and "status" not in previous:
                    previous_id = str(previous.get("id", "") or "")
                    if not previous_id:
                        raise RuntimeError(
                            tr("Latest summary response has no stable envelope id")
                        )
            except Exception as exc:
                logger.error("Hosted summary baseline failed: %s", exc)
                self.app.notify(
                    tr("Could not establish the hosted-summary baseline: {error}", error=exc),
                    severity="error",
                    markup=False,
                )
                return

            if not await self.app.unlock_memory_sync_for_summary():
                return  # the unlock path already told the user why

            async def passphrase_provider() -> str:
                try:
                    return await self.app.request_memory_passphrase("unlock")
                except RuntimeError as exc:
                    raise _SummaryCancelled() from exc

            try:
                self.app.notify(tr("Dispatching hosted AI summary…"))
                result = await ai_service.run_summary(
                    instance_id,
                    retrieval=self.app.memory_retrieval_service,
                    key_source=lambda: self.app.memory_sync_service.key_source,
                    passphrase_provider=passphrase_provider,
                )
                if getattr(result, "correlation_supported", False):
                    # The dispatch response atomically identifies the envelope
                    # that was current when this job was queued. Prefer it to
                    # the pre-dispatch compatibility baseline so concurrent
                    # requests cannot be mistaken for this result.
                    previous_id = result.previous_summary_id
                self.query_one("#memory-hosted-status", Static).update(
                    _hosted_waiting_text(result.status)
                )
                self.app.notify(
                    tr("Hosted summary queued. Waiting for the encrypted result…")
                )
                envelope = await ai_service.wait_for_new_summary(
                    instance_id,
                    previous_envelope_id=previous_id,
                    initial_poll_after_seconds=getattr(
                        result,
                        "poll_after_seconds",
                        None,
                    ),
                    # An older service sends no timestamp: the poll then compares ids.
                    queued_at=getattr(result, "queued_at", None) or None,
                )
                if envelope is None:
                    self.query_one("#memory-hosted-status", Static).update(
                        tr("[$text-warning]● Hosted summary · Still processing[/$text-warning]")
                    )
                    self.app.notify(
                        tr(
                            "The hosted summary is still processing. Retry after a "
                            "short wait; no older result was displayed."
                        ),
                        severity="warning",
                    )
                    return
                await self._open_hosted_summary(
                    envelope,
                    provider_name=provider_info.provider_name,
                )
            except _SummaryCancelled:
                self.app.notify(tr("Hosted summary cancelled."), severity="information")
            except Exception as exc:
                logger.error("Hosted AI summary failed: %s", type(exc).__name__)
                self.query_one("#memory-hosted-status", Static).update(
                    tr("[$text-error]● Hosted summary · Failed[/$text-error]")
                )
                self.app.notify(
                    summary_error_message(exc)
                    or tr("Hosted summary failed: {error}", error=exc),
                    severity="error",
                    markup=False,
                )

        self.app.push_screen(
            SimpleConfirmModal(disclosure_text),
            _after_consent,
        )

    async def _open_hosted_summary(
        self,
        envelope: Dict[str, Any],
        *,
        provider_name: str,
    ) -> None:
        """Decrypt and display a completed hosted summary envelope."""
        retrieval_service = getattr(self.app, "memory_retrieval_service", None)
        if retrieval_service is None:
            raise RuntimeError(
                tr("Memory retrieval is unavailable; unlock Memory Sync and retry")
            )
        instance_id = self._target.get("id") or self._target.get("name", "")
        decrypted = await retrieval_service.decrypt_envelope(
            envelope,
            expected_instance_id=instance_id,
            expected_module="ai_summary",
        )
        summary = self._summary_markdown_from_plaintext(decrypted.plaintext)
        summary = self._scrub_summary_for_demo(summary)

        from servonaut.screens.memory_summary import MemorySummaryScreen

        instance_name = (
            self._instance.get("name")
            or self._instance.get("id")
            or trc("unnamed server", "Server")
        )
        self.query_one("#memory-hosted-status", Static).update(
            tr("[$text-success]● Hosted summary · Ready[/$text-success]")
        )
        self.app.push_screen(
            MemorySummaryScreen(
                title=tr("Hosted AI Summary: {name}", name=instance_name),
                summary=summary,
                source_label=tr(
                    "Hosted provider: {provider} · encrypted retrieval · explicit consent",
                    provider=provider_name,
                ),
            )
        )

    @staticmethod
    def _summary_markdown_from_plaintext(plaintext: Any) -> str:
        """Extract Markdown from supported hosted-summary plaintext shapes."""
        if isinstance(plaintext, str) and plaintext.strip():
            return plaintext
        if not isinstance(plaintext, dict):
            raise RuntimeError(tr("Hosted summary plaintext is not a Markdown payload"))

        for key in ("summary", "markdown", "content"):
            value = plaintext.get(key)
            if isinstance(value, str) and value.strip():
                return value

        observed = plaintext.get("observed")
        if isinstance(observed, str) and observed.strip():
            return observed
        if isinstance(observed, dict):
            for key in ("summary", "markdown", "content"):
                value = observed.get(key)
                if isinstance(value, str) and value.strip():
                    return value

        raise RuntimeError(tr("Hosted summary plaintext contains no Markdown content"))
