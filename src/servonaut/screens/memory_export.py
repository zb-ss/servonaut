"""Memory Export screen — compliance-grade export and verification of server memory.

Tier-gated on ``memory_compliance_export``.  Allows specifying a date range,
kicking off an export, and verifying the resulting tarball signature.
"""

from __future__ import annotations

from datetime import date, datetime, timedelta, timezone
import logging
import re
from typing import Any, Optional

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Container, Horizontal, VerticalScroll
from textual.css.query import NoMatches
from textual.widgets import Button, Footer, Input, Label, Static

from servonaut.i18n import tr, trc
from servonaut.screens._binding_guard import check_action_passthrough
from servonaut.screens._compact_actions import sync_compact_buttons
from servonaut.screens._button_keys import ButtonKeysMixin
from servonaut.utils.markup import escape_markup
from servonaut.widgets.action_button import ActionButton, ActionRow
from servonaut.widgets.safe_header import SafeHeader
from servonaut.widgets.workspace import WorkspaceControls, WorkspaceScreen

logger = logging.getLogger(__name__)

_ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_ISO_DATETIME_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}[Tt ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:[Zz]|[+-]\d{2}:\d{2})?$"
)
_DEFAULT_EXPORT_PROMPT = tr(
    "Choose the optional date range, then start the export. The signature verification result appears here."
)
_UNCONFIGURED_EXPORT_PROMPT = tr(
    "Memory Sync is not set up on this device yet. Open Memory Sync first, then return here to export."
)


def _parse_iso_bound(raw: str, *, end_of_day: bool) -> datetime:
    text = raw.strip()
    if _ISO_DATE_RE.fullmatch(text):
        parsed_date = date.fromisoformat(text)
        if end_of_day:
            return datetime(
                parsed_date.year,
                parsed_date.month,
                parsed_date.day,
                23,
                59,
                59,
                tzinfo=timezone.utc,
            )
        return datetime(
            parsed_date.year,
            parsed_date.month,
            parsed_date.day,
            0,
            0,
            0,
            tzinfo=timezone.utc,
        )
    if not _ISO_DATETIME_RE.fullmatch(text):
        raise ValueError("Unsupported ISO-8601 format")  # not-ui: caught, never shown
    normalized = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
    parsed_dt = datetime.fromisoformat(normalized)
    if parsed_dt.tzinfo is None:
        return parsed_dt.replace(tzinfo=timezone.utc)
    return parsed_dt.astimezone(timezone.utc)


def _normalize_export_range(
    from_val: Optional[str], to_val: Optional[str],
) -> tuple[Optional[str], Optional[str], Optional[str]]:
    """Validate and UTC-normalise export bounds before hitting the API/rate limiter."""
    try:
        start_dt = _parse_iso_bound(from_val, end_of_day=False) if from_val else None
        end_dt = _parse_iso_bound(to_val, end_of_day=True) if to_val else None
    except ValueError:
        return None, None, tr(
            "[$text-error]Invalid ISO-8601 date. Use YYYY-MM-DD or YYYY-MM-DDTHH:MM:SSZ.[/$text-error]"
        )
    if start_dt is not None and end_dt is not None and start_dt > end_dt:
        return None, None, tr("[$text-error]From date must not be after To date.[/$text-error]")
    norm_from = start_dt.strftime("%Y-%m-%dT%H:%M:%SZ") if start_dt is not None else None
    norm_to = end_dt.strftime("%Y-%m-%dT%H:%M:%SZ") if end_dt is not None else None
    return norm_from, norm_to, None


class _MemoryExportContentMixin:
    """Shared compose and export worker behavior for screen and tabbed pane."""

    def _compose_export_body(self, *, show_back: bool = True, extra_classes: str = "") -> ComposeResult:
        scroll_kwargs = {"classes": extra_classes} if extra_classes else {}
        buttons: list[Button] = [Button(tr("Start export"), variant="primary", id="btn-export-start")]
        if show_back:
            buttons.append(Button(tr("Back"), variant="default", id="btn-export-back"))
        yield VerticalScroll(
            Container(
                Container(
                    Static(
                        tr("[bold]Compliance memory export[/bold]"),
                        id="export-title",
                        classes="screen-title",
                    ),
                    Static(
                        tr(
                            "[dim]Export a signed archive of all memory envelopes for audit "
                            "or compliance purposes.  The archive is verified with an "
                            "Ed25519 signature from the server.[/dim]"
                        ),
                        id="export-description",
                    ),
                    id="export-context",
                ),
                Horizontal(
                    Container(
                        Static(tr("Archive date range"), classes="memory-secondary-heading"),
                        Horizontal(
                            ActionRow(
                                ActionButton(
                                    tr("Last 7d"), "1",
                                    short=trc("short button label", "7d"), id="btn-export-preset-7d",
                                ),
                                ActionButton(
                                    tr("Last 30d"), "2",
                                    short=trc("short button label", "30d"), id="btn-export-preset-30d",
                                ),
                                ActionButton(
                                    tr("Last 90d"), "3",
                                    short=trc("short button label", "90d"), id="btn-export-preset-90d",
                                ),
                                ActionButton(
                                    tr("All time"), "4",
                                    short=trc("short button label", "All"), id="btn-export-preset-all",
                                ),
                                ActionButton(
                                    tr("Open Memory Sync"), "y",
                                    short=trc("short button label", "Sync"), id="btn-export-open-sync",
                                ),
                                id="export-presets",
                            ),
                            Container(
                                Label(tr("From date (ISO-8601, optional)")),
                                Input(
                                    placeholder=tr("e.g. {example}", example="2024-01-01T00:00:00Z"),
                                    id="export-from-input",
                                ),
                                classes="export-field-row",
                            ),
                            Container(
                                Label(tr("To date (ISO-8601, optional)")),
                                Input(
                                    placeholder=tr("e.g. {example}", example="2024-12-31T23:59:59Z"),
                                    id="export-to-input",
                                ),
                                classes="export-field-row",
                            ),
                            id="export-date-fields",
                        ),
                        Horizontal(*buttons, id="export-btn-row"),
                        id="export-range-panel",
                    ),
                    Container(
                        Static(tr("Archive verification"), classes="memory-secondary-heading"),
                        Static(_DEFAULT_EXPORT_PROMPT, id="export-status"),
                        id="export-result-panel",
                    ),
                    id="export-workspace",
                ),
                id="export-container",
            ),
            id="export-scroll",
            **scroll_kwargs,
        )

    def _normalized_bounds(self) -> tuple[Optional[str], Optional[str], Optional[str]]:
        from_val = self.query_one("#export-from-input", Input).value.strip() or None
        to_val = self.query_one("#export-to-input", Input).value.strip() or None
        return _normalize_export_range(from_val, to_val)

    def _apply_preset_days(self, days: Optional[int]) -> None:
        try:
            from_input = self.query_one("#export-from-input", Input)
            to_input = self.query_one("#export-to-input", Input)
        except NoMatches:
            return
        if days is None:
            from_input.value = ""
            to_input.value = ""
            return
        today = datetime.now(timezone.utc).date()
        from_input.value = (today - timedelta(days=days)).isoformat()
        to_input.value = today.isoformat()

    def _sync_open_sync_button(self) -> None:
        sync_svc = getattr(self.app, "memory_sync_service", None)
        configured = bool(sync_svc and getattr(sync_svc, "is_configured", False))
        status_state = getattr(getattr(sync_svc, "status", None), "state", None)
        unhealthy = isinstance(status_state, str) and status_state in {"error", "locked"}
        try:
            btn = self.query_one("#btn-export-open-sync", ActionButton)
            btn.display = (not configured) or unhealthy
            set_role = getattr(btn, "set_role", None)
            if callable(set_role):
                set_role("primary" if not configured else "default")
        except NoMatches:
            return
        # The y key follows the button.
        self.screen.refresh_bindings()
        if sync_svc is not None:
            try:
                status = self.query_one("#export-status", Static)
                current = str(getattr(status, "content", "") or "")
                if not configured and (not current or current == _DEFAULT_EXPORT_PROMPT):
                    status.update(_UNCONFIGURED_EXPORT_PROMPT)
                elif configured and current == _UNCONFIGURED_EXPORT_PROMPT:
                    status.update(_DEFAULT_EXPORT_PROMPT)
            except NoMatches:
                pass
        try:
            self.query_one("#export-presets", ActionRow).fit()
        except NoMatches:
            pass

    def action_open_memory_sync(self) -> None:
        open_sync = getattr(self.app, "open_memory_sync", None)
        if callable(open_sync):
            open_sync(push=True)
            return
        from servonaut.screens.memory_sync_setup import MemorySyncSetupScreen

        self.app.push_screen(MemorySyncSetupScreen())

    def action_start_export(self) -> None:
        export_service = getattr(self.app, "export_service", None)
        status = self.query_one("#export-status", Static)
        if export_service is None:
            status.update(tr("[$text-error]Export service not available.[/$text-error]"))
            return
        _, _, err = self._normalized_bounds()
        if err is not None:
            status.update(err)
            return
        self.run_worker(
            self._do_export(),
            group="memory_export",
            name="export_run",
            exclusive=True,
        )

    async def _do_export(self) -> None:
        export_service = getattr(self.app, "export_service", None)
        status = self.query_one("#export-status", Static)
        if export_service is None:
            return
        from_val, to_val, err = self._normalized_bounds()
        if err is not None:
            status.update(err)
            return

        def _s(x: str) -> str:
            if self.app.demo_mode and self.app.redaction_service:
                return self.app.redaction_service.scrub_stream(x)
            return x

        try:
            status.update(tr("[$text-warning]Starting export…[/$text-warning]"))
            tarball_path = await export_service.export(from_=from_val, to_=to_val)
            display_path = escape_markup(_s(str(tarball_path)))
            status.update(tr(
                "[$text-warning]Verifying signature: {path}…[/$text-warning]", path=display_path,
            ))
            valid = await export_service.verify_export(tarball_path)
            if valid:
                status.update(tr(
                    "[$text-success]Export verified: {path}[/$text-success]", path=display_path,
                ))
                self.app.notify(
                    tr("Export saved and verified: {path}", path=str(tarball_path)), markup=False,
                )
            else:
                status.update(tr(
                    "[$text-error]Signature INVALID: {path}[/$text-error]", path=display_path,
                ))
                self.app.notify(
                    tr("Export signature verification FAILED — archive may be corrupt."),
                    severity="error",
                )
        except Exception as exc:
            logger.error("Export failed: %s", exc)
            status.update(tr(
                "[$text-error]Export failed: {error}[/$text-error]", error=escape_markup(str(exc)),
            ))
            self.app.notify(
                tr("Export failed: {error}", error=str(exc)), severity="error", markup=False,
            )

    def _handle_export_button(self, button_id: Optional[str]) -> bool:
        preset_days: dict[str, Optional[int]] = {
            "btn-export-preset-7d": 7,
            "btn-export-preset-30d": 30,
            "btn-export-preset-90d": 90,
            "btn-export-preset-all": None,
        }
        if button_id in preset_days:
            self._apply_preset_days(preset_days[button_id])
            return True
        if button_id == "btn-export-open-sync":
            self.action_open_memory_sync()
            return True
        if button_id == "btn-export-start":
            self.action_start_export()
            return True
        if button_id == "btn-export-back":
            back = getattr(self, "action_back", None)
            if callable(back):
                back()
            return True
        return False

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if self._handle_export_button(event.button.id):
            event.stop()


class MemoryExportScreen(ButtonKeysMixin, _MemoryExportContentMixin, WorkspaceScreen):
    """Screen for exporting memory archives with Ed25519 signature verification.

    Tier-gated on ``memory_compliance_export``.  Provides from/to date inputs,
    an export button, and in-place status updates after verification.
    """

    DEFAULT_CSS = """
    MemoryExportScreen #export-presets {
        width: 100%;
        height: auto;
        margin-bottom: 1;
    }
    """

    CHAT_REFLOW = True
    CHAT_MIN_CONTENT_WIDTH = 48
    CONTENT_NARROW_WIDTH = 80

    BINDINGS = [
        Binding("escape", "back", tr("Back"), show=True),
        Binding("ctrl+s", "start_export", tr("Export"), show=True),
        # The date fields take digits and y while they have focus (the guard holds these back).
        Binding("1", "press_button('btn-export-preset-7d')", tr("Last 7d"), show=False),
        Binding("2", "press_button('btn-export-preset-30d')", tr("Last 30d"), show=False),
        Binding("3", "press_button('btn-export-preset-90d')", tr("Last 90d"), show=False),
        Binding("4", "press_button('btn-export-preset-all')", tr("All time"), show=False),
        Binding("y", "press_button('btn-export-open-sync')", tr("Memory Sync"), show=True),
    ]

    def check_action(self, action: str, parameters: tuple) -> bool | None:
        if action == "press_button":
            return super().check_action(action, parameters)
        if self.navigation_focused:
            return super().check_action(action, parameters)
        return check_action_passthrough(self, action, parameters)

    # ------------------------------------------------------------------
    # Compose
    # ------------------------------------------------------------------

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield WorkspaceControls(tr("Memory export"))
        with Horizontal(id="main-layout", classes="workspace-chat-layout"):
            yield self.workspace_sidebar()
            yield from self._compose_export_body(show_back=True, extra_classes="workspace-content")
        yield Footer()

    # ------------------------------------------------------------------
    # Mount
    # ------------------------------------------------------------------

    def sync_workspace_controls(self) -> None:
        if self.is_being_dismantled():
            return
        super().sync_workspace_controls()
        sync_compact_buttons(self)

    def on_mount(self) -> None:
        self._sync_open_sync_button()
        sync_compact_buttons(self)
        self.call_after_refresh(lambda: sync_compact_buttons(self))
        auth = getattr(self.app, "auth_service", None)
        if auth and not auth.has_feature("memory_compliance_export"):
            from servonaut.widgets.upsell_modal import UpsellModal
            self.app.push_screen(UpsellModal("memory_compliance_export"))

    def on_screen_resume(self) -> None:
        super().on_screen_resume()
        self._sync_open_sync_button()
        sync_compact_buttons(self)

    # ------------------------------------------------------------------
    # Actions
    # ------------------------------------------------------------------

    def action_back(self) -> None:
        self.app.pop_screen()
