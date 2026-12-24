"""SecretsListScreen — read-only list of names in the active provider.

Sub-screen reached via ``[l]`` from :class:`SecretsScreen`.

**Hard invariant** (the MCP boundary):
    NAMES are listed; VALUES are never read or rendered. The screen
    only calls :meth:`SecretProviderInterface.list_secrets`, never
    :meth:`get_secret`. Pinned by a test that mocks a provider whose
    ``get_secret`` raises if called.
"""
from __future__ import annotations

import logging
from typing import List, Optional

from servonaut.i18n import tr, trn
from servonaut.utils.markup import escape_markup as escape
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Container, Horizontal, Vertical, VerticalScroll
from textual.widgets import Button, Footer, Input, Static

from servonaut.screens._binding_guard import check_action_passthrough
from servonaut.services.db_coverage import filter_names
from servonaut.widgets.safe_header import SafeHeader
from servonaut.widgets.workspace import WorkspaceControls, WorkspaceScreen

logger = logging.getLogger(__name__)


class SecretsListScreen(WorkspaceScreen):
    """Read-only listing of the active provider's secret names."""

    AUTO_FOCUS = "#secrets_list_filter"

    CHAT_REFLOW = True
    # Body and card padding, border and scrollbar (14) plus a readable
    # secret-name column under the filter field.
    CHAT_MIN_CONTENT_WIDTH = 48
    # The name list has no content-width style variant.
    CONTENT_NARROW_WIDTH = 48

    BINDINGS = [
        Binding("escape", "back", tr("Back"), show=True),
        Binding("r", "refresh", tr("Refresh"), show=True),
    ]

    def __init__(self) -> None:
        super().__init__()
        self._all_names: List[str] = []
        self._provider_label: str = ""

    def check_action(self, action: str, parameters: tuple) -> bool | None:
        if self.navigation_focused:
            return super().check_action(action, parameters)
        return check_action_passthrough(self, action, parameters)

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield WorkspaceControls(tr("Stored secrets"))
        with Horizontal(id="main-layout", classes="workspace-chat-layout"):
            yield self.workspace_sidebar()
            with Container(id="secrets_list_container", classes="workspace-content"):
                with Vertical(classes="secrets_list_heading"):
                    yield Static(tr("Stored secrets"), id="secrets_list_title", classes="screen-title")
                    yield Static(
                        tr("Only secret names are listed. Values are never fetched or displayed."),
                        id="secrets_list_subtitle",
                        classes="screen-description",
                    )
                with Vertical(id="secrets_list_records"):
                    with Horizontal(id="secrets_list_toolbar"):
                        yield Static(tr("Secret names"), classes="secrets_section_title")
                        yield Button(tr("Refresh"), id="secrets_names_refresh")
                        yield Button(tr("Back"), id="secrets_names_back")
                    yield Static(tr("Filter names"), classes="secrets_names_filter_label")
                    yield Input(placeholder=tr("Type part of a name…"), id="secrets_list_filter")
                    yield Static("", id="secrets_list_summary")
                    yield VerticalScroll(id="secrets_list_body")
        yield Footer()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "secrets_names_refresh":
            self.action_refresh()
        elif event.button.id == "secrets_names_back":
            self.action_back()

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id == "secrets_list_filter":
            self._render_filtered()

    def on_mount(self) -> None:
        self._render_loading()
        self.run_worker(
            self._load_names_worker(),
            group="secrets_list", exclusive=True,
        )

    def action_back(self) -> None:
        self.app.pop_screen()

    def action_refresh(self) -> None:
        self._render_loading()
        self.run_worker(
            self._load_names_worker(),
            group="secrets_list", exclusive=True,
        )

    # ------------------------------------------------------------------
    # Render helpers
    # ------------------------------------------------------------------

    def _render_loading(self) -> None:
        body = self.query_one("#secrets_list_body", VerticalScroll)
        body.remove_children()
        body.mount(Container(
            Static(tr("[dim]Loading names…[/dim]")),
            classes="secrets_list_card",
        ))
        self.query_one("#secrets_list_summary", Static).update("")

    def _render_names(self, names: List[str], provider_label: str) -> None:
        """Store the full name list + provider, then render (with any filter)."""
        self._all_names = list(names)
        self._provider_label = provider_label
        self._render_filtered()

    def _current_filter(self) -> str:
        try:
            value = self.query_one("#secrets_list_filter", Input).value
        except Exception:  # noqa: BLE001 - not mounted yet
            return ""
        return value if isinstance(value, str) else ""

    def refresh_after_demo_toggle(self) -> None:
        """Redraw the secret names for the new demo-mode state."""
        if self._all_names:
            self._render_filtered()

    def _render_filtered(self) -> None:
        provider_label = self._provider_label
        names = filter_names(self._all_names, self._current_filter())
        body = self.query_one("#secrets_list_body", VerticalScroll)
        body.remove_children()
        summary = self.query_one("#secrets_list_summary", Static)
        total = len(self._all_names)
        shown = len(names)
        provider_shown = escape(provider_label)
        if shown != total:
            counted = trn(
                "[bold]{provider}[/bold] — {count} secret (showing {shown} of {count})",
                "[bold]{provider}[/bold] — {count} secrets (showing {shown} of {count})",
                count=total, provider=provider_shown, shown=shown,
            )
        else:
            counted = trn(
                "[bold]{provider}[/bold] — {count} secret",
                "[bold]{provider}[/bold] — {count} secrets",
                count=total, provider=provider_shown,
            )
        summary.update(counted)
        if not self._all_names:
            body.mount(Container(
                Static(self._empty_state_message(provider_label)),
                classes="secrets_list_card",
            ))
            return
        if not names:
            body.mount(Container(
                Static(tr("[dim]No names match the filter.[/dim]")),
                classes="secrets_list_card",
            ))
            return
        def _display_name(name: str) -> str:
            # Secret names are workspace identifiers — use redact_name for
            # deterministic substitution rather than scrub_stream (which only
            # replaces IP/path patterns and leaves opaque names unchanged).
            if self.app.demo_mode and self.app.redaction_service:
                return self.app.redaction_service.redact_name(name)
            return name

        body.mount(Container(
            *[
                Static(escape(_display_name(name)), classes="secrets_list_name")
                for name in names
            ],
            classes="secrets_list_card",
        ))

    def _empty_state_message(self, provider_label: str) -> str:
        """Provider-aware hint for an empty secret store."""
        if provider_label == "bitwarden":
            return tr(
                "[dim]No secrets stored in this Bitwarden project. Push one "
                "with [bold]`{command}`[/bold] or via the Bitwarden "
                "web UI; refresh ([$text-accent]r[/$text-accent]) to re-read.[/dim]",
                command="bws secret create",  # not-ui: a command to type
            )
        if provider_label == "local":
            return tr(
                "[dim]No secrets stored in the local store at "
                "[bold]{path}[/bold]. Servonaut writes "
                "to this file when it caches SSH keys retrieved from a "
                "team provider; for free-form named secrets the local "
                "provider is read-only from the TUI for now.[/dim]",
                path="~/.servonaut/secrets.json",
            )
        return tr("[dim]No secrets stored.[/dim]")

    def _render_error(self, message: str) -> None:
        body = self.query_one("#secrets_list_body", VerticalScroll)
        body.remove_children()
        causes = (
            tr("bws CLI not installed (Bitwarden)."),
            tr("{name} env var unset.", name="BWS_ACCESS_TOKEN"),
            tr("Network failure reaching the Bitwarden API."),
        )
        body.mount(Container(
            Static(
                tr("[$text-error]Could not list secrets:[/$text-error] {reason}", reason=escape(message)),
            ),
            Static("\n".join(["", tr("[dim]Common causes:[/dim]"), *(f"  • {cause}" for cause in causes)])),
            classes="secrets_list_card",
        ))

    # ------------------------------------------------------------------
    # Worker
    # ------------------------------------------------------------------

    async def _load_names_worker(self) -> None:
        """Resolve the active provider and call :meth:`list_secrets`.

        NO call to ``get_secret`` here — pinning the "names only"
        invariant. Test ``test_secrets_list_screen.py`` mocks a
        provider whose ``get_secret`` raises, so if a future refactor
        ever calls it the test trips.
        """
        auth = getattr(self.app, "auth_service", None)
        guard = getattr(self.app, "entitlement_guard", None)
        if auth is None or guard is None:
            self._render_error(tr("Auth service not ready."))
            return
        try:
            from servonaut.services.secret_provider_resolver import (
                resolve_secret_provider,
            )
            provider = resolve_secret_provider(auth, guard)
            if provider is None:
                self._render_error(tr(
                    "No active provider. Sign in and configure a team or "
                    "use the local store."
                ))
                return
            names = await provider.list_secrets()
            self._render_names(names, provider.provider_name)
        except Exception as exc:  # noqa: BLE001
            logger.exception("Failed to list secrets: %s", exc)
            self._render_error(str(exc))
