"""Relay settings panel.

Exposes :class:`~servonaut.config.schema.RelayConfig` fields:

- ``base_url`` — REST API base URL for the relay listener
- ``mercure_url`` — Mercure hub URL for SSE subscriptions
- ``heartbeat_interval`` — integer seconds between heartbeat posts
- ``ai_tool_auto_approve`` — Select (readonly / standard / dangerous),
  with an inline warning when 'dangerous' is selected

Uses ``dataclasses.replace`` to preserve any future ``RelayConfig`` fields
not exposed in this panel.
"""

from __future__ import annotations

import dataclasses
import logging
from typing import Any, Dict, List

from servonaut.utils.markup import escape_markup as escape
from textual.app import ComposeResult
from textual.containers import Vertical
from textual.widgets import Input, Select, Static

from servonaut.i18n import tr, trc
from servonaut.screens.settings.base import SettingsPanel, ValidationError
from servonaut.screens.settings.forms import setting_row
from servonaut.utils.endpoints import (
    RELAY_BASE_URL_KEY,
    RELAY_MERCURE_URL_KEY,
    EndpointOverrideError,
    validate_endpoint_url,
)

logger = logging.getLogger(__name__)

_AUTO_APPROVE_OPTIONS: List[tuple] = [
    (trc("guard level", "Read-only"), "readonly"),
    (trc("guard level", "Standard"), "standard"),
    (trc("guard level", "Dangerous"), "dangerous"),
]

# Shown inline when ai_tool_auto_approve is set to 'dangerous'.
_WARN_DANGEROUS_AUTO_APPROVE = tr(
    "Warning: 'Dangerous' auto-approve grants the relay executor elevated "
    "tool access without human confirmation. Use only when you fully trust "
    "the AI agent dispatching commands over the relay."
)

_VALID_AUTO_APPROVE_TIERS = frozenset({"readonly", "standard", "dangerous"})


class RelayPanel(SettingsPanel):
    """Settings panel for the relay listener configuration.

    Fields map directly to :class:`~servonaut.config.schema.RelayConfig`.
    ``dataclasses.replace`` is used on persist so any future schema additions
    are preserved.
    """

    PANEL_ID = "relay"
    TITLE = tr("Relay")
    DESCRIPTION = tr('Cloud relay connection and tool execution limits.')

    # Identifiers demo mode hides; see SettingsPanel.DEMO_REDACTED_FIELDS.
    DEMO_REDACTED_FIELDS = {
        "relay_base_url": "redact_url",
        "relay_mercure_url": "redact_url",
    }

    DEFAULT_CSS = """
    RelayPanel .relay-warn {
        color: $warning;
        padding: 0 0 0 1;
        height: auto;
    }
    RelayPanel .relay-help {
        color: $text-muted;
        padding: 0 0 0 1;
        height: auto;
    }
    """

    # ------------------------------------------------------------------
    # Composition
    # ------------------------------------------------------------------

    def form_rows(self) -> ComposeResult:
        """Yield the Relay form rows."""
        with Vertical(classes="settings-form-section settings-operations-section"):
            yield Static(tr('Relay endpoints'), classes="settings-group-title", markup=False)
            yield Static(
                tr(
                    "Configure the relay listener that executes AI tool calls dispatched "
                    "from the cloud. Leave URLs empty to use the defaults from environment."
                ),
                classes="relay-help",
            )

            # base_url
            yield setting_row(
                tr("API base URL"),
                Input(
                    placeholder="https://api.servonaut.dev",  # not-ui: example URL
                    id="relay_base_url",
                ),
            )

            # mercure_url
            yield setting_row(
                tr("Mercure hub URL"),
                Input(
                    placeholder="https://servonaut.dev/.well-known/mercure",  # not-ui: example URL
                    id="relay_mercure_url",
                ),
            )
        with Vertical(classes="settings-form-section settings-operations-section"):
            yield Static(tr('Listener timing'), classes="settings-group-title", markup=False)

            # heartbeat_interval
            yield setting_row(
                tr("Heartbeat interval (seconds)"),
                Input(placeholder="30", id="relay_heartbeat_interval"),
            )
        with Vertical(classes="settings-form-section settings-operations-section"):
            yield Static(tr('Execution approvals'), classes="settings-group-title", markup=False)

            # ai_tool_auto_approve
            yield setting_row(
                tr("AI tool auto-approve tier"),
                Select(
                    _AUTO_APPROVE_OPTIONS,
                    value="standard",
                    allow_blank=False,
                    id="relay_ai_tool_auto_approve",
                ),
            )
            yield Static(
                "",
                id="relay_auto_approve_warn",
                classes="relay-warn",
            )
            yield Static(
                tr(
                    "Highest level of AI agent actions that run without asking. Above it, "
                    "Servonaut asks on screen while the app is open, and "
                    "{command} refuses.",
                    command="servonaut connect",  # not-ui: a command to type
                ),
                classes="relay-help",
            )

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def load(self) -> None:
        """Populate widgets from config and snapshot for dirty tracking."""
        config = self.app.config_manager.get()
        relay = config.relay

        self._show_field("relay_base_url", relay.base_url)
        self._show_field("relay_mercure_url", relay.mercure_url)
        self.query_one("#relay_heartbeat_interval", Input).value = str(relay.heartbeat_interval)

        stored = relay.ai_tool_auto_approve
        stored = stored.strip().lower() if isinstance(stored, str) else ""
        tier = stored if stored in _VALID_AUTO_APPROVE_TIERS else "readonly"
        self.query_one("#relay_ai_tool_auto_approve", Select).value = tier
        self._update_auto_approve_warn(tier)

        self._snapshot_now()

    def current_values(self) -> Dict[str, Any]:
        """Return current widget values for dirty comparison."""
        return {
            "base_url": self._field_value("relay_base_url").strip(),
            "mercure_url": self._field_value("relay_mercure_url").strip(),
            "heartbeat_interval": self.query_one("#relay_heartbeat_interval", Input).value.strip(),
            "ai_tool_auto_approve": str(
                self.query_one("#relay_ai_tool_auto_approve", Select).value
            ),
        }

    def collect(self) -> Dict[str, Any]:
        """Validate and return the relay fields to persist.

        Raises:
            ValidationError: When a URL is neither empty (derived from the API
                base) nor https / loopback http, or heartbeat_interval is not
                a positive integer.
        """
        base_url = self._field_value("relay_base_url").strip()
        mercure_url = self._field_value("relay_mercure_url").strip()
        for field_id, key, url in (
            ("relay_base_url", RELAY_BASE_URL_KEY, base_url),
            ("relay_mercure_url", RELAY_MERCURE_URL_KEY, mercure_url),
        ):
            if not url:
                continue
            try:
                validate_endpoint_url(url, source=key)
            except EndpointOverrideError as exc:
                raise ValidationError(field_id, str(exc)) from exc

        heartbeat_raw = self.query_one("#relay_heartbeat_interval", Input).value.strip()
        try:
            heartbeat = int(heartbeat_raw)
        except ValueError as exc:
            raise ValidationError(
                "relay_heartbeat_interval",
                tr("Heartbeat interval must be a whole number of seconds"),
            ) from exc
        if heartbeat < 1:
            raise ValidationError(
                "relay_heartbeat_interval",
                tr("Heartbeat interval must be at least 1 second"),
            )

        tier = str(self.query_one("#relay_ai_tool_auto_approve", Select).value)

        return {
            "base_url": base_url,
            "mercure_url": mercure_url,
            "heartbeat_interval": heartbeat,
            "ai_tool_auto_approve": tier,
        }

    def persist(self) -> None:
        """Validate via :meth:`collect` then write through config_manager.

        Uses ``dataclasses.replace`` so future ``RelayConfig`` fields not
        exposed by this panel are preserved.
        """
        fields = self.collect()

        config = self.app.config_manager.get()
        updated_relay = dataclasses.replace(
            config.relay,
            base_url=fields["base_url"],
            mercure_url=fields["mercure_url"],
            heartbeat_interval=fields["heartbeat_interval"],
            ai_tool_auto_approve=fields["ai_tool_auto_approve"],
        )
        self.app.config_manager.update(relay=updated_relay)
        self._finish_save()

    # ------------------------------------------------------------------
    # Dirty marker refresh
    # ------------------------------------------------------------------

    def on_input_changed(self, _event: Input.Changed) -> None:
        """Refresh the dirty marker on any text input edit."""
        self._dirty_watch()

    def on_select_changed(self, event: Select.Changed) -> None:
        """Refresh the dirty marker and update the auto-approve warning."""
        self._dirty_watch()
        if event.select.id == "relay_ai_tool_auto_approve":
            self._update_auto_approve_warn(str(event.value))

    # ------------------------------------------------------------------
    # Inline security warning
    # ------------------------------------------------------------------

    def _update_auto_approve_warn(self, tier: str) -> None:
        """Show or hide the dangerous auto-approve warning."""
        try:
            warn = self.query_one("#relay_auto_approve_warn", Static)
        except Exception:
            return
        if tier == "dangerous":
            warn.update(
                f"[$text-warning]{escape(_WARN_DANGEROUS_AUTO_APPROVE)}"
                "[/$text-warning]"
            )
        else:
            warn.update("")
