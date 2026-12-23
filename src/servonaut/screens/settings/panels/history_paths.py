"""History & Paths settings panel.

Exposes the four path/history fields from :class:`~servonaut.config.schema.AppConfig`:

- ``keyword_store_path`` — on-disk path for the scan keyword store.
- ``command_history_path`` — on-disk path for saved command history.
- ``max_command_history`` — maximum number of commands retained.
- ``chat_history_path`` — directory used to store local chat sessions.

All four are top-level scalar fields so persistence goes through
``config_manager.update(**fields)`` with no nested-dataclass replace needed.
"""

from __future__ import annotations

from typing import Any, Dict

from textual.app import ComposeResult
from textual.containers import Vertical
from textual.widgets import Input, Static

from servonaut.i18n import tr
from servonaut.screens.settings.base import SettingsPanel, ValidationError
from servonaut.screens.settings.forms import setting_row


class HistoryPathsPanel(SettingsPanel):
    """Edit keyword store, command history, and chat history paths."""

    PANEL_ID = "history_paths"
    TITLE = tr("History & paths")
    DESCRIPTION = tr("Local files for scan keywords, commands and chat history.")

    # Identifiers demo mode hides; see SettingsPanel.DEMO_REDACTED_FIELDS.
    DEMO_REDACTED_FIELDS = {
        "hp_keyword_store_path": "redact_path",
        "hp_command_history_path": "redact_path",
        "hp_chat_history_path": "redact_path",
    }

    def form_rows(self) -> ComposeResult:
        """Yield the form rows for history and path settings."""
        with Vertical(classes="settings-form-section settings-operations-section"):
            yield Static(tr('Scan keywords'), classes="settings-group-title", markup=False)
            yield setting_row(
                tr("Keyword store path"),
                Input(
                    placeholder="~/.servonaut/keywords.json",  # not-ui: file path
                    id="hp_keyword_store_path",
                ),
            )
        with Vertical(classes="settings-form-section settings-operations-section"):
            yield Static(tr('Command history'), classes="settings-group-title", markup=False)
            yield setting_row(
                tr("Command history path"),
                Input(
                    placeholder="~/.servonaut/command_history.json",  # not-ui: file path
                    id="hp_command_history_path",
                ),
            )
            yield setting_row(
                tr("Max command history"),
                Input(
                    placeholder="50",
                    id="hp_max_command_history",
                ),
            )
        with Vertical(classes="settings-form-section settings-operations-section"):
            yield Static(tr('Chat history'), classes="settings-group-title", markup=False)
            yield setting_row(
                tr("Chat history path"),
                Input(
                    placeholder="~/.servonaut/chats",  # not-ui: file path
                    id="hp_chat_history_path",
                ),
            )

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def load(self) -> None:
        """Populate widgets from config and snapshot for dirty tracking."""
        config = self.app.config_manager.get()
        self._show_field("hp_keyword_store_path", config.keyword_store_path)
        self._show_field("hp_command_history_path", config.command_history_path)
        self.query_one("#hp_max_command_history", Input).value = str(
            config.max_command_history
        )
        self._show_field("hp_chat_history_path", config.chat_history_path)
        self._snapshot_now()

    def current_values(self) -> Dict[str, Any]:
        """Return current widget values for dirty comparison."""
        return {
            "keyword_store_path": self._field_value("hp_keyword_store_path").strip(),
            "command_history_path": self._field_value("hp_command_history_path").strip(),
            "max_command_history": self.query_one(
                "#hp_max_command_history", Input
            ).value.strip(),
            "chat_history_path": self._field_value("hp_chat_history_path").strip(),
        }

    def collect(self) -> Dict[str, Any]:
        """Validate widget values and return the fields to persist.

        Raises:
            ValidationError: When ``keyword_store_path``, ``command_history_path``,
                or ``chat_history_path`` is empty, or ``max_command_history`` is
                not a positive integer.
        """
        keyword_store_path = self._field_value("hp_keyword_store_path").strip()
        if not keyword_store_path:
            raise ValidationError(
                "hp_keyword_store_path", tr("Keyword store path cannot be empty")
            )

        command_history_path = self._field_value("hp_command_history_path").strip()
        if not command_history_path:
            raise ValidationError(
                "hp_command_history_path", tr("Command history path cannot be empty")
            )

        max_history_raw = self.query_one(
            "#hp_max_command_history", Input
        ).value.strip()
        try:
            max_command_history = int(max_history_raw)
        except ValueError as exc:
            raise ValidationError(
                "hp_max_command_history",
                tr("Max command history must be a whole number"),
            ) from exc
        if max_command_history < 1:
            raise ValidationError(
                "hp_max_command_history",
                tr("Max command history must be at least 1"),
            )

        chat_history_path = self._field_value("hp_chat_history_path").strip()
        if not chat_history_path:
            raise ValidationError(
                "hp_chat_history_path", tr("Chat history path cannot be empty")
            )

        return {
            "keyword_store_path": keyword_store_path,
            "command_history_path": command_history_path,
            "max_command_history": max_command_history,
            "chat_history_path": chat_history_path,
        }

    def persist(self) -> None:
        """Validate via :meth:`collect` then write top-level scalar fields."""
        fields = self.collect()
        self.app.config_manager.update(**fields)
        self._finish_save()

    # ------------------------------------------------------------------
    # Dirty marker refresh
    # ------------------------------------------------------------------

    def on_input_changed(self, event: Input.Changed) -> None:
        """Refresh the dirty marker on any input edit."""
        self._dirty_watch()
