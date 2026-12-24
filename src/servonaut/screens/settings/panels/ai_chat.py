"""AI Chat settings panel.

Exposes chat-specific tunables: chunk size for log analysis, per-module
system prompts (multiline), conversation history depth, agentic loop
limits, guard level, and the server-memory injection toggle (which also
promotes the tri-state consent decision).
"""

from __future__ import annotations

import logging
from typing import Any, Dict, Optional

from textual.app import ComposeResult
from textual.containers import Vertical
from textual.widgets import Button, Input, Select, Static, Switch, TextArea

from servonaut.i18n import tr, trc
from servonaut.screens.settings.base import SettingsPanel, ValidationError
from servonaut.screens.settings.forms import setting_row
from servonaut.utils.markup import escape_markup as escape, literal

logger = logging.getLogger(__name__)

# Guard-level options — readonly < standard < dangerous.
_GUARD_OPTIONS = [
    (trc("guard level", "Read-only"), "readonly"),
    (trc("guard level", "Standard"), "standard"),
    (trc("guard level", "Dangerous"), "dangerous"),
]

# Shown under the auto-approve select when it lets tools run unasked.
_AUTO_APPROVE_WARNINGS = {
    "standard": tr(
        "Warning: tools that change servers or memory then run without asking "
        "(dangerous ones still need RUN). Server data and teammates' notes in "
        "the prompt could trigger them with nobody checking."
    ),
    "dangerous": tr(
        "Warning: every tool the guard level allows then runs without asking, "
        "dangerous ones included. Server data and teammates' notes in the "
        "prompt could trigger them with nobody checking."
    ),
}

# Human-readable summary shown near the dangerous guard warning.
_DANGEROUS_WARNING = tr(
    "Warning: 'dangerous' allows destructive tool calls from the chat panel."
)


class AiChatPanel(SettingsPanel):
    """Settings panel for AI chat behaviour and tunables.

    Fields covered
    --------------
    - ai_chunk_size              — int, log chunk size sent to AI analysis
    - ai_system_prompt           — str (multiline), system prompt for log analysis
    - chat_max_history_messages  — int, conversation history depth
    - chat_system_prompt         — str (multiline), system prompt for chat turns
    - chat_max_tool_iterations   — int, max agentic tool calls per turn (local)
    - chat_max_tool_rounds       — Optional[int], max tool rounds for hosted AI
    - chat_tool_guard_level      — select: readonly / standard / dangerous
    - chat_tool_auto_approve     — select: readonly / standard / dangerous
    - chat_keep_tool_results     — bool switch
    - chat_inject_server_memory  — bool switch; also promotes
                                   chat_inject_server_memory_decision
    """

    PANEL_ID = "ai_chat"
    TITLE = tr("AI chat")
    DESCRIPTION = tr("Prompts, tool limits and context shared with your AI sessions.")

    DEFAULT_CSS = """
    AiChatPanel .ai-chat-section-header {
        margin: 1 0 0 0;
        text-style: bold;
        color: $accent;
    }
    AiChatPanel .ai-chat-help {
        color: $text-muted;
        height: auto;
        padding: 0 0 0 1;
    }
    AiChatPanel .ai-chat-warning {
        color: $warning;
        height: auto;
        padding: 0 0 0 1;
    }
    AiChatPanel TextArea {
        height: 8;
        width: 1fr;
        border: round $primary;
        margin: 0 0 1 0;
    }
    """

    # ------------------------------------------------------------------
    # Composition
    # ------------------------------------------------------------------

    def form_rows(self) -> ComposeResult:
        """Yield all AI chat form rows."""
        with Vertical(classes="settings-form-section settings-analysis-section"):
            yield Static(tr("Log analysis"), classes="ai-chat-section-header")
            yield setting_row(
                tr("Log chunk size (chars)"),
                Input(placeholder="100000", id="ai_chat_chunk_size"),
            )
            yield Static(
                tr("System prompt for log analysis mode:"),
                classes="ai-chat-help",
            )
            yield TextArea(id="ai_chat_system_prompt", language=None)
        with Vertical(classes="settings-form-section settings-analysis-section"):
            yield Static(tr("Chat behaviour"), classes="ai-chat-section-header")
            yield setting_row(
                tr("Max history messages"),
                Input(placeholder="20", id="ai_chat_max_history_messages"),
            )
            yield Static(
                tr("System prompt prepended to each chat turn (leave blank for default):"),
                classes="ai-chat-help",
            )
            yield TextArea(id="ai_chat_chat_system_prompt", language=None)
        with Vertical(classes="settings-form-section settings-analysis-section"):
            yield Static(tr("Agentic loop limits"), classes="ai-chat-section-header")
            yield setting_row(
                tr("Max tool iterations (local AI)"),
                Input(placeholder="10", id="ai_chat_max_tool_iterations"),
            )
            yield setting_row(
                tr("Max tool rounds (hosted AI, blank=server default)"),
                Input(placeholder="", id="ai_chat_max_tool_rounds"),
            )
        with Vertical(classes="settings-form-section settings-analysis-section"):
            yield Static(tr("Tool guard level"), classes="ai-chat-section-header")
            yield setting_row(
                tr("Chat tool guard level"),
                Select(
                    _GUARD_OPTIONS,
                    value="standard",
                    allow_blank=False,
                    id="ai_chat_tool_guard_level",
                ),
            )
            yield Static("", id="ai_chat_guard_warning", classes="ai-chat-warning")
            yield Static(
                tr(
                    "Which tools the model is offered with your own provider keys. "
                    "Read-only tools run at once; anything that changes a server or "
                    "memory asks you first (yes/no, or typing RUN for a dangerous "
                    "tool), as with Servonaut AI, unless the setting below allows it. "
                    "\"Allow all for this chat\" in a yes/no dialog covers the rest of "
                    "that chat, except starting, stopping, rebooting or powering servers "
                    "on or off, which ask every time."
                ),
                classes="ai-chat-help",
            )
            yield setting_row(
                tr("Run without asking up to"),
                Select(
                    _GUARD_OPTIONS,
                    value="readonly",
                    allow_blank=False,
                    id="ai_chat_tool_auto_approve",
                ),
            )
            yield Static("", id="ai_chat_auto_approve_warning", classes="ai-chat-warning")
            yield Static(
                tr(
                    "Read-only asks before anything that changes state. Never allows "
                    "a tool the guard level above does not; blocked commands stay blocked."
                ),
                classes="ai-chat-help",
            )
        with Vertical(classes="settings-form-section settings-analysis-section"):
            yield Static(tr("Context & history"), classes="ai-chat-section-header")
            yield setting_row(
                tr("Keep tool results in chat history"),
                Switch(value=True, id="ai_chat_keep_tool_results"),
            )
            yield Static(
                tr("When off, tool results are dropped on save and won't appear on reload."),
                classes="ai-chat-help",
            )
            yield setting_row(
                tr("Inject server memory into chats"),
                Switch(value=False, id="ai_chat_inject_server_memory"),
            )
            yield Static(
                tr(
                    "Pre-flights a <CONTEXT> block of local server memory on each turn "
                    "(probed facts, your notes and agent findings), including what your "
                    "teams share of that server. "
                    "Disable for compliance scenarios where memory must not leave the local store. "
                    "Toggling this also sets the memory-inject consent decision; "
                    "switching it on here accepts sending what this text describes to "
                    "whichever AI the chat uses (Servonaut AI or your own provider)."
                ),
                classes="ai-chat-help",
            )
            with Vertical(id="ai_chat_memory_scope_row"):
                yield Static("", id="ai_chat_memory_scope_note", classes="ai-chat-help")
                yield Button(
                    tr("Include notes and teammates' memory"),
                    id="btn_ai_chat_include_team_memory", variant="default",
                )

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def load(self) -> None:
        """Populate widgets from config and snapshot for dirty tracking."""
        config = self.app.config_manager.get()

        self.query_one("#ai_chat_chunk_size", Input).value = str(
            config.ai_chunk_size
        )
        self.query_one("#ai_chat_system_prompt", TextArea).load_text(
            config.ai_system_prompt
        )
        self.query_one("#ai_chat_max_history_messages", Input).value = str(
            config.chat_max_history_messages
        )
        self.query_one("#ai_chat_chat_system_prompt", TextArea).load_text(
            config.chat_system_prompt or ""
        )
        self.query_one("#ai_chat_max_tool_iterations", Input).value = str(
            config.chat_max_tool_iterations
        )
        rounds_val = config.chat_max_tool_rounds
        self.query_one("#ai_chat_max_tool_rounds", Input).value = (
            str(rounds_val) if rounds_val is not None else ""
        )

        guard = config.chat_tool_guard_level
        if guard not in ("readonly", "standard", "dangerous"):
            guard = "standard"
        self.query_one("#ai_chat_tool_guard_level", Select).value = guard
        auto = getattr(config, "chat_tool_auto_approve", "readonly")
        if auto not in ("readonly", "standard", "dangerous"):
            auto = "readonly"
        self.query_one("#ai_chat_tool_auto_approve", Select).value = auto

        self.query_one("#ai_chat_keep_tool_results", Switch).value = bool(
            config.chat_keep_tool_results
        )
        self.query_one("#ai_chat_inject_server_memory", Switch).value = bool(
            config.chat_inject_server_memory
        )
        self._refresh_memory_scope_note(config)

        self._refresh_guard_warning(guard)
        self._refresh_auto_approve_warning(auto)
        self._snapshot_now()

    def current_values(self) -> Dict[str, Any]:
        """Return current widget values for dirty comparison."""
        return {
            "ai_chunk_size": self.query_one("#ai_chat_chunk_size", Input).value.strip(),
            "ai_system_prompt": self.query_one("#ai_chat_system_prompt", TextArea).text,
            "chat_max_history_messages": self.query_one(
                "#ai_chat_max_history_messages", Input
            ).value.strip(),
            "chat_system_prompt": self.query_one(
                "#ai_chat_chat_system_prompt", TextArea
            ).text,
            "chat_max_tool_iterations": self.query_one(
                "#ai_chat_max_tool_iterations", Input
            ).value.strip(),
            "chat_max_tool_rounds": self.query_one(
                "#ai_chat_max_tool_rounds", Input
            ).value.strip(),
            "chat_tool_guard_level": str(
                self.query_one("#ai_chat_tool_guard_level", Select).value
            ),
            "chat_tool_auto_approve": str(
                self.query_one("#ai_chat_tool_auto_approve", Select).value
            ),
            "chat_keep_tool_results": self.query_one(
                "#ai_chat_keep_tool_results", Switch
            ).value,
            "chat_inject_server_memory": self.query_one(
                "#ai_chat_inject_server_memory", Switch
            ).value,
            # Marked by "Include notes and teammates' memory", saved with the panel.
            "accept_current_memory_wording": bool(getattr(self, "_accept_current_wording", False)),
        }

    def collect(self) -> Dict[str, Any]:
        """Validate widgets and return fields to persist.

        Raises:
            ValidationError: On any invalid field value.
        """
        # ai_chunk_size
        chunk_raw = self.query_one("#ai_chat_chunk_size", Input).value.strip()
        try:
            ai_chunk_size = int(chunk_raw)
        except ValueError as exc:
            raise ValidationError(
                "ai_chat_chunk_size", tr("Chunk size must be a whole number")
            ) from exc
        if ai_chunk_size <= 0:
            raise ValidationError(
                "ai_chat_chunk_size", tr("Chunk size must be greater than zero")
            )

        ai_system_prompt = self.query_one("#ai_chat_system_prompt", TextArea).text

        # chat_max_history_messages
        history_raw = self.query_one(
            "#ai_chat_max_history_messages", Input
        ).value.strip()
        try:
            chat_max_history_messages = int(history_raw)
        except ValueError as exc:
            raise ValidationError(
                "ai_chat_max_history_messages",
                tr("Max history messages must be a whole number"),
            ) from exc
        if chat_max_history_messages < 0:
            raise ValidationError(
                "ai_chat_max_history_messages",
                tr("Max history messages must be zero or greater"),
            )

        chat_system_prompt = self.query_one(
            "#ai_chat_chat_system_prompt", TextArea
        ).text

        # chat_max_tool_iterations
        iterations_raw = self.query_one(
            "#ai_chat_max_tool_iterations", Input
        ).value.strip()
        try:
            chat_max_tool_iterations = int(iterations_raw)
        except ValueError as exc:
            raise ValidationError(
                "ai_chat_max_tool_iterations",
                tr("Max tool iterations must be a whole number"),
            ) from exc
        if chat_max_tool_iterations < 1:
            raise ValidationError(
                "ai_chat_max_tool_iterations",
                tr("Max tool iterations must be at least 1"),
            )

        # chat_max_tool_rounds — Optional[int]; blank means None
        rounds_raw = self.query_one("#ai_chat_max_tool_rounds", Input).value.strip()
        chat_max_tool_rounds: Optional[int] = None
        if rounds_raw:
            try:
                chat_max_tool_rounds = int(rounds_raw)
            except ValueError as exc:
                raise ValidationError(
                    "ai_chat_max_tool_rounds",
                    tr("Max tool rounds must be a whole number or blank"),
                ) from exc
            if chat_max_tool_rounds < 1:
                raise ValidationError(
                    "ai_chat_max_tool_rounds",
                    tr("Max tool rounds must be at least 1"),
                )

        # chat_tool_guard_level
        guard_level = str(
            self.query_one("#ai_chat_tool_guard_level", Select).value
        )
        if guard_level not in ("readonly", "standard", "dangerous"):
            guard_level = "standard"
        auto_approve = str(self.query_one("#ai_chat_tool_auto_approve", Select).value)
        if auto_approve not in ("readonly", "standard", "dangerous"):
            auto_approve = "readonly"

        chat_keep_tool_results = self.query_one(
            "#ai_chat_keep_tool_results", Switch
        ).value
        chat_inject_server_memory = self.query_one(
            "#ai_chat_inject_server_memory", Switch
        ).value

        return {
            "ai_chunk_size": ai_chunk_size,
            "ai_system_prompt": ai_system_prompt,
            "chat_max_history_messages": chat_max_history_messages,
            "chat_system_prompt": chat_system_prompt,
            "chat_max_tool_iterations": chat_max_tool_iterations,
            "chat_max_tool_rounds": chat_max_tool_rounds,
            "chat_tool_guard_level": guard_level,
            "chat_tool_auto_approve": auto_approve,
            "chat_keep_tool_results": chat_keep_tool_results,
            "chat_inject_server_memory": chat_inject_server_memory,
        }

    def persist(self) -> None:
        """Validate via :meth:`collect` then write through config_manager.

        The ``chat_inject_server_memory`` toggle also promotes the tri-state
        ``chat_inject_server_memory_decision`` to ``"allowed"`` or ``"denied"``
        so the consent modal does not re-prompt after an explicit Settings toggle.
        """
        from servonaut.services.memory.memory_consent import accepted_fields

        fields = self.collect()
        inject = bool(fields["chat_inject_server_memory"])
        before = self.app.config_manager.get()
        # Promote consent decision — mirrors legacy settings.py save path.
        fields["chat_inject_server_memory_decision"] = (
            "allowed" if inject else "denied"
        )
        was_on = (
            getattr(before, "chat_inject_server_memory_decision", "unset") == "allowed"
            and getattr(before, "chat_inject_server_memory", False) is True
        )
        if inject and (not was_on or getattr(self, "_accept_current_wording", False)):
            # Switched on here, next to the current wording, or "Include notes
            # and teammates' memory" pressed: that wording is what was
            # accepted, for every destination (the text names none). Saving
            # with it already on and the button not pressed changes nothing
            # about which wording was accepted, or where.
            fields.update(accepted_fields(before))
        self._accept_current_wording = False
        self.app.config_manager.update(**fields)
        self._refresh_memory_scope_note(self.app.config_manager.get())
        self._finish_save()

    def _refresh_memory_scope_note(self, config: Any) -> None:
        """Where chats do not get notes and teammates' memory yet: what they get, and the button.

        Shown while memory is on and the current wording is not accepted for
        every destination (the earlier wording still holds somewhere, or a
        destination was declined or not asked yet). Hidden otherwise.
        Pressing the button marks the change; it applies on Save, like every
        field of this panel, for every destination.
        """
        from servonaut.services.memory.memory_consent import scope_summary

        try:
            row = self.query_one("#ai_chat_memory_scope_row")
            note = self.query_one("#ai_chat_memory_scope_note", Static)
            button = self.query_one("#btn_ai_chat_include_team_memory", Button)
        except Exception:
            return
        summary = scope_summary(config)
        row.display = bool(summary)
        if not summary:
            return
        if getattr(self, "_accept_current_wording", False):
            note.update(literal(
                tr("Your notes and teammates' memory will be included in every chat once you save.")
            ))
            button.disabled = True
        else:
            note.update(literal(summary))
            button.disabled = False

    def on_button_pressed(self, event: Button.Pressed) -> None:
        """Save, and "Include notes and teammates' memory" (applied on Save)."""
        if event.button.id == "btn_ai_chat_include_team_memory":
            event.stop()
            self._accept_current_wording = True
            self._refresh_memory_scope_note(self.app.config_manager.get())
            self._dirty_watch()
            return
        super().on_button_pressed(event)

    # ------------------------------------------------------------------
    # Dirty marker refresh
    # ------------------------------------------------------------------

    def on_input_changed(self, event: Input.Changed) -> None:
        """Refresh the dirty marker on any Input change."""
        self._dirty_watch()

    def on_select_changed(self, event: Select.Changed) -> None:
        """Refresh the dirty marker and guard warning on guard-level change."""
        self._dirty_watch()
        if event.select.id == "ai_chat_tool_guard_level":
            self._refresh_guard_warning(str(event.value))
        elif event.select.id == "ai_chat_tool_auto_approve":
            self._refresh_auto_approve_warning(str(event.value))

    def on_switch_changed(self, event: Switch.Changed) -> None:
        """Refresh the dirty marker on any Switch change."""
        self._dirty_watch()

    def on_text_area_changed(self, event: TextArea.Changed) -> None:
        """Refresh the dirty marker when either TextArea changes."""
        self._dirty_watch()

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    def _refresh_auto_approve_warning(self, level: str) -> None:
        """Show the warning for an auto-approve level that runs tools unasked."""
        try:
            warning = self.query_one("#ai_chat_auto_approve_warning", Static)
        except Exception:
            return
        text = _AUTO_APPROVE_WARNINGS.get(level, "")
        warning.update(f"[$text-warning]{escape(text)}[/$text-warning]" if text else "")

    def _refresh_guard_warning(self, guard_level: str) -> None:
        """Show or hide the dangerous-guard warning text."""
        try:
            warning = self.query_one("#ai_chat_guard_warning", Static)
        except Exception:
            return
        if guard_level == "dangerous":
            warning.update(
                f"[$text-warning]{escape(_DANGEROUS_WARNING)}[/$text-warning]"
            )
        else:
            warning.update("")
