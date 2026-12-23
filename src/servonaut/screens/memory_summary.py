"""Memory-summary views and explicit AI-provider consent UI."""

from __future__ import annotations

from typing import Optional, Sequence

from servonaut.utils.markup import escape_markup as escape
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Container, Horizontal, ScrollableContainer, Vertical
from textual.screen import ModalScreen
from textual.widgets import Button, Footer, Markdown, Select, Static

from servonaut.i18n import tr
from servonaut.screens._button_keys import ButtonKeysMixin
from servonaut.widgets.action_button import action_label
from servonaut.styles import CSS_FILES as _APP_CSS_FILES
from servonaut.widgets.safe_header import SafeHeader
from servonaut.widgets.workspace import WorkspaceControls, WorkspaceScreen
from servonaut.widgets.dialogs import DialogActions, DialogBody, DialogFrame, DialogNotificationSpace


_PROVIDER_LABELS = {
    "openai": "OpenAI",
    "anthropic": "Anthropic",  # not-ui: product name
    "gemini": "Google Gemini",  # not-ui: product name
    "ollama": "Ollama",  # not-ui: product name
    "servonaut": "Servonaut AI",  # not-ui: product name
}


def provider_label(provider_name: str) -> str:
    """Return a human-readable label for a configured AI provider."""
    normalised = (provider_name or "").strip().lower()
    return _PROVIDER_LABELS.get(normalised, normalised.replace("_", " ").title())


class MemorySummaryScreen(WorkspaceScreen):
    """Full-screen Markdown reader for local and AI-enhanced summaries."""

    CHAT_REFLOW = True
    CHAT_MIN_CONTENT_WIDTH = 48
    CONTENT_NARROW_WIDTH = 80

    CSS_PATH = [*_APP_CSS_FILES]

    DEFAULT_CSS = """
    MemorySummaryScreen #memory-summary-container {
        width: 1fr;
        height: 1fr;
        padding: 0 1;
        overflow-y: auto;
    }

    MemorySummaryScreen #memory-summary-context {
        height: auto;
        margin-bottom: 1;
        padding: 0 1;
    }

    MemorySummaryScreen #memory-summary-title {
        height: auto;
        text-style: bold;
        margin: 0;
    }

    MemorySummaryScreen #memory-summary-workspace {
        height: 1fr;
        min-height: 14;
    }

    MemorySummaryScreen #memory-summary-provenance {
        width: 30;
        height: 1fr;
        border: round $panel;
        background: $surface;
    }

    MemorySummaryScreen #memory-summary-provenance-scroll {
        height: 1fr;
        min-height: 2;
        padding: 0 1;
    }

    MemorySummaryScreen #memory-summary-source {
        height: auto;
        color: $text-muted;
        margin: 0;
    }

    MemorySummaryScreen #memory-summary-reader {
        width: 1fr;
        height: 1fr;
        min-height: 10;
        margin-left: 1;
        border: round $panel;
        background: $surface;
    }

    MemorySummaryScreen .memory-summary-heading {
        height: 1;
        padding: 0 1;
        text-style: bold;
        color: $text;
    }

    MemorySummaryScreen #memory-summary-scroll {
        height: 1fr;
        padding: 1 2;
    }

    MemorySummaryScreen #memory-summary-actions {
        height: auto;
        padding: 0 1;
    }

    MemorySummaryScreen #memory-summary-markdown {
        width: 1fr;
        height: auto;
    }

    MemorySummaryScreen #memory-summary-back {
        width: 1fr;
        min-width: 0;
        margin: 0;
    }

    MemorySummaryScreen.-content-narrow #memory-summary-workspace {
        layout: vertical;
        min-height: 19;
    }

    MemorySummaryScreen.-content-narrow #memory-summary-provenance {
        width: 100%;
        height: 7;
        margin-bottom: 1;
    }

    MemorySummaryScreen.-content-narrow #memory-summary-reader {
        width: 100%;
        margin-left: 0;
    }

    MemorySummaryScreen.-content-narrow #memory-summary-scroll {
        padding: 0 1;
    }
    """

    BINDINGS = [
        Binding("escape", "back", tr("Back"), show=True),
    ]

    def __init__(
        self,
        *,
        title: str,
        summary: str,
        source_label: str,
    ) -> None:
        super().__init__()
        self._title = title
        self._summary = summary
        self._source_label = source_label

    def compose(self) -> ComposeResult:
        """Compose a focused, scrollable Markdown reading surface."""
        yield SafeHeader()
        yield WorkspaceControls(tr("Memory summary"))
        with Horizontal(id="main-layout", classes="workspace-chat-layout"):
            yield self.workspace_sidebar()
            yield Container(
                Container(
                    Static(
                        f"[bold $text-accent]{escape(self._title)}[/bold $text-accent]",
                        id="memory-summary-title",
                    ),
                    id="memory-summary-context",
                ),
                Horizontal(
                    Container(
                        Static(tr("Source and provenance"), classes="memory-summary-heading"),
                        ScrollableContainer(
                            Static(escape(self._source_label), id="memory-summary-source"),
                            id="memory-summary-provenance-scroll",
                        ),
                        Horizontal(
                            Button(tr("Back"), variant="primary", id="memory-summary-back"),
                            id="memory-summary-actions",
                        ),
                        id="memory-summary-provenance",
                    ),
                    Container(
                        Static(tr("Summary"), id="memory-summary-reader-heading", classes="memory-summary-heading"),
                        ScrollableContainer(
                            Markdown(self._summary, id="memory-summary-markdown"),
                            id="memory-summary-scroll",
                        ),
                        id="memory-summary-reader",
                    ),
                    id="memory-summary-workspace",
                ),
                id="memory-summary-container",
                classes="workspace-content",
            )
        yield Footer()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        """Return to the originating Memory screen."""
        if event.button.id == "memory-summary-back":
            self.action_back()

    def action_back(self) -> None:
        """Close the summary reader."""
        self.app.pop_screen()


class AIEnhanceConsentModal(ButtonKeysMixin, ModalScreen[Optional[str]]):
    """Select one configured provider and grant one-time summary consent."""

    DEFAULT_CSS = """
    AIEnhanceConsentModal {
        align: center middle;
    }

    AIEnhanceConsentModal #ai-enhance-consent-container {
        width: 78;
        height: auto;
        max-height: 28;
        border: round $warning;
        background: $surface;
        padding: 1 2;
    }

    AIEnhanceConsentModal #ai-enhance-consent-title {
        height: auto;
        text-style: bold;
        color: $warning;
        margin-bottom: 1;
    }

    AIEnhanceConsentModal #ai-enhance-provider {
        margin: 1 0;
    }

    AIEnhanceConsentModal #ai-enhance-disclosure,
    AIEnhanceConsentModal #ai-enhance-guardrails {
        height: auto;
        margin-bottom: 1;
    }

    AIEnhanceConsentModal #ai-enhance-actions {
        height: auto;
        align: right middle;
    }

    AIEnhanceConsentModal #ai-enhance-cancel {
        margin-right: 1;
    }

    AIEnhanceConsentModal #ai-enhance-confirm {
        min-width: 22;
    }
    """

    BINDINGS = [
        Binding("escape", "cancel", tr("Cancel"), show=True),
        Binding("y", "press_button('ai-enhance-confirm')", tr("Consent"), show=False),
    ]

    def __init__(self, provider_names: Sequence[str]) -> None:
        super().__init__(classes="dialog-screen")
        clean_names = list(
            dict.fromkeys(
                name.strip().lower() for name in provider_names if name.strip()
            )
        )
        if not clean_names:
            raise ValueError("At least one configured AI provider is required")  # not-ui: programming error
        self._provider_names = clean_names

    def compose(self) -> ComposeResult:
        """Compose the provider picker and one-time disclosure."""
        options = [
            (provider_label(provider_name), provider_name)
            for provider_name in self._provider_names
        ]
        selected = self._provider_names[0]
        yield DialogNotificationSpace()
        yield DialogFrame(
            heading=Vertical(
                Static(tr("Enhance local summary with AI"), id="ai-enhance-consent-title"),
                Static(
                    tr(
                        "Choose the exact provider for this one request. Your configured "
                        "default is not changed."
                    ),
                ),
                Select(
                    options,
                    value=selected,
                    allow_blank=False,
                    id="ai-enhance-provider",
                ),
            ),
            body=DialogBody(
                Static(
                    self._disclosure_text(selected),
                    id="ai-enhance-disclosure",
                ),
                Static(
                    tr(
                        "[bold]Guardrails:[/bold] AI tools are disabled and no fallback "
                        "provider will be used. Only the local Markdown summary is sent; "
                        "review View Summary first if it contains sensitive annotations."
                    ),
                    id="ai-enhance-guardrails",
                ),
            ),
            actions=DialogActions(
                Button(tr("Cancel"), id="ai-enhance-cancel"),
                Button(
                    action_label(tr("Consent and enhance"), "y"),
                    variant="warning",
                    id="ai-enhance-confirm",
                ),
                id="ai-enhance-actions",
            ),
            id="ai-enhance-consent-container",
            size="standard", severity="warning",
        )

    def on_select_changed(self, event: Select.Changed) -> None:
        """Keep the disclosure aligned with the currently selected provider."""
        if event.select.id != "ai-enhance-provider" or event.value is Select.BLANK:
            return
        self.query_one("#ai-enhance-disclosure", Static).update(
            self._disclosure_text(str(event.value))
        )

    def on_button_pressed(self, event: Button.Pressed) -> None:
        """Dismiss with the exact provider only after affirmative consent."""
        if event.button.id == "ai-enhance-cancel":
            self.dismiss(None)
            return
        if event.button.id != "ai-enhance-confirm":
            return
        selected = self.query_one("#ai-enhance-provider", Select).value
        if selected is Select.BLANK:
            return
        provider_name = str(selected)
        if provider_name not in self._provider_names:
            return
        self.dismiss(provider_name)

    def action_cancel(self) -> None:
        """Cancel without sending any summary text."""
        self.dismiss(None)

    @staticmethod
    def _disclosure_text(provider_name: str) -> str:
        label = escape(provider_label(provider_name))
        return tr(
            "[bold]Destination:[/bold] {provider}\n"
            "Continuing grants one-time consent to send this server's "
            "deterministic local summary to that provider for enhancement.",
            provider=label,
        )
