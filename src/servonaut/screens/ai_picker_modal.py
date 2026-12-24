"""First-run and empty-state provider picker modals.

Both are brief blocking choices with two or three buttons. The caller
awaits the dismiss return value to decide what to do next.

* :class:`AIProviderFirstRunModal` — shown when ``premium_ai`` is true AND
  any non-Servonaut provider is configured AND no preference is set yet.
  Returns the chosen provider name (``"servonaut"`` or the existing
  provider's name) or ``None`` if the user dismissed without choosing.

* :class:`AIEmptyStateModal` — shown when neither subscription nor any
  provider is configured. Returns one of ``"subscribe"`` /
  ``"add_api_key"`` / ``"ollama"`` / ``None``.
"""
from __future__ import annotations

from pathlib import Path

from typing import Optional

from servonaut.i18n import tr
from servonaut.utils.markup import escape_markup as escape, literal
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Vertical
from textual.screen import ModalScreen
from textual.widgets import Button, Footer, Static

from servonaut.widgets.dialogs import (
    DialogActions, DialogBody, DialogFrame, DialogNotificationSpace,
)
from servonaut.widgets.safe_header import SafeHeader


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _format_existing_provider_label(
    provider_name: str,
    base_url: str = "",
) -> str:
    """Return the "Currently configured: [...]" string for the modal title.

    Display labels follow these conventions:
      - Ollama with default base_url ``http://localhost:11434`` →
        ``"Ollama @ localhost:11434"``
      - Ollama with non-default base_url → ``"Ollama @ <stripped url>"``
      - Anything else → capitalised provider name (``"OpenAI"``, ``"Anthropic"``,
        ``"Gemini"``).

    All user-influenced strings are passed through :func:`escape_markup`
    before interpolation.
    """
    name = (provider_name or "").lower()
    if name == "ollama":
        url = (base_url or "http://localhost:11434").strip()
        # Strip leading scheme for compactness.
        for scheme in ("http://", "https://"):
            if url.lower().startswith(scheme):
                url = url[len(scheme):]
                break
        return f"Ollama @ {escape(url)}"  # not-ui: product name and address
    pretty = {
        "openai": "OpenAI",
        "anthropic": "Anthropic",  # not-ui: product name
        "gemini": "Gemini",  # not-ui: product name
    }.get(name, name.title() if name else tr("your existing provider"))
    return escape(pretty)


def _short_provider_name(provider_name: str) -> str:
    """One-word provider label for the "Keep [Ollama]" button."""
    name = (provider_name or "").lower()
    return {
        "openai": "OpenAI",
        "anthropic": "Anthropic",  # not-ui: product name
        "ollama": "Ollama",  # not-ui: product name
        "gemini": "Gemini",  # not-ui: product name
    }.get(name, name.title() if name else tr("Existing"))


# ---------------------------------------------------------------------------
# AIProviderFirstRunModal
# ---------------------------------------------------------------------------


class AIProviderFirstRunModal(ModalScreen[Optional[str]]):
    """First-run choice between hosted Servonaut AI and the user's existing local provider.

    Args:
        existing_provider: Name of the configured non-Servonaut provider (e.g.
            ``"ollama"``).
        base_url: Optional base URL for Ollama, used in the title.

    Returns via ``dismiss``:
        - ``"servonaut"`` if the user picks "Switch to Servonaut AI"
        - the ``existing_provider`` name if they pick "Keep ..."
        - ``None`` if they hit Escape / press the close button
    """

    BINDINGS = [
        Binding("escape", "dismiss_none", tr("Cancel"), show=True),
    ]

    CSS_PATH = Path(__file__).parent.parent / "styles/screens/ai_choice_dialogs.tcss"

    DEFAULT_CLASSES = "dialog-screen"

    def __init__(
        self,
        existing_provider: str,
        base_url: str = "",
    ) -> None:
        super().__init__()
        # Normalise to a known provider name (or leave blank).
        self._existing_provider = (existing_provider or "").lower()
        self._existing_label = _format_existing_provider_label(
            self._existing_provider, base_url,
        )
        self._existing_short = _short_provider_name(self._existing_provider)

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield DialogNotificationSpace()
        if self._existing_provider:
            configured = tr(
                "Currently configured: [$text-accent]{provider}[/$text-accent]",
                provider=self._existing_label,
            )
            keep = tr("Keep {provider}", provider=self._existing_short)
        else:
            configured = tr("Currently configured: [$text-accent]your existing provider[/$text-accent]")
            keep = tr("Keep Existing")
        yield DialogFrame(
            heading=Vertical(
                Static(
                    tr("[bold $text-accent]You're now subscribed to Servonaut AI.[/bold $text-accent]"),
                    id="ai_picker_title",
                ),
                Static(
                    configured,
                    id="ai_picker_existing",
                ),
            ),
            body=DialogBody(Static(
                tr(
                    "With Servonaut AI, the model can deploy, provision, scan, "
                    "and read account-level data (billing, ban status) — "
                    "operations the local chat won't touch. The CLI executes "
                    "them through the relay it's already authenticated "
                    "against.\n\n"
                    "Switch to Servonaut AI for this CLI?"
                ),
                id="ai_picker_body",
                classes="dialog-description",
            )),
            actions=DialogActions(
                Button(
                    tr("Switch to Servonaut AI"),
                    id="btn_pick_servonaut",
                    variant="primary",
                ),
                Button(
                    literal(keep),  # the name comes from the configuration
                    id="btn_pick_existing",
                    variant="default",
                ),
                id="ai_picker_buttons",
            ),
            id="ai_picker_container",
            size="standard",
        )
        yield Footer()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "btn_pick_servonaut":
            self.dismiss("servonaut")
        elif event.button.id == "btn_pick_existing":
            # Return the canonical lowercase provider name so the caller
            # can persist it directly as ``ai.provider_preference``.
            self.dismiss(self._existing_provider or None)

    def action_dismiss_none(self) -> None:
        """Escape key dismisses the modal without persisting a choice."""
        self.dismiss(None)


# ---------------------------------------------------------------------------
# AIEmptyStateModal
# ---------------------------------------------------------------------------


class AIEmptyStateModal(ModalScreen[Optional[str]]):
    """Empty-state onboarding when neither subscription nor any provider is set.

    Returns via ``dismiss``:
        - ``"subscribe"`` → caller opens billing / subscription flow
        - ``"add_api_key"`` → caller opens Settings to add an OpenAI/Anthropic key
        - ``"ollama"`` → caller opens an Ollama setup helper
        - ``None`` → user dismissed without choosing
    """

    BINDINGS = [
        Binding("escape", "dismiss_none", tr("Cancel"), show=True),
    ]

    CSS_PATH = Path(__file__).parent.parent / "styles/screens/ai_choice_dialogs.tcss"

    DEFAULT_CLASSES = "dialog-screen"

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield DialogNotificationSpace()
        options = (
            tr("Subscribe to Servonaut AI (zero config, includes tool execution)"),
            tr("Add an OpenAI / Anthropic key"),
            tr("Run a local model with Ollama (free, no key)"),
        )
        yield DialogFrame(
            heading=Static(
                tr("[bold $text-accent]Servonaut needs an AI provider.[/bold $text-accent]"),
                id="ai_empty_title",
            ),
            body=DialogBody(Static(
                "\n".join(f"  {number}. {text}" for number, text in enumerate(options, 1)),
                id="ai_empty_body",
            )),
            actions=DialogActions(
                Button(
                    tr("Subscribe"),
                    id="btn_empty_subscribe",
                    variant="primary",
                ),
                Button(
                    tr("Add API key"),
                    id="btn_empty_add_key",
                    variant="default",
                ),
                Button(
                    tr("Set up Ollama"),
                    id="btn_empty_ollama",
                    variant="default",
                ),
                id="ai_empty_buttons",
            ),
            id="ai_empty_container",
            size="standard",
        )
        yield Footer()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "btn_empty_subscribe":
            self.dismiss("subscribe")
        elif event.button.id == "btn_empty_add_key":
            self.dismiss("add_api_key")
        elif event.button.id == "btn_empty_ollama":
            self.dismiss("ollama")

    def action_dismiss_none(self) -> None:
        self.dismiss(None)


__all__ = [
    "AIProviderFirstRunModal",
    "AIEmptyStateModal",
]
