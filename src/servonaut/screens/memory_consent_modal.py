"""Consent modal for chat memory injection.

Surfaces the privacy trade-off the moment it would actually fire: a chat
turn is about to send locally-probed server data (OS, services, configs,
log paths, runtimes, …) to the chat's destination. For Servonaut AI that is
``api.servonaut.dev`` over TLS, which forwards plaintext to the active LLM
provider for inference; for the user's own provider it goes straight there.

This is a step DOWN from Memory Sync (E2E encrypted, server can never
read) so the consent decision is captured separately and persisted to
``config.chat_inject_server_memory_decision``.

Per the project ModalScreen convention: a brief blocking choice ("allow this or
not") lives in a Modal.  The "show me what'll be sent" affordance opens
a non-blocking detail panel.
"""

from __future__ import annotations

from typing import Optional


from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, Static
from servonaut.i18n import tr
from servonaut.screens._button_keys import ButtonKeysMixin
from servonaut.utils.markup import escape_markup as escape, literal
from servonaut.widgets.action_button import action_label
from servonaut.widgets.dialogs import (
    DialogActions,
    DialogBody,
    DialogFrame,
    DialogNotificationSpace,
)


class _ConsentBody(DialogBody):
    """Keep keyboard focus on the disclosure before an explicit decision."""

    def allow_focus(self) -> bool:
        return VerticalScroll.allow_focus(self)


#: The destination name of the hosted chat.
SERVONAUT_AI = "Servonaut AI"  # not-ui: product name, also compared
#: The destination name of a chat with the user's Ollama server.
OLLAMA = "Ollama"  # not-ui: product name, also compared

#: What "What's sent?" shows of the data itself: the same in every language.
_EXAMPLE_PAYLOAD = (
    "<CONTEXT name=\"server_memory:srv-a\" "  # not-ui: sample of the data sent
    "snapshot_at=\"2026-05-07T...\">\n"
    "{\n"
    "  \"os\":       {\"observed\": {\"distro\": \"Ubuntu\", "
    "\"version\": \"24.04\"}},\n"
    "  \"services\": {\"observed\": {\"running\": [\"nginx\", "
    "\"sshd\", ...]}},\n"
    "  \"runtimes\": {\"observed\": {\"python3\": \"3.12\"}},\n"
    "  \"web_stack\":{\"observed\": {\"server\": \"nginx 1.26\"}},\n"
    "  \"network\": {\"observed\": {\"listen\": [\"0.0.0.0:443\"]}}\n"
    "}\n"
    "</CONTEXT>"
)


class MemoryInjectionConsentModal(ButtonKeysMixin, ModalScreen[Optional[str]]):
    """Capture explicit user consent for memory injection.

    Returns via ``dismiss``:
      - ``"allowed"`` — user pressed Allow; caller persists
        ``decision="allowed"`` and proceeds with injection.
      - ``"denied"``  — user pressed Deny; caller persists
        ``decision="denied"`` and skips injection (this turn AND all
        future turns until the user re-enables in Settings).
      - ``None``      — user pressed Escape / dismissed without
        choosing; caller does NOT persist a decision and skips
        injection for this turn only.  The modal will fire again next
        time an in-scope instance is detected.
    """

    BINDINGS = [
        Binding("escape", "dismiss_none", tr("Decide later"), show=True),
        # Allow and Deny have no key: this opens when a chat turn is sent, so a
        # user still typing would save a lasting answer with a stray letter.
        Binding("w", "press_button('btn_details')", tr("What's sent"), show=False),
    ]
    DEFAULT_CLASSES = "dialog-screen"

    DEFAULT_CSS = """
    MemoryInjectionConsentModal .consent_para {
        height: auto;
        margin-bottom: 1;
    }

    MemoryInjectionConsentModal #consent_details {
        display: none;
        height: auto;
        max-height: 16;
        border-top: solid $primary 30%;
        padding-top: 1;
        margin-top: 1;
        color: $text-muted;
    }

    MemoryInjectionConsentModal #consent_details.shown {
        display: block;
    }
    """

    def __init__(self, update: bool = False, destination: str = "") -> None:
        """*update*: the user accepted an earlier wording (probed facts and
        findings only) and is asked about the current one. Declining then
        keeps the earlier scope (``"denied"`` still means "not the new one").
        *destination* is where the chat sends memory: ``"Servonaut AI"``, or
        the name of the user's own provider (their own key)."""
        super().__init__()
        self._update = update
        self._destination = destination or SERVONAUT_AI

    def compose(self) -> ComposeResult:
        intro = [
            Static(
                tr(
                    "Chats now can also include your notes and what your teammates "
                    "share of a server. You agreed earlier to probed facts and "
                    "findings only; until you allow the wording below, chats keep "
                    "sending just those."
                ),
                id="consent_update",
                classes="consent_para",
            ),
        ] if self._update else []
        yield DialogNotificationSpace()
        yield DialogFrame(
            heading=Static(
                literal(
                    tr("Include notes and teammates' memory in chats?") if self._update
                    else tr(
                        "Send local server memory to {destination}?",
                        destination=self._destination,
                    )
                ),
                id="consent_title",
            ),
            body=_ConsentBody(
                *intro,
                Static(
                    tr(
                        "Servonaut can pre-fill every chat turn with a "
                        "snapshot of what your CLI has probed locally about "
                        "the server in scope (OS, runtimes, services, web "
                        "stack, log paths, etc.), together with your notes "
                        "and the agent findings saved for it. The model uses "
                        "this as context so it can answer "
                        '"what services are running on srv-X?" instantly '
                        "instead of running SSH commands on every turn. If a "
                        "team shares this server with you, what your "
                        "teammates share of it (their notes and findings "
                        "included) is added too, labelled with the team."
                    ),
                    classes="consent_para",
                ),
                Static(
                    "\n".join([
                        tr("[bold]What this means in practice:[/bold]"),
                        *(f"  • {point}" for point in self._practice_points()),
                    ]),
                    classes="consent_para",
                ),
                Static(
                    tr(
                        "[dim]Press {key} to decide later: this turn goes out "
                        "with what you agreed to before (nothing, if you never "
                        "did), and you are asked again next time.[/dim]",
                        key="Esc",
                    ),
                    classes="consent_para",
                ),
                Static(
                    "",
                    id="consent_details",
                    classes="dialog-muted",
                ),
                id="consent_body",
            ),
            actions=DialogActions(
                Button(tr("Allow"), id="btn_allow", variant="primary"),
                Button(
                    tr("Keep the earlier scope") if self._update else tr("Deny"),
                    id="btn_deny", variant="default",
                ),
                Button(action_label(tr("What's sent?"), "w"), id="btn_details", variant="default"),
                id="consent_buttons",
            ),
            id="consent_container",
            size="large",
        )

    def _practice_points(self) -> list[str]:
        """The points under "What this means in practice" (markup)."""
        return [
            *self._route_points(),
            tr(
                "Memory your teammates share is sent the same "
                "way. It is read only, never saved on this computer, "
                "and skipped while Memory Sync is locked."
            ),
            tr(
                "Memory Sync (E2E encrypted) is a separate, "
                "stricter pipe — declining this does NOT affect "
                "Memory Sync."
            ),
            tr(
                "You can change this later in Settings → AI "
                "chat, or run [bold]{command}[/bold] to wipe everything "
                "that was probed.",
                command="servonaut memory purge --all",  # not-ui: command
            ),
        ]

    def _route_points(self) -> list[str]:
        """Where memory goes, for this chat's destination (markup-safe)."""
        if self._destination == SERVONAUT_AI:
            return [
                tr(
                    "Memory is sent over TLS to {host} "
                    "as part of the chat request.",
                    host="api.servonaut.dev",
                ),
                tr(
                    "The server forwards plaintext to the active "
                    "LLM provider (Anthropic / OpenAI / Gemini / Ollama "
                    "Cloud) for inference."
                ),
            ]
        if self._destination == OLLAMA:
            return [tr(
                "Memory is sent with each chat request straight to the "
                "Ollama server set in Settings → AI provider (on your network, "
                "or Ollama Cloud with your key). Servonaut's service does not "
                "see it."
            )]
        return [tr(
            "Memory is sent with each chat request straight to {name}, "
            "with your own API key. Servonaut's service does not see it.",
            name=escape(self._destination),
        )]

    answer: Optional[str] = None
    """The answer the dialog closed with (``None`` until then, or for none).

    Textual takes a dialog off the screen at once but runs its result
    callback a moment later, so a caller that sees the dialog gone reads the
    answer here instead of taking the gap for "closed without an answer".
    """

    def dismiss(self, result: Optional[str] = None):  # type: ignore[override]
        self.answer = result
        return super().dismiss(result)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "btn_allow":
            self.dismiss("allowed")
        elif event.button.id == "btn_deny":
            self.dismiss("denied")
        elif event.button.id == "btn_details":
            self._toggle_details()

    def action_dismiss_none(self) -> None:
        self.dismiss(None)

    def expire(self) -> None:
        """Close without an answer: the chat stopped waiting for one.

        Under another screen (one opened while the dialog waited) it closes
        as soon as it is shown again, so it never lingers unanswered.
        """
        self._expired = True
        if self.app.screen is self:
            self.dismiss(None)

    def on_screen_resume(self) -> None:
        if getattr(self, "_expired", False):
            self.dismiss(None)

    def _toggle_details(self) -> None:
        details = self.query_one("#consent_details", Static)
        heading = tr("Example payload (one block per in-scope server):")
        redaction_note = tr(
            "Secrets are scrubbed by the local redactor before send "
            "(SSH keys, AWS access keys, JWTs, DB connection strings, "
            "bearer tokens — see {path}).",
            path="services/memory/redaction.py",
        )
        details.update(f"{heading}\n{_EXAMPLE_PAYLOAD}\n\n{redaction_note}")
        details.add_class("shown")
