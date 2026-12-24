"""The question for a team's server matched to the user's own by a private address.

A private address (``10.0.0.5``) exists in many networks, so a team's server
that is treated as one of the user's own only because both use the same one
may be another machine. The user answers once per own server and team:

* ``"same"``: it is the same server (the notice goes away).
* ``"different"``: stop using that team's memory for this server.
* ``None``: decide later (nothing is saved).

Only memory follows the answer; team SSH keys, agent rules and vault
bindings are not touched. A brief blocking choice, so a ``ModalScreen`` (the
project's convention for yes/no style questions).
"""
from __future__ import annotations

from typing import Any, Callable, Mapping, Optional

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.content import Content
from textual.screen import ModalScreen
from textual.widgets import Button, Static

from servonaut.i18n import tr
from servonaut.services.memory.private_address import PrivateMatch, probed_summary
from servonaut.utils.markup import inert_text, literal, message_content
from servonaut.widgets.dialogs import (
    DIALOG_VERTICAL_BREAKPOINTS,
    DialogActions,
    DialogBody,
    DialogFrame,
    DialogNotificationSpace,
)

SAME = "same"
DIFFERENT = "different"


class Shown:
    """How names, addresses and free text are shown: demo mode's stand-ins when it is on."""

    def __init__(self, app: Any) -> None:
        redaction = getattr(app, "redaction_service", None)
        self._redaction = redaction if getattr(app, "demo_mode", False) and redaction else None

    def name(self, value: str) -> str:
        """A team or server name."""
        return self._redaction.redact_name(value) if self._redaction else value

    def host(self, value: str) -> str:
        """An address or host name."""
        return self._redaction.redact_host(value) if self._redaction else value

    def text(self, value: str) -> str:
        """Free text (what was probed)."""
        return self._redaction.scrub_stream(value) if self._redaction else value


def address_text(shown: Shown, host: str, port: int) -> str:
    """``host:port`` as shown (a v6 host keeps its colons readable in brackets)."""
    text = shown.host(host)
    return f"[{text}]:{port}" if ":" in text else f"{text}:{port}"


def notice_content(shown: Shown, match: PrivateMatch) -> Content:
    """The line the Memory screen shows for an unanswered match (never read as markup)."""
    return message_content(
        tr(
            "[bold $text-warning]{team}[/bold $text-warning] shares a server at {address}, "
            "the same private address or local name as "
            "[bold $text-warning]{server}[/bold $text-warning]. It is treated as the same "
            "server; these can repeat across networks.",
            team="${team}", address="${address}", server="${server}",
        ),
        team=shown.name(match.team_name),
        address=address_text(shown, match.shared_host, match.shared_port),
        server=shown.name(match.own_name),
    )


class SameServerModal(ModalScreen[Optional[str]]):
    """Asks whether a team's server is the same server as the user's own.

    Dismisses with ``"same"``, ``"different"`` or ``None`` (decide later, also
    Esc). The caller saves the answer.
    """

    BINDINGS = [Binding("escape", "decide_later", tr("Decide later"), show=True)]
    DEFAULT_CLASSES = "dialog-screen"
    VERTICAL_BREAKPOINTS = DIALOG_VERTICAL_BREAKPOINTS

    DEFAULT_CSS = """
    SameServerModal #same_server_cards { height: auto; margin: 1 0; }
    SameServerModal .same_server_card {
        width: 1fr; height: auto; border: round $panel; padding: 0 1;
    }
    SameServerModal .same_server_card:first-child { margin-right: 1; }
    SameServerModal.-dialog-tight #same_server_cards,
    SameServerModal.-dialog-minimal #same_server_cards { margin: 0; }
    """

    def __init__(
        self,
        match: PrivateMatch,
        own_modules: Optional[Mapping[str, Any]] = None,
        team_modules: Optional[Mapping[str, Any]] = None,
    ) -> None:
        super().__init__()
        self._match = match
        self._own_summary = probed_summary(own_modules)
        self._team_summary = probed_summary(team_modules)

    def compose(self) -> ComposeResult:
        shown = Shown(self.app)
        match = self._match
        team = shown.name(match.team_name)
        yield DialogNotificationSpace()
        yield DialogFrame(
            heading=Static(tr("Is this the same server?"), id="same_server_title"),
            body=DialogBody(
                Static(
                    message_content(
                        tr(
                            "[bold]{team}[/bold] shares memory for a server at the same private "
                            "address or local name as one of yours. These repeat across "
                            "networks, so it could be a different machine.",
                            team="${team}",
                        ),
                        team=team,
                    ),
                    id="same_server_intro",
                ),
                Horizontal(
                    self._card(
                        shown, tr("Your server"), match.own_name, match.own_host, match.own_port,
                        match.own_kind, self._own_summary, "same_server_own",
                    ),
                    self._card(
                        shown, tr("Shared by {team}", team=inert_text(team)), match.shared_name,
                        match.shared_host, match.shared_port, match.shared_kind,
                        self._team_summary, "same_server_team",
                    ),
                    id="same_server_cards",
                ),
                Static(
                    tr(
                        "Only memory follows this answer. Team SSH keys, agent rules and vault "
                        "bindings stay as they are."
                    ),
                    id="same_server_note",
                ),
                id="same_server_body",
            ),
            actions=DialogActions(
                Button(tr("Decide later"), id="btn_same_later"),
                Button(tr("Different server"), id="btn_same_different", variant="warning"),
                Button(tr("Same server"), id="btn_same_yes", variant="primary"),
                id="same_server_actions",
            ),
            id="same_server_frame",
            severity="warning",
        )

    @staticmethod
    def _card(
        shown: Shown, heading: Any, name: str, host: str, port: int, kind: str,
        summary: str, card_id: str,
    ) -> Vertical:
        lines = [
            Static(heading if isinstance(heading, Content) else Content(heading)),
            Static(literal(shown.name(name) or tr("unnamed server"), "bold")),
            Static(literal(f"{address_text(shown, host, port)} · {kind}", "dim")),
        ]
        if summary:
            lines.append(Static(literal(tr("Probed: {summary}", summary=shown.text(summary)), "dim")))
        return Vertical(*lines, id=card_id, classes="same_server_card")

    def on_mount(self) -> None:
        self._fit_answers()

    def on_resize(self) -> None:
        self._fit_answers()

    def _fit_answers(self) -> None:
        """Keep the three answers in one row: the long wording only where it fits.

        On a narrow terminal the answer is just "Different server" (the line
        above already says what follows). The app's dialog rules outrank a
        screen's default CSS, so the widths are set on the widgets.
        """
        if not self.is_attached:
            return
        wide = self.size.width >= 120
        frame = self.query_one("#same_server_frame", DialogFrame)
        frame.styles.width = 100 if wide else 76
        team = Shown(self.app).name(self._match.team_name)
        note = tr(
            "Only memory follows this answer. Team SSH keys, agent rules and vault "
            "bindings stay as they are."
        ) if wide else tr(
            "Different server stops using {team}'s memory here. Only memory follows this "
            "answer. Team SSH keys, agent rules and vault bindings stay as they are.",
            team=inert_text(team),
        )
        self.query_one("#same_server_note", Static).update(Content(note))
        button = self.query_one("#btn_same_different", Button)
        button.styles.max_width = "100%"
        button.label = (
            Content(tr("Different server: stop using {team}'s memory here", team=inert_text(team)))
            if wide else tr("Different server")
        )

    def on_button_pressed(self, event: Button.Pressed) -> None:
        event.stop()
        answers: Mapping[Optional[str], Optional[str]] = {
            "btn_same_yes": SAME, "btn_same_different": DIFFERENT, "btn_same_later": None,
        }
        if event.button.id in answers:
            self.dismiss(answers[event.button.id])

    def action_decide_later(self) -> None:
        self.dismiss(None)


def ask_same_server(
    app: Any,
    match: PrivateMatch,
    own_modules: Optional[Mapping[str, Any]],
    team_modules: Optional[Mapping[str, Any]],
    answered: Callable[[Optional[str]], None],
) -> None:
    """Open the question; *answered* gets ``"same"``, ``"different"`` or ``None``."""
    app.push_screen(SameServerModal(match, own_modules, team_modules), answered)
