"""The lines on the Memory screen about a team's server matched by a private address.

One line per team: an amber notice with a "Same server?" button while the
match is unanswered, and a quiet "Not using <Team>'s memory for this server"
line with an "Undo" button once the user said it is a different server. The
widget only draws and reports the click; the screen asks the question and
saves the answer.
"""
from __future__ import annotations

from typing import Any, Callable, Sequence

from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical
from textual.content import Content
from textual.message import Message
from textual.widgets import Button, Static

from servonaut.i18n import tr
from servonaut.services.memory.private_address import PrivateMatch, WithheldTeam
from servonaut.utils.markup import inert_text


class _AnswerButton(Button):
    """A button that remembers which team's line it belongs to."""

    def __init__(self, label: str, subject: Any, *, variant: str = "default") -> None:
        super().__init__(label, variant=variant)  # type: ignore[arg-type]
        self.subject = subject


class SameServerNotices(Vertical):
    """Draws the unanswered matches and the "different server" answers of one server."""

    DEFAULT_CSS = """
    SameServerNotices { height: auto; }
    SameServerNotices.-empty { display: none; }
    SameServerNotices .same_server_row {
        height: auto; padding: 0 1; border: round $warning;
    }
    SameServerNotices .same_server_row.-answered { border: round $panel; }
    SameServerNotices .same_server_text { width: 1fr; height: auto; color: $text-warning; }
    SameServerNotices .same_server_text.-answered { color: $text-muted; }
    SameServerNotices .same_server_row Button { width: auto; min-width: 14; margin-left: 1; }
    """

    class Ask(Message):
        """The user wants to answer for *match*."""

        def __init__(self, match: PrivateMatch) -> None:
            super().__init__()
            self.match = match

    class Undo(Message):
        """The user wants to take back the "different server" answer for *team*."""

        def __init__(self, team: WithheldTeam) -> None:
            super().__init__()
            self.team = team

    def __init__(self) -> None:
        super().__init__(id="memory-same-server", classes="-empty")
        self._private: Sequence[PrivateMatch] = ()
        self._withheld: Sequence[WithheldTeam] = ()
        self._notice: Callable[[PrivateMatch], Content] = lambda match: Content("")
        self._name: Callable[[str], str] = lambda name: name

    def show(
        self,
        private: Sequence[PrivateMatch],
        withheld: Sequence[WithheldTeam],
        notice: Callable[[PrivateMatch], Content],
        name: Callable[[str], str],
    ) -> None:
        """Draw the lines. *notice* words a match; *name* maps a team or server name to
        what may be shown (demo mode's stand-in)."""
        self._private, self._withheld, self._notice, self._name = private, withheld, notice, name
        self.set_class(not (private or withheld), "-empty")
        self.refresh(recompose=True)

    def compose(self) -> ComposeResult:
        for match in self._private:
            yield Horizontal(
                Static(self._notice(match), classes="same_server_text"),
                _AnswerButton(tr("Same server?"), match, variant="warning"),
                classes="same_server_row",
            )
        for team in self._withheld:
            yield Horizontal(
                Static(
                    Content(tr(
                        "Not using {team}'s memory for this server.",
                        team=inert_text(self._name(team.team_name)),
                    )),
                    classes="same_server_text -answered",
                ),
                _AnswerButton(tr("Undo"), team),
                classes="same_server_row -answered",
            )

    def on_button_pressed(self, event: Button.Pressed) -> None:
        button = event.button
        if not isinstance(button, _AnswerButton):
            return
        event.stop()
        if isinstance(button.subject, PrivateMatch):
            self.post_message(self.Ask(button.subject))
        else:
            self.post_message(self.Undo(button.subject))
