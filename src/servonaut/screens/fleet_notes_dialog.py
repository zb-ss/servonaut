"""The full text of the lasting notes, and what can be done about them.

A brief look that ends with a choice, so a ``ModalScreen``.
"""

from __future__ import annotations

from typing import Optional, Sequence, Tuple

from textual.app import ComposeResult
from textual.binding import Binding
from textual.screen import ModalScreen
from textual.widgets import Button, Static

from servonaut.i18n import tr
from servonaut.utils.lasting_notes import NoteTarget
from servonaut.utils.markup import literal
from servonaut.widgets.dialogs import (
    DIALOG_VERTICAL_BREAKPOINTS,
    DialogActions,
    DialogBody,
    DialogFrame,
    DialogNotificationSpace,
)

REFRESH = "refresh"
_OPEN_PREFIX = "note_open_"


class FleetNotesModal(ModalScreen[Optional[object]]):
    """Lists every note in full.

    Takes ``(sentence, target)`` pairs, the sentences already redacted where
    needed. Dismisses with :data:`REFRESH`, with the chosen :class:`NoteTarget`,
    or with None.
    """

    BINDINGS = [Binding("escape", "close", tr("Close"), show=True)]
    DEFAULT_CLASSES = "dialog-screen"
    VERTICAL_BREAKPOINTS = DIALOG_VERTICAL_BREAKPOINTS
    AUTO_FOCUS = "#btn_notes_close"

    DEFAULT_CSS = """
    FleetNotesModal .fleet_note { height: auto; margin-bottom: 1; }
    FleetNotesModal #fleet_notes_body Button { margin-bottom: 1; }
    """

    def __init__(
        self, entries: Sequence[Tuple[str, Optional[NoteTarget]]], *, warning: bool = True,
    ) -> None:
        """*warning* is False when no note says that something is wrong."""
        super().__init__()
        self._entries = list(entries)
        self._warning = warning

    def compose(self) -> ComposeResult:
        body = []
        for index, (sentence, target) in enumerate(self._entries):
            body.append(Static(literal(sentence), classes="fleet_note"))
            if target is not None:
                body.append(Button(literal(target.label), id=f"{_OPEN_PREFIX}{index}"))
        yield DialogNotificationSpace()
        yield DialogFrame(
            heading=Static(tr("About this server list"), id="fleet_notes_title"),
            body=DialogBody(*body, id="fleet_notes_body"),
            actions=DialogActions(
                Button(tr("Refresh"), id="btn_notes_refresh"),
                Button(tr("Close"), id="btn_notes_close", variant="primary"),
                id="fleet_notes_actions",
            ),
            id="fleet_notes_frame",
            severity="warning" if self._warning else "neutral",
        )

    def on_button_pressed(self, event: Button.Pressed) -> None:
        event.stop()
        button = event.button.id or ""
        if button == "btn_notes_refresh":
            self.dismiss(REFRESH)
        elif button.startswith(_OPEN_PREFIX):
            self.dismiss(self._entries[int(button[len(_OPEN_PREFIX):])][1])
        else:
            self.dismiss(None)

    def action_close(self) -> None:
        self.dismiss(None)
