"""A small pick-one menu: a title and a list of options."""

from __future__ import annotations

from typing import List, Optional, Tuple

from textual.app import ComposeResult
from textual.binding import Binding
from textual.screen import ModalScreen
from textual.widgets import OptionList, Static
from textual.widgets.option_list import Option

from servonaut.i18n import tr
from servonaut.screens._demo_resolve import display_text
from servonaut.utils.markup import literal, single_line_text
from servonaut.widgets.dialogs import (
    DialogActions,
    DialogFrame,
    DialogNotificationSpace,
)


class ChoiceMenuModal(ModalScreen[Optional[str]]):
    """Dismisses with the chosen option id, or None on Esc."""

    BINDINGS = [Binding("escape", "cancel", tr("Cancel"), show=True)]
    AUTO_FOCUS = "#choice_list"

    def __init__(self, title: str, options: List[Tuple[str, str]]) -> None:
        super().__init__(classes="dialog-screen")
        self._title = title
        self._options = list(options)

    def _shown(self, text: str) -> str:
        return single_line_text(display_text(self.app, text))

    def compose(self) -> ComposeResult:
        shown = [
            Option(literal(self._shown(label)), id=option_id)
            for option_id, label in self._options
        ]
        yield DialogNotificationSpace()
        yield DialogFrame(
            heading=Static(literal(self._shown(self._title), "bold"), id="choice_title"),
            body=OptionList(*shown, id="choice_list"),
            actions=DialogActions(),
            id="choice_container",
            size="compact",
        )

    def on_option_list_option_selected(self, event: OptionList.OptionSelected) -> None:
        event.stop()
        self.dismiss(event.option.id)

    def action_cancel(self) -> None:
        self.dismiss(None)
