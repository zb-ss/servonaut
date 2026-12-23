"""Pick another managed server (Files and Console server switchers)."""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from textual.app import ComposeResult
from textual.binding import Binding
from textual.screen import ModalScreen
from textual.widgets import Input, OptionList, Static
from textual.widgets.option_list import Option

from servonaut.i18n import tr
from servonaut.screens._demo_resolve import display_text
from servonaut.utils.markup import literal, single_line_text
from servonaut.widgets.dialogs import (
    DialogActions,
    DialogBody,
    DialogFrame,
    DialogNotificationSpace,
)


class ServerPickerModal(ModalScreen[Optional[Dict[str, Any]]]):
    """Filterable list of servers; dismisses with the chosen row itself."""

    BINDINGS = [
        Binding("escape", "cancel", tr("Cancel"), show=True),
        Binding("down", "move(1)", tr("Next"), show=False),
        Binding("up", "move(-1)", tr("Previous"), show=False),
    ]
    AUTO_FOCUS = "#server_picker_filter"

    def __init__(
        self,
        rows: List[Dict[str, Any]],
        current_id: Optional[str] = None,
        *,
        places: Optional[List[Tuple[str, str]]] = None,
        title: str = tr("Switch server"),
    ) -> None:
        super().__init__(classes="dialog-screen")
        self._rows = list(rows)
        self._current_id = current_id
        self._places = list(places or [])
        self._title = title
        # (label, what to dismiss with): places first, then the servers.
        self._visible: List[Tuple[str, Any]] = []

    def _place_label(self, label: str) -> str:
        return tr("This computer · {label}", label=single_line_text(display_text(self.app, label)))

    def _entries(self) -> List[Tuple[str, Any]]:
        entries: List[Tuple[str, Any]] = [
            (self._place_label(label), {"local_place": path}) for label, path in self._places
        ]
        entries += [(self._label(row), row) for row in self._rows]
        return entries

    def _label(self, row: Dict[str, Any]) -> str:
        parts = [str(row.get("name") or row.get("id") or "")]
        for key in ("provider", "state"):
            value = str(row.get(key) or "")
            if value:
                parts.append(value)
        text = " · ".join(single_line_text(display_text(self.app, p)) for p in parts)
        if self._current_id is not None and str(row.get("id")) == self._current_id:
            text = tr("{server}  (current)", server=text)
        return text

    def compose(self) -> ComposeResult:
        yield DialogNotificationSpace()
        yield DialogFrame(
            heading=Static(literal(self._title), id="server_picker_title"),
            body=DialogBody(
                Input(placeholder=tr("Filter servers"), id="server_picker_filter"),
                OptionList(id="server_picker_list"),
            ),
            actions=DialogActions(),
            id="server_picker_container",
            size="standard",
        )

    def on_mount(self) -> None:
        self._apply_filter("")

    def _apply_filter(self, needle: str) -> None:
        needle = needle.strip().lower()
        self._visible = [
            entry for entry in self._entries() if not needle or needle in entry[0].lower()
        ]
        option_list = self.query_one("#server_picker_list", OptionList)
        option_list.clear_options()
        option_list.add_options([Option(literal(label)) for label, _ in self._visible])
        if self._visible:
            option_list.highlighted = 0

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id == "server_picker_filter":
            event.stop()
            self._apply_filter(event.value)

    def on_input_submitted(self, event: Input.Submitted) -> None:
        event.stop()
        index = self.query_one("#server_picker_list", OptionList).highlighted
        if index is not None and 0 <= index < len(self._visible):
            self.dismiss(self._visible[index][1])

    def on_option_list_option_selected(self, event: OptionList.OptionSelected) -> None:
        event.stop()
        if 0 <= event.option_index < len(self._visible):
            self.dismiss(self._visible[event.option_index][1])

    def action_move(self, step: int) -> None:
        option_list = self.query_one("#server_picker_list", OptionList)
        if step > 0:
            option_list.action_cursor_down()
        else:
            option_list.action_cursor_up()

    def action_cancel(self) -> None:
        self.dismiss(None)
