"""Pick another managed server (Files and Console server switchers)."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from textual.app import ComposeResult
from textual.binding import Binding
from textual.screen import ModalScreen
from textual.widgets import Input, OptionList, Static
from textual.widgets.option_list import Option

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
        Binding("escape", "cancel", "Cancel", show=True),
        Binding("down", "move(1)", "Next", show=False),
        Binding("up", "move(-1)", "Previous", show=False),
    ]
    AUTO_FOCUS = "#server_picker_filter"

    def __init__(self, rows: List[Dict[str, Any]], current_id: Optional[str] = None) -> None:
        super().__init__(classes="dialog-screen")
        self._rows = list(rows)
        self._current_id = current_id
        self._visible: List[Dict[str, Any]] = []

    def _label(self, row: Dict[str, Any]) -> str:
        parts = [str(row.get("name") or row.get("id") or "")]
        for key in ("provider", "state"):
            value = str(row.get(key) or "")
            if value:
                parts.append(value)
        text = " · ".join(single_line_text(display_text(self.app, p)) for p in parts)
        if self._current_id is not None and str(row.get("id")) == self._current_id:
            text += "  (current)"
        return text

    def compose(self) -> ComposeResult:
        yield DialogNotificationSpace()
        yield DialogFrame(
            heading=Static("Switch server", id="server_picker_title"),
            body=DialogBody(
                Input(placeholder="Filter servers", id="server_picker_filter"),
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
            row for row in self._rows if not needle or needle in self._label(row).lower()
        ]
        option_list = self.query_one("#server_picker_list", OptionList)
        option_list.clear_options()
        option_list.add_options([Option(literal(self._label(row))) for row in self._visible])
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
            self.dismiss(self._visible[index])

    def on_option_list_option_selected(self, event: OptionList.OptionSelected) -> None:
        event.stop()
        if 0 <= event.option_index < len(self._visible):
            self.dismiss(self._visible[event.option_index])

    def action_move(self, step: int) -> None:
        option_list = self.query_one("#server_picker_list", OptionList)
        if step > 0:
            option_list.action_cursor_down()
        else:
            option_list.action_cursor_up()

    def action_cancel(self) -> None:
        self.dismiss(None)
