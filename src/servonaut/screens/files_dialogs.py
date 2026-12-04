"""Brief dialogs for the Files screen: conflicts, deletes, names, details.

The dialogs take plain data defined here and never import the services.
Every name, path and error text comes from the user or a server, so it is
shown as literal content (never parsed as markup) and passes through demo
mode's display redaction.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import List, Literal, Optional

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Grid, Horizontal, Vertical
from textual.content import Content
from textual.screen import ModalScreen
from textual.widgets import Button, Checkbox, Input, Static, TextArea

from servonaut.screens._demo_resolve import display_text
from servonaut.utils.markup import inert_text, literal, single_line_text
from servonaut.widgets.dialogs import (
    DIALOG_VERTICAL_BREAKPOINTS,
    DialogActions,
    DialogBody,
    DialogFrame,
    DialogNotificationSpace,
)

ConflictAnswer = Literal["cancel", "skip_existing", "overwrite_all", "overwrite_if_newer"]


@dataclass
class CompareRow:
    """One already-existing item: the text each side shows and which is newer."""

    name: str
    here: str
    there: str
    newer: Literal["here", "there", "same"]
    is_dir: bool = False


@dataclass
class DeleteRow:
    """One item to delete: its exact full path and a size/count detail."""

    path: str
    detail: str


@dataclass
class MoveRow:
    """One item to move: its exact full source path and a size/count detail."""

    path: str
    detail: str


class _Redacting:
    """Mixin: demo-mode display redaction plus single-line literal text."""

    def _shown(self, text: str) -> str:
        return single_line_text(display_text(self.app, text))  # type: ignore[attr-defined]


class CopyConflictModal(_Redacting, ModalScreen["tuple[str, bool] | None"]):
    """Ask what to do when a copy or move meets files that already exist."""

    BINDINGS = [Binding("escape", "cancel", "Cancel", show=True)]
    AUTO_FOCUS = "#conflict_overwrite_if_newer"
    VERTICAL_BREAKPOINTS = DIALOG_VERTICAL_BREAKPOINTS

    def __init__(
        self,
        title: str,
        rows: List[CompareRow],
        new_names: List[str],
        here_heading: str = "On this computer",
        there_heading: str = "On the server",
    ) -> None:
        super().__init__(classes="dialog-screen")
        self._title = title
        self._rows = list(rows)
        self._new_names = list(new_names)
        self._here_heading = here_heading
        self._there_heading = there_heading
        # scp copies a folder as a whole, so a file inside an existing folder
        # cannot be judged by its date: "if newer" is only offered for files.
        self._offer_if_newer = not any(row.is_dir for row in self._rows)
        self.AUTO_FOCUS = (
            "#conflict_overwrite_if_newer" if self._offer_if_newer else "#conflict_skip_existing"
        )

    def _intro(self) -> str:
        count = len(self._rows)
        if count == 1:
            return "1 of them already exists there:"
        return f"{count} of them already exist there:"

    def _new_line(self) -> str:
        if not self._new_names:
            return ""
        if len(self._new_names) == 1:
            return f"{self._shown(self._new_names[0])} is new and is copied in every case."
        return f"{len(self._new_names)} items are new and are copied in every case."

    def _side(self, text: str, is_newer: bool) -> Content:
        shown = self._shown(text)
        if not is_newer:
            return literal(shown)
        return Content.assemble(literal(shown), "  ", literal("newer", "bold green"))

    def compose(self) -> ComposeResult:
        body: list = [Static(self._intro(), id="conflict_intro", markup=False)]
        # One grid, so each side column is as wide as its widest entry in
        # every row, and the name column takes the rest of the width.
        cells: list = [
            Static("Name", classes="conflict-name conflict-head", markup=False),
            Static(self._here_heading, classes="conflict-here conflict-head", markup=False),
            Static(self._there_heading, classes="conflict-there conflict-head", markup=False),
        ]
        for row in self._rows:
            name = self._shown(row.name) + ("/" if row.is_dir else "")
            cells += [
                Static(literal(name), classes="conflict-name"),
                Static(self._side(row.here, row.newer == "here"), classes="conflict-here"),
                Static(self._side(row.there, row.newer == "there"), classes="conflict-there"),
            ]
        body.append(Grid(*cells, id="conflict_table"))
        new_line = self._new_line()
        if new_line:
            body.append(Static(literal(new_line), id="conflict_new_line"))
        if any(row.is_dir for row in self._rows):
            body.append(Static(
                "Folders that already exist are merged and the files inside them are "
                "overwritten, so \"Overwrite if newer\" is not offered.",
                id="conflict_merge_line", markup=False,
            ))
        buttons = [
            Button("Cancel", id="conflict_cancel"),
            Button("Skip existing", id="conflict_skip_existing"),
            Button("Overwrite all", id="conflict_overwrite_all"),
        ]
        if self._offer_if_newer:
            buttons.append(
                Button("Overwrite if newer", variant="primary", id="conflict_overwrite_if_newer"),
            )
        yield DialogNotificationSpace()
        yield DialogFrame(
            heading=Static(literal(self._shown(self._title), "bold"), id="conflict_title"),
            body=DialogBody(*body, id="conflict_body"),
            status=Vertical(Checkbox("Use this answer for the rest of this session", id="conflict_remember")),
            actions=DialogActions(*buttons, id="conflict_buttons"),
            id="conflict_container",
            # Standard: as tall as its rows, and the rows scroll when there are many.
            size="standard",
        )

    def _finish(self, answer: str) -> None:
        remember = self.query_one("#conflict_remember", Checkbox).value
        self.dismiss((answer, bool(remember) and answer != "cancel"))

    def on_button_pressed(self, event: Button.Pressed) -> None:
        event.stop()
        button_id = event.button.id or ""
        if button_id.startswith("conflict_"):
            self._finish(button_id[len("conflict_"):])

    def action_cancel(self) -> None:
        self.dismiss(("cancel", False))


class DeleteConfirmModal(_Redacting, ModalScreen[bool]):
    """List exactly what will be deleted; Cancel is focused by default."""

    BINDINGS = [Binding("escape", "cancel", "Cancel", show=True)]
    AUTO_FOCUS = "#delete_cancel"
    VERTICAL_BREAKPOINTS = DIALOG_VERTICAL_BREAKPOINTS

    def __init__(self, rows: List[DeleteRow], where: str, is_local: bool = False) -> None:
        super().__init__(classes="dialog-screen")
        self._rows = list(rows)
        self._where = where
        self._is_local = is_local

    def _title(self) -> str:
        count = len(self._rows)
        noun = "item" if count == 1 else "items"
        place = "on this computer" if self._is_local else f"on {self._shown(self._where)}"
        return f"Delete {count} {noun} {place}?"

    def _warning(self) -> str:
        if self._is_local:
            return "This can't be undone: the files are not moved to the trash."
        return "This can't be undone: the server has no trash."

    def compose(self) -> ComposeResult:
        count = len(self._rows)
        noun = "item" if count == 1 else "items"
        rows = [
            Horizontal(
                Static(literal(self._shown(row.path)), classes="delete-path"),
                Static(literal(self._shown(row.detail), "dim"), classes="delete-detail"),
                classes="delete-row",
            )
            for row in self._rows
        ]
        yield DialogNotificationSpace()
        yield DialogFrame(
            heading=Static(literal(self._title(), "bold"), id="delete_title"),
            body=DialogBody(*rows, id="delete_body"),
            status=Static(self._warning(), id="delete_warning", markup=False),
            actions=DialogActions(
                Button("Cancel", id="delete_cancel"),
                Button(f"Delete {count} {noun}", variant="error", id="delete_confirm"),
                id="delete_buttons",
            ),
            id="delete_container",
            size="large",
            severity="danger",
        )

    def on_button_pressed(self, event: Button.Pressed) -> None:
        event.stop()
        self.dismiss(event.button.id == "delete_confirm")

    def action_cancel(self) -> None:
        self.dismiss(False)


MOVE_NOT_CARRIED_TEXT = "File owners, ACLs and extended attributes are not carried over."


class MoveConfirmModal(_Redacting, ModalScreen[bool]):
    """Name both ends, every item and the bytes that cross this computer."""

    BINDINGS = [Binding("escape", "cancel", "Cancel", show=True)]
    AUTO_FOCUS = "#move_cancel"
    VERTICAL_BREAKPOINTS = DIALOG_VERTICAL_BREAKPOINTS

    def __init__(
        self, rows: List[MoveRow], source: str, target: str, crossing: str,
        relayed: bool = True,
    ) -> None:
        super().__init__(classes="dialog-screen")
        self._relayed = relayed
        self._rows = list(rows)
        self._source = source
        self._target = target
        self._crossing = crossing

    def _noun(self) -> str:
        count = len(self._rows)
        return f"{count} {'item' if count == 1 else 'items'}"

    def _status(self) -> str:
        crossing = self._crossing[:1].upper() + self._crossing[1:]
        crossing = crossing if crossing.endswith(".") else crossing + "."
        return f"{crossing} The originals are deleted after each item has arrived."

    def compose(self) -> ComposeResult:
        rows = [
            Horizontal(
                Static(literal(self._shown(row.path)), classes="move-path"),
                Static(literal(self._shown(row.detail), "dim"), classes="move-detail"),
                classes="move-row",
            )
            for row in self._rows
        ]
        notice = (
            [Static(literal(MOVE_NOT_CARRIED_TEXT, "dim"), id="move_not_carried")]
            if self._relayed else []
        )
        yield DialogNotificationSpace()
        yield DialogFrame(
            heading=Static(f"Move {self._noun()}?", id="move_title", markup=False),
            body=DialogBody(
                Static(literal(f"From {self._shown(self._source)}"), id="move_from"),
                Static(literal(f"To {self._shown(self._target)}"), id="move_to"),
                *notice,
                *rows,
                id="move_body",
            ),
            status=Static(literal(self._shown(self._status())), id="move_crossing"),
            actions=DialogActions(
                Button("Cancel", id="move_cancel"),
                Button(f"Move {self._noun()}", variant="warning", id="move_confirm"),
                id="move_buttons",
            ),
            id="move_container",
            # Standard: as tall as its rows, and the item list scrolls when there are many.
            size="standard",
        )

    def on_button_pressed(self, event: Button.Pressed) -> None:
        event.stop()
        self.dismiss(event.button.id == "move_confirm")

    def action_cancel(self) -> None:
        self.dismiss(False)


class NameInputModal(_Redacting, ModalScreen[Optional[str]]):
    """One-line input for a name or a path, with the full resulting path shown."""

    BINDINGS = [Binding("escape", "cancel", "Cancel", show=True)]
    AUTO_FOCUS = "#name_input"

    def __init__(
        self,
        title: str,
        initial: str = "",
        parent: str = "",
        mode: Literal["name", "path"] = "name",
    ) -> None:
        super().__init__(classes="dialog-screen")
        self._title = title
        # A name from the server can carry terminal control bytes, and demo
        # mode redacts names and paths: an Input would show either unchanged,
        # so it starts empty and the safe form is only shown as text. Decided
        # in compose, where the app (and so demo mode) is known.
        self._masked_initial = False
        self._initial = initial
        self._shown_initial = initial
        self._parent_dir = parent
        self._mode = mode

    def resulting_path(self, value: str) -> str:
        if self._mode == "path":
            return value
        return f"{self._parent_dir.rstrip('/')}/{value}"

    def _problem(self, value: str) -> str:
        if self._mode == "name" and "/" in value:
            return "A name cannot contain '/'."
        return ""

    def compose(self) -> ComposeResult:
        self._masked_initial = self._shown(self._shown_initial) != self._shown_initial
        self._initial = "" if self._masked_initial else self._shown_initial
        yield DialogNotificationSpace()
        yield DialogFrame(
            heading=Static(literal(self._title, "bold"), id="name_title"),
            body=DialogBody(
                Static(
                    literal(f"Current: {self._shown(self._shown_initial)}")
                    if self._masked_initial else "",
                    id="name_current",
                ),
                Input(value=self._initial, id="name_input"),
                Static("", id="name_full_path"),
                Static("", id="name_error", markup=False),
            ),
            actions=DialogActions(
                Button("OK", variant="primary", id="name_ok"),
                Button("Cancel", id="name_cancel"),
                id="name_buttons",
            ),
            id="name_container",
            size="compact",
        )

    def on_mount(self) -> None:
        self._refresh_preview(self._initial)

    def _refresh_preview(self, value: str) -> None:
        shown = self._shown(self.resulting_path(value)) if value else ""
        self.query_one("#name_full_path", Static).update(literal(shown))
        self.query_one("#name_error", Static).update(self._problem(value))

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id == "name_input":
            self._refresh_preview(event.value)

    def on_input_submitted(self, event: Input.Submitted) -> None:
        event.stop()
        self._submit()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        event.stop()
        if event.button.id == "name_ok":
            self._submit()
        else:
            self.dismiss(None)

    def _submit(self) -> None:
        value = self.query_one("#name_input", Input).value
        if not value.strip() or self._problem(value):
            self.query_one("#name_error", Static).update(
                self._problem(value) or "Enter a value first."
            )
            return
        self.dismiss(value)

    def action_cancel(self) -> None:
        self.dismiss(None)


class TransferDetailsModal(ModalScreen[None]):
    """The full details and error text of one transfer, selectable."""

    BINDINGS = [Binding("escape", "close", "Close", show=True)]
    AUTO_FOCUS = "#details_close"

    def __init__(self, file: str, direction: str, destination: str, error: str) -> None:
        super().__init__(classes="dialog-screen")
        self._file = file
        self._direction = direction
        self._destination = destination
        self._error = error

    def _text(self) -> str:
        lines = [
            f"File: {self._file}",
            f"Direction: {self._direction}",
            f"Destination: {self._destination}",
            "",
            self._error or "No error text.",
        ]
        return inert_text(display_text(self.app, "\n".join(lines)))

    def compose(self) -> ComposeResult:
        area = TextArea(self._text(), read_only=True, id="details_text", soft_wrap=True)
        yield DialogNotificationSpace()
        yield DialogFrame(
            heading=Static("Transfer details", id="details_title"),
            body=area,
            actions=DialogActions(Button("Close", variant="primary", id="details_close")),
            id="details_container",
            size="large",
        )

    def on_button_pressed(self, event: Button.Pressed) -> None:
        event.stop()
        self.dismiss(None)

    def action_close(self) -> None:
        self.dismiss(None)
