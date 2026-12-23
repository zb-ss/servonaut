"""Copy mode overlay — opens content in a selectable TextArea."""

from __future__ import annotations

from textual.app import ComposeResult
from textual.binding import Binding
from textual.screen import ModalScreen
from textual.widgets import Button, Static, TextArea

from servonaut.i18n import tr, trc, trn
from servonaut.utils.platform_utils import copy_to_clipboard
from servonaut.widgets.dialogs import (
    DialogActions, DialogContent, DialogFrame, DialogNotificationSpace,
)


class CopyModeScreen(ModalScreen[None]):
    """Modal overlay that displays text in a selectable TextArea.

    Users can select text with the mouse, then press y to copy the
    selection (or the full content if nothing is selected).
    """

    BINDINGS = [
        Binding("escape", "close", tr("Close"), show=True),
        Binding("y", "copy", trc("verb", "Copy"), show=True),
    ]

    DEFAULT_CLASSES = "dialog-screen"

    DEFAULT_CSS = """
    CopyModeScreen #copy-mode-hint {
        height: auto;
        padding: 0 2;
        background: $panel;
    }

    CopyModeScreen #copy-mode-text {
        height: 1fr;
    }
    """

    def __init__(self, text: str, title: str = tr("Copy mode")) -> None:
        super().__init__()
        self._text = text
        self._title = title

    def compose(self) -> ComposeResult:
        yield DialogNotificationSpace()
        frame = DialogFrame(
            heading=Static(
                # TRANSLATORS: "y" and "Esc" are key names; leave them as they are.
                tr("Select text with mouse | [bold]y[/bold] Copy selection | [bold]Esc[/bold] Close"),
                id="copy-mode-hint",
                classes="dialog-muted",
            ),
            body=DialogContent(
                TextArea(self._text, id="copy-mode-text", read_only=True, soft_wrap=True),
            ),
            actions=DialogActions(
                Button(tr("Close"), id="copy-mode-close"),
                Button(trc("verb", "Copy"), variant="primary", id="copy-mode-copy"),
            ),
            size="fill",
            id="copy-mode-container",
        )
        frame.border_title = self._title
        yield frame

    def on_mount(self) -> None:
        self.query_one("#copy-mode-text", TextArea).focus()

    def action_copy(self) -> None:
        """Copy selected text or full content."""
        text_area = self.query_one("#copy-mode-text", TextArea)
        selected = text_area.selected_text
        text = selected if selected else self._text

        if copy_to_clipboard(text):
            self.app.notify(self._copied_message(text, bool(selected)))
        else:
            self.app.copy_to_clipboard(text)
            self.app.notify(tr("Copied (via terminal)"))

    @staticmethod
    def _copied_message(text: str, is_selection: bool) -> str:
        lines = len(text.splitlines())
        if is_selection:
            return trn(
                "Copied selection ({count} line)",
                "Copied selection ({count} lines)",
                count=lines,
            )
        return trn(
            "Copied all content ({count} line)",
            "Copied all content ({count} lines)",
            count=lines,
        )

    def on_button_pressed(self, event: Button.Pressed) -> None:
        event.stop()
        if event.button.id == "copy-mode-copy":
            self.action_copy()
        elif event.button.id == "copy-mode-close":
            self.action_close()

    def action_close(self) -> None:
        self.dismiss(None)
