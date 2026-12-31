"""Reusable confirmation modal for destructive operations."""

from __future__ import annotations

from collections.abc import Callable
from typing import List, Union

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.content import Content
from textual.screen import ModalScreen
from textual.widgets import Button, Footer, Input, Static

from servonaut.i18n import tr
from servonaut.screens._close_when_shown import CloseWhenShownMixin
from servonaut.utils.markup import inert_text, message_content
from servonaut.widgets.dialogs import (
    DialogActions,
    DialogBody,
    DialogFrame,
    DialogNotificationSpace,
)
from servonaut.widgets.safe_header import SafeHeader


class ConfirmActionScreen(CloseWhenShownMixin, ModalScreen[bool]):
    """Reusable modal for confirming destructive operations.

    Returns True (confirmed) or False (cancelled) via self.dismiss().
    Usage: confirmed = await self.app.push_screen_wait(ConfirmActionScreen(...))

    A real ``ModalScreen`` subclass, not a plain ``Screen`` styled like
    one: surfaces that suppress input while a confirmation is up (the
    hands-free conversation loop's transcript gate, for instance) detect
    "a confirmation is open" via ``isinstance(screen, ModalScreen)``, so
    the base class is load-bearing — do not downgrade it to ``Screen``.
    """

    BINDINGS = [
        Binding("escape", "action_cancel", tr("Cancel"), show=True),
        Binding("ctrl+e", "toggle_preview_demo", tr("Demo mode"), priority=True),
        Binding("ctrl+shift+d", "toggle_preview_demo", tr("Demo mode"), show=False, priority=True),
    ]

    def __init__(
        self,
        title: str,
        description: Union[str, Content],
        consequences: List[str],
        confirm_text: str,
        action_label: str,
        severity: str = "danger",
        *,
        description_on_demo_toggle: Callable[[], Content] | None = None,
        consequences_label: str | None = None,
    ) -> None:
        """Initialize the confirmation modal.

        Args:
            title: Dialog title, e.g. "Reinstall VPS".
            description: Text explaining the operation. A plain string is read
                as markup, so anything that carries a name or value from
                outside the app must be passed as ``Content`` (see
                :func:`servonaut.utils.markup.literal`).
            consequences: List of consequences shown as bullet points.
            confirm_text: Exact text the user must type to enable confirm button.
            action_label: Label for the confirm button.
            severity: "danger" (red) or "warning" (amber).
            description_on_demo_toggle: Rebuilds sensitive preview text after a demo toggle.
            consequences_label: Heading of the list where it doesn't name actions;
                "This will:" otherwise.
        """
        super().__init__(classes="dialog-screen")
        self._title = title
        self._description = description
        self._consequences = consequences
        self._confirm_text = confirm_text
        self._action_label = action_label
        self._severity = severity
        self._description_on_demo_toggle = description_on_demo_toggle
        self._consequences_label = consequences_label

    def compose(self) -> ComposeResult:
        """Compose the confirmation modal UI."""
        button_variant = "error" if self._severity == "danger" else "warning"

        severity_text = (
            tr("This action CANNOT be undone.")
            if self._severity == "danger"
            else tr("Please review carefully before proceeding.")
        )

        # The bullet has a column of its own, so a wrapped line stays beside it.
        consequence_widgets: List[Horizontal] = [
            Horizontal(
                Static("  • ", classes="consequence-bullet"),
                Static(c, classes="consequence_item dialog-consequence"),
                classes="consequence-row",
            )
            for c in self._consequences
        ]

        yield SafeHeader()
        yield DialogNotificationSpace()
        yield DialogFrame(
            heading=Static(
                f"[bold]{self._title}[/bold]",
                id="modal_title",
            ),
            body=DialogBody(
                Static(
                    self._description,
                    id="modal_description",
                    classes="dialog-description",
                ),
                Static(self._consequences_label or tr("This will:"), id="consequences_label"),
                *consequence_widgets,
            ),
            status=Vertical(
                Static(
                    f"[bold]{severity_text}[/bold]",
                    id="severity_message",
                    classes="dialog-emphasis",
                ),
                Static(
                    message_content(
                        tr('Type "[bold]{text}[/bold]" to confirm:', text="${text}"),
                        text=self._confirm_text,
                    ),
                    id="confirm_prompt",
                ),
                Input(placeholder=inert_text(self._confirm_text), id="confirm_input"),
            ),
            actions=DialogActions(
                Button(tr("Cancel"), variant="default", id="btn_cancel"),
                Button(
                    self._action_label,
                    variant=button_variant,
                    id="btn_confirm",
                    disabled=True,
                ),
                id="btn_row",
            ),
            id="modal_container",
            severity="danger" if self._severity == "danger" else "warning",
        )
        yield Footer()

    def on_mount(self) -> None:
        """Auto-focus the input field on mount."""
        inputs = self.query("#confirm_input")
        if inputs:
            inputs.first(Input).focus()

    def check_action(self, action: str, parameters: tuple) -> bool | None:
        if action == "toggle_preview_demo":
            return self._description_on_demo_toggle is not None
        return super().check_action(action, parameters)

    def action_toggle_preview_demo(self) -> None:
        toggle = getattr(self.app, "action_toggle_demo", None)
        if self._description_on_demo_toggle is not None and callable(toggle):
            toggle()

    def refresh_after_demo_toggle(self) -> None:
        if self._description_on_demo_toggle is not None:
            self._description = self._description_on_demo_toggle()
            descriptions = self.query("#modal_description")
            if descriptions:
                descriptions.first(Static).update(self._description)

    def on_input_changed(self, event: Input.Changed) -> None:
        """Enable/disable confirm button based on exact text match."""
        if event.input.id == "confirm_input":
            btn = self.query_one("#btn_confirm", Button)
            btn.disabled = event.value != self._confirm_text

    def on_input_submitted(self, event: Input.Submitted) -> None:
        """Enter on the exact text moves focus to the confirm button.

        It never confirms by itself: a second Enter on the focused button
        does, so a habitual Enter after typing cannot run the action.
        """
        if event.input.id != "confirm_input":
            return
        event.stop()
        confirm = self.query_one("#btn_confirm", Button)
        if not confirm.disabled:
            confirm.focus()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        """Handle button presses."""
        if event.button.id == "btn_confirm":
            self.dismiss(True)
        elif event.button.id == "btn_cancel":
            self.dismiss(False)

    def action_action_cancel(self) -> None:
        """Cancel and dismiss with False."""
        self.dismiss(False)
