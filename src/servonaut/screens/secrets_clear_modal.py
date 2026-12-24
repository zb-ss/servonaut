"""Confirmation modal for the destructive "clear cache" action on
:class:`SecretsScreen`.

Pattern follows existing y/n modals in the codebase: ModalScreen
returning a bool via :meth:`Screen.dismiss`. The parent SecretsScreen
attaches a callback to do the actual cache clear so this modal stays
side-effect-free.
"""
from __future__ import annotations

from textual.app import ComposeResult
from textual.binding import Binding
from textual.screen import ModalScreen
from textual.widgets import Button, Static

from servonaut.i18n import tr
from servonaut.widgets.dialogs import (
    DialogActions,
    DialogBody,
    DialogFrame,
    DialogNotificationSpace,
)


class ConfirmClearCacheModal(ModalScreen[bool]):
    """Asks "really clear the cached team secrets-config?"

    Cheap modal — single question, two buttons + keyboard shortcuts.
    Returns ``True`` on confirm and ``False`` on cancel, including Escape.
    The receiving SecretsScreen reads the result and only
    mutates state on True.

    Only the TEAM cache is cleared; the personal (user-scope) cache is
    kept on purpose, so the text names whichever config takes over.

    Args:
        personal_config_cached: A personal secrets-config is cached, so it
            (not the local store) applies once the team cache is gone.
    """

    BINDINGS = [
        Binding("escape", "cancel", tr("Cancel"), show=True),
        Binding("y", "confirm", tr("Yes"), show=True),
        Binding("n", "cancel", tr("No"), show=True),
    ]

    AUTO_FOCUS = "#confirm_clear_no"

    def __init__(self, personal_config_cached: bool = False) -> None:
        super().__init__(classes="dialog-screen")
        self._personal_config_cached = personal_config_cached

    def _fallback_text(self) -> str:
        if self._personal_config_cached:
            return tr(
                "Your cached personal secrets-config is kept and applies "
                "until you refresh from the server."
            )
        return tr(
            "The provider will fall back to the local store until you "
            "refresh from the server."
        )

    def compose(self) -> ComposeResult:
        kept = tr("No on-disk secrets are deleted — only the cached team-config metadata.")
        keys = tr(
            "[bold $text-accent]y[/bold $text-accent] confirm   "
            "[bold $text-accent]n[/bold $text-accent] / "
            "[bold $text-accent]esc[/bold $text-accent] cancel"
        )
        yield DialogNotificationSpace()
        yield DialogFrame(
            heading=Static(
                tr(
                    "[bold $text-warning]Clear the cached team secrets-config?"
                    "[/bold $text-warning]"
                ),
            ),
            body=DialogBody(
                Static(
                    f"  {self._fallback_text()}\n  {kept}\n\n  {keys}",
                    id="confirm_clear_text",
                ),
            ),
            actions=DialogActions(
                Button(tr("Confirm"), id="confirm_clear_yes", variant="warning"),
                Button(tr("Cancel"), id="confirm_clear_no", variant="default"),
                id="confirm_clear_buttons",
            ),
            id="confirm_clear_container",
            size="compact",
            severity="warning",
        )

    def action_confirm(self) -> None:
        self.dismiss(True)

    def action_cancel(self) -> None:
        self.dismiss(False)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        event.stop()
        if event.button.id == "confirm_clear_yes":
            self.dismiss(True)
        else:
            self.dismiss(False)
