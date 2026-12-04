"""Let a key press a button, exactly as a click on it would.

A screen binds a key to ``press_button('<button id>')``. The mixin presses
that button with ``Button.press()``, so the key and the click reach the same
``on_button_pressed`` code (a destructive button keeps its confirm). It does
nothing while the button could not be clicked: hidden, disabled, inside a
hidden or disabled container, or on a screen under a modal.

Usage — first base of the class, so its ``check_action`` runs first::

    class MyScreen(ButtonKeysMixin, WorkspaceScreen):
        BINDINGS = [Binding("n", "press_button('btn_add')", "Add")]

``check_action`` reports a binding whose button cannot be pressed as hidden
(``False``). Textual then tries the next binding for the same key, so several
mutually exclusive forms can share one key, and the footer lists only the keys
that work now. A printable key is also held back while an Input/TextArea has
focus (see :mod:`servonaut.screens._binding_guard`).
"""

from __future__ import annotations

from textual.screen import Screen
from textual.widgets import Button

from servonaut.screens._binding_guard import check_action_passthrough


class ButtonKeysMixin:
    """Adds ``action_press_button`` to a Screen or a plain Widget."""

    def pressable_button(self, button_id: str) -> Button | None:
        """The button with this id inside the host, when a click on it would work now."""
        button = next(iter(self.query(f"#{button_id}").results(Button)), None)
        if button is None or not self._can_press(button):
            return None
        return button

    def _can_press(self, button: Button) -> bool:
        if not self.is_attached:
            return False
        try:
            if self.screen is not self.app.screen:
                return False
        except Exception:  # no active screen (not mounted, or shutting down)
            return False
        # Button.press() checks only the button itself, so walk the ancestors too.
        for node in button.ancestors_with_self:
            if node.disabled:
                return False
            if not node.display:
                return False
            if isinstance(node, Screen):
                break
        return True

    def press_if_pressable(self, button: Button) -> bool:
        """Press a button found by other means (a dynamic id); False when it cannot be clicked."""
        if not self._can_press(button):
            return False
        button.press()
        return True

    def action_press_button(self, button_id: str) -> None:
        button = self.pressable_button(button_id)
        if button is not None:
            button.press()

    def check_action(self, action: str, parameters: tuple) -> bool | None:
        state = check_action_passthrough(self, action, parameters)
        if state is not True:
            return state
        return super().check_action(action, parameters)
