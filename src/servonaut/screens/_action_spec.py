"""What one action of a screen is: its name, words, key and button.

A screen lists its actions once with :class:`ActionSpec`; the shortcuts, the
footer, the key help and the buttons are all made from that list.

A name starts with a verb and says what happens. It never changes and is
never shown or translated; only the labels and the tooltips are.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from textual.binding import Binding

from servonaut.widgets.action_button import ActionRole


@dataclass(frozen=True)
class ActionSpec:
    """One action of a screen.

    Attributes:
        id: The action's fixed name.
        label: What the action is called: the words on its button, where the
            screen draws the button.
        key: Its shortcut, shown on the button. Empty when it has none.
        method: The screen's ``action_<method>``. Empty when the button's own
            widget does the work.
        short_label: The words in the footer, when they differ from the label.
        tooltip: Shown on hovering the footer entry; also its line in the help.
        role: The colour role of its button.
        buttons: The widget ids of its buttons.
        only_by_button: The key presses the first button instead of calling
            the method, so it works only while that button can be clicked.
        in_footer: Whether the footer lists it (when there is room).
        other_keys: More shortcuts, listed like the first one.
        quiet_keys: More shortcuts, never in the footer.
        button_short: The words on its button when room is short.
        button_tooltip: What hovering the button says.
        shown_key: The key cap on the button when it is not ``key``; empty
            shows none.
    """

    id: str
    label: str
    key: str
    method: str = ""
    short_label: str = ""
    tooltip: str = ""
    role: ActionRole = "default"
    buttons: tuple[str, ...] = ()
    only_by_button: bool = False
    in_footer: bool = True
    other_keys: tuple[str, ...] = ()
    quiet_keys: tuple[str, ...] = ()
    button_short: str = ""
    button_tooltip: str = ""
    shown_key: Optional[str] = None

    @property
    def run(self) -> str:
        """The action string a shortcut runs."""
        return f"press_button('{self.buttons[0]}')" if self.only_by_button else self.method

    @property
    def cap(self) -> Optional[str]:
        """The key shown on the button, or ``None`` for a button without one."""
        return (self.key if self.shown_key is None else self.shown_key) or None

    def bindings(self) -> list[Binding]:
        """The action's shortcuts."""
        return [
            Binding(
                key, self.run, self.short_label or self.label, tooltip=self.tooltip,
                show=self.in_footer and key not in self.quiet_keys,
            )
            for key in (self.key, *self.other_keys, *self.quiet_keys)
            if key
        ]
