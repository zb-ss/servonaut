"""One-row controls for workspaces that are narrow or short.

A workspace that is narrow has no height to spare either, so its bordered
three-row buttons become one-row borderless ones, and each row of actions
chooses its words, hints and wrapping again for the new button sizes. On a
short terminal, a page whose list needs the rows also puts its account picker
on one row.
"""

from __future__ import annotations

from textual.screen import Screen

from servonaut.widgets.account_picker import AccountPicker
from servonaut.widgets.action_button import ActionButton, ActionRow


def sync_compact_buttons(screen: Screen) -> None:
    """Make every action button compact while *screen* is laid out narrow."""
    compact = screen.has_class("-narrow") or screen.has_class("-content-narrow")
    for button in screen.query(ActionButton):
        button.compact = compact
    for picker in screen.query(".provider-inspect-rows > AccountPicker").results(AccountPicker):
        picker.set_one_line(screen.has_class("-short"))
    for row in screen.query(ActionRow):
        row.fit()
