"""Keep a button with no room for its label from ending the app.

Textual pads a button's label by one cell on each side. A button with exactly
two cells inside its own padding has none left for the label itself, and
Textual's text wrapping then divides the label into pieces of zero cells and
raises ``ValueError``. Nothing catches that while a screen is drawn, so the
whole app exits. A narrow terminal, a docked panel and a row of buttons are
enough to get there, and longer labels in other languages make it more likely.

A minimum width in the styles does not prevent it: a maximum width is applied
after the minimum, and a row that is itself too narrow still wins.

``install`` wraps the one method that does the wrapping, so that text with no
room is drawn as an empty line. Any other width goes to Textual unchanged. The
method is private to Textual: a version without it is left alone.
"""
from __future__ import annotations

from typing import Any

from textual.content import Content

_METHOD = "_wrap_and_format"
_upstream_wrap = getattr(Content, _METHOD, None)


def _wrap_with_room(self: Content, width: int, *args: Any, line_pad: int = 0, **kwargs: Any) -> Any:
    # Measuring passes the width without the padding, drawing passes both.
    text = Content("") if width - line_pad * 2 == 0 else self
    return _upstream_wrap(text, width, *args, line_pad=line_pad, **kwargs)


def install() -> None:
    """Make the guard live. Safe to call repeatedly."""
    if _upstream_wrap is not None:
        setattr(Content, _METHOD, _wrap_with_room)


def uninstall() -> None:
    """Restore Textual's own method (for tests that need the raw behaviour)."""
    if _upstream_wrap is not None:
        setattr(Content, _METHOD, _upstream_wrap)
