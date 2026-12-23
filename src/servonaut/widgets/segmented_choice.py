"""A compact one-line choice between a few values: ``[ 500 | 2000 | 10000 ]``.

One focus stop. The left/right (or up/down) keys move the selection and a
click picks a value; the highlighted value is always the selected one, so
there is no separate cursor to confirm.
"""

from __future__ import annotations

from typing import Sequence

from textual import events
from textual.binding import Binding
from textual.content import Content
from textual.message import Message
from textual.style import Style
from textual.widget import Widget

from servonaut.i18n import tr
from servonaut.utils.markup import literal

# Key of the segment index carried in each value's style, read back on click.
_META_KEY = "segment"
_FOCUSED_STYLE = "bold $block-cursor-foreground on $block-cursor-background"  # not-ui: a style
_BLURRED_STYLE = "bold reverse"  # not-ui: a style


class SegmentedChoice(Widget, can_focus=True):
    """Pick exactly one of *values*; :attr:`value` is the current pick."""

    BINDINGS = [
        Binding("left,up", "step(-1)", tr("Previous value"), show=False),
        Binding("right,down", "step(1)", tr("Next value"), show=False),
    ]

    DEFAULT_CSS = """
    SegmentedChoice {
        width: auto;
        height: auto;
        pointer: pointer;
    }
    SegmentedChoice:focus {
        background: $foreground 10%;
    }
    """

    class Changed(Message):
        """The user picked another value."""

        def __init__(self, choice: "SegmentedChoice") -> None:
            super().__init__()
            self.choice = choice

    def __init__(
        self, values: Sequence[str], selected: str,
        *, id: str | None = None, classes: str | None = None,
    ) -> None:
        super().__init__(id=id, classes=classes)
        self._values = list(values)
        self._index = self._values.index(selected)

    @property
    def values(self) -> list[str]:
        return list(self._values)

    @property
    def value(self) -> str:
        return self._values[self._index]

    def render(self) -> Content:
        selected = _FOCUSED_STYLE if self.has_focus else _BLURRED_STYLE
        parts: list = ["[ "]
        for index, value in enumerate(self._values):
            if index:
                parts.append(" | ")
            segment = literal(value, selected if index == self._index else "")
            parts.append(segment.stylize(Style.from_meta({_META_KEY: index})))
        parts.append(" ]")
        return Content.assemble(*parts)

    def action_step(self, delta: int) -> None:
        # Stops at the ends: wrapping from the highest limit to the lowest on
        # one key press would be easy to miss.
        self._select(max(0, min(len(self._values) - 1, self._index + delta)))

    def on_click(self, event: events.Click) -> None:
        index = event.style.meta.get(_META_KEY)
        if isinstance(index, int):
            self._select(index)

    def on_focus(self) -> None:
        self.refresh()

    def on_blur(self) -> None:
        self.refresh()

    def _select(self, index: int) -> None:
        if index == self._index:
            return
        self._index = index
        self.refresh()
        self.post_message(self.Changed(self))
