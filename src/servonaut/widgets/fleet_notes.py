"""The lasting notes above the server list.

One row on a short terminal, where every row is a row of servers less: the
first note and how many more there are. With room to spare, one row per note.
The widget only draws and reports clicks; the screen says what to show.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import List, Sequence

from rich.cells import cell_len, set_cell_size
from textual import events
from textual.content import Content
from textual.message import Message
from textual.style import Style
from textual.widgets import Static

from servonaut.i18n import tr, trn
from servonaut.utils.markup import inert_text, literal
from servonaut.widgets.action_button import keycap_parts

_KEY = "i"
_META = "note_target"


@dataclass(frozen=True)
class NoteRow:
    """One note as the line shows it (already redacted where needed)."""

    text: str
    # A link at the end of the sentence; empty for none.
    link: str = ""
    # Something to know rather than something wrong.
    info: bool = False


class FleetNotes(Static):
    """What holds until something changes it, one row per note or one for all."""

    DEFAULT_CSS = """
    FleetNotes {
        display: none;
        height: auto;
        padding: 0 1;
        text-wrap: nowrap;
        text-overflow: ellipsis;
    }
    """

    class DetailsAsked(Message):
        """The person clicked a note."""

    class TargetAsked(Message):
        """The person clicked the link of the note at *index*."""

        def __init__(self, index: int) -> None:
            super().__init__()
            self.index = index

    def __init__(self, *, id: str) -> None:
        super().__init__("", id=id, markup=False)
        self._rows: List[NoteRow] = []
        self._one_row = False

    def show(self, rows: Sequence[NoteRow], *, one_row: bool) -> None:
        self._rows, self._one_row = list(rows), one_row
        self.display = bool(self._rows)
        self._draw()

    def on_resize(self) -> None:
        self._draw()

    def on_click(self, event: events.Click) -> None:
        event.stop()
        index = event.style.meta.get(_META)
        self.post_message(self.DetailsAsked() if index is None else self.TargetAsked(index))

    def _width(self) -> int:
        """The cells a row has; 0 before the first layout (the CSS cuts then)."""
        parent = self.parent
        return max(0, parent.content_region.width - 2) if parent is not None else 0

    def _draw(self) -> None:
        if not self._rows:
            self.update("")
            return
        width = self._width()
        if self._one_row:
            lines = [self._line(0, len(self._rows) - 1, width)]
        else:
            # Every row opens the same Details, so only the last one says so.
            last = len(self._rows) - 1
            lines = [
                self._line(index, 0, width, hint=index == last) for index in range(len(self._rows))
            ]
        self.update(Content("\n").join(lines))

    def _hint(self) -> Content:
        """"Details" and its key, drawn like the screen's other links with keys."""
        return Content.assemble(
            "  ", literal(tr("Details"), "$text-accent underline"), " ",
            *keycap_parts(_KEY, ansi=self.app.current_theme.ansi),
        )

    def _line(self, index: int, more: int, width: int, *, hint: bool = True) -> Content:
        row = self._rows[index]
        text = " ".join(inert_text(row.text).split())
        link = f" {inert_text(row.link)}" if row.link else ""
        dot = " · " if more else ""
        counter = trn("+{count} more", "+{count} more", count=more) if more else ""
        details = self._hint() if hint else Content("")
        mark = literal("•", "$text-accent") if row.info else literal("⚠", "$text-warning")
        fixed = (f"{mark.plain} ", link, dot, counter, details.plain)
        room = width - sum(cell_len(part) for part in fixed)
        if width and cell_len(text) > room:
            text = set_cell_size(text, max(0, room - 1)).rstrip() + "…"
        pieces = [mark, " ", literal(text)]
        if link:
            target = literal(link.strip(), "$text-accent underline")
            pieces += [" ", target.stylize(Style.from_meta({_META: index}))]
        pieces += [
            dot, literal(counter, "bold"), details,
        ]
        return Content.assemble(*pieces)
