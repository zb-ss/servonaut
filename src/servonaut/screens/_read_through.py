"""A yes that opens only once every row of what has to be read was on screen."""
from __future__ import annotations

from textual.binding import Binding
from textual.containers import VerticalScroll

from servonaut.i18n import tr


def read_first_hint() -> str:
    return tr("Scroll through the whole list before you continue.")


class ReadThrough:
    """Notes which rows of one or several scrolling lists a person has had on screen.

    Jumping to the end leaves the rows in between unread.  The screen names its
    lists in ``_LISTS`` (read in that order), calls ``_watch_lists`` on mount,
    and reacts in ``_looked``; ``_read_to_end`` says whether everything was seen.
    A list that is not displayed holds nothing to read.
    """

    _LISTS: tuple[str, ...] = ()
    #: Every row of every list, at its present size, was on screen.
    _read_to_end = False
    # The arrows move through the lists while the focus stays on a button.
    _SCROLL_BINDINGS = [
        Binding("up", "scroll_body(-1)", tr("Scroll"), key_display="↑↓"),
        Binding("down", "scroll_body(1)", tr("Scroll"), show=False),
        Binding("pageup", "scroll_page(-1)", tr("Page up"), show=False),
        Binding("pagedown", "scroll_page(1)", tr("Page down"), show=False),
        Binding("home", "scroll_end(-1)", tr("Top"), show=False),
        Binding("end", "scroll_end(1)", tr("End"), show=False),
    ]

    def _read_first_hint(self) -> str:
        """Why the yes is still closed; a screen with a text instead of a list says so."""
        return read_first_hint()

    def _watch_lists(self) -> None:
        self._forget_read()
        for listed in self._lists():
            for measure in ("scroll_y", "virtual_size", "show_vertical_scrollbar"):
                self.watch(listed, measure, self._queue_look)
        self._queue_look()

    def _forget_read(self) -> None:
        """What was on screen counts no longer: the lists show something else now."""
        # By list: the size it was seen at, and its rows.
        self._seen: dict[str, tuple[tuple[int, int], set[int]]] = {}
        self._read_to_end = False

    def _lists(self) -> list[VerticalScroll]:
        return [listed for name in self._LISTS for listed in self.query(name).results(VerticalScroll)]

    def on_resize(self) -> None:
        self._queue_look()

    def _queue_look(self) -> None:
        if self.is_attached:
            self.call_after_refresh(self._look)

    def _look(self) -> None:
        """Note the rows now on screen."""
        lists = self._lists()
        if not lists:
            return
        read = True
        for listed in lists:
            if not listed.display:
                continue
            height, size = listed.scrollable_content_region.height, listed.virtual_size
            if height <= 0 or size.height <= 0:
                return  # not laid out yet
            name = listed.id or type(listed).__name__
            seen_size, rows = self._seen.get(name, ((0, 0), set()))
            if seen_size != (size.width, size.height):  # other lines than the ones seen
                rows = set()
            top = round(listed.scroll_y)
            rows.update(range(top, min(top + height, size.height)))
            self._seen[name] = ((size.width, size.height), rows)
            read = read and len(rows) >= size.height
        self._read_to_end = read
        self._looked()

    def _looked(self) -> None:
        raise NotImplementedError

    def _scroll_on(self, direction: int, rows: int = 0) -> None:
        """The lists as one text: down goes through the first, then the next; up goes back."""
        for listed in self._lists()[::direction]:
            left = listed.max_scroll_y - listed.scroll_y if direction > 0 else listed.scroll_y
            if listed.display and left > 0:
                step = rows or max(1, listed.scrollable_content_region.height - 1)
                listed.scroll_relative(y=direction * step, animate=False)
                return

    def action_scroll_body(self, direction: int) -> None:
        self._scroll_on(direction, 2)

    def action_scroll_page(self, direction: int) -> None:
        self._scroll_on(direction)

    def action_scroll_end(self, direction: int) -> None:
        for listed in self._lists()[::direction]:
            listed.scroll_to(y=listed.max_scroll_y if direction > 0 else 0, animate=False)
