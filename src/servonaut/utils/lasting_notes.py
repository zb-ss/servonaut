"""Notes about a state that lasts, shown on one line above the server list.

A notice is for a moment: the result of something the person just did. A state
that holds until something changes it (a list that is incomplete, say) is a
:class:`LastingNote` instead. It stays in the app's :class:`LastingNotes` for as
long as it is true, and the server list draws whatever is in there.

A new kind of note needs no change to that screen. Add it where the state is
learnt, and remove it when it ends::

    app.lasting_notes.put(LastingNote(
        source="examplecloud",
        kind=STOPPED,
        short=tr("{provider} stopped: this version was blocked.", provider=title),
        full=tr("{provider} stopped. ...", provider=title),
        target=NoteTarget(tr("Open {page}", page=page), open_page, in_line=True),
    ))
    ...
    app.lasting_notes.discard("examplecloud", STOPPED)

``short`` and ``full`` are finished, translated text. Whatever they quote from a
provider or a connector is drawn literally, never read as markup. Where they
name an account or a project, also give ``demo_short`` and ``demo_full``, the
wording demo mode shows instead.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

# The kinds, the most urgent first: that one keeps the row when there is one.
STOPPED = "stopped"
INCOMPLETE = "incomplete"
LISTED_TWICE = "listed_twice"
_ORDER = (STOPPED, INCOMPLETE, LISTED_TWICE)


@dataclass(frozen=True)
class NoteTarget:
    """Where the person can deal with a note."""

    label: str
    # Called with the app. Not compared: the same note built again is equal.
    open: Callable[[Any], None] = field(compare=False)
    # Also offered on the line itself, not only under Details.
    in_line: bool = False


@dataclass(frozen=True)
class LastingNote:
    """One state that lasts; ``source`` and ``kind`` together identify it."""

    source: str
    kind: str
    short: str
    full: str
    target: Optional[NoteTarget] = None
    demo_short: str = ""
    demo_full: str = ""

    @property
    def key(self) -> Tuple[str, str]:
        return (self.source, self.kind)


class LastingNotes:
    """The notes that hold now, and who wants to hear when they change."""

    def __init__(self) -> None:
        self._notes: Dict[Tuple[str, str], LastingNote] = {}
        self._listeners: List[Callable[[], None]] = []

    def all(self) -> List[LastingNote]:
        """Every note, the most urgent kind first, otherwise the oldest first."""
        def rank(note: LastingNote) -> int:
            return _ORDER.index(note.kind) if note.kind in _ORDER else len(_ORDER)

        return sorted(self._notes.values(), key=rank)

    def put(self, note: LastingNote) -> None:
        """Add *note*, or replace the one with its source and kind."""
        if self._notes.get(note.key) == note:
            return
        self._notes[note.key] = note
        self._changed()

    def discard(self, source: str, kind: str) -> None:
        if self._notes.pop((source, kind), None) is not None:
            self._changed()

    def replace_kind(self, kind: str, notes: Iterable[LastingNote]) -> None:
        """Make *notes* the only ones of *kind*."""
        wanted = {note.key: note for note in notes}
        kept = {
            key: note for key, note in self._notes.items()
            if note.kind != kind or key in wanted
        }
        kept.update(wanted)
        if kept != self._notes:
            self._notes = kept
            self._changed()

    def subscribe(self, listener: Callable[[], None]) -> None:
        if listener not in self._listeners:
            self._listeners.append(listener)

    def unsubscribe(self, listener: Callable[[], None]) -> None:
        if listener in self._listeners:
            self._listeners.remove(listener)

    def _changed(self) -> None:
        for listener in list(self._listeners):
            listener()
