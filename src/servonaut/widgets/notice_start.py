"""Keep the beginning of a notice on screen.

A toast rack is never taller than the screen, and it opens at the start of its
newest notice: Textual scrolls it to the end, so a notice taller than its lane
showed only its last lines. In a lane of a few rows the next notice also pushed
the first row of a warning out of sight, so that notice waits for room.
"""

from __future__ import annotations

import threading
from typing import NamedTuple, Optional, Tuple

from textual.app import App, ScreenStackError
from textual.content import Content
from textual.css.query import NoMatches
from textual.css.scalar import Unit
from textual.notifications import SeverityLevel
from textual.screen import Screen
from textual.timer import Timer
from textual.widgets._toast import Toast, ToastRack

# How often a waiting notice looks for room (seconds).
_POLL_SECONDS = 0.2
# Textual's toast: ``width: 60; max-width: 50%``, one cell of border and one of
# padding on each side. Used until a toast is there to be measured.
_TOAST_WIDTH = 60
_TOAST_FRAME = 3
# The rows of the smallest lane (``-lane-compact`` in workspace.tcss).
SMALLEST_LANE_ROWS = 2


class _Sent(NamedTuple):
    message: str
    title: str
    severity: str
    markup: bool


def _rows(notice: _Sent, width: int) -> int:
    """The rows *notice* takes in a lane, whose toasts have no padding above or below."""
    try:
        content = Content.from_markup(notice.message) if notice.markup else Content(notice.message)
    except Exception:  # noqa: BLE001 - bad markup: Textual reports it, not this count
        content = Content(notice.message)
    if notice.title:
        content = Content.assemble(notice.title, "\n", content)
    return content.get_height({}, width)


def _show_newest_start(rack: ToastRack) -> None:
    toasts = rack.query(Toast)
    if not toasts:
        return
    # The newest notice is the last one, so what of it does not fit the lane
    # is what to scroll back from the end. (Its hidden holder has no region.)
    hidden = toasts.last().outer_size.height - rack.size.height
    if hidden > 0:
        rack.scroll_to(y=rack.max_scroll_y - hidden, animate=False, force=True, immediate=True)


class NoticeStartApp(App):
    """App base: a notice keeps its beginning on screen.

    One too tall for its lane is shown from its start, and one that would push
    the first row of a showing warning or error out of the lane waits until
    there is room. Its time starts when it is shown.

    Overrides Textual's private ``App._refresh_notifications``, the one place
    every toast rack is filled from, and the public ``notify``.
    """

    # A default, so the notification lanes' own lower limits still apply.
    DEFAULT_CSS = "ToastRack { max-height: 90vh; }"

    # Tuples that are replaced, never changed: an app that skips ``__init__``
    # (a test stand-in) starts from the same empty state.
    # Notices that wait, with how long each is then shown.
    _notices_waiting: Tuple[Tuple[_Sent, Optional[float]], ...] = ()
    # Sent, but not yet among Textual's notifications.
    _notices_on_the_way: Tuple[_Sent, ...] = ()
    _notices_timer: Optional[Timer] = None

    def notify(
        self,
        message: str,
        *,
        title: str = "",
        severity: SeverityLevel = "information",
        timeout: Optional[float] = None,
        markup: bool = True,
    ) -> None:
        """Show a notice, or keep it until it would hide no warning's start."""
        notice = _Sent(str(message), str(title), severity, markup)
        # From another thread nothing may be measured; Textual's own call is safe.
        if self._thread_id != threading.get_ident() or self._disable_notifications:
            self._send(notice, timeout)
        elif self._notices_waiting or self._has_no_room(notice):
            if all(waiting != notice for waiting, _ in self._notices_waiting):
                self._notices_waiting += ((notice, timeout),)
            if self._notices_timer is None:
                self._notices_timer = self.set_interval(_POLL_SECONDS, self._send_waiting)
        else:
            self._notices_on_the_way += (notice,)
            self._send(notice, timeout)

    def clear_notifications(self) -> None:
        self._notices_waiting = self._notices_on_the_way = ()
        super().clear_notifications()

    def _send(self, notice: _Sent, timeout: Optional[float]) -> None:
        super().notify(
            notice.message, title=notice.title, severity=notice.severity,
            timeout=timeout, markup=notice.markup,
        )

    def _send_waiting(self) -> None:
        if self._notices_waiting and not self._has_no_room(self._notices_waiting[0][0]):
            (notice, timeout), self._notices_waiting = (
                self._notices_waiting[0], self._notices_waiting[1:],
            )
            self._notices_on_the_way += (notice,)
            self._send(notice, timeout)
        if not self._notices_waiting and self._notices_timer is not None:
            self._notices_timer.stop()
            self._notices_timer = None

    def _has_no_room(self, notice: _Sent) -> bool:
        """Whether showing *notice* would hide the first row of a warning or error."""
        try:
            screen = self.screen
            rack = screen.get_child_by_type(ToastRack)
        except (NoMatches, ScreenStackError):
            return False
        lane = self._lane_rows(screen, rack)
        if lane is None:
            return False
        showing = [
            _Sent(shown.message, shown.title, shown.severity, shown.markup)
            for shown in self._notifications
            if not shown.has_expired
        ] + list(self._notices_on_the_way)
        first = next(
            (index for index, shown in enumerate(showing) if shown.severity != "information"),
            None,
        )
        if first is None:
            return False
        toasts = rack.query(Toast)
        width = toasts.first().content_size.width if toasts else 0
        width = width or max(1, min(_TOAST_WIDTH, self.size.width // 2) - _TOAST_FRAME)
        kept = sum(_rows(shown, width) for shown in showing[first:])
        return kept + _rows(notice, width) > lane

    @staticmethod
    def _lane_rows(screen: Screen, rack: ToastRack) -> Optional[int]:
        """The rows notices have on *screen*; None where they may fill it.

        What shows on the empty screen an app starts with is taken over by the
        first real one, and a screen that is still opening has not sized its
        lane yet: until then only what fits the smallest lane is shown.
        """
        if type(screen) is Screen or not screen.is_mounted:
            return SMALLEST_LANE_ROWS
        limit = rack.styles.max_height
        if limit is None or limit.unit is not Unit.CELLS:
            return None
        return int(limit.value)

    def _refresh_notifications(self) -> None:
        super()._refresh_notifications()
        arrived = {(shown.message, shown.severity) for shown in self._notifications}
        self._notices_on_the_way = tuple(
            sent for sent in self._notices_on_the_way
            if (sent.message, sent.severity) not in arrived
        )
        try:
            rack = self.screen.get_child_by_type(ToastRack)
        except (NoMatches, ScreenStackError):  # while starting or closing
            return
        # Queued behind the rack's own scroll to its end.
        self.call_later(rack.call_later, rack.call_after_refresh, _show_newest_start, rack)
