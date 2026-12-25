"""Show a long notice from its beginning.

A toast rack is never taller than the screen, and it opens at the start of its
newest notice: Textual scrolls it to the end, so a notice taller than its lane
showed only its last lines.
"""

from __future__ import annotations

from textual.app import App, ScreenStackError
from textual.css.query import NoMatches
from textual.widgets._toast import Toast, ToastRack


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
    """App base: a notice too tall for its lane is shown from its beginning.

    Overrides Textual's private ``App._refresh_notifications``, the one place
    every toast rack is filled from.
    """

    # A default, so the notification lanes' own lower limits still apply.
    DEFAULT_CSS = "ToastRack { max-height: 90vh; }"

    def _refresh_notifications(self) -> None:
        super()._refresh_notifications()
        try:
            rack = self.screen.get_child_by_type(ToastRack)
        except (NoMatches, ScreenStackError):  # while starting or closing
            return
        # Queued behind the rack's own scroll to its end.
        self.call_later(rack.call_later, rack.call_after_refresh, _show_newest_start, rack)
