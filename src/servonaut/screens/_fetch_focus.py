"""Keep the focus useful while a browser's Fetch button runs.

Fetch disables itself while results load, and Textual then moves the focus to
the next control: on the cloud browsers that is Back, where the next Enter
leaves the screen. A fetch started from the button parks the focus instead and
places it on the results, or back on Fetch, once they arrive.
"""
from __future__ import annotations

from textual.widgets import Button, DataTable


class FetchFocusMixin:
    """For a screen with a Fetch button and a results table (ids without ``#``)."""

    FETCH_BUTTON_ID: str = ""
    RESULTS_TABLE_ID: str = ""
    _refocus_after_fetch: bool = False

    def _hold_fetch(self) -> None:
        """Disable Fetch while it runs, remembering whether it had the focus."""
        button = self.query_one(f"#{self.FETCH_BUTTON_ID}", Button)
        had_focus = self.focused is button
        button.disabled = True
        if had_focus:
            self._refocus_after_fetch = True
            self.set_focus(None)

    def _finish_fetch(self, found: bool = False) -> None:
        """Re-enable Fetch and place a focus it held, unless the user moved on."""
        button = self.query_one(f"#{self.FETCH_BUTTON_ID}", Button)
        button.disabled = False
        refocus, self._refocus_after_fetch = self._refocus_after_fetch, False
        if refocus and self.focused is None:
            table = self.query_one(f"#{self.RESULTS_TABLE_ID}", DataTable)
            (table if found else button).focus()
