"""A DataTable that redraws rows drawn before their columns were measured."""

from __future__ import annotations

from typing import Any, List

from textual.widgets import DataTable


class RedrawnTable(DataTable):
    """A ``DataTable`` redrawing rows that were drawn before their columns were measured.

    DataTable measures new rows for its auto-width columns on its idle pass,
    not when they are added, and it keeps the lines it rendered before that
    pass. A frame drawn in between would leave cells cut to the old column
    width, so the cached lines are dropped once a width changes.

    Both hooks are DataTable internals; a missing cache-clearing method only
    costs the redraw, never the screen.
    """

    def _update_dimensions(self, *args: Any, **kwargs: Any) -> None:
        widths_before = self._render_widths()
        super()._update_dimensions(*args, **kwargs)
        if self._render_widths() == widths_before:
            return
        clear_caches = getattr(self, "_clear_caches", None)
        if callable(clear_caches):
            clear_caches()
            self.refresh()

    def _render_widths(self) -> List[int]:
        return [column.get_render_width(self) for column in self.columns.values()]
