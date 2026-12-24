"""Column widths for the CloudTrail event table, sized from the page shown.

The table never scrolls sideways. When the room runs out, Time first loses its
year, then Region, Resource and Source IP go in that order (the selected event
pane shows every field), and only then are User, Error and Event shortened,
with an ellipsis.
"""

from __future__ import annotations

import re
from typing import Dict, Sequence

from rich.cells import cell_len

from servonaut.i18n import tr
from servonaut.screens._ovh_columns import (
    _HARD_MIN_TEXT,
    _MIN_TEXT,
    CELL_PADDING,
    _shrink,
)
from servonaut.utils.text_fit import cut, cut_id

COLUMNS = ("Time", "Event", "User", "Source IP", "Resource", "Region", "Error")  # not-ui: column ids
# The column names above are ids; these are the headers shown.
HEADERS = {
    "Time": tr("Time"),
    "Event": tr("Event"),
    "User": tr("User"),
    "Source IP": tr("Source IP"),
    "Resource": tr("Resource"),
    "Region": tr("Region"),
    "Error": tr("Error"),
}
_CAPS = {"Event": 32, "User": 20, "Source IP": 15, "Resource": 24, "Region": 14, "Error": 16}
# What goes first when the room runs out, in order.
_DROP_ORDER = ("Region", "Resource", "Source IP")  # not-ui: column ids
# Who gives up cells first: the event name is what a reader scans for.
_SHRINK_ORDER = ("User", "Error", "Event")  # not-ui: column ids
_YEAR = re.compile(r"^\d{4}-")


def _short_time(text: str) -> str:
    """A timestamp without its year."""
    return _YEAR.sub("", text)


def plan_columns(rows: Sequence[Sequence[str]], available: int) -> Dict[str, int]:
    """The width of each column that is shown, in column order.

    Args:
        rows: One tuple of plain text per event, in the order of :data:`COLUMNS`.
        available: Cells the table has; 0 or less means no limit.
    """
    widths = {
        label: max([cell_len(HEADERS[label])] + [cell_len(row[index]) for row in rows])
        for index, label in enumerate(COLUMNS)
    }
    for label, cap in _CAPS.items():
        widths[label] = min(widths[label], cap)
    shown = list(COLUMNS)

    def total() -> int:
        return sum(widths[label] for label in shown) + CELL_PADDING * len(shown)

    if available > 0:
        if total() > available:
            widths["Time"] = max(
                [cell_len(HEADERS["Time"])] + [cell_len(_short_time(row[0])) for row in rows]
            )
        for label in _DROP_ORDER:
            if total() > available:
                shown.remove(label)
        _shrink(widths, _SHRINK_ORDER, _MIN_TEXT, total, available)
        _shrink(widths, _SHRINK_ORDER, _HARD_MIN_TEXT, total, available)
        if total() > available:
            shown.remove("User")  # not-ui: column id
            _shrink(widths, ("Error", "Event"), _HARD_MIN_TEXT, total, available)  # not-ui: column ids
    return {label: widths[label] for label in shown}


def fit_cell(label: str, text: str, width: int) -> str:
    """*text* as the column *label* shows it within *width* cells."""
    if label == "Time" and cell_len(text) > width:
        text = _short_time(text)
    # An ARN or an id differs at its end more often than at its start.
    return cut_id(text, width) if label == "Resource" else cut(text, width)
