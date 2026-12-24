"""Column widths for the OVH inventory, sized from its rows.

A fixed-width table column crops silently, which turns ``141.123.123.123``
into a different, complete-looking address. Here the widths come from the
values, the public address is never cut (an IPv6 address ends with an
ellipsis), and when the room runs out the Kind column goes first, then
Region, and only then Name and Type are shortened, with an ellipsis.
"""

from __future__ import annotations

from typing import Dict, Sequence

from rich.cells import cell_len

from servonaut.i18n import tr, trc
from servonaut.utils.text_fit import cut  # noqa: F401  (re-exported for the screen)

COLUMNS = ("#", "Name", "Type", "Kind", "State", "Public IP", "Region")  # not-ui: column ids
# The column names above are ids; these are the headers shown.
HEADERS = {
    "Name": tr("Name"),
    "Type": tr("Type"),
    "Kind": trc("column heading", "Kind"),
    "State": tr("State"),
    "Public IP": tr("Public IP"),
    "Region": tr("Region"),
}
# Cells a DataTable adds around every column.
CELL_PADDING = 2
# A whole IPv4 address.
IP_WIDTH = 15
_NAME_CAP = 28
_TYPE_CAP = 20
# Name and Type give up cells down to this, then (below) to the hard minimum.
_MIN_TEXT = 10
_HARD_MIN_TEXT = 4
# What goes first when the room runs out, in order.
_DROP_ORDER = ("Kind", "Region")  # not-ui: column ids


def plan_columns(rows: Sequence[Sequence[str]], available: int) -> Dict[str, int]:
    """The width of each column that is shown, in column order.

    Args:
        rows: One ``(#, name, type, kind, state, address, region)`` of plain
            text per row.
        available: Cells the table has; 0 or less means no limit.
    """
    caps = {"Name": _NAME_CAP, "Type": _TYPE_CAP, "Public IP": IP_WIDTH}
    widths = {}
    for index, label in enumerate(COLUMNS):
        widest = max((cell_len(row[index]) for row in rows), default=0)
        # Only the values are cut: a translated title may be longer than an address.
        widths[label] = max(cell_len(HEADERS.get(label, label)), min(widest, caps.get(label, widest)))
    shown = list(COLUMNS)

    def total() -> int:
        return sum(widths[label] for label in shown) + CELL_PADDING * len(shown)

    if available > 0:
        for label in _DROP_ORDER:
            if total() > available:
                shown.remove(label)
        _shrink(widths, ("Name", "Type"), _MIN_TEXT, total, available)  # not-ui: column ids
        if total() > available:
            shown.remove("#")
        _shrink(widths, ("Type", "Name"), _HARD_MIN_TEXT, total, available)  # not-ui: column ids
        if total() > available:
            shown.remove("Type")  # not-ui: column id
            _shrink(widths, ("Name",), _HARD_MIN_TEXT, total, available)  # not-ui: column id
    return {label: widths[label] for label in shown}


def _shrink(widths: Dict[str, int], labels: Sequence[str], floor: int, total, available: int) -> None:
    """Take cells from *labels* in turn, never below the floor and never widening a column."""
    for label in labels:
        overflow = total() - available
        if overflow <= 0:
            return
        lowest = min(widths[label], floor)
        widths[label] -= min(overflow, widths[label] - lowest)
