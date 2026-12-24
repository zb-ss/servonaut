"""Column widths for a cloud manager's inventory, sized from its rows.

The widths follow the same rules as the OVH inventory: a public address is
never cut (an IPv6 address ends with an ellipsis), neither is the state, and
when the room runs out the columns named by the caller are dropped before
Name and Type are shortened, with an ellipsis.
"""

from __future__ import annotations

from typing import Callable, Dict, Sequence

from rich.cells import cell_len
from rich.text import Text
from textual.widgets import DataTable

from servonaut.i18n import tr
from servonaut.screens._ovh_columns import (
    _HARD_MIN_TEXT,
    _MIN_TEXT,
    _NAME_CAP,
    _TYPE_CAP,
    CELL_PADDING,
    IP_WIDTH,
    _shrink,
)
from servonaut.screens._table_cursor import keep_selected_row
from servonaut.utils.markup import inert_text
from servonaut.utils.text_fit import cut

_CAPS = {"Name": _NAME_CAP, "Type": _TYPE_CAP, "Public IP": IP_WIDTH}
# The column names above and in the callers are ids; these are the headers shown.
_HEADERS = {
    "Name": tr("Name"),
    "ID": tr("ID"),
    "Type": tr("Type"),
    "State": tr("State"),
    "Public IP": tr("Public IP"),
    "Region": tr("Region"),
    "Created": tr("Created"),
}


def plan_inventory(
    rows: Sequence[Sequence[str]],
    columns: Sequence[str],
    drop_order: Sequence[str],
    available: int,
) -> Dict[str, int]:
    """The width of each column that is shown, in column order.

    Args:
        rows: One tuple of plain text per row, in the order of *columns*.
        columns: Every column label, including "#", "Name" and "Type".
        drop_order: What goes first when the room runs out, in order.
        available: Cells the table has; 0 or less means no limit.
    """
    widths = {}
    for index, label in enumerate(columns):
        widest = max((cell_len(row[index]) for row in rows), default=0)
        # Only the values are cut: a translated title may be longer than an address.
        widths[label] = max(cell_len(_HEADERS.get(label, label)), min(widest, _CAPS.get(label, widest)))
    shown = list(columns)

    def total() -> int:
        return sum(widths[label] for label in shown) + CELL_PADDING * len(shown)

    if available > 0:
        for label in drop_order:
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


def fill_inventory(
    table: DataTable,
    columns: Sequence[str],
    widths: Dict[str, int],
    rows: Sequence[Sequence[str]],
    instances: Sequence[dict],
    state_cell: Callable[[str], Text],
) -> None:
    """Redraw *table* with the planned columns, keeping the selected server."""
    # The next action must reach the server the user picked, not row 1.
    with keep_selected_row(table):
        table.clear(columns=True)
        for label, width in widths.items():
            table.add_column(_HEADERS.get(label, label), width=width)
        for inst, row in zip(instances, rows):
            shown = dict(zip(columns, row))
            table.add_row(
                *(
                    state_cell(shown[label])
                    if label == "State"
                    else Text(inert_text(cut(shown[label], width)))
                    for label, width in widths.items()
                ),
                key=str(inst.get("id", row[0])),
            )
