"""Column widths for the EC2 inventory.

The instance ID goes first (the selected resource panel shows it whole), then
Region (the panel takes it over). See :mod:`._cloud_columns` for the rest.
"""

from __future__ import annotations

from typing import Dict, Sequence

from servonaut.screens._cloud_columns import plan_inventory

COLUMNS = ("#", "Name", "ID", "Type", "State", "Public IP", "Region")  # not-ui: column ids
_DROP_ORDER = ("ID", "Region")  # not-ui: column ids


def plan_columns(rows: Sequence[Sequence[str]], available: int) -> Dict[str, int]:
    """The width of each column that is shown, for rows ordered as :data:`COLUMNS`."""
    return plan_inventory(rows, COLUMNS, _DROP_ORDER, available)
