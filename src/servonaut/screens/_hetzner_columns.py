"""Column widths for the Hetzner Cloud inventory.

Created goes first, then the server ID, then Region; the selected resource
panel shows whatever the table leaves out. See :mod:`._cloud_columns`.
"""

from __future__ import annotations

from typing import Dict, Sequence

from servonaut.screens._cloud_columns import plan_inventory

COLUMNS = ("#", "Name", "ID", "Type", "State", "Public IP", "Region", "Created")  # not-ui: column ids
_DROP_ORDER = ("Created", "ID", "Region")  # not-ui: column ids


def plan_columns(rows: Sequence[Sequence[str]], available: int) -> Dict[str, int]:
    """The width of each column that is shown, for rows ordered as :data:`COLUMNS`."""
    return plan_inventory(rows, COLUMNS, _DROP_ORDER, available)
