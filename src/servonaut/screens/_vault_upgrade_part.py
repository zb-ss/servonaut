"""The Vault screen's "Stronger encryption" action."""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Optional


class UpgradePart:
    """Upgrades the selected vault to the newer format."""

    SHOWN: tuple[str, ...] = ()

    def _offers_upgrade(self, selected: Optional[Mapping[str, Any]]) -> bool:
        """Whether the upgrade is offered for the selected vault."""
        return True

    def action_upgrade(self) -> None:
        """Open the upgrade of the selected vault."""
