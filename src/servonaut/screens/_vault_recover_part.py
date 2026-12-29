"""The Vault screen's "Recover this vault" action."""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Optional


class RecoverVaultPart:
    """Opens a team vault with its printed recovery key."""

    SHOWN: tuple[str, ...] = ()

    def _offers_recover_vault(self, selected: Optional[Mapping[str, Any]]) -> bool:
        """Whether recovering is offered for the selected vault."""
        return True

    def action_recover_vault(self) -> None:
        """Open the selected vault with its recovery key."""
