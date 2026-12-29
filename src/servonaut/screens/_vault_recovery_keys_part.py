"""The Vault screen's view of a vault's printed recovery keys."""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Optional

from textual.content import Content


class RecoveryKeysPart:
    """Lists, makes and removes the recovery keys of the selected vault."""

    SHOWN: tuple[str, ...] = ()

    def _offers_recovery_keys(self, selected: Optional[Mapping[str, Any]]) -> bool:
        """Whether the recovery key view is offered."""
        return True

    def _offers_new_recovery_key(self, selected: Optional[Mapping[str, Any]]) -> bool:
        """Whether a new recovery key can be made here."""
        return True

    def _offers_remove_recovery_key(self, selected: Optional[Mapping[str, Any]]) -> bool:
        """Whether a recovery key can be removed here."""
        return True

    def action_recovery_keys(self) -> None:
        """Open the recovery keys of the selected vault."""

    def action_new_recovery_key(self) -> None:
        """Make a recovery key for the open vault."""

    def action_remove_recovery_key(self) -> None:
        """Remove the selected recovery key."""

    def _render_recovery_keys(self) -> None:
        """Fill the table with the loaded recovery keys."""

    def _recovery_key_facts(self, row: Mapping[str, Any]) -> list[Content]:
        """The selected recovery key as labelled facts."""
        return []
