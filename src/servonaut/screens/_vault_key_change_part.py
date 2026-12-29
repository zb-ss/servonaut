"""The Vault screen's key change of the newer format, with its questions."""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any


class KeyChangePart:
    """Changes a vault key and asks what only the person can decide."""

    SHOWN: tuple[str, ...] = ()

    def _confirm_key_change(self, selected: Mapping[str, Any]) -> bool:
        """Confirm the key change of the selected vault; False leaves it to the screen's own dialog."""
        return False

    async def _change_key(self, vault_id: str) -> bool:
        """Change the vault key and answer its questions; False leaves the change to the screen."""
        return False

    def _grant_questions(self) -> dict[str, Any]:
        """What "Process grants" passes on so that its key change can ask."""
        return {}
