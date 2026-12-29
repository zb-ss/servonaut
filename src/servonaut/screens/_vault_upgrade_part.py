"""The Vault screen's "Stronger encryption" action."""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Optional

from servonaut.services.vault.start_over import shows_newer_format, vault_state


class UpgradePart:
    """Upgrades the selected vault to the newer format."""

    SHOWN: tuple[str, ...] = ("vault_upgrade",)

    def _offers_upgrade(self, selected: Optional[Mapping[str, Any]]) -> bool:
        """Offered where the service says the vault can be upgraded by this person."""
        if selected is None or shows_newer_format(selected) or not self._newer_switch().usable():
            return False
        hint, permissions = selected.get("format_upgrade"), selected.get("permissions")
        return (isinstance(hint, Mapping) and hint.get("enabled") is True
                and isinstance(permissions, Mapping) and permissions.get("rotate") is True)

    def action_upgrade(self) -> None:
        """Open the upgrade of the selected vault."""
        if not self._allows_identity_action("ready"):
            return
        selected = self._selected_vault()
        if not self._offers_upgrade(selected):
            return
        from servonaut.screens.vault_upgrade import VaultUpgradeScreen

        vault_id = str(selected.get("vault_id") or "")
        switch = self._newer_switch()
        screen = VaultUpgradeScreen(
            vault_id, self._vault_name(vault_id), personal=selected.get("kind") == "personal",
            # When in doubt, warn: a list without any personal vault says nothing about one.
            personal_opens=any(
                vault.get("kind") == "personal" and vault_state(vault, switch, faults=True) == "open"
                for vault in self._vaults
            ),
        )
        self.app.push_screen(screen, self._after_upgrade)

    def _after_upgrade(self, then: Optional[str]) -> None:
        self.run_worker(self._reload_after_upgrade(then), group="vault", exclusive=True)

    async def _reload_after_upgrade(self, then: Optional[str]) -> None:
        await self._load()
        self.call_after_refresh(self._details_to_top)
        if then == "members" and self._selected_vault() is not None:
            self.action_roster()
