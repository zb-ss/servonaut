"""The Vault screen's "Stronger encryption" action."""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Optional

from servonaut.services.vault.role_limits import is_owner_or_admin
from servonaut.services.vault.start_over import shows_newer_format, vault_state


class UpgradePart:
    """Upgrades the selected vault to the newer format."""

    SHOWN: tuple[str, ...] = ("vault_upgrade",)

    def _offers_upgrade(self, selected: Optional[Mapping[str, Any]]) -> bool:
        """An older vault, for an owner or admin who may rotate it, while upgrades are on.

        The list of vaults carries no word about upgrades: the last identity read
        says whether the service takes them, and the review asks for this vault.
        """
        if selected is None or shows_newer_format(selected) or not self._newer_switch().usable():
            return False
        permissions = selected.get("permissions")
        return (self._upgrades_enabled() and is_owner_or_admin(selected)
                and isinstance(permissions, Mapping) and permissions.get("rotate") is True)

    def _upgrades_enabled(self) -> bool:
        status = self._identity_status
        remote = status.get("remote") if isinstance(status, Mapping) else None
        settings = remote.get("settings") if isinstance(remote, Mapping) else None
        newer = settings.get("format2") if isinstance(settings, Mapping) else None
        return isinstance(newer, Mapping) and newer.get("upgrades_enabled") is True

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
