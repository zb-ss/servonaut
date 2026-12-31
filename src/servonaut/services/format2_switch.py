"""The switch of vault format 2 in the app.

Off, and no setting, variable or option turns it on: with it off every request
is the same as without format 2 and the post-quantum algorithms are not tried.
"""
from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any


FORMAT2_READY = False

HEADER = "X-Servonaut-Vault-Format"

# The vault, device and config routes; a team's vaults are below the team.
_ROUTES = re.compile(r"/api/v1/(?:vault|vaults|configs|teams/[^/]+/vaults)(?:[/?]|\Z)")


class Format2Switch:
    """Whether this app takes part in format 2, and whether this installation can."""

    __slots__ = ("_ready", "_usable")

    def __init__(self, ready: bool, *, usable: Callable[[], bool] | None = None) -> None:
        self._ready = ready is True
        self._usable = usable

    @property
    def ready(self) -> bool:
        return self._ready

    def usable(self) -> bool:
        """A real seal and open, never a version number; not tried while the switch is off."""
        if not self._ready:
            return False
        check = self._usable
        if check is None:
            # Imported here: the vault package imports the API client, which imports this.
            from servonaut.services.vault.hybrid_kem import is_usable as check
        return check() is True

    def headers(self, path: str) -> dict[str, str]:
        """What a request to *path* carries: nothing while the switch is off."""
        if not self._ready or _ROUTES.match(path) is None:
            return {}
        return {HEADER: "2" if self.usable() else "1"}


def release_switch() -> Format2Switch:
    """The switch as released."""
    return Format2Switch(FORMAT2_READY)


def switch_of(api: Any) -> Format2Switch:
    """The switch of an API client, so that requests and what is done with them agree."""
    switch = getattr(api, "format2", None)
    return switch if isinstance(switch, Format2Switch) else release_switch()
