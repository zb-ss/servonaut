"""Which of the user's own servers use a key of one vault."""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from .team_vault_client import VaultStateError


async def servers_using_vault(api: Any, vault_id: str) -> list[tuple[str, str]]:
    """``(provider, instance id)`` of each own server bound to a key in *vault_id*."""
    response = await api.get("/api/v1/me/credential-bindings")
    rows = response.get("data") if isinstance(response, Mapping) else None
    if not isinstance(rows, list):
        raise VaultStateError("the list of server bindings has an invalid shape")
    found: list[tuple[str, str]] = []
    for row in rows:
        binding = row.get("credential_binding") if isinstance(row, Mapping) else None
        if not isinstance(binding, Mapping) or not all(
            isinstance(row.get(name), str) for name in ("provider", "instance_id")
        ):
            raise VaultStateError("the list of server bindings has an invalid row")
        if binding.get("vault_id") == vault_id:
            found.append((row["provider"], row["instance_id"]))
    return found
