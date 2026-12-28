"""The one place that reads the identity map of a vault answer.

The map is keyed by identity id and every lookup goes by that key, so an entry
filed under another id than its own would lend its keys to that id.  Such an
answer is refused as a whole; nobody is asked about anything in it.
"""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any


_FILED_WRONG = (
    "the Servonaut service lists a member's vault identity under another ID than its own, so nothing was done "
    "with this vault. Try again later, and report it if this stays"
)


def identities_of(vault: Mapping[str, Any], default: Any = None) -> Any:
    """``vault["identities"]``, refused if an entry is filed under an id that is not its own.

    An entry that carries no id is left alone: whatever uses it verifies it, and
    that verification requires the id.  A value that is no map is returned as it
    is, for the caller to refuse.
    """
    identities = vault.get("identities", default)
    if isinstance(identities, Mapping):
        for key, wire in identities.items():
            if isinstance(wire, Mapping) and wire.get("identity_id") is not None \
                    and str(wire["identity_id"]) != str(key):
                from .team_vault_client import VaultStateError

                raise VaultStateError(_FILED_WRONG)
    return identities
