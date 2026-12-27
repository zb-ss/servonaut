"""A vault in a format this version of Servonaut does not open: the one rule.

Such a vault is not lost. It is asked about before anything is concluded from
its missing access, roles or keys, so that no other explanation is given for it.
"""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Optional

from servonaut.services.api_client import VaultFormatRequiredError

from .errors import VaultAppUpdateNeeded

#: The onboarding step code of such a vault.
NEEDS_UPDATE = "needs_update"
# The only vault format this version opens.
_FORMAT_OPENED = 1


def needs_app_update(vault: Mapping[str, Any]) -> bool:
    """Whether the service names a newer format for *vault*, or asks for an update in place of a grant."""
    grant = vault.get("my_grant")
    if isinstance(grant, Mapping) and grant.get("update_required") not in (None, False):
        return True
    return type(vault.get("format")) is int and vault["format"] > _FORMAT_OPENED


def vault_called(vault: Mapping[str, Any], name: str) -> str:
    """How a sentence names *vault*; *name* is its name, already safe to show."""
    return "Your personal vault" if vault.get("kind") == "personal" else f'The team vault "{name}"'


def update_needed_message(name: str) -> str:
    """The sentence for such a vault; *name* is how the caller calls it, already safe to show."""
    return f"{name} uses the new vault format. Update Servonaut on this computer to open it."


def find_app_update(exc: BaseException) -> Optional[BaseException]:
    """The "update Servonaut" refusal behind *exc*, through intentional wrappers; None for other failures."""
    current: Optional[BaseException] = exc
    seen: set[int] = set()
    while current is not None and id(current) not in seen:
        if isinstance(current, (VaultAppUpdateNeeded, VaultFormatRequiredError)):
            return current
        seen.add(id(current))
        current = current.__cause__
    return None
