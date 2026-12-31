"""What a team role rules out in a vault, told apart from every other refusal."""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Optional

from servonaut.services.format2_switch import Format2Switch

from .app_update import needs_app_update
from .display import vault_allows

# Said instead of offering what the service will refuse to somebody who is neither.
OWNER_OR_ADMIN_ONLY = "Only an owner or admin of the team can do this."


def is_owner_or_admin(vault: Mapping[str, Any]) -> bool:
    """Whether the reader is an owner or admin of *vault*'s team."""
    return vault.get("my_role") in {"owner", "admin"}


def refused_by_role(
    vault: Mapping[str, Any], permission: str, switch: Optional[Format2Switch] = None,
) -> bool:
    """Whether *permission* is missing because the reader is neither owner nor admin of the team.

    Never for a personal vault, nor for one that a newer Servonaut opens: that one
    allows nothing here, whatever the role, until this Servonaut is updated.
    *switch* is the caller's client's, where it has one.
    """
    if vault_allows(vault, permission) or vault.get("kind") == "personal" or needs_app_update(vault, switch):
        return False
    return not is_owner_or_admin(vault)
