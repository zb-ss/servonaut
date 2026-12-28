"""What the Vault screen says about a vault this user cannot open."""
from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Any, Optional

from servonaut.i18n import tr
from servonaut.services.vault.app_keys import PersonalVaultNeedsUpdate

Show = Callable[[object], str]


def _personal_sentence() -> str:
    return tr("Your personal vault uses the new vault format. Update Servonaut on this computer to open it.")


def unopenable_sentence(exc: BaseException) -> Optional[str]:
    """The sentence for a refusal to use the personal vault; None for any other failure."""
    return _personal_sentence() if isinstance(exc, PersonalVaultNeedsUpdate) else None


def blocked_sentence(vault: Mapping[str, Any], show: Show) -> str:
    """Why *vault* cannot be opened here; *show* makes service names safe to display."""
    if vault.get("kind") == "personal":
        return _personal_sentence()
    team = show(vault.get("name") or tr("Unnamed vault"))
    return tr('The team vault "{vault}" uses the new vault format. Update Servonaut on this computer to open it.',
              vault=team)
