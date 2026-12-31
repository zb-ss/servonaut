"""A vault in a format this version of Servonaut does not open: the one rule.

Such a vault is not lost. It is asked about before anything is concluded from
its missing access, roles or keys, so that no other explanation is given for it.
"""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Optional

from servonaut.services import format2_switch
from servonaut.services.api_client import VaultFormatRequiredError

from .chain import FORMAT_ONE, FORMAT_TWO
from .errors import VaultAppUpdateNeeded, vault_format_message

#: The onboarding step code of such a vault.
NEEDS_UPDATE = "needs_update"


def _format_opened(switch: format2_switch.Format2Switch) -> int:
    """The newest vault format this app opens here: the switch, and then the library."""
    return FORMAT_TWO if switch.ready and switch.usable() else FORMAT_ONE


def is_reduced(vault: Mapping[str, Any]) -> bool:
    """Whether the service handed this vault on reduced, to an app that cannot read it."""
    grant = vault.get("my_grant")
    asks = isinstance(grant, Mapping) and grant.get("update_required") not in (None, False)
    return asks or (type(vault.get("format")) is int and vault["format"] > FORMAT_ONE)


def needs_app_update(vault: Mapping[str, Any], switch: Optional[format2_switch.Format2Switch] = None) -> bool:
    """Whether the format the service names for *vault* is above what this app opens here.

    With or without a grant of the caller's: someone who has no access yet could
    not use it either. An app that reads the newer format treats a request to
    update in its place as the service's fault, not as a reason to update.
    *switch* is the caller's client's, where it has one.
    """
    switch = switch or format2_switch.release_switch()
    opened = _format_opened(switch)
    if type(vault.get("format")) is int and vault["format"] > opened:
        return True
    return not switch.ready and is_reduced(vault)


def asks_wrongly(vault: Mapping[str, Any], switch: Optional[format2_switch.Format2Switch] = None) -> bool:
    """Whether the service asks an app that reads the newer format to update: its fault, not ours.

    A vault of a format above that one is rightly asked about.
    """
    switch = switch or format2_switch.release_switch()
    grant = vault.get("my_grant")
    if _format_opened(switch) != FORMAT_TWO or not isinstance(grant, Mapping):
        return False
    later = type(vault.get("format")) is int and vault["format"] > FORMAT_TWO
    return not later and grant.get("update_required") not in (None, False)


def client_switch(client: Any) -> Optional[format2_switch.Format2Switch]:
    """The switch of a vault client, so that what is said agrees with what it reads."""
    switch = getattr(client, "_switch", None)
    return switch if isinstance(switch, format2_switch.Format2Switch) else None


def vault_called(vault: Mapping[str, Any], name: str) -> str:
    """How a sentence names *vault*; *name* is its name, already safe to show."""
    return "Your personal vault" if vault.get("kind") == "personal" else f'The team vault "{name}"'


def update_needed_message(name: str) -> str:
    """The sentence for such a vault; *name* is how the caller calls it, already safe to show."""
    if format2_switch.release_switch().ready:  # it reads the format; the installation cannot
        return vault_format_message("vault_format_2", missing_library=True)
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
