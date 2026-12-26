"""Whether a vault this user holds no key for can still be opened by anything.

Pure functions over a vault row as the service sends it and the identity status
of ``VaultCommandService.status``: no requests and no local changes. The service
field and capability names are each read in one function here.
"""
from __future__ import annotations

import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Optional

# Who can still open the vault, the most useful answer first. A personal vault
# only knows ``escrow`` and ``locked_out``.
ANOTHER_ADMIN = "another_admin"
ESCROW = "escrow"
OWNER_ESCROW = "owner_escrow"
HELD_BY_MEMBER = "held_by_member"
LOCKED_OUT = "locked_out"
_STATES = frozenset({ANOTHER_ADMIN, ESCROW, OWNER_ESCROW, HELD_BY_MEMBER, LOCKED_OUT})
_PERSONAL_STATES = frozenset({ESCROW, LOCKED_OUT})
# The roles the service tells who can still open a team vault.
_MANAGER_ROLES = frozenset({"owner", "admin"})
_WAITING_ROLES = frozenset({"owner", "admin", "member"})
# A key holder with this roster status cannot simply be made an admin.
_SUPPORT_STATUS = "identity_compromised"


@dataclass(frozen=True)
class AccessRecovery:
    """What the service says can still open a vault the caller has no grant for."""

    state: str
    escrow_ids: tuple[str, ...] = ()
    member_user_ids: tuple[int, ...] = ()


@dataclass(frozen=True)
class Offer:
    """Whether the vault may be replaced by an empty one, and why not."""

    # "start_over", "needs_lost_statement" or "not_offered".
    kind: str
    reason: Optional[str] = None


def parse_access_recovery(value: object) -> Optional[AccessRecovery]:
    """The service's ``access_recovery``; ``None`` when it is missing, unknown or malformed."""
    if not isinstance(value, Mapping):
        return None
    state = value.get("state")
    if not isinstance(state, str) or state not in _STATES:
        return None
    escrow_ids = value.get("escrow_ids", [])
    member_ids = value.get("member_user_ids", [])
    if not isinstance(escrow_ids, list) or not all(_is_uuid(item) for item in escrow_ids):
        return None
    if not isinstance(member_ids, list) or not all(_is_user_id(item) for item in member_ids):
        return None
    return AccessRecovery(state, tuple(escrow_ids), tuple(member_ids))


def _is_uuid(value: object) -> bool:
    if not isinstance(value, str):
        return False
    try:
        uuid.UUID(value)
    except ValueError:
        return False
    return True


def _is_user_id(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 1


def can_discard(vault: Mapping[str, Any]) -> bool:
    """Whether this service announces that it can remove the vault."""
    capabilities = vault.get("capabilities")
    return isinstance(capabilities, list) and "discard_vault" in capabilities


def is_closed(vault: Mapping[str, Any]) -> bool:
    """Whether this user cannot open *vault*.

    A personal vault can carry a grant and still be closed: the service sets
    ``access_recovery`` when an earlier identity signed the current version.
    """
    if vault.get("my_grant") is None:
        return True
    return vault.get("kind") == "personal" and vault.get("access_recovery") is not None


def is_closed_personal(vault: Mapping[str, Any]) -> bool:
    """Whether *vault* is a personal vault that nothing may pick or work on."""
    return vault.get("kind") == "personal" and is_closed(vault)


def offer(vault: Mapping[str, Any], status: Mapping[str, Any]) -> Offer:
    """Whether starting over may be offered for *vault*; anything unclear means no."""
    reason = _refusal(vault, status)
    if reason is not None:
        return Offer("not_offered", reason)
    if personal_state(vault) == ESCROW:
        return Offer("needs_lost_statement")
    return Offer("start_over")


def personal_state(vault: Mapping[str, Any]) -> Optional[str]:
    """``escrow`` or ``locked_out`` for a personal vault; ``None`` when the service does not say."""
    recovery = parse_access_recovery(vault.get("access_recovery"))
    if recovery is None or recovery.state not in _PERSONAL_STATES:
        return None
    return recovery.state


def team_state(vault: Mapping[str, Any]) -> Optional[str]:
    """What an owner or admin is told can still open a team vault they hold no key for."""
    recovery = parse_access_recovery(vault.get("access_recovery"))
    role = vault.get("my_role")
    if recovery is None or role not in _MANAGER_ROLES:
        return None
    # An owner is never sent to the owner.
    if recovery.state == OWNER_ESCROW and role == "owner":
        return None
    return recovery.state


def needs_holder_names(vault: Mapping[str, Any]) -> bool:
    """Whether explaining *vault* takes member names, which only the single vault carries."""
    return (
        vault.get("kind") == "team" and vault.get("my_grant") is None
        and not vault.get("roster") and team_state(vault) == HELD_BY_MEMBER
    )


def _refusal(vault: Mapping[str, Any], status: Mapping[str, Any]) -> Optional[str]:
    if vault.get("kind") != "personal":
        return "not_personal"
    if not is_closed(vault):
        return "has_grant"
    if personal_state(vault) is None:
        return "state_unknown"
    identity_reason = _identity_refusal(status)
    if identity_reason is not None:
        return identity_reason
    return None if can_discard(vault) else "capability_missing"


def _identity_refusal(status: Mapping[str, Any]) -> Optional[str]:
    remote = status.get("remote") if isinstance(status, Mapping) else None
    if not isinstance(remote, Mapping):
        return "identity_not_ready"
    if remote.get("pending_reset") is not None:
        return "reset_pending"
    identity = remote.get("identity")
    confirmed = isinstance(identity, Mapping) and identity.get("trust_status") == "confirmed"
    return None if confirmed and status.get("local_identity") else "identity_not_ready"


def vault_state(vault: Mapping[str, Any]) -> str:
    """One word code for whether this user can open *vault*.

    ``open``, ``cannot_open``, ``recovery_key``, ``held_by_member``,
    ``waiting`` or ``no_access``.
    """
    if not is_closed(vault):
        return "open"
    if vault.get("kind") == "personal":
        return "recovery_key" if personal_state(vault) == ESCROW else "cannot_open"
    words = {
        LOCKED_OUT: "cannot_open", ESCROW: "recovery_key", OWNER_ESCROW: "recovery_key",
        HELD_BY_MEMBER: "held_by_member",
    }
    word = words.get(team_state(vault) or "")
    if word is not None:
        return word
    return "waiting" if vault.get("my_role") in _WAITING_ROLES else "no_access"


def holder_names(vault: Mapping[str, Any]) -> list[Optional[str]]:
    """The members who still hold the vault's key, by name from its roster.

    ``None`` stands for a member the roster does not name. Members who need
    support are left out while somebody else holds the key. The names come from
    the service: escape them before showing them.
    """
    holders = _holders(vault)
    usable = [entry for entry in holders if not _needs_support(entry)]
    return [_member_name(entry) for entry in usable or holders]


def holders_need_support(vault: Mapping[str, Any]) -> bool:
    """Whether every listed key holder is one that support has to help with."""
    holders = _holders(vault)
    return bool(holders) and all(_needs_support(entry) for entry in holders)


def _holders(vault: Mapping[str, Any]) -> list[Optional[Mapping[str, Any]]]:
    """The roster entry of each member named as a key holder; ``None`` without one."""
    recovery = parse_access_recovery(vault.get("access_recovery"))
    if recovery is None:
        return []
    roster = vault.get("roster")
    entries = {
        entry["user_id"]: entry
        for entry in (roster if isinstance(roster, list) else [])
        if isinstance(entry, Mapping) and _is_user_id(entry.get("user_id"))
    }
    return [entries.get(user_id) for user_id in recovery.member_user_ids]


def _needs_support(entry: Optional[Mapping[str, Any]]) -> bool:
    return entry is not None and entry.get("status") == _SUPPORT_STATUS


def _member_name(entry: Optional[Mapping[str, Any]]) -> Optional[str]:
    for key in ("display_name", "name", "email"):
        value = entry.get(key) if entry is not None else None
        if isinstance(value, str) and value.strip():
            return value
    return None
