"""What an identity reset would lose, told before it is asked for.

A reset gives up the grants of the current identity. A team vault whose key
nobody else holds is then lost for the whole team. Data only: each surface
words it itself. Nothing here raises; what cannot be read is named as such.
"""
from __future__ import annotations

import logging
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Optional

from ..api_client import APIError
from .display import member_label, terminal_safe
from .errors import loggable_failure
from .removal import is_revoked, recovery_key_labels
from .start_over import CONFIRM_PHRASE, confirm_word

logger = logging.getLogger(__name__)

# Members who can be let in by someone who holds the key.
_WAITING = frozenset({"awaiting_grant", "awaiting_approval", "identity_changed"})
_REPORTED = "identity_compromised"
_WAY_BACK, _UNSURE = "way_back", "unsure"
# Typed for a vault whose own name cannot be typed.
_FALLBACK_WORD = "RESET"


@dataclass(frozen=True)
class VaultAtStake:
    """A team vault this reset may take away. Names are escaped already.

    With neither flag set, nobody else holds its key and no recovery key is left.
    """

    vault_id: str
    name: str
    confirm_word: str
    team: str
    waiting: tuple[str, ...]
    # Others hold the key, but their identities were reported as compromised.
    others_reported: bool
    # Who they are, where the roster tells it.
    reported_holders: tuple[str, ...] = ()
    # A recovery key exists, but is not known to hold the vault's current key.
    recovery_key_unsure: bool = False


@dataclass(frozen=True)
class ResetImpact:
    team_vaults: tuple[VaultAtStake, ...] = ()
    # Names of team vaults where it could not be told who else holds the key.
    unchecked: tuple[str, ...] = ()
    # False when the vaults could not be listed at all.
    complete: bool = True
    # None when that could not be read.
    has_personal_vault: Optional[bool] = None

    @property
    def fully_known(self) -> bool:
        return self.complete and not self.unchecked


def request_was_refused(exc: BaseException) -> bool:
    """Whether the service said no to a request, rather than gave no answer."""
    status = getattr(exc, "status", None) if isinstance(exc, APIError) else None
    return status is not None and 400 <= status < 500


def spent_recovery_key_note(exc: BaseException) -> str:
    """What to do with the recovery key shown for a reset request that failed."""
    if request_was_refused(exc):
        return "The reset was refused, so the recovery key shown just now belongs to nothing: destroy your copy."
    return ("It is not known whether the reset request arrived. Do not confirm a reset e-mail from this "
            "attempt: this computer kept nothing of it, and the recovery key shown just now is not yours.")


async def assess(service: Any) -> ResetImpact:
    """What a reset by the signed-in person would lose."""
    status = await _read(service.identity.status)
    user_id = await _read(service._user_id)
    rows = await _read(service.vaults.list_vaults)
    personal = None if rows is None else any(row.get("kind") == "personal" for row in rows)
    reported = status.get("last_holder_vaults") if isinstance(status, Mapping) else None
    if isinstance(reported, list):
        entries = [entry for entry in reported if isinstance(entry, Mapping)]
        found = [await _reported(service, entry, user_id) for entry in entries]
        at_stake = [vault for vault in found if vault is not None]
        return ResetImpact(tuple(at_stake), (), len(entries) == len(reported), personal)
    if rows is None or user_id is None:
        return ResetImpact(complete=False, has_personal_vault=personal)
    at_stake, unchecked = [], []
    for row in rows:
        if row.get("kind") != "team":
            continue
        try:
            found = _worked_out(await service.vaults.fetch_vault(str(row.get("vault_id"))), user_id)
        except Exception as exc:  # noqa: BLE001 - unreadable is its own answer
            logger.info("Could not read who holds a vault key (%s)", loggable_failure(exc))
            unchecked.append(terminal_safe(row.get("name")))
            continue
        if found is not None:
            at_stake.append(found)
    return ResetImpact(tuple(at_stake), tuple(unchecked), True, personal)


async def _read(call: Any) -> Any:
    try:
        return await call()
    except Exception as exc:  # noqa: BLE001 - the caller words what is not known
        logger.info("Could not read what a reset would lose (%s)", loggable_failure(exc))
        return None


def _worked_out(vault: Mapping[str, Any], user_id: int) -> Optional[VaultAtStake]:
    """The vault when the reset may take it away, else None; raises when that is unclear."""
    if not vault.get("my_grant"):
        return None
    others = [entry for entry in vault["roster"] if entry["user_id"] != user_id and _holds_key(entry)]
    recovery = _recovery(vault)
    if any(entry.get("status") != _REPORTED for entry in others) or recovery == _WAY_BACK:
        return None
    return _at_stake(vault, vault, user_id, bool(others))


def _recovery(vault: Mapping[str, Any]) -> Optional[str]:
    """What the recovery keys are worth: a way back only with one that holds the current key."""
    if not recovery_key_labels(vault):
        return None
    current = vault.get("current_version")
    live = [entry for entry in vault["escrow"] if isinstance(entry, Mapping) and not is_revoked(entry)]
    holds = any(current is not None and entry.get("granted_version") == current for entry in live)
    return _WAY_BACK if holds else _UNSURE


def _holds_key(entry: Mapping[str, Any]) -> bool:
    return entry.get("grant") is not None or entry.get("status") == "granted"


async def _reported(service: Any, entry: Mapping[str, Any], user_id: Optional[int]) -> Optional[VaultAtStake]:
    """A vault the service itself names; reading it tells the names and the recovery keys."""
    vault = await _read(lambda: service.vaults.fetch_vault(str(entry.get("vault_id")))) or {}
    try:
        if _recovery(vault) == _WAY_BACK:
            return None
    except Exception as exc:  # noqa: BLE001 - the service's own statement stands
        logger.info("Could not read a vault's recovery keys (%s)", loggable_failure(exc))
    return _at_stake(entry, vault, user_id, entry.get("others_reported") is True)


def _members(vault: Mapping[str, Any], user_id: Optional[int]) -> list[Mapping[str, Any]]:
    roster = vault.get("roster")
    return [
        member for member in (roster if isinstance(roster, list) else [])
        if isinstance(member, Mapping) and member.get("user_id") != user_id
    ]


def _at_stake(
    named: Mapping[str, Any], vault: Mapping[str, Any], user_id: Optional[int], others_reported: bool,
) -> VaultAtStake:
    members = _members(vault, user_id)
    waiting = tuple(
        terminal_safe(member_label(member)) for member in members if member.get("status") in _WAITING
    )
    holders = tuple(
        terminal_safe(member_label(member)) for member in members
        if _holds_key(member) or (others_reported and member.get("status") == _REPORTED)
    )
    others_reported = others_reported or bool(holders)
    try:
        unsure = _recovery(vault) == _UNSURE
    except Exception:  # noqa: BLE001 - a list that cannot be read may hold one
        unsure = True
    team = named.get("team")
    slug = named.get("team_slug") or (team.get("slug") if isinstance(team, Mapping) else "")
    word = confirm_word(named.get("name"))
    return VaultAtStake(
        vault_id=terminal_safe(named.get("vault_id")), name=terminal_safe(named.get("name")),
        confirm_word=_FALLBACK_WORD if word == CONFIRM_PHRASE else word, team=terminal_safe(slug or ""),
        waiting=waiting, others_reported=others_reported, reported_holders=holders,
        recovery_key_unsure=unsure,
    )
