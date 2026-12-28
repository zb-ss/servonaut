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
from .app_update import client_switch, is_reduced, needs_app_update
from .display import member_label, terminal_safe
from .errors import loggable_failure
from .identity_store import IdentityStoreError
from .removal import is_revoked, recovery_key_labels
from .start_over import CONFIRM_PHRASE, confirm_word, shows_newer_format

logger = logging.getLogger(__name__)

# Members who can be let in by someone who holds the key.
_WAITING = frozenset({"awaiting_grant", "awaiting_approval", "identity_changed"})
_REPORTED = "identity_compromised"
_WAY_BACK, _UNSURE = "way_back", "unsure"
# A reset for this reason also revokes recovery keys the replaced identity registered not long ago.
_COMPROMISED = "compromised"
# Typed for a vault whose own name cannot be typed.
_FALLBACK_WORD = "RESET"
_QUOTES = str.maketrans({'"': "'", "\u201c": "'", "\u201d": "'", "\uff02": "'"})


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
    # This reset can also revoke recovery keys the replaced identity registered.
    recovery_keys_at_risk: bool = False


@dataclass(frozen=True)
class ResetImpact:
    team_vaults: tuple[VaultAtStake, ...] = ()
    # Names of team vaults where it could not be told who else holds the key.
    unchecked: tuple[str, ...] = ()
    # False when the vaults could not be listed at all.
    complete: bool = True
    # None when that could not be read.
    has_personal_vault: Optional[bool] = None
    # The personal vault is in a newer format: a newer version may open it, so nothing is said about removing it.
    personal_vault_needs_update: bool = False
    # It is in the newer format and this app reads it: its recovery key is no way back after the reset either.
    personal_vault_newer: bool = False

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


async def assess(service: Any, reason: Optional[str] = None) -> ResetImpact:
    """What a reset by the signed-in person would lose; *reason* is the one the reset would be asked with."""
    status = await _read(service.identity.status)
    user_id = await _read(service._user_id)
    revoking = _revoking(status, reason)
    rows, no_identity_here = await _list_vaults(service)
    personal = None if rows is None else any(_is_personal(row) for row in rows)
    switch = client_switch(service.vaults)
    newer = any(_is_personal(row) and needs_app_update(row, switch) for row in rows or [])
    reads_newer = not newer and any(_is_personal(row) and shows_newer_format(row) for row in rows or [])
    # A team vault this app is not handed as it is says nothing about who holds its key.
    unread = {str(row.get("vault_id")): _shown(row.get("name")) for row in rows or []
              if not _is_personal(row) and _is_unread(row, service)}
    named = status.get("last_holder_vaults") if isinstance(status, Mapping) else None
    entries = [entry for entry in named if isinstance(entry, Mapping)] if isinstance(named, list) else []
    complete = not isinstance(named, list) or len(entries) == len(named)
    # What the service names and what this computer reads: either one is enough to say it.
    found = [await _reported(service, entry, user_id, revoking)
             for entry in entries if str(entry.get("vault_id")) not in unread]
    at_stake = [vault for vault in found if vault is not None]
    named_ids = {str(entry.get("vault_id")) for entry in entries}
    # The service names a vault only when no recovery key is left either, so its word stands on its own.
    stated = [entry for entry in entries if str(entry.get("vault_id")) in unread]
    at_stake += [_at_stake(entry, {}, user_id, entry.get("others_reported") is True, revoking, False)
                 for entry in stated]
    if reason != _COMPROMISED:  # its list does not look at what such a reset revokes
        for entry in stated:
            unread.pop(str(entry.get("vault_id")), None)
    unchecked = list(unread.values())
    if rows is None or user_id is None:
        # Without an identity here the list cannot be signed, so the service's own list is all there
        # is. It does not look at what a reset revokes, so it is not enough for that reason.
        answered = no_identity_here and isinstance(named, list) and complete and reason != _COMPROMISED
        return ResetImpact(tuple(at_stake), tuple(unchecked), answered, personal, newer, reads_newer)
    for row in rows:
        if _is_personal(row) or str(row.get("vault_id")) in named_ids | unread.keys():
            continue
        try:
            fetched = await service.vaults.fetch_vault(str(row.get("vault_id")))
            if _is_unread(fetched, service):
                raise ValueError("the vault is not handed on as it is")
            worked_out = _worked_out(fetched, user_id, revoking)
        except Exception as exc:  # noqa: BLE001 - unreadable is its own answer
            logger.info("Could not read who holds a vault key (%s)", loggable_failure(exc))
            unchecked.append(_shown(row.get("name")))
            continue
        if worked_out is not None:
            at_stake.append(worked_out)
    return ResetImpact(tuple(at_stake), tuple(unchecked), complete, personal, newer, reads_newer)


async def _list_vaults(service: Any) -> tuple[Optional[list[Any]], bool]:
    """The vault list, and whether it failed only because this computer has no vault identity."""
    try:
        rows = await service.vaults.list_vaults()
    except IdentityStoreError as exc:
        logger.info("Could not list the vaults (%s)", loggable_failure(exc))
        return None, not service.store.has_persisted_identity()
    except Exception as exc:  # noqa: BLE001 - the caller words what is not known
        logger.info("Could not read what a reset would lose (%s)", loggable_failure(exc))
        return None, False
    if not isinstance(rows, list) or not all(isinstance(row, Mapping) for row in rows):
        logger.info("The list of vaults cannot be read")
        return None, False
    return rows, False


def _is_unread(vault: Mapping[str, Any], service: Any) -> bool:
    return is_reduced(vault) or needs_app_update(vault, client_switch(service.vaults))


def _revoking(status: object, reason: Optional[str]) -> Optional[str]:
    """The identity whose recovery keys the reset may revoke: None when it revokes none."""
    if reason != _COMPROMISED:
        return None
    identity = status.get("identity") if isinstance(status, Mapping) else None
    # An identity that cannot be named may own any of them.
    return str(identity.get("identity_id") or "") if isinstance(identity, Mapping) else ""


def _shown(name: object) -> str:
    """A name as it is put between quotes: it cannot close them."""
    return terminal_safe(name).translate(_QUOTES)


async def _read(call: Any) -> Any:
    try:
        return await call()
    except Exception as exc:  # noqa: BLE001 - the caller words what is not known
        logger.info("Could not read what a reset would lose (%s)", loggable_failure(exc))
        return None


def _worked_out(vault: Mapping[str, Any], user_id: int, revoking: Optional[str]) -> Optional[VaultAtStake]:
    """The vault when the reset may take it away, else None; raises when that is unclear."""
    roster = vault["roster"]
    if not all(_is_clear(entry) for entry in roster):
        raise ValueError("a member's entry cannot be read")
    if not vault.get("my_grant"):
        if any(entry["user_id"] == user_id and _holds_key(entry) for entry in roster):
            raise ValueError("the answer says two things about our own access")
        return None
    others = [entry for entry in roster if entry["user_id"] != user_id and _holds_key(entry)]
    recovery, at_risk = _recovery(vault, revoking)
    if any(entry.get("status") != _REPORTED for entry in others) or recovery == _WAY_BACK:
        return None
    return _at_stake(vault, vault, user_id, bool(others), revoking, at_risk)


def _recovery(vault: Mapping[str, Any], revoking: Optional[str]) -> tuple[Optional[str], bool]:
    """What the recovery keys are worth after the reset, and whether it can revoke any of them.

    A way back only with a key that holds the current vault key and that the reset leaves alone.
    """
    if not recovery_key_labels(vault):
        return None, False
    current = vault.get("current_version")
    live = [entry for entry in vault["escrow"] if not (isinstance(entry, Mapping) and is_revoked(entry))]
    kept = [entry for entry in live if not _may_be_revoked(entry, revoking)]
    at_risk = len(kept) < len(live)
    if not kept:
        return None, at_risk
    # A revocation that cannot be read is no proof that the key still works.
    holds = any(current is not None and isinstance(entry, Mapping) and entry.get("revoked_at") is None
                and entry.get("granted_version") == current for entry in kept)
    return (_WAY_BACK if holds else _UNSURE), at_risk


def _may_be_revoked(entry: object, revoking: Optional[str]) -> bool:
    if revoking is None:
        return False
    owner = entry.get("owner_identity_id") if isinstance(entry, Mapping) else None
    # A key without a readable owner may be one of them.
    return not revoking or not owner or str(owner) == revoking


def _is_clear(entry: object) -> bool:
    """Whether a member's entry says whose it is, and whether that person has a grant."""
    if not isinstance(entry, Mapping) or type(entry.get("user_id")) is not int:
        return False
    grant = entry.get("grant")
    return grant is None or (isinstance(grant, Mapping) and bool(grant))


def _holds_key(entry: Mapping[str, Any]) -> bool:
    """By the grant; the status speaks only for an answer that does not say anything about one."""
    if "grant" in entry:
        return entry["grant"] is not None
    return entry.get("status") == "granted"


def _is_personal(row: Mapping[str, Any]) -> bool:
    """Only a vault that is plainly someone's own; anything unclear counts as a team vault."""
    return row.get("kind") == "personal" or str(row.get("scope", "")).startswith("user:")


async def _reported(
    service: Any, entry: Mapping[str, Any], user_id: Optional[int], revoking: Optional[str],
) -> Optional[VaultAtStake]:
    """A vault the service itself names; reading it tells the names and the recovery keys."""
    vault = await _read(lambda: service.vaults.fetch_vault(str(entry.get("vault_id")))) or {}
    if vault and _is_unread(vault, service):
        vault = {}
    at_risk = False
    try:
        recovery, at_risk = _recovery(vault, revoking)
        if recovery == _WAY_BACK:
            return None
    except Exception as exc:  # noqa: BLE001 - the service's own statement stands
        logger.info("Could not read a vault's recovery keys (%s)", loggable_failure(exc))
    return _at_stake(entry, vault, user_id, entry.get("others_reported") is True, revoking, at_risk)


def _members(vault: Mapping[str, Any], user_id: Optional[int]) -> list[Mapping[str, Any]]:
    roster = vault.get("roster")
    return [
        member for member in (roster if isinstance(roster, list) else [])
        if isinstance(member, Mapping) and member.get("user_id") != user_id
    ]


def _at_stake(
    named: Mapping[str, Any], vault: Mapping[str, Any], user_id: Optional[int], others_reported: bool,
    revoking: Optional[str], at_risk: bool,
) -> VaultAtStake:
    members = _members(vault, user_id)
    waiting = tuple(
        _shown(member_label(member)) for member in members if member.get("status") in _WAITING
    )
    holders = tuple(
        _shown(member_label(member)) for member in members
        if others_reported and (_holds_key(member) or member.get("status") == _REPORTED)
    )
    try:
        unsure = _recovery(vault, revoking)[0] == _UNSURE
    except Exception:  # noqa: BLE001 - a list that cannot be read may hold one
        unsure = True
    team = named.get("team")
    slug = named.get("team_slug") or (team.get("slug") if isinstance(team, Mapping) else "")
    name = named.get("name")
    word = confirm_word(name) if _shown(name) == str(name) else CONFIRM_PHRASE
    return VaultAtStake(
        vault_id=terminal_safe(named.get("vault_id")), name=_shown(name),
        confirm_word=_FALLBACK_WORD if word == CONFIRM_PHRASE else word, team=terminal_safe(slug or ""),
        waiting=waiting, others_reported=others_reported, reported_holders=holders,
        recovery_key_unsure=unsure, recovery_keys_at_risk=at_risk,
    )
