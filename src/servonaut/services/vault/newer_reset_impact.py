"""What the recovery keys of a team vault of the newer format are worth after an identity reset.

Only the verified read decides.  A key counts as a way back when nothing this
computer knows speaks against it; anything else is in doubt, and says why.
"""
from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable
from typing import Any

from . import recovery_setup, upgrade
from .errors import loggable_failure
from .identity_keys import OwnRecord
from .recovery_key_v2 import require_no_rotation_owed
from .removed_keys import Revocation, excluded_ids, live_keys, listed_rows, revocation

# Why a listed recovery key is not counted as a way back.
OWNER_ONLY, OWN_KEYS, UNCONFIRMED = "owner_only", "own_keys", "unconfirmed"
WAY_BACK, UNSURE = "way_back", "unsure"

logger = logging.getLogger(__name__)

OwnKeys = Callable[[recovery_setup.Case], Awaitable[bool]]


def own_keys_once() -> OwnKeys:
    """Whether the own keys are published, asked once for all vaults of one warning."""
    asked: list[Any] = []

    async def published(case: recovery_setup.Case) -> bool:
        if not asked:
            try:
                record, _exposed = await upgrade._own_record(case.client, case.me)
                asked.append(record is OwnRecord.PUBLISHED)
            except Exception as exc:  # noqa: BLE001 - not knowing this says nothing about the vault
                logger.info("Could not read the own published keys (%s)", loggable_failure(exc))
                asked.append(None)
        if asked[0] is None:
            raise LookupError("the own published keys could not be read")
        return asked[0]

    return published


async def judge(
    case: recovery_setup.Case, revoking: str | None, published: OwnKeys,
) -> tuple[str | None, bool, str]:
    """``(state, at_risk, doubt)``: way back, unsure or nothing to speak of.

    *revoking* is the identity whose recovery keys the reset may remove, ``""``
    when it cannot be named and ``None`` when it removes none.
    """
    listed = [row for row in listed_rows(case.vault) if revocation(row) is not Revocation.REMOVED]
    if not listed:
        return None, False, ""
    proven = case.proven()
    at_risk = {row.get("escrow_id") for row in listed if _may_be_removed(row.get("owner_identity_id"), revoking)}
    at_risk |= {key.escrow_id for key in proven if _may_be_removed(key.owner_identity_id, revoking)}
    if all(row.get("escrow_id") in at_risk for row in listed):
        return None, True, ""
    if not case.is_owner:
        return UNSURE, bool(at_risk), OWNER_ONLY
    state, vault_id = case.client._state, case.vault_id
    barred = excluded_ids(case.client, vault_id) | set(state.refused_recovery_removals(vault_id))
    live = {row.get("escrow_id") for row in live_keys(case.vault)}
    usable = [key for key in proven if key.escrow_id in live - barred - at_risk]
    if not usable or _change_owed(case):
        return UNSURE, bool(at_risk), UNCONFIRMED
    try:
        if not await published(case):
            return UNSURE, bool(at_risk), OWN_KEYS
    except LookupError:
        return UNSURE, bool(at_risk), UNCONFIRMED
    return WAY_BACK, bool(at_risk), ""


def _may_be_removed(owner: Any, revoking: str | None) -> bool:
    # A key without a readable owner may be one of them.
    return revoking is not None and (not revoking or not owner or str(owner) == revoking)


def _change_owed(case: recovery_setup.Case) -> bool:
    state, vault_id = case.client._state, case.vault_id
    for note in (state.rotation_owed(vault_id, case.me.user_id),
                 state.removal_rotation_owed(vault_id, case.me.user_id)):
        try:
            require_no_rotation_owed(note, case.chain)
        except Exception:  # noqa: BLE001 - any refusal means it is not settled
            return True
    return False
