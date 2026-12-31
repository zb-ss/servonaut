"""The device an identity reset made, where this computer never saved its keys.

A reset's keys stay in memory until the e-mail is confirmed.  An installation
that was closed before that has the identity back with its recovery key or an
approval, and the reset's own device is then not in use and would be listed as
outdated.  Only the id noted here is ever retired.
"""
from __future__ import annotations

import logging
from collections.abc import Mapping
from typing import Any

from .errors import loggable_failure
from .pending_reset import pending_reset

logger = logging.getLogger(__name__)


async def forget_if_over(state: Any, client: Any, user_id: int) -> None:
    """Drop the notes of resets that expired or were cancelled; keep them where that cannot be told.

    A request without an answer may still be under way: its note stays.
    """
    try:
        notes = [note for note in state.reset_device_notes(user_id) if not state.reset_request_unanswered(note)]
        if not notes:
            return
        status = await client.status()
        identity = status.get("identity") if isinstance(status, Mapping) else None
        if not isinstance(identity, Mapping) or pending_reset(status) is not None:
            return
        for note in notes:
            if identity.get("identity_id") != note["identity_id"]:
                state.clear_reset_device_note(user_id, note["identity_id"])
    except Exception as exc:  # noqa: BLE001 - a later load asks again
        logger.debug("Could not tell what became of an identity reset: %s", loggable_failure(exc))


async def retire(state: Any, client: Any, local: Any, user_id: int) -> bool:
    """Retire the noted device once this computer holds the noted identity; never raises.

    True where a device was revoked now.

    *local* is the identity held here and *user_id* the signed-in account.
    """
    try:
        notes = state.reset_device_notes(user_id)
        if not notes or local.user_id != user_id:
            return False
        revoked, others = False, False
        for note in notes:
            if local.device.device_id != note["device_id"]:
                if local.identity_id != note["identity_id"]:
                    others = True
                    continue
                listed = await client.list_devices()
                if any(isinstance(row, Mapping) and row.get("device_id") == note["device_id"]
                       and row.get("status") == "active" for row in listed):
                    await client.revoke_device(note["device_id"], reason="retired")
                    revoked = True
            state.clear_reset_device_note(user_id, note["identity_id"])
        if others:
            await forget_if_over(state, client, user_id)
        return revoked
    except Exception as exc:  # noqa: BLE001 - the computer works without this; a later load tries again
        logger.warning("Could not retire the unused device of an identity reset: %s", loggable_failure(exc))
        return False
