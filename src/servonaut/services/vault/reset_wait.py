"""Waiting for the e-mail that confirms an identity reset asked for here.

The keys of the new identity exist only in this process until then, so the wait
ends on a definite answer only.  Everything else is asked again.
"""
from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable, Mapping
from typing import Any

from servonaut.services.retry_after import retry_after_seconds

from .errors import loggable_failure

logger = logging.getLogger(__name__)

#: Failed polls in a row before the person is told that the reset cannot be checked.
TROUBLE_AFTER = 3
#: Confirmations in a row that cannot be used before the wait gives up; unreachable polls do not count.
UNUSABLE_AFTER = 3
#: Polls in a row that read nothing, after the deadline, before the wait gives up.
UNREAD_AFTER = 10
#: The answers of a poll that end the wait without the new identity saved here.
OVER, EXPIRED_UNREAD, DEVICE_GONE, DROPPED = "over", "expired_unread", "device_gone", "dropped"
NOT_VERIFIED, NOT_SAVED = "not_verified", "not_saved"


async def wait_for_reset(
    poll: Callable[[], Awaitable[Any]], *, delay: Callable[[int], float],
    waiting: Callable[[], bool] = lambda: True, trouble: Callable[[bool], None] = lambda _on: None,
    sleep: Callable[[float], Awaitable[Any]] | None = None,
) -> Mapping[str, Any]:
    """Poll until the answer is no longer ``pending_reset``, and return it.

    *waiting* says whether the keys are still held; *trouble* hears when polls
    start to fail and when one answers again.
    """
    attempt = failures = 0
    while True:
        if not waiting():
            return {"state": DROPPED}
        asked = 0.0
        try:
            answer = await poll()
        except Exception as exc:  # noqa: BLE001 - not an answer: the keys stay and it is asked again
            logger.debug("Could not check on the identity reset: %s", loggable_failure(exc))
            asked = retry_after_seconds(exc) or 0.0
            failures += 1
            if failures == TROUBLE_AFTER:
                trouble(True)
        else:
            if isinstance(answer, Mapping) and answer.get("state") != "pending_reset":
                return answer
            if failures >= TROUBLE_AFTER:
                trouble(False)
            failures = 0
        await (sleep or asyncio.sleep)(max(delay(attempt), asked))
        attempt += 1
