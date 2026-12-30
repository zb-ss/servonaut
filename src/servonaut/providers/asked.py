"""Whether the listing that is being made is one the user asked for.

A provider that holds back after failures may try once more then. The mark
follows the call into what it starts, so no signature has to carry it.
"""

from __future__ import annotations

from contextvars import ContextVar
from typing import Any, Awaitable

ASKED_BY_USER: ContextVar[bool] = ContextVar("servonaut_asked_by_user", default=False)


async def asked_by_user(work: Awaitable) -> Any:
    """Await *work* as something the user asked for."""
    token = ASKED_BY_USER.set(True)
    try:
        return await work
    finally:
        ASKED_BY_USER.reset(token)
