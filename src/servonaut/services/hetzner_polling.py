"""Deadline checks shared by Cloud read-only status waits."""

from __future__ import annotations

from asyncio import sleep
from collections.abc import Awaitable, Callable
from time import monotonic


async def poll_until_deadline(
    deadline: float, check: Callable[[float], Awaitable[float | None]],
) -> None:
    """Check with the remaining budget. A check returns a delay or stops with None."""
    while (remaining := deadline - monotonic()) > 0:
        delay = await check(remaining)
        if delay is None:
            return
        if delay > 0:
            remaining = deadline - monotonic()
            if remaining <= 0:
                return
            await sleep(min(delay, remaining))
