"""What a yes to a vault identity does, wherever it is given."""

from __future__ import annotations

import inspect
from collections.abc import Awaitable, Callable, Mapping
from typing import Any


async def approve_if_accepted(
    client: Any, identity: Mapping[str, Any], answer: Callable[[bool], Any], *, changed: bool,
    send: Callable[[], Awaitable[None]] | None = None,
) -> bool:
    """Pin *identity* on a yes, send what the yes is for, then keep its id as approved.

    *answer* shows the safety number; only ``True`` is a yes.  When *send* fails
    the id is not kept, so the person is asked again.
    """

    async def ask(is_changed: bool) -> bool:
        accepted = answer(is_changed)
        if inspect.isawaitable(accepted):
            accepted = await accepted
        return accepted is True

    if not await client._pins.observe_if_accepted(identity, ask, changed=changed):
        return False
    if send is not None:
        await send()
    client.roster.approve(identity)
    return True
