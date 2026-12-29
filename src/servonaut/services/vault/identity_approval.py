"""What a yes to a vault identity does, wherever it is given."""

from __future__ import annotations

import inspect
from collections.abc import Awaitable, Callable, Mapping
from typing import Any


def keeping_a_no(answer: Callable[..., Any]) -> Callable[..., Awaitable[Any]]:
    """*answer*, except that a safety number that got a no is not shown again."""
    refused: set[tuple[Any, str, str]] = set()

    async def asked(entry: Mapping[str, Any], number: str, changed: bool) -> Any:
        key = (entry.get("user_id"), str((entry.get("identity") or {}).get("identity_id")), number)
        if key in refused:
            return False
        accepted = answer(entry, number, changed)
        if inspect.isawaitable(accepted):
            accepted = await accepted
        if accepted is not True:
            refused.add(key)
        return accepted

    return asked


def given_already(approved: list[Mapping[str, Any]], entry: Mapping[str, Any]) -> bool:
    """Whether the yes for this very identity was given and sent among *approved* rows."""
    def named(row: Mapping[str, Any]) -> tuple[Any, ...]:
        identity = row.get("identity") or {}
        return row.get("user_id"), identity.get("identity_id"), identity.get("fingerprint")

    return any(named(row) == named(entry) for row in approved)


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
    client.note_compared(identity)
    return True
