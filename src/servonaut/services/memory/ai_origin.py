"""Marks a tool call as made by Servonaut's own AI.

Memory teammates share is read by two kinds of caller: an external MCP
client asking explicitly, and Servonaut's own AI (the hosted chat, the
bring-your-own-key chat, the relay's AI tool executor) calling the same tools
on the user's behalf. ``memory.team_memory_in_ai_context`` keeps teammates'
memory out of what Servonaut's own AI sees, so the tools need to tell the
two apart.

The mark is a context variable set by the code that runs the call, never an
argument: an argument can be written by the model.
"""
from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from typing import Any, Iterator

#: The chat destination the current tool call serves ("" when not Servonaut's own AI).
_OWN_AI_CALL: ContextVar[str] = ContextVar("servonaut_own_ai_tool_call", default="")


@contextmanager
def servonaut_ai_call(destination: str = "servonaut") -> Iterator[None]:
    """Mark the tool calls made inside this block as Servonaut's own AI's.

    *destination* is where their results go: ``"servonaut"`` (Servonaut AI,
    also the relay's AI tool executor) or the user's own provider by name.
    """
    token = _OWN_AI_CALL.set(str(destination or "servonaut"))
    try:
        yield
    finally:
        _OWN_AI_CALL.reset(token)


def is_servonaut_ai_call() -> bool:
    """Whether the current tool call is made by Servonaut's own AI."""
    return bool(_OWN_AI_CALL.get())


def team_memory_withheld(app_config: Any) -> bool:
    """Whether the current call must not be given teammates' memory.

    For Servonaut's own AI (its chats and the relay's AI tool executor) it is
    withheld unless the user accepted the current memory consent wording for
    the destination the call serves (see ``memory_consent``) and
    ``memory.team_memory_in_ai_context`` is on;
    anything unsure withholds it. External MCP clients always read it. The
    user's own notes and findings are not affected.
    """
    if not is_servonaut_ai_call():
        return False
    from servonaut.services.memory.memory_consent import MemoryScope, memory_scope

    try:
        if memory_scope(app_config, _OWN_AI_CALL.get()) is not MemoryScope.FULL:
            return True
        enabled = getattr(getattr(app_config, "memory", None), "team_memory_ai_context_enabled", None)
        return not (callable(enabled) and enabled() is True)
    except Exception:  # noqa: BLE001 — unsure means withheld
        return True
