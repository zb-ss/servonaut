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

_OWN_AI_CALL: ContextVar[bool] = ContextVar("servonaut_own_ai_tool_call", default=False)


@contextmanager
def servonaut_ai_call() -> Iterator[None]:
    """Mark the tool calls made inside this block as Servonaut's own AI's."""
    token = _OWN_AI_CALL.set(True)
    try:
        yield
    finally:
        _OWN_AI_CALL.reset(token)


def is_servonaut_ai_call() -> bool:
    """Whether the current tool call is made by Servonaut's own AI."""
    return _OWN_AI_CALL.get()


def team_memory_withheld(config_memory: Any) -> bool:
    """Whether the current call must not be given teammates' memory.

    True for Servonaut's own AI when ``memory.team_memory_in_ai_context`` is
    off. External MCP clients always read it.
    """
    if not is_servonaut_ai_call():
        return False
    enabled = getattr(config_memory, "team_memory_ai_context_enabled", None)
    return callable(enabled) and not enabled()
