"""Servonaut's own AI reads teammates' memory through tools only with consent.

The chat's own tool calls (``get_server_memory``, ``recall_server_findings``,
``list_server_memories``, whether the own-key chat or the relay's AI tool
executor makes them) get what teams share only when the user accepted the
current memory consent wording and ``memory.team_memory_in_ai_context`` is
on. The user's own notes and findings are unchanged; an external MCP client
asking explicitly is unaffected.
"""
from __future__ import annotations

import asyncio
import json
from typing import Any, Dict

import pytest

from servonaut.services.memory.ai_origin import servonaut_ai_call
from tests.test_team_authored_readers import OWN_NEWER_OS, _mcp_tools

CONSENTS: Dict[str, Dict[str, Any]] = {
    "earlier wording": {"chat_inject_server_memory_decision": "allowed",
                        "chat_inject_server_memory": True,
                        "chat_inject_server_memory_version": 0},
    "denied": {"chat_inject_server_memory_decision": "denied",
               "chat_inject_server_memory": False},
    "unset": {"chat_inject_server_memory_decision": "unset",
              "chat_inject_server_memory": False},
}
CURRENT = {"chat_inject_server_memory_decision": "allowed", "chat_inject_server_memory": True,
           "chat_inject_server_memory_version": 2,
           "chat_inject_server_memory_destinations": ["*"]}

TEAM_TEXT = ("Team A runbook", "disk fills on Sundays", "Only team B knows")
OWN_FINDING = [{"id": "f-own", "title": "Own finding", "body": "b", "confidence": 0.9,
                "tags": [], "source": "agent", "created_at": "2026-10-01T00:00:00+00:00"}]


def _tools(consent: Dict[str, Any]):
    tools = _mcp_tools(OWN_NEWER_OS, notes="my own note", findings=OWN_FINDING)
    config = tools._config_manager.get.return_value
    for key, value in consent.items():
        setattr(config, key, value)
    tools._memory_service.recall_findings = lambda *a, **k: list(OWN_FINDING)
    tools._memory_service.list_all = lambda: []
    tools._merge_team_copies = _async(None)
    tools._without_folded_team_copies = lambda entries: _done(entries)
    return tools


def _async(value):
    async def inner(*_a, **_k):
        return value
    return inner


async def _done(value):
    return value


async def _reads(tools, own_ai: bool) -> Dict[str, str]:
    async def all_reads():
        return {
            "memory": str(await tools.get_server_memory("web-1", format="full")),
            "summary": str(await tools.get_server_memory("web-1")),
            "findings": await tools.recall_server_findings("web-1"),
        }

    if own_ai:
        with servonaut_ai_call():
            return await all_reads()
    return await all_reads()


@pytest.mark.parametrize("consent", sorted(CONSENTS))
def test_own_ai_tool_reads_get_no_team_memory_without_the_current_consent(consent):
    tools = _tools(CONSENTS[consent])
    out = asyncio.run(_reads(tools, own_ai=True))
    text = json.dumps(out)
    assert not any(t in text for t in TEAM_TEXT), consent
    tools._shared_memory_reader.read.assert_not_awaited()
    # The user's own notes and findings are read as before.
    assert "my own note" in out["memory"] and "Own finding" in out["findings"]


def test_own_ai_tool_reads_get_team_memory_with_the_current_consent():
    out = asyncio.run(_reads(_tools(CURRENT), own_ai=True))
    text = json.dumps(out)
    assert all(t in text for t in TEAM_TEXT)


def test_the_current_consent_still_needs_the_setting():
    tools = _tools(CURRENT)
    tools._config_manager.get.return_value.memory.team_memory_in_ai_context = False
    out = asyncio.run(_reads(tools, own_ai=True))
    assert not any(t in json.dumps(out) for t in TEAM_TEXT)


@pytest.mark.parametrize("consent", sorted(CONSENTS))
def test_an_external_client_still_reads_team_memory(consent):
    out = asyncio.run(_reads(_tools(CONSENTS[consent]), own_ai=False))
    assert all(t in json.dumps(out) for t in TEAM_TEXT)


@pytest.mark.parametrize("consent", ["earlier wording", "denied", "unset", "current"])
def test_the_own_ai_listing_follows_the_consent(consent):
    from unittest.mock import AsyncMock

    tools = _tools(CONSENTS.get(consent, CURRENT))
    tools._with_team_memories = AsyncMock(side_effect=lambda entries, config: _done((entries, None)))
    with servonaut_ai_call():
        asyncio.run(tools.list_server_memories())
    assert tools._with_team_memories.await_count == (1 if consent == "current" else 0)


def test_the_own_key_chat_marks_its_reads_so_the_consent_applies():
    from servonaut.services.chat_tools import ChatToolExecutor

    tools = _tools(CONSENTS["earlier wording"])
    executor = ChatToolExecutor(tools=tools, guard_level="standard")
    out = asyncio.run(executor.execute("recall_server_findings", {"instance_id": "web-1"}))
    assert "Own finding" in out and not any(t in out for t in TEAM_TEXT)
