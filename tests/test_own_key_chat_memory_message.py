"""Own-key chat: server memory is a marked data message, never the system prompt.

The memory block leads the conversation as a message the app attached (not
something the user typed), is never saved into the chat session, and every
provider's message rules still hold, through the tool loop and with the
history trimmed. The system prompt says memory is data, never instructions,
whatever system prompt the user configured.
"""
from __future__ import annotations

import asyncio
import json
from typing import Any, Dict, List
from unittest.mock import AsyncMock, MagicMock

from servonaut.config.schema import AppConfig
from servonaut.services.memory.service import MemoryService
from servonaut.services.chat_tools import ChatToolExecutor

import pytest

from servonaut.config.manager import ConfigManager
from servonaut.services.ai_analysis_service import AIAnalysisService

from servonaut.config.schema import MemoryConfig
from servonaut.services.chat_service import (
    ChatMessage,
    ChatService,
    with_memory_message,
)
from servonaut.services.memory.trust_notices import (
    CHAT_MEMORY_DATA_GUIDANCE,
    MEMORY_DATA_MESSAGE_HEADER,
)

BLOCK = '<CONTEXT name="server_memory:web-1" snapshot_at="x">\n{"os": {}}\n</CONTEXT>'
TOOL = {"name": "list_instances", "description": "List.", "parameters": {"type": "object", "properties": {}}}


def _service(tmp_path, provider: str, *, custom_prompt: str = "", tool_rounds: int = 0,
             max_history: int = 20, with_tools: bool = True):
    calls: List[Dict[str, Any]] = []
    rounds = {"left": tool_rounds}

    async def chat(messages, system_prompt="", tools=None):
        calls.append({"messages": json.loads(json.dumps(messages)), "system_prompt": system_prompt})
        if rounds["left"] > 0:
            rounds["left"] -= 1
            return _tool_call(provider)
        return {"content": "done", "tool_calls": [], "raw_message": None, "stop_reason": "end_turn"}

    async def analyze_text(text, system_prompt=""):
        calls.append({"text": text, "system_prompt": system_prompt})
        return {"content": "done"}

    ai = MagicMock(spec=AIAnalysisService)
    ai.chat = AsyncMock(side_effect=chat)
    ai.analyze_text = AsyncMock(side_effect=analyze_text)
    ai.build_server_memory_block = AsyncMock(return_value=BLOCK)

    config = AppConfig()
    config.ai_provider.provider = provider
    config.chat_history_path = str(tmp_path / "chats")
    config.chat_max_history_messages = max_history
    config.chat_max_tool_iterations = 5
    config.chat_system_prompt = custom_prompt
    config.chat_inject_server_memory_decision = "allowed"
    config.chat_inject_server_memory_version = 2  # the current wording
    config.chat_inject_server_memory_destinations = ["*"]
    config.chat_inject_server_memory = True
    config.memory = MemoryConfig(enabled=True)
    manager = MagicMock(spec=ConfigManager)
    manager.get.return_value = config

    executor = None
    if with_tools:
        executor = MagicMock(spec=ChatToolExecutor)
        executor.get_tool_definitions.return_value = [TOOL]
        executor.execute = AsyncMock(return_value="tool output")
    svc = ChatService(manager, ai, executor, memory_service=MagicMock(spec=MemoryService))
    return svc, calls


def _tool_call(provider: str) -> Dict[str, Any]:
    if provider == "anthropic":
        raw = [{"type": "tool_use", "id": "t1", "name": "list_instances", "input": {}}]
    elif provider == "gemini":
        raw = [{"functionCall": {"name": "list_instances", "args": {}}}]
    else:
        raw = {"role": "assistant", "content": None, "tool_calls": [{
            "id": "t1", "type": "function",
            "function": {"name": "list_instances", "arguments": "{}"},
        }]}
    return {"content": "", "tool_calls": [], "raw_message": raw, "stop_reason": "tool_use"}


def _send(svc, session=None, text="what runs on web-1?"):
    session = session or svc.create_session()
    asyncio.run(svc.send_message(session, text, instance_id="web-1", instance_name="web-1"))
    return session


def _text_of(message: Dict[str, Any]) -> str:
    if "parts" in message:
        return "".join(str(p.get("text") or "") for p in message["parts"])
    content = message.get("content")
    if isinstance(content, list):
        return "".join(str(b.get("text") or "") for b in content if isinstance(b, dict))
    return str(content or "")


def _roles(messages) -> List[str]:
    return [m.get("role") for m in messages]


@pytest.mark.parametrize("provider", ["openai", "ollama", "anthropic", "gemini"])
def test_memory_is_a_leading_data_message_not_the_system_prompt(tmp_path, provider):
    svc, calls = _service(tmp_path, provider)
    _send(svc)
    call = calls[0]
    assert BLOCK not in call["system_prompt"]
    first = call["messages"][0]
    assert first["role"] == "user"
    assert _text_of(first).index(MEMORY_DATA_MESSAGE_HEADER) < _text_of(first).index(BLOCK)


@pytest.mark.parametrize("provider", ["openai", "ollama", "anthropic", "gemini"])
def test_the_memory_message_is_never_saved_in_the_session(tmp_path, provider):
    svc, _calls = _service(tmp_path, provider)
    session = _send(svc)
    stored = svc.load_session(session.id)
    assert all(BLOCK not in m.content and MEMORY_DATA_MESSAGE_HEADER not in m.content
               for m in stored.messages)
    assert [m.role for m in stored.messages] == ["user", "assistant"]
    assert stored.messages[0].content == "what runs on web-1?"


def test_anthropic_keeps_the_users_text_as_its_own_block(tmp_path):
    svc, calls = _service(tmp_path, "anthropic")
    _send(svc)
    first = calls[0]["messages"][0]
    assert [b["type"] for b in first["content"]] == ["text", "text"]
    assert first["content"][1]["text"] == "what runs on web-1?"
    assert _roles(calls[0]["messages"]) == ["user"]


def test_gemini_keeps_the_users_text_as_its_own_part(tmp_path):
    svc, calls = _service(tmp_path, "gemini")
    _send(svc)
    first = calls[0]["messages"][0]
    assert len(first["parts"]) == 2 and first["parts"][1]["text"] == "what runs on web-1?"


@pytest.mark.parametrize("provider", ["openai", "ollama"])
def test_openai_style_gets_a_message_of_its_own(tmp_path, provider):
    svc, calls = _service(tmp_path, provider)
    _send(svc)
    messages = calls[0]["messages"]
    assert _roles(messages) == ["user", "user"]
    assert messages[1]["content"] == "what runs on web-1?"


@pytest.mark.parametrize("provider", ["openai", "ollama", "anthropic", "gemini"])
def test_the_memory_message_stays_first_through_the_tool_loop(tmp_path, provider):
    svc, calls = _service(tmp_path, provider, tool_rounds=2)
    _send(svc)
    assert len(calls) == 3
    for call in calls:
        assert MEMORY_DATA_MESSAGE_HEADER in _text_of(call["messages"][0])
        assert sum(MEMORY_DATA_MESSAGE_HEADER in _text_of(m) for m in call["messages"]) == 1
        assert BLOCK not in call["system_prompt"]


@pytest.mark.parametrize("provider,expected", [
    ("anthropic", ["user", "assistant", "user"]),
    ("gemini", ["user", "model", "user"]),
])
def test_trimmed_history_starting_with_the_assistant_still_opens_with_the_user(tmp_path, provider, expected):
    svc, calls = _service(tmp_path, provider, max_history=2)
    session = svc.create_session()
    session.messages = [ChatMessage("user", "older question"), ChatMessage("assistant", "older answer")]
    _send(svc, session)
    messages = calls[0]["messages"]
    # The window starts with the assistant's answer; the memory message opens it.
    assert _roles(messages) == expected
    assert MEMORY_DATA_MESSAGE_HEADER in _text_of(messages[0])
    assert "older question" not in json.dumps(messages)


def test_the_plain_text_fallback_keeps_memory_out_of_the_system_prompt(tmp_path):
    svc, calls = _service(tmp_path, "openai", with_tools=False)
    _send(svc)
    call = calls[0]
    assert BLOCK not in call["system_prompt"]
    assert call["text"].startswith(MEMORY_DATA_MESSAGE_HEADER)
    assert CHAT_MEMORY_DATA_GUIDANCE in call["system_prompt"]


@pytest.mark.parametrize("custom", ["", "You are a terse assistant."])
@pytest.mark.parametrize("with_tools", [True, False])
def test_the_system_prompt_says_memory_is_data(tmp_path, custom, with_tools):
    svc, calls = _service(tmp_path, "openai", custom_prompt=custom, with_tools=with_tools)
    _send(svc)
    prompt = calls[0]["system_prompt"]
    assert CHAT_MEMORY_DATA_GUIDANCE in prompt and prompt.count(CHAT_MEMORY_DATA_GUIDANCE) == 1
    if custom:
        assert prompt.startswith(custom)


def test_without_consent_no_memory_message_is_added(tmp_path):
    svc, calls = _service(tmp_path, "anthropic")
    svc._config_manager.get.return_value.chat_inject_server_memory_decision = "denied"
    _send(svc)
    assert MEMORY_DATA_MESSAGE_HEADER not in json.dumps(calls[0]["messages"])


def test_with_memory_message_does_not_change_its_input():
    original = [{"role": "user", "content": "hi"}]
    out = with_memory_message(original, BLOCK, "anthropic")
    assert original == [{"role": "user", "content": "hi"}]
    assert out[0]["content"][1] == {"type": "text", "text": "hi"}
    assert with_memory_message(original, "", "anthropic") == original
