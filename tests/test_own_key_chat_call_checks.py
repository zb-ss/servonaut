"""Own-key chat: checks on each tool call before it is shown or run.

* A command that runs without asking goes over SSH only; a call that asks
  for another transport asks first, and the dialog shows the transport.
* Arguments must fit the tool's declared schema (types, enums, names), so
  what the user approves is what runs.
* A call the user declined is not asked again in the same turn.
"""
from __future__ import annotations

import asyncio
from types import SimpleNamespace
from typing import Any, List
from unittest.mock import AsyncMock, MagicMock

from servonaut.config.schema import AppConfig

import pytest

from servonaut.config.manager import ConfigManager
from servonaut.services.ai_analysis_service import AIAnalysisService

from servonaut.config.schema import MCPConfig
from servonaut.services.chat_tools import ChatToolExecutor, argument_problem


def _tools():
    from servonaut.mcp.audit import AuditTrail
    from servonaut.mcp.tools import ServonautTools

    # Specced, so the executor can only use what the real tools offer.
    tools = MagicMock(spec=ServonautTools)
    tools._audit = MagicMock(spec=AuditTrail)
    tools.config_manager.get.return_value = SimpleNamespace(mcp=MCPConfig())
    tools.refusal = MagicMock(return_value=None)
    # The server is known to use a POSIX shell (its OS memory says so).
    tools._memory_service = MagicMock()
    tools._memory_service.is_memory_disabled.return_value = False
    tools._memory_service.stale_modules.return_value = []
    tools._memory_service.get_all_modules.return_value = {"os": {"observed": {"kernel": "Linux"}}}
    tools._find_instance = AsyncMock(return_value={"id": "web-1", "name": "web-1"})
    for name in ("run_command", "aws_call", "remember_server_finding"):
        setattr(tools, name, AsyncMock(return_value=f"{name} ran"))
    return tools


class _Asker:
    def __init__(self, answer: Any = False):
        self.answer = answer
        self.calls: List[Any] = []

    async def __call__(self, call):
        self.calls.append(call)
        return self.answer


def _run(executor, name, args, confirm=None, declined=None):
    return asyncio.run(executor.execute(
        name, args, confirm=confirm, conversation_id="s-1", declined=declined,
    ))


# ---------------------------------------------------------------------------
# Transport
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("args", [
    {"instance_id": "web-1", "command": "uptime"},
    {"instance_id": "web-1", "command": "uptime", "transport": "ssh"},
])
def test_an_unasked_command_is_pinned_to_ssh(args):
    tools = _tools()
    asker = _Asker()
    _run(ChatToolExecutor(tools=tools, guard_level="standard"), "run_command", args, asker)
    assert asker.calls == []
    assert tools.run_command.await_args.kwargs["transport"] == "ssh"


@pytest.mark.parametrize("transport", ["auto", "ssm"])
def test_another_transport_asks_and_the_dialog_shows_it(transport):
    tools = _tools()
    asker = _Asker(False)
    args = {"instance_id": "web-1", "command": "uptime", "transport": transport}
    _run(ChatToolExecutor(tools=tools, guard_level="standard"), "run_command", args, asker)
    [call] = asker.calls
    assert call.args["transport"] == transport
    assert transport in call.confirm_note
    tools.run_command.assert_not_awaited()


def test_an_approved_command_runs_with_the_transport_the_dialog_showed():
    tools = _tools()
    asker = _Asker(True)
    args = {"instance_id": "web-1", "command": "systemctl restart app"}
    _run(ChatToolExecutor(tools=tools, guard_level="dangerous"), "run_command", args, asker)
    [call] = asker.calls
    assert call.args["transport"] == "auto"
    assert tools.run_command.await_args.kwargs == call.args


# ---------------------------------------------------------------------------
# Arguments against the schema
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("args,expected", [
    ({"service": "ec2", "operation": "describe_instances", "mutate": "false"}, "mutate must be of type boolean"),
    ({"service": "ec2", "operation": "describe_instances", "max_items": "5"}, "max_items must be of type integer"),
    ({"service": "ec2", "operation": "describe_instances", "max_items": True}, "max_items must be of type integer"),
    ({"service": "ec2", "operation": "describe_instances", "params": "x"}, "params must be of type object"),
    ({"service": "ec2", "operation": "describe_instances", "dry": 1}, "unknown argument dry"),
])
def test_arguments_that_do_not_fit_the_schema_are_named(args, expected):
    assert expected in argument_problem("aws_call", args)


def test_arguments_that_fit_pass():
    assert argument_problem("aws_call", {"service": "ec2", "operation": "describe_instances",
                                         "mutate": False, "max_items": 5, "params": {}}) is None
    assert argument_problem("run_command", {"instance_id": "w", "command": "c", "transport": "x"}) \
        == "transport must be one of 'auto', 'ssh', 'ssm'"
    assert argument_problem("remember_server_finding", {"instance_id": "w", "tags": ["a", 1]}) \
        == "tags[1] must be of type string, not integer"


@pytest.mark.parametrize("args", [
    {"service": "ec2", "operation": "describe_instances", "mutate": "false"},
    {"service": "ec2", "operation": "describe_instances", "unexpected": True},
])
def test_a_call_with_bad_arguments_is_neither_asked_nor_run(args):
    tools = _tools()
    asker = _Asker(True)
    result = _run(ChatToolExecutor(tools=tools, guard_level="dangerous"), "aws_call", args, asker)
    assert result.startswith("Not run: invalid arguments for aws_call")
    assert asker.calls == []
    tools.aws_call.assert_not_awaited()


# ---------------------------------------------------------------------------
# A declined call is not asked again in the turn
# ---------------------------------------------------------------------------

NOTE = {"instance_id": "web-1", "title": "Disk nearly full", "body": "92%"}


def test_a_declined_call_is_refused_without_asking_again():
    tools = _tools()
    executor = ChatToolExecutor(tools=tools, guard_level="standard")
    asker = _Asker(False)
    declined: set = set()
    first = _run(executor, "remember_server_finding", dict(NOTE), asker, declined)
    again = _run(executor, "remember_server_finding", dict(NOTE), asker, declined)
    assert first.startswith("Not run: the user declined")
    assert again.startswith("Not run: the user already declined this exact")
    assert len(asker.calls) == 1
    reasons = [c.args[4] for c in tools._audit.log.call_args_list]
    assert reasons == ["user_declined", "declined_earlier_in_turn"]
    # A different call still asks.
    _run(executor, "remember_server_finding", {**NOTE, "body": "95%"}, asker, declined)
    assert len(asker.calls) == 2
    tools.remember_server_finding.assert_not_awaited()


def test_a_call_that_could_not_be_asked_is_asked_next_time():
    tools = _tools()
    executor = ChatToolExecutor(tools=tools, guard_level="standard")
    declined: set = set()
    _run(executor, "remember_server_finding", dict(NOTE), None, declined)
    asker = _Asker(True)
    assert _run(executor, "remember_server_finding", dict(NOTE), asker, declined) \
        == "remember_server_finding ran"


def test_the_chat_loop_keeps_the_declined_calls_for_one_turn(tmp_path):
    from servonaut.services.chat_service import ChatService

    tools = _tools()
    executor = ChatToolExecutor(tools=tools, guard_level="standard")
    call = {"id": "t1", "type": "function", "function": {
        "name": "remember_server_finding",
        "arguments": '{"instance_id": "web-1", "title": "t", "body": "b"}',
    }}
    turn = {"content": "", "stop_reason": "tool_use",
            "raw_message": {"role": "assistant", "content": None, "tool_calls": [call]}}
    replies = iter([turn, turn, {"content": "done", "stop_reason": "end_turn", "raw_message": None},
                    turn, {"content": "done", "stop_reason": "end_turn", "raw_message": None}])

    async def chat(messages, system_prompt="", tools=None):
        return next(replies)

    ai = MagicMock(spec=AIAnalysisService)
    ai.chat = AsyncMock(side_effect=chat)
    config = AppConfig()
    config.ai_provider.provider = "openai"
    config.chat_history_path = str(tmp_path)
    config.chat_max_history_messages = 20
    config.chat_max_tool_iterations = 5
    config.chat_system_prompt = ""
    manager = MagicMock(spec=ConfigManager)
    manager.get.return_value = config
    svc = ChatService(manager, ai, executor)
    session = svc.create_session()
    asker = _Asker(False)
    asyncio.run(svc.send_message(session, "save it", confirm_tool=asker))
    assert len(asker.calls) == 1  # the repeat in the same turn was not asked
    asyncio.run(svc.send_message(session, "save it now", confirm_tool=asker))
    assert len(asker.calls) == 2  # a new turn asks again


def test_null_options_and_whole_floats_are_tidied_but_strings_are_not():
    from servonaut.services.chat_tools import argument_problem, tidy_arguments

    tidied = tidy_arguments(
        "recall_server_findings",
        {"instance_id": "web-1", "tags": None, "limit": 5.0},
    )
    assert tidied == {"instance_id": "web-1", "limit": 5} and type(tidied["limit"]) is int
    assert argument_problem("recall_server_findings", tidied) is None
    # A required argument stays, so it is still reported; text is never coerced.
    assert tidy_arguments("recall_server_findings", {"instance_id": None}) == {"instance_id": None}
    assert argument_problem("recall_server_findings", {"instance_id": None})
    for wrong in ({"instance_id": "web-1", "limit": 5.5}, {"instance_id": "web-1", "limit": "5"}):
        assert argument_problem("recall_server_findings", tidy_arguments("recall_server_findings", wrong))
