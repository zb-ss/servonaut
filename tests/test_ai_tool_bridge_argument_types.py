"""Arguments of a Servonaut AI tool call must fit the tool's declared schema."""
from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock, MagicMock

import pytest

from servonaut.services.ai_tool_bridge import AIToolBridge, ToolCall
from servonaut.services.chat_tools import argument_problem


def _bridge(tools):
    relay = MagicMock()
    relay.is_posix_host = AsyncMock(return_value=True)
    relay.execute = AsyncMock()
    confirm = AsyncMock(return_value=True)
    auth = MagicMock()
    auth.has_dangerous_ai_tools = True
    audit = MagicMock()
    bridge = AIToolBridge(
        api_client=MagicMock(), relay_executors=relay, mcp_audit=audit,
        confirm_callback=confirm, auth_service=auth, servonaut_tools=tools,
    )
    return bridge, confirm, audit


def _call(tool, args, level="standard"):
    return ToolCall(
        tool_call_id="tc-1", tool=tool, args=args,
        guard_level=level, conversation_id="conv-1",  # type: ignore[arg-type]
    )


@pytest.mark.parametrize("tool,args", [
    ("db_setup_remove", {"instance_id": "web-1", "delete_secret": "false"}),
    ("waf_rate_rule_set", {"site": "shop-tg", "limit": 100, "remove": "false"}),
    ("waf_rate_rule_set", {"site": "shop-tg", "limit": "100"}),
])
def test_a_value_of_the_wrong_type_is_refused_before_asking_or_running(tool, args):
    tools = MagicMock()
    handler = AsyncMock(return_value="done")
    setattr(tools, tool, handler)
    bridge, confirm, audit = _bridge(tools)
    result = asyncio.run(bridge.handle_tool_call(_call(tool, args, "dangerous")))
    assert result.status == "error"
    assert "invalid arguments" in result.result
    confirm.assert_not_called()
    handler.assert_not_called()
    assert any(c.args[4] == "invalid_arguments" for c in audit.log.call_args_list)


def test_matching_arguments_still_run_and_unknown_names_reach_the_handler():
    tools = MagicMock()
    tools.db_setup_remove = AsyncMock(return_value="Removed")
    bridge, confirm, _ = _bridge(tools)
    args = {"instance_id": "web-1", "delete_secret": False, "newer_option": 1}
    result = asyncio.run(bridge.handle_tool_call(_call("db_setup_remove", args)))
    assert result.status == "ok"
    confirm.assert_awaited_once()


def test_argument_problem_can_leave_undeclared_names_to_the_handler():
    args = {"instance_id": "web-1", "other": 1}
    assert argument_problem("db_setup_remove", args) is not None
    assert argument_problem("db_setup_remove", args, allow_unknown=True) is None
    assert "boolean" in argument_problem(
        "db_setup_remove", {"instance_id": "x", "delete_secret": "false"}, allow_unknown=True,
    )


def test_a_schema_type_given_as_a_list_is_checked():
    from servonaut.services.chat_tools import _value_problem

    spec = {"type": ["string", "null"]}
    assert _value_problem(spec, "x", "a") is None
    assert _value_problem(spec, None, "a") is None
    assert "must be of type string or null" in _value_problem(spec, 5, "a")
