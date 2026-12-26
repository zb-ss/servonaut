"""A wrong call of an agent tool is answered in plain words, on every path."""

from __future__ import annotations

import asyncio
from unittest.mock import MagicMock

import pytest

from servonaut.mcp.server import _dispatch_tool
from servonaut.mcp.tool_schemas import TOOL_SCHEMAS
from servonaut.services.chat_tools import (
    ChatToolExecutor, _value_problem, argument_problem, schema_rule_problem,
)
from servonaut.services.relay_listener import ensure_probe_error_slug
from tests.test_ai_tool_bridge import _call, _make_bridge

_SECRET = "made-up-secret-value"
_INTERNAL = ("Traceback", "keyword argument", "positional argument", "TypeError", "()")


class _Tools:
    """The tools a dispatcher looks up, with the real signature of one."""

    def __init__(self, fails: bool = False) -> None:
        self._audit = MagicMock()
        self.calls: list = []
        self._fails = fails

    async def run_command(self, instance_id: str, command: str, transport: str = "") -> str:
        self.calls.append((instance_id, command, transport))
        if self._fails:
            raise TypeError("made-up fault inside the tool")
        return "ran"


def _mcp(tools: _Tools, arguments: dict) -> str:
    return asyncio.run(_dispatch_tool(tools, "run_command", arguments))[0].text


def _refused_row(tools: _Tools) -> tuple:
    (row,) = tools._audit.log.call_args_list
    return row.args


def _plain(text: str) -> None:
    assert _SECRET not in text
    assert not [word for word in _INTERNAL if word in text]


@pytest.mark.parametrize(("arguments", "said"), [
    ({"instance_id": "web-1", "command": "ls", "shell": _SECRET}, "unknown argument shell. "),
    ({"instance_id": "web-1"}, "missing required argument command. "),
    ({"instance": _SECRET, "command": "ls"},
     "unknown argument instance; missing required argument instance_id. "),
])
def test_the_server_names_the_argument_and_the_allowed_ones(arguments, said):
    tools = _Tools()

    text = _mcp(tools, arguments)

    assert text.startswith(f"Not run: invalid arguments for run_command: {said}")
    assert "Allowed arguments: instance_id (required), command (required)" in text
    _plain(text)
    name, logged, _, allowed, reason = _refused_row(tools)
    assert (name, allowed, reason) == ("run_command", False, "invalid_arguments")
    assert logged == {"argument_names": sorted(arguments)}
    assert tools.calls == []


def test_the_server_names_a_wrong_type_without_the_value():
    tools = _Tools()

    text = _mcp(tools, {"instance_id": "web-1", "command": [_SECRET]})

    assert "command must be of type string" in text
    _plain(text)
    assert _refused_row(tools)[4] == "invalid_arguments"


def test_a_null_for_an_optional_argument_takes_the_default():
    tools = _Tools()
    assert _mcp(tools, {"instance_id": "web-1", "command": "ls", "transport": None}) == "ran"
    assert tools.calls == [("web-1", "ls", "")]


def test_a_type_error_inside_a_tool_is_not_an_argument_error():
    tools = _Tools(fails=True)

    text = _mcp(tools, {"instance_id": "web-1", "command": "ls"})

    assert "invalid arguments" not in text and "unexpected TypeError" in text
    assert _refused_row(tools)[4] == "exception:TypeError"


@pytest.mark.parametrize(("tool", "arguments", "said"), [
    ("hetzner_get_network", {"network_id": 0}, "network_id must be at least 1"),
    ("hetzner_get_firewall_action_status", {},
     "give exactly one of receipt, firewall_id"),
])
def test_the_rest_of_the_schema_is_still_checked(tool, arguments, said):
    required = TOOL_SCHEMAS[tool]["schema"].get("required", [])
    arguments = {**{name: 1 for name in required}, **arguments}
    assert argument_problem(tool, arguments, full_schema=True) is None
    assert schema_rule_problem(tool, arguments) == said


def test_the_server_takes_more_inside_an_object_than_the_schema_names():
    """A receipt comes back whole, with more than the schema lists."""
    tool = "hetzner_get_network_action_status"
    receipt = {name: "x" for name in TOOL_SCHEMAS[tool]["schema"]["properties"]["receipt"]["properties"]}
    receipt["extra"] = "x"

    problem = argument_problem(tool, {"receipt": receipt}, full_schema=True)

    assert problem is None or "unknown" not in problem
    assert "unknown argument receipt.extra" in argument_problem(tool, {"receipt": receipt})


def test_the_server_leaves_the_checking_to_the_dispatcher():
    """The SDK's own check would quote the value and skip the audit."""
    import inspect

    from servonaut.mcp import server

    assert "call_tool(validate_input=False)" in inspect.getsource(server)


def test_the_own_key_chat_names_a_missing_argument_and_records_it():
    tools = _Tools()
    executor = ChatToolExecutor(tools=tools, guard_level="dangerous")

    text = asyncio.run(executor.execute("run_command", {"instance_id": _SECRET}))

    assert "missing required argument command. Allowed arguments:" in text
    _plain(text)
    assert _refused_row(tools)[4] == "invalid_arguments"
    assert _refused_row(tools)[1] == {"argument_names": ["instance_id"]}


@pytest.mark.parametrize("fails", [False, True])
def test_the_hosted_chat_tells_a_missing_argument_from_a_fault(fails):
    async def get_server_info(instance_id: str) -> str:
        raise TypeError("made-up fault inside the tool")

    tools = MagicMock()
    tools.get_server_info = get_server_info
    bridge = _make_bridge(servonaut_tools=tools)[0]
    arguments = {"instance_id": "web-1"} if fails else {"verbose": True}

    result = asyncio.run(bridge.handle_tool_call(
        _call(tool="describe_instance", guard_level="readonly", args=arguments),
    ))

    assert result.status == "error"
    if fails:
        assert "invalid arguments" not in result.error.lower()
    else:
        assert "missing required argument instance_id" in result.error
        assert ensure_probe_error_slug(result.error).startswith("invalid_probe_args:")


@pytest.mark.parametrize(("tool", "arguments", "said"), [
    ("run_command", {"instance_id": "web-1"}, "missing required argument command. Allowed"),
    ("run_command", {"command": _SECRET}, "missing required argument instance_id. Allowed"),
    ("transfer_file", {"server_id": "web-1", "local_path": _SECRET},
     "missing required argument remote_path. Allowed"),
    ("ssh_exec_readonly", {"command": "uptime"}, "missing required argument instance_id"),
])
def test_a_relay_call_without_an_argument_is_refused_before_anyone_is_asked(
    tool, arguments, said,
):
    bridge, _, relay, audit, confirm = _make_bridge()

    result = asyncio.run(bridge.handle_tool_call(_call(tool=tool, args=arguments)))

    assert result.status == "error"
    assert f"invalid arguments for {tool}: {said}" in result.error
    _plain(result.error)
    assert "invalid_arguments" in str(audit.log.call_args)
    confirm.assert_not_awaited()
    relay.execute.assert_not_awaited()


def test_a_relay_transfer_without_a_direction_still_downloads():
    bridge = _make_bridge()[0]
    arguments = {"instance_id": "web-1", "local_path": "a", "remote_path": "b"}
    assert bridge._check_relay_arguments(_call(tool="transfer_file", args=arguments)) is None


@pytest.mark.parametrize(("value", "given"), [
    ("x", "string"), (1, "integer"), (1.5, "number"), (True, "boolean"),
    ([], "array"), ({}, "object"), (None, "null"), (b"x", None),
])
def test_types_are_named_as_json_names_them(value, given):
    # No value fits a type that asks for another one than its own.
    wanted = "boolean" if given != "boolean" else "string"

    problem = _value_problem({"type": wanted}, value, "lines")

    said = f"lines must be of type {wanted}"
    assert problem == (f"{said}, not {given}" if given else said)

