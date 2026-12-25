"""A fault inside an agent tool never reaches the answer as raw text."""

from __future__ import annotations

import ast
import asyncio
import json
import logging
import socket
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest

from servonaut.mcp.server import _dispatch_tool
from servonaut.mcp.tools import ServonautTools
from servonaut.models.relay_messages import CommandRequest, CommandType
from servonaut.services.relay_executors import RelayExecutors
from servonaut.services.tool_failures import KnownToolError, audit_detail, tool_failure
from tests.test_ai_tool_bridge import _call, _make_bridge

_PATH = "/opt/internal/made-up/store.json"
_TOKEN = "made-up-token-value"
_FAULT = f"could not parse {_PATH} password={_TOKEN}"


def _library_error(module: str, name: str, text: str) -> Exception:
    """An error that looks like one of an optional library."""
    base = type(name, (Exception,), {"__module__": f"{module}.exceptions"})
    return type("Narrower", (base,), {"__module__": "elsewhere"})(text)


def _unseen(text: str) -> None:
    assert _PATH not in text
    assert _TOKEN not in text


@pytest.mark.parametrize("error", [
    ValueError("zone is not valid"),
    KnownToolError("the lease has no login user"),
    _library_error("botocore", "ClientError", "AccessDenied: ec2:DescribeInstances"),
    _library_error("hcloud", "APIException", "server limit reached"),
    _library_error("ovh", "APIError", "this call has not been granted"),
])
def test_a_known_error_keeps_its_text_without_a_log_entry(error, caplog):
    failure = tool_failure(error, "some_tool")

    assert (failure.text, failure.detail) == (str(error), str(error))
    assert not caplog.records


def test_a_known_text_is_scrubbed():
    failure = tool_failure(ValueError(f"refused \x1b[31m password={_TOKEN}"), "some_tool")

    assert _TOKEN not in failure.text
    assert "\x1b" not in failure.text


@pytest.mark.parametrize("error", [
    KeyError(_FAULT),
    RuntimeError(_FAULT),
    OSError(_FAULT),
    UnicodeDecodeError("utf-8", b"\xff", 0, 1, _FAULT),
    json.JSONDecodeError(_FAULT, "{", 0),
])
def test_an_unexpected_error_is_one_plain_sentence(error, caplog):
    kind = type(error).__name__

    with caplog.at_level(logging.ERROR):
        failure = tool_failure(error, "some_tool")

    assert failure.text == f"some_tool failed with an unexpected {kind}. The app's log has the details."
    assert failure.detail == kind
    assert kind in caplog.text
    assert _TOKEN not in caplog.text


def test_the_log_keeps_the_traceback_of_an_unexpected_error(caplog):
    def fail() -> None:
        raise RuntimeError(_FAULT)

    try:
        fail()
    except RuntimeError as exc:
        tool_failure(exc, "some_tool")

    assert "in fail" in caplog.text
    assert _PATH in caplog.text
    assert _TOKEN not in caplog.text


@pytest.mark.parametrize("error", [TimeoutError(_FAULT), asyncio.TimeoutError(_FAULT)])
def test_a_time_out_says_that_it_took_too_long(error):
    failure = tool_failure(error, "some_tool")

    assert failure.text.startswith("some_tool took too long (")
    assert "unexpected" not in failure.text
    _unseen(failure.text)


def _requests_error(name: str) -> Exception:
    return _library_error("requests", name, _FAULT)


@pytest.mark.parametrize("error", [
    ConnectionRefusedError(_FAULT),
    socket.gaierror(_FAULT),
    _library_error("httpx", "ConnectError", _FAULT),
    _library_error("httpx", "ConnectTimeout", _FAULT),
    _requests_error("ConnectionError"),
])
def test_a_connection_fault_says_that_nothing_was_reached(error):
    failure = tool_failure(error, "some_tool")

    assert failure.text.startswith(
        f"some_tool failed: could not reach the provider or server ({type(error).__name__})."
    )
    assert failure.detail == type(error).__name__
    _unseen(failure.text)


def test_the_audit_detail_of_an_unexpected_error_is_its_type():
    assert audit_detail(RuntimeError(_FAULT)) == "RuntimeError"


class _Tools:
    def __init__(self, error: BaseException) -> None:
        self._audit = MagicMock()
        self._error = error

    async def run_command(self, instance_id: str, command: str) -> str:
        raise self._error


def _mcp(tools: _Tools) -> str:
    arguments = {"instance_id": "web-1", "command": "ls"}
    return asyncio.run(_dispatch_tool(tools, "run_command", arguments))[0].text


def test_the_server_answers_a_fault_plainly():
    tools = _Tools(RuntimeError(_FAULT))

    text = _mcp(tools)

    assert text == "Error: run_command failed with an unexpected RuntimeError. The app's log has the details."
    assert tools._audit.log.call_args.args[4] == "exception:RuntimeError"


def test_the_server_keeps_the_text_of_a_known_error():
    tools = _Tools(ValueError("no such region"))

    assert _mcp(tools) == "tool 'run_command' failed: no such region"
    assert tools._audit.log.call_args.args[4] == "exception:ValueError: no such region"


def test_a_cancelled_call_stays_cancelled():
    with pytest.raises(asyncio.CancelledError):
        _mcp(_Tools(asyncio.CancelledError()))


@pytest.mark.asyncio
async def test_hosted_chat_answers_a_relay_fault_plainly():
    bridge, _, _, audit, _ = _make_bridge(relay_raises=RuntimeError(_FAULT))

    result = await bridge.handle_tool_call(_call(args={"instance_id": "web-1", "command": "ls"}))

    assert "run_command failed with an unexpected RuntimeError" in result.result
    _unseen(f"{result.result} {result.error} {audit.log.call_args_list}")


@pytest.mark.asyncio
async def test_hosted_chat_answers_a_local_tool_fault_plainly():
    tools = MagicMock()

    async def list_instances() -> str:
        raise RuntimeError(_FAULT)

    tools.list_instances = list_instances
    bridge, _, _, audit, _ = _make_bridge(servonaut_tools=tools)

    result = await bridge.handle_tool_call(
        _call(tool="list_instances", guard_level="readonly", args={}),
    )

    assert "list_instances failed with an unexpected RuntimeError" in result.result
    _unseen(f"{result.result} {result.error} {audit.log.call_args_list}")


@pytest.mark.asyncio
async def test_the_relay_answers_a_fault_plainly():
    executors = RelayExecutors.__new__(RelayExecutors)
    executors._run_command = AsyncMock(side_effect=RuntimeError(_FAULT))
    request = CommandRequest(
        id="r1", user_id="u1", type=CommandType.RUN_COMMAND, target_server_id="web-1",
    )

    response = await executors.execute(request)

    assert response.status == "error"
    assert "failed with an unexpected RuntimeError" in response.error_message
    _unseen(response.error_message)


def test_a_tool_block_shows_no_fault_text_and_audits_the_type():
    service = MagicMock()
    service.list_regions = AsyncMock(side_effect=KeyError(_FAULT))
    tools = ServonautTools.__new__(ServonautTools)
    tools._aws_service = service
    tools._audit = MagicMock()
    tools._guard = MagicMock()
    tools._guard.check_tool.return_value = (True, "")

    text = asyncio.run(tools.aws_list_regions())

    assert text == (
        "Error listing AWS regions: aws_list_regions failed with an unexpected "
        "KeyError. The app's log has the details."
    )
    assert tools._audit.log.call_args.args[4] == "api_error: KeyError"


def test_a_hetzner_tool_shows_no_fault_text():
    service = MagicMock()
    service.list_boxes = AsyncMock(side_effect=OSError(_FAULT))
    tools = ServonautTools.__new__(ServonautTools)
    tools._audit = MagicMock()
    tools._guard = MagicMock()
    tools._guard.check_tool.return_value = (True, "")
    tools._with_account = lambda args, account: args
    tools._hetzner_audit_account = lambda account: account
    tools._box_project = lambda account: ("main", service)
    tools._hetzner_refusal = lambda tool, audit, project: ""

    text = asyncio.run(tools._read_box_tool("list_boxes", "boxes", ""))

    assert text == (
        "Error: hetzner_list_boxes failed with an unexpected OSError. The app's log has the details."
    )
    assert tools._audit.log.call_args.args[4] == "storage_box_read_error: OSError"
    _unseen(str(tools._audit.log.call_args))


# Handlers that may render the exception as it is: (file, function).
_MAY_SHOW = {
    # Passes on the message of a Vault credential error, which is the app's own.
    ("tools.py", "_with_bastion_hop"),
}


def _rendered_names(handler: ast.ExceptHandler) -> list:
    """Lines of *handler* that turn its exception into text, outside log calls."""
    found: list = []

    def visit(node: ast.AST) -> None:
        if isinstance(node, ast.Call) and ast.unparse(node.func).startswith("logger."):
            return
        values: list = []
        if isinstance(node, ast.FormattedValue):
            values = [node.value]
        elif isinstance(node, ast.Call) and ast.unparse(node.func) in ("str", "repr", "format"):
            values = node.args
        elif isinstance(node, ast.Call) and ast.unparse(node.func).endswith(".format"):
            values = node.args + [word.value for word in node.keywords]
        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
            values = getattr(node.right, "elts", [node.right])
        if any(isinstance(v, ast.Name) and v.id == handler.name for v in values):
            found.append(node.lineno)
        for child in ast.iter_child_nodes(node):
            visit(child)

    for statement in handler.body:
        visit(statement)
    return found


def _catches_everything(handler: ast.ExceptHandler) -> bool:
    if handler.type is None:
        return True
    kinds = getattr(handler.type, "elts", [handler.type])
    return any(ast.unparse(kind) in ("Exception", "BaseException") for kind in kinds)


def _raw_renderings(source: str, file_name: str) -> list:
    functions = [
        node for node in ast.walk(ast.parse(source))
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    ]
    found = []
    for function in functions:
        for node in ast.walk(function):
            if isinstance(node, ast.ExceptHandler) and node.name and _catches_everything(node):
                if (file_name, function.name) not in _MAY_SHOW:
                    found += [f"{file_name}:{line}" for line in _rendered_names(node)]
    return sorted(set(found))


def test_no_mcp_tool_renders_an_unexpected_exception_itself():
    folder = Path(__file__).resolve().parents[1] / "src" / "servonaut" / "mcp"

    found = [
        place for path in sorted(folder.glob("*.py"))
        for place in _raw_renderings(path.read_text(encoding="utf-8"), path.name)
    ]

    assert not found, f"use tool_failure() for the exception's text: {found}"


@pytest.mark.parametrize("line", [
    'return f"failed: {e}"', "return str(e)", 'return "failed: %s" % e', 'return "{}".format(e)',
])
def test_the_guard_sees_each_way_of_rendering(line):
    source = f"def tool():\n    try:\n        pass\n    except Exception as e:\n        {line}\n"

    assert _raw_renderings(source, "made_up.py") == ["made_up.py:5"]
