"""What the decorators accept, what a handler may return, and extra tools."""

import functools

import pytest

from servonaut_connector import Server
from servonaut_connector._errors import SetupError

FAILED = "The connector failed. Its log says where."
TOOLS = '''
[[tools]]
name = "resize"
effect = "write"
'''


async def coroutine(*_):
    return None


async def async_generator(*_):
    yield 1


def generator(*_):
    yield 1


class AsyncCallable:
    async def __call__(self, *_):
        return None


def with_tools(make_connector):
    return make_connector(capabilities=("list", "tools"), extra=TOOLS)


def register(connector, decorator, function):
    if decorator == "tool":
        return connector.tool("resize")(function)
    return getattr(connector, decorator)(function)


@pytest.mark.parametrize("decorator", ["list_servers", "server_state", "power", "tool"])
@pytest.mark.parametrize("function", [
    coroutine, async_generator, functools.partial(coroutine), AsyncCallable(),
])
def test_async_functions_are_refused(make_connector, decorator, function):
    with pytest.raises(SetupError, match="not 'async def'"):
        register(with_tools(make_connector), decorator, function)


@pytest.mark.parametrize("decorator", ["server_state", "power", "tool"])
def test_a_generator_is_refused_where_it_makes_no_sense(make_connector, decorator):
    with pytest.raises(SetupError, match="'yield'"):
        register(with_tools(make_connector), decorator, generator)


def test_the_list_function_may_yield(make_connector):
    connector = make_connector()
    assert connector.list_servers(generator) is generator


def power_answer(make_connector, function):
    connector = make_connector()
    connector.power(function)
    return connector._call("servonaut_power", {"id": "7", "action": "stop"})


@pytest.mark.parametrize("result", [False, True, 0, "refused: locked", {}, coroutine()])
def test_a_power_function_that_returns_something_is_never_accepted(
    make_connector, capsys, result,
):
    answer = power_answer(make_connector, lambda id, action: result)
    assert answer == ({"error": {"code": "internal", "message": FAILED}}, True)
    logged = capsys.readouterr().err
    assert "must return nothing" in logged and "locked" not in logged


def test_a_power_function_that_returns_none_is_accepted(make_connector):
    assert power_answer(make_connector, lambda id, action: None) == ({"accepted": True}, False)


@pytest.mark.parametrize("state", ["active", None, 1])
def test_a_state_that_is_not_one_of_the_states_is_said(make_connector, capsys, state):
    connector = make_connector()
    connector.server_state(lambda id: state)
    answer = connector._call("servonaut_server_state", {"id": "7"})
    assert answer == ({"error": {"code": "internal", "message": FAILED}}, True)
    assert "connector.states" in capsys.readouterr().err


def test_a_function_without_its_capability_is_said_at_the_start(
    make_connector, monkeypatch, capsys,
):
    from servonaut_connector import _mcp, _stdio

    monkeypatch.setattr(_stdio, "protect", lambda: None)
    monkeypatch.setattr(_mcp, "serve", lambda connector, streams: None)
    connector = make_connector(capabilities=("list",))
    connector.list_servers(lambda: [])
    connector.power(lambda id, action: None)
    connector.server_state(lambda id: "running")
    connector.run()
    logged = capsys.readouterr().err
    assert "@connector.power" in logged and "@connector.server_state" in logged


def tool_answer(make_connector, arguments, free_text=()):
    connector = with_tools(make_connector)
    seen = []

    @connector.tool("resize", free_text=free_text)
    def resize(id: str, note: str = "", tags: list = None, count: int = 1):
        seen.append(id)

    data, failed = connector._call("resize", arguments)
    return data, failed, seen


@pytest.mark.parametrize("value", [
    "7/actions/destroy", "7?force=1", "7#x", "a\\b", "%2e%2e", ".", "..", "a\nb", "a\x00", "a\x85",
])
@pytest.mark.parametrize("where", ["id", "note", "tags"])
def test_text_that_could_change_a_path_is_refused(make_connector, value, where):
    arguments = {"id": "7", where: [value] if where == "tags" else value}
    data, failed, seen = tool_answer(make_connector, arguments)
    assert failed and data["error"]["code"] == "unsupported" and not seen
    assert f"'{where}'" in data["error"]["message"]


def test_plain_text_and_numbers_pass(make_connector):
    arguments = {"id": "web-1.eu_2:x", "note": "v2.1 ... bigger", "count": 3}
    data, failed, seen = tool_answer(make_connector, arguments)
    assert not failed and seen == ["web-1.eu_2:x"]


def test_free_text_opens_one_argument(make_connector):
    data, failed, seen = tool_answer(
        make_connector, {"id": "7", "note": "a/b?c=1"}, free_text=("note",),
    )
    assert not failed
    data, failed, _ = tool_answer(make_connector, {"id": "a/b"}, free_text=("note",))
    assert failed


@pytest.mark.parametrize("free_text", [("nope",), ("count",), "note"])
def test_free_text_names_text_arguments(make_connector, free_text):
    with pytest.raises(SetupError, match="free_text"):
        tool_answer(make_connector, {"id": "7"}, free_text=free_text)


def test_optional_arguments_have_their_real_type(make_connector):
    from typing import Optional

    connector = with_tools(make_connector)

    @connector.tool("resize")
    def resize(id: str, name: str | None = None, count: Optional[int] = None):
        return {"name": name, "count": count}

    schema = connector._tool_list()["resize"][1]
    assert schema["properties"] == {
        "id": {"type": "string"}, "name": {"type": "string"}, "count": {"type": "integer"},
    }
    assert schema["required"] == ["id"]
    assert connector._call("resize", {"id": "1", "count": 2})[0] == {"name": None, "count": 2}


def test_the_public_names_are_there_for_hints():
    import servonaut_connector

    for name in ("Answer", "Api", "Auth", "RequestToSign", "SetupError"):
        assert name in servonaut_connector.__all__ and hasattr(servonaut_connector, name)
    connector_api = servonaut_connector.Connector.api
    assert "options" not in connector_api.__code__.co_varnames
    assert Server.__doc__
