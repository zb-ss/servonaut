import json
import threading
import time

import pytest
from conftest import listing

from servonaut_connector import ProviderError, Server


def servers(count: int, **fields):
    return (Server(id=str(number), name=f"web-{number}", **fields) for number in range(count))


def list_tool(connector, cursor=None):
    return connector._call("servonaut_list_servers", {"cursor": cursor} if cursor else {})


@pytest.mark.parametrize("count, pages", [(0, 1), (499, 1), (500, 2), (501, 2), (1203, 3)])
def test_pages_of_at_most_500_with_fresh_cursors(make_connector, count, pages):
    connector = make_connector()
    connector.list_servers(lambda: servers(count))
    seen, cursors, cursor = [], [], None
    while True:
        page, failed = list_tool(connector, cursor)
        assert not failed and len(page["servers"]) <= 500 and page["complete"]
        seen += [item["id"] for item in page["servers"]]
        cursor = page.get("next_cursor")
        if cursor is None:
            break
        cursors.append(cursor)
    assert seen == [str(number) for number in range(count)]
    assert len(cursors) == len(set(cursors)) == pages - 1


def test_a_page_of_large_records_stays_below_the_message_limit(make_connector):
    connector = make_connector()
    tags = {f"key-{number}": "v" * 1000 for number in range(50)}
    connector.list_servers(lambda: servers(200, tags=tags))
    page, _ = list_tool(connector)
    assert len(json.dumps(page)) < 3_000_000 and page["next_cursor"]
    assert len(listing(connector)["servers"]) == 200


def test_an_unknown_cursor_and_the_fifth_open_listing(make_connector):
    connector = make_connector()
    connector.list_servers(lambda: servers(600))
    first = [list_tool(connector)[0]["next_cursor"] for _ in range(5)]
    assert list_tool(connector, first[0])[0]["error"]["code"] == "conflict"
    assert not list_tool(connector, first[1])[1]
    assert list_tool(connector, "nonsense")[0]["error"]["code"] == "conflict"
    assert list_tool(connector, first[1])[0]["error"]["code"] == "conflict"  # used once


def parts(connector, failures: dict):
    def list_servers():
        for part in ("a", "b"):
            with connector.scope(part):
                if part in failures:
                    raise failures[part]
                yield Server(id=part)

    connector.list_servers(list_servers)
    return listing(connector)


def test_a_failed_part_makes_the_listing_incomplete_and_is_named(make_connector):
    result = parts(make_connector(), {"b": ProviderError("provider_unavailable", "Down.")})
    assert [item["id"] for item in result["servers"]] == ["a"]
    assert result["complete"] is False
    assert result["problems"] == [
        {"scope": "b", "code": "provider_unavailable", "message": "Down."},
    ]


@pytest.mark.parametrize("code", ["auth_failed", "rate_limited", "invalid_settings"])
def test_an_error_of_the_account_fails_the_listing(make_connector, code):
    result = parts(make_connector(), {"b": ProviderError(code, "No.", 60)})
    assert result == {"error": {"code": code, "message": "No.", "retry_after_seconds": 60.0}}


def test_when_every_part_fails_the_listing_fails_with_the_first_error(make_connector):
    failures = {
        "a": ProviderError("permission_denied", "First."),
        "b": ProviderError("provider_unavailable", "Second."),
    }
    result = parts(make_connector(), failures)
    assert result == {"error": {"code": "permission_denied", "message": "First."}}


def test_an_empty_part_that_worked_is_not_a_failed_listing(make_connector):
    connector = make_connector()

    def list_servers():
        with connector.scope("empty"):
            yield from ()
        with connector.scope("down"):
            raise ProviderError("provider_unavailable", "Down.")

    connector.list_servers(list_servers)
    result = listing(connector)
    assert result["servers"] == [] and result["complete"] is False


def test_a_failure_on_a_later_page_fails_the_listing(make_connector):
    connector = make_connector()

    def list_servers():
        yield from servers(700)
        raise ProviderError("provider_unavailable", "Down.")

    connector.list_servers(list_servers)
    first, failed = list_tool(connector)
    assert not failed
    second, failed = list_tool(connector, first["next_cursor"])
    assert failed and second["error"]["code"] == "provider_unavailable"


def test_a_problem_after_the_first_page_still_arrives(make_connector):
    connector = make_connector()

    def list_servers():
        yield from servers(700)
        with connector.scope("late"):
            raise ProviderError("not_found", "Gone.")

    connector.list_servers(list_servers)
    result = listing(connector)
    assert result["complete"] is False and result["problems"][0]["scope"] == "late"


def test_a_list_instead_of_a_generator_works_too(make_connector):
    connector = make_connector()
    connector.list_servers(lambda: list(servers(2)))
    assert len(listing(connector)["servers"]) == 2


@pytest.mark.parametrize("given", [None, "web-1", [{"id": "1"}]])
def test_something_that_is_not_servers_is_a_failure(make_connector, given):
    connector = make_connector()
    connector.list_servers(lambda: given)
    assert listing(connector)["error"]["code"] == "internal"


def test_long_values_are_cut_and_tags_beyond_the_limits_left_out(make_connector):
    connector = make_connector()
    tags = {f"k{number}": "v" for number in range(101)} | {"big": "x" * 2000}
    connector.list_servers(lambda: [Server(id="1", name="n" * 300, region="r" * 200, tags=tags)])
    record = listing(connector)["servers"][0]
    assert len(record["name"]) == 255 and len(record["region"]) == 128
    assert len(record["tags"]) == 100 and "big" not in record["tags"]


def test_one_author_call_at_a_time_but_describe_never_waits(make_connector):
    connector = make_connector()
    running, order, release = threading.Event(), [], threading.Event()

    def list_servers():
        running.set()
        release.wait(5)
        order.append("list done")
        return []

    connector.list_servers(list_servers)
    connector.server_state(lambda server_id: order.append("state") or "running")
    first = threading.Thread(target=list_tool, args=(connector,))
    first.start()
    assert running.wait(5)
    second = threading.Thread(
        target=connector._call, args=("servonaut_server_state", {"id": "1"}),
    )
    second.start()
    assert connector._call("servonaut_describe", {})[0]["version"] == "1.2.3"
    time.sleep(0.1)
    assert order == []
    release.set()
    first.join(5)
    second.join(5)
    assert order == ["list done", "state"]


@pytest.mark.parametrize("bad", ["../other", "1?x=2", "1#a", "a/../b", "%2e%2e", "1 2", ""])
def test_an_id_that_could_change_the_path_never_reaches_the_author(make_connector, bad):
    connector = make_connector()
    reached = []
    connector.power(lambda server_id, action: reached.append(server_id))
    answer, failed = connector._call("servonaut_power", {"id": bad, "action": "stop"})
    assert failed and answer["error"]["code"] == "not_found" and reached == []


def test_an_undeclared_action_is_unsupported(make_connector):
    connector = make_connector(capabilities=("list", "power.start"))
    reached = []
    connector.power(lambda server_id, action: reached.append(action))
    answer, failed = connector._call("servonaut_power", {"id": "1", "action": "reboot"})
    assert failed and answer["error"]["code"] == "unsupported" and reached == []
    assert connector._call("servonaut_power", {"id": "1", "action": "start"}) == (
        {"accepted": True}, False,
    )
    assert connector._call("servonaut_server_state", {"id": "1"})[0]["error"]["code"] == (
        "unsupported"
    )


def test_extra_tools(make_connector):
    extra = '[[tools]]\nname = "resize"\neffect = "write"\n'
    connector = make_connector(capabilities=("list", "tools"), extra=extra)

    @connector.tool("resize")
    def resize(id: str, size: int = 1) -> str:
        """Change the size."""
        return f"{id}:{size}"

    description, schema, effect = connector._tool_list()["resize"]
    assert (description, effect, schema["required"]) == ("Change the size.", "write", ["id"])
    assert schema["properties"]["size"] == {"type": "integer"}
    assert connector._call("resize", {"id": "a", "size": 2}) == ({"result": "a:2"}, False)
    for wrong in ({}, {"id": 1}, {"id": "a", "more": 1}):
        assert connector._call("resize", wrong)[0]["error"]["code"] == "unsupported"


@pytest.mark.parametrize("delay, expected", [(0.0, 1), (0.03, 2)])
def test_a_slow_listing_answers_with_what_it_has(make_connector, monkeypatch, delay, expected):
    from servonaut_connector import _listing

    monkeypatch.setattr(_listing, "FILL_SECONDS", 0.1)
    connector = make_connector()
    read = []

    def list_servers():
        for number in range(30):
            time.sleep(delay)
            read.append(number)
            yield Server(id=str(number) if number % 7 else f"no {number}")

    connector.list_servers(list_servers)
    result = listing(connector)
    assert result["pages"] >= expected
    assert [item["id"] for item in result["servers"]] == [
        str(n) for n in range(30) if n % 7
    ]
    assert read == list(range(30))


def test_an_id_that_comes_twice_is_said_and_listed_once(make_connector):
    connector = make_connector()

    @connector.list_servers
    def list_servers():
        yield from servers(3)
        yield Server(id="0", name="another")

    answer = listing(connector)
    assert [item["id"] for item in answer["servers"]] == ["0", "1", "2"]
    assert answer["complete"] is False
    (problem,) = answer["problems"]
    assert problem["message"] == "1 server is not listed: its id is listed already."
