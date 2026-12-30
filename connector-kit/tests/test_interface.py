"""The public surface of the client and its records: options, names and what is refused."""

import base64
import time

import pytest
from conftest import Reply, listing

import servonaut_connector
from servonaut_connector import (
    Answer,
    ProviderError,
    RequestToSign,
    Server,
    SetupError,
    basic,
    bearer,
    by_cursor,
    by_link,
    signed,
)
from servonaut_connector import _calls
from servonaut_connector._api import TEST_API
from servonaut_connector._scrub import scrubber

BASE = "https://api.acme.test/v1"


@pytest.fixture
def connector(make_connector, monkeypatch):
    monkeypatch.setenv("ACME_TOKEN", "tok-0123456789")
    return make_connector()


@pytest.fixture
def api(connector):
    return connector.api(BASE, auth=bearer("token"))


def refused(call, words: str) -> None:
    with pytest.raises(SetupError, match=words):
        call()


@pytest.mark.parametrize("method", ["get", "post", "put", "patch", "delete", "items"])
def test_a_query_is_given_as_params_and_nothing_else(server, api, method):
    server.handle = lambda request: Reply(data=[])
    list(getattr(api, method)("/x", params={"timeout": 30, "skip": None}) or [])
    assert server.seen[0].query == {"timeout": "30"}
    with pytest.raises(TypeError):
        getattr(api, method)("/x", page=2)


def test_params_that_are_no_table_are_refused(api):
    refused(lambda: api.get("/x", params="page=2"), "params must be a table")


def test_a_delete_can_carry_a_body_or_a_form(server, api):
    server.handle = lambda request: Reply()
    api.delete("/x", {"force": True})
    api.delete("/x", form={"force": "1"})
    api.delete("/x")
    assert [r.body for r in server.seen] == [b'{"force": true}', b"force=1", b""]
    assert server.seen[2].headers["Content-Length"] == "0"


@pytest.mark.parametrize("reply, data", [
    (Reply(207, {"a": 1}, {"X-Mark": "no"}), {"a": 1}), (Reply(204, None, {"X-Mark": "no"}), None),
])
@pytest.mark.parametrize("method", ["get", "post"])
def test_check_gets_the_answer(server, connector, method, reply, data):
    seen = []
    api = connector.api(BASE, check=seen.append)
    server.handle = lambda request: reply
    getattr(api, method)("/x")
    (answer,) = seen
    assert isinstance(answer, Answer)
    assert (answer.status, answer.data) == (reply.status, data)
    assert answer.headers["x-mark"] == "no"


def test_the_public_names():
    for name in ("Answer", "RequestToSign", "SetupError"):
        assert name in servonaut_connector.__all__
    assert not hasattr(servonaut_connector, "SignedRequest")
    assert not hasattr(servonaut_connector, "LimitAnswer")
    assert "MutableMapping[str, str]" in str(RequestToSign.__annotations__["headers"])
    assert [name for name in vars(bearer("token")) if not name.startswith("_")] == []
    for arguments in ((), (("token",), lambda *_: None)):
        with pytest.raises((SetupError, TypeError)):
            servonaut_connector.Auth(*arguments)


@pytest.mark.parametrize("options, words", [
    ({"codes": {"422": "conflict"}}, "codes must"),
    ({"codes": {200: "conflict"}}, "codes must"),
    ({"codes": {422: "nonsense"}}, "codes must"),
    ({"codes": ["conflict"]}, "codes must"),
    ({"max_wait_seconds": None}, "max_wait_seconds must"),
    ({"max_wait_seconds": -1}, "max_wait_seconds must"),
    ({"retry_after": None}, "retry_after must"),
    ({"retry_after": ""}, "retry_after must"),
    ({"requests_per_second": -2}, "requests_per_second must"),
    ({"requests_per_second": 0}, "requests_per_second must"),
    ({"requests_per_second": "5"}, "requests_per_second must"),
    ({"paging": "page"}, "paging must"),
    ({"auth": "token"}, "auth must"),
    ({"headers": ["X-A"]}, "headers must"),
    ({"headers": {"X-A": 1}}, "headers must"),
    ({"timeout": "5"}, "timeout must"),
])
def test_a_wrong_option_is_refused_at_once(connector, options, words):
    refused(lambda: connector.api(BASE, **options), words)


def test_accepted_edges_of_the_options(connector):
    connector.api(
        BASE, max_wait_seconds=0, requests_per_second=None, codes={400: "conflict", 599: "internal"},
        headers={},
    )


def test_a_null_list_is_empty_and_a_missing_one_an_error(server, api):
    server.handle = lambda request: Reply(data={"data": {"servers": None}, "servers": None})
    assert list(api.items("/x", "servers")) == list(api.items("/x", "data.servers")) == []
    for field in ("other", "data.other", "other.servers"):
        with pytest.raises(ProviderError):
            list(api.items("/x", field))
    server.handle = lambda request: Reply(data=None)
    with pytest.raises(ProviderError):
        list(api.items("/x"))


@pytest.mark.parametrize("end", [False, 0])
def test_false_or_zero_ends_a_list_by_cursor(server, connector, end):
    api = connector.api(BASE, paging=by_cursor())
    server.handle = lambda request: Reply(data={"items": [1], "next_cursor": end})
    assert list(api.items("/x", "items")) == [1] and len(server.seen) == 1


def test_an_entry_seen_twice_is_dropped_quietly(connector):
    connector.list_servers(lambda: [Server(id="1", name="a"), Server(id="1", name="a")])
    answer = listing(connector)
    assert [item["id"] for item in answer["servers"]] == ["1"]
    assert answer["complete"] and answer["problems"] == []


def test_a_stand_in_may_name_its_own_address(server, connector):
    api = connector.api(BASE, paging=by_link("next"), auth=bearer("token"))
    server.handle = lambda request: Reply(data={
        "items": [request.query.get("p", "1")],
        "next": f"{server.url}/v1/x?p=2" if "p" not in request.query else None,
    })
    assert list(api.items("/x", "items")) == ["1", "2"]
    assert server.seen[1].headers["X-Kit-Host"] == "api.acme.test"
    server.handle = lambda request: (
        Reply(302, headers={"Location": f"{server.url}/v1/new"}) if request.path == "/v1/x"
        else Reply(data=2)
    )
    assert api.get("/x") == 2


def test_the_stand_ins_address_counts_only_in_a_test(connector, api, monkeypatch):
    monkeypatch.delenv(TEST_API, raising=False)
    with pytest.raises(ProviderError, match="another address"):
        api.get("http://127.0.0.1:9/v1/x")


def test_an_address_in_the_query_is_no_address(server, api):
    server.handle = lambda request: Reply(data=1)
    assert api.get("/x?callback=https://example.test/done") == 1
    assert server.seen[0].path == "/v1/x"


@pytest.mark.parametrize("where", ["call", "client"])
def test_a_header_given_to_the_client_is_hidden(server, connector, where):
    value = "Token run-time-secret-123456"
    api = connector.api(BASE, headers={"X-Session": value} if where == "client" else None)
    server.handle = lambda request: Reply(data=1)
    api.get("/x", headers={"X-Session": value} if where == "call" else None)
    assert "secret" not in scrubber.clean(f"said {value} and run-time-secret-123456")


def test_a_header_sent_with_every_request_is_kept_once(server, api):
    server.handle = lambda request: Reply(data=1)
    scrubber.add_passing("signature-of-one-request")
    for _ in range(50):
        api.get("/x", headers={"X-Session": "the-same-long-value-again"})
    assert scrubber.clean("signature-of-one-request") == "***"


def test_the_key_of_a_setting_is_not_quoted_back(connector):
    with pytest.raises(SetupError) as caught:
        connector.setting("a-secret-value-given-by-mistake")
    assert "secret-value" not in str(caught.value)


def test_a_secret_that_is_no_text_does_not_stop_the_connector(make_connector, monkeypatch):
    monkeypatch.setenv("ACME_TOKEN", "made-up-\udcff-token")
    make_connector()
    assert "made-up" not in scrubber.clean("made-up-\udcff-token")


@pytest.mark.parametrize("character", ["\xa0", "\u200b", "\ufeff", "\xad", "\u200e", "\ue000"])
def test_an_id_with_an_invisible_character_is_not_listed(connector, character):
    connector.list_servers(lambda: [Server(id=f"a{character}b")])
    answer = listing(connector)
    assert answer["servers"] == [] and not answer["complete"]


def test_server_takes_keywords_only():
    with pytest.raises(TypeError):
        Server("1", "web")


def test_save_takes_text_only(connector, tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    refused(lambda: connector.save("blob", b"bytes"), "takes text")


def test_the_basic_pair_is_hidden_as_it_is_sent(server, make_connector, monkeypatch):
    monkeypatch.setenv("ACME_TOKEN", "password-123")
    monkeypatch.setenv("ACME_URL", "someone@example")  # leak-guard:allow, a made-up user
    connector = make_connector()
    api = connector.api(BASE, auth=basic("url", "token"))
    server.handle = lambda request: Reply(data=1)
    api.get("/x")
    encoded = base64.b64encode(b"someone@example:password-123").decode()  # leak-guard:allow, a made-up pair
    assert scrubber.clean(encoded) == "***"


def test_the_proxy_message_names_the_system_settings(api, monkeypatch):
    monkeypatch.setenv("ALL_PROXY", "nonsense://x")
    with pytest.raises(ProviderError, match="system's proxy settings"):
        api.get("/x")


# -- one list call and one state read end in time ------------------------------


def slow_parts(connector, api, parts: int):
    def list_servers():
        for number in range(parts):
            with connector.scope(f"p{number}"):
                yield from (Server(id=item) for item in api.items("/s", "items", params={"p": number}))

    connector.list_servers(list_servers)


def test_one_list_call_ends_in_time(server, connector, api, monkeypatch):
    monkeypatch.setattr(_calls, "_CALL_SECONDS", 0.8)
    server.handle = lambda request: (
        Reply(data={"items": ["one"]}) if request.query["p"] == "0"
        else (time.sleep(2), Reply())[1]
    )
    slow_parts(connector, api, 5)
    started = time.monotonic()
    answer = connector._call("servonaut_list_servers", {})[0]
    assert time.monotonic() - started < 1.6
    assert not answer["complete"] and "next_cursor" not in answer
    assert [p["scope"] for p in answer["problems"]] == ["p1", "p2", "p3", "p4"]
    assert {p["code"] for p in answer["problems"]} == {"provider_unavailable"}
    assert len(server.seen) == 2  # nothing is sent after the end


@pytest.mark.parametrize("send", ["get", "post"])
def test_nothing_is_sent_with_almost_no_time_left(server, connector, api, send):
    """Some clocks tick every 16 ms: "a little left" can mean that the time is over."""
    connector._ends = time.monotonic() + 0.02
    with pytest.raises(ProviderError) as caught:
        getattr(api, send)("/servers/1/stop")
    assert (caught.value.code, caught.value.message) == (
        "provider_unavailable", "The API did not answer in time.",
    )
    assert server.seen == []


def test_a_state_read_ends_in_time(server, connector, api, monkeypatch):
    monkeypatch.setattr(_calls, "_CALL_SECONDS", 0.5)
    server.handle = lambda request: (time.sleep(2), Reply())[1]
    connector.server_state(lambda server_id: api.get("/x"))
    started = time.monotonic()
    answer = connector._call("servonaut_server_state", {"id": "1"})[0]
    assert answer["error"]["code"] == "provider_unavailable"
    assert time.monotonic() - started < 1.3
    server.handle = lambda request: Reply(data="running")
    assert connector._call("servonaut_server_state", {"id": "1"})[0] == {"state": "running"}


def test_the_total_is_below_the_time_the_app_waits():
    assert _calls._CALL_SECONDS == 15.0 < 20
    assert _calls._POWER_SECONDS == 25.0 < 30
