"""A power action must never read as "nothing happened" when it may have been carried out."""

import time

import pytest
from conftest import Reply

from servonaut_connector import ProviderError, _calls, bearer, signed

BASE = "https://api.acme.test/v1"
UNSURE = "It is not known whether the change was carried out. Check that before you try again."


@pytest.fixture
def connector(make_connector, monkeypatch):
    monkeypatch.setenv("ACME_TOKEN", "tok-0123456789")
    return make_connector()


def power(connector, handler, **options):
    api = connector.api(BASE, auth=bearer("token"), **options)
    connector.power(lambda server_id, action: handler(api))
    return connector._call("servonaut_power", {"id": "7", "action": "reboot"})[0]


def post(api):
    api.post("/reboot")


def taken_then(reply):
    """The change is accepted; every read after it gets ``reply``."""
    return lambda request: Reply(202, {"action": {}}) if request.method == "POST" else reply


@pytest.mark.parametrize("reply", [
    Reply(200, b"<html>maintenance</html>"), Reply(200, b"  \n<!doctype html>"),
    Reply(200, b"Blocked", {"Content-Type": "text/html; charset=utf-8"}),
    Reply(200, b'{"action": '), Reply(202, b"[1,"), Reply(200, b'"cut'),
    Reply(200, b"x" * 500),
    Reply(301, headers={"Location": "/v1/actions/1"}),
    Reply(302, headers={"Location": "/v1/actions/1"}),
    Reply(303, headers={"Location": "/v1/actions/1"}),
    Reply(500), Reply(502), Reply(503), Reply(504),
])
def test_an_answer_that_leaves_the_outcome_open_says_so(server, connector, reply):
    server.handle = lambda request: reply
    error = power(connector, post)["error"]
    assert error["message"].endswith(UNSURE), error
    assert len(server.seen) == 1


@pytest.mark.parametrize("reply", [
    Reply(202, b"OK"), Reply(200, b"accepted\n", {"Content-Type": "text/plain"}), Reply(204),
])
def test_short_plain_text_is_accepted(server, connector, reply):
    server.handle = lambda request: reply
    assert power(connector, post) == {"accepted": True}


@pytest.mark.parametrize("status", [307, 308, 400, 403, 409, 422])
def test_a_clear_refusal_stays_a_plain_one(server, connector, status):
    server.handle = lambda request: Reply(status)
    error = power(connector, post)["error"]
    assert error["message"].startswith(f"The API answered {status}")
    assert "not known" not in error["message"]


def reads_the_answer(api):
    api.post("/reboot")["action"]["id"]


def returns_the_answer(api):
    return api.post("/reboot")


def confirms(api):
    api.post("/reboot")
    api.get("/actions/1")


def reraises(api):
    api.post("/reboot")
    try:
        api.get("/actions/1")
    except ProviderError:
        raise


def reads_a_setting(api):
    api.post("/reboot")
    api._connector.setting("regions")[0]


def asks_elsewhere(api):
    api.post("/reboot")
    api.get("https://other.acme.test/x")


def swallows_a_lost_change(api):
    try:
        api.post("/slow")
    except ProviderError:
        {}["action"]


@pytest.mark.parametrize("handler", [
    reads_the_answer, returns_the_answer, confirms, reraises, reads_a_setting, asks_elsewhere,
])
def test_a_failure_after_an_accepted_change_says_not_known(server, connector, handler, capsys):
    server.handle = taken_then(Reply(503, headers={"Retry-After": "9"}))
    error = power(connector, handler)["error"]
    assert error["message"].endswith(UNSURE), error
    assert error["message"].count(UNSURE) == 1
    assert "retry_after_seconds" not in error


def test_the_mistake_of_a_returned_value_is_logged(server, connector, capsys):
    server.handle = taken_then(Reply(200))
    assert power(connector, returns_the_answer)["error"]["code"] == "internal"
    assert "must return nothing" in capsys.readouterr().err


def test_a_failure_after_a_lost_change_says_not_known(server, connector):
    server.handle = lambda request: Reply(500)
    assert power(connector, swallows_a_lost_change)["error"]["message"].endswith(UNSURE)


def test_an_error_the_author_raises_on_purpose_stays_as_it_is(server, connector):
    def refuses(api):
        api.post("/reboot")
        raise ProviderError("conflict", "The server is locked.")

    server.handle = taken_then(Reply(200))
    assert power(connector, refuses)["error"] == {
        "code": "conflict", "message": "The server is locked.",
    }


def test_a_check_that_refuses_stays_and_one_that_breaks_says_not_known(server, connector):
    def refuses(answer):
        raise ProviderError("conflict", "No.")

    server.handle = lambda request: Reply(202, {})
    assert power(connector, post, check=refuses)["error"]["message"] == "No."
    server.handle = lambda request: Reply(204)
    broken = power(connector, post, check=lambda answer: answer.data.get("errors"))
    assert broken["error"]["message"].endswith(UNSURE)


def test_polling_into_the_total_says_not_known(server, connector, monkeypatch):
    monkeypatch.setattr(_calls, "_POWER_SECONDS", 0.4)

    def polls(api):
        api.post("/reboot")
        while True:
            api.get("/actions/1")
            time.sleep(0.1)

    server.handle = taken_then(Reply(data={}))
    assert power(connector, polls)["error"]["message"].endswith(UNSURE)


def test_the_note_of_a_change_ends_with_the_call(server, connector):
    server.handle = taken_then(Reply(503))
    assert power(connector, confirms)["error"]["message"].endswith(UNSURE)
    server.handle = lambda request: Reply(409)
    api = connector._apis[0]
    api._reset()
    connector.power(lambda server_id, action: api.get("/x"))
    error = connector._call("servonaut_power", {"id": "7", "action": "stop"})[0]["error"]
    assert error["message"] == "The API answered 409."


def test_signing_in_is_not_the_change(server, make_connector, monkeypatch):
    monkeypatch.setenv("ACME_TOKEN", "tok-0123456789")
    connector = make_connector()
    login = connector.api(BASE)

    def sign(request):
        login.post("/token")

    api = connector.api(BASE, auth=signed(sign))
    server.handle = lambda request: Reply(200) if request.path == "/v1/token" else Reply(409)
    connector.power(lambda server_id, action: api.post("/reboot"))
    error = connector._call("servonaut_power", {"id": "7", "action": "stop"})[0]["error"]
    assert error["message"] == "The API answered 409."
