"""The stand-in: its names, the exact sign-in value and the faults of a power action."""

import base64
import json
import socket
import threading
import time

import pytest
from fake_examplecloud import FakeExampleCloud
from test_fake import LIST, TOKEN, ask

from servonaut_connector import SetupError
from servonaut_connector.testing import FakeProvider, FakeReply, running

PUBLIC = {
    "accounts", "authorization", "credential_names", "credential_in", "states", "parts", "count",
    "seed", "limit_says_wait", "refused_status", "good_status_refusal", "url", "routes",
    "account_of", "part_of", "page_of", "error", "rate_limited", "new_id", "servers", "find",
    "word", "apply_power", "reset",
}


def test_only_the_hooks_and_helpers_are_public():
    found = {name for name in dir(FakeProvider()) if not name.startswith("_")}
    assert found == PUBLIC
    for name in PUBLIC - {"url"}:
        assert name in FakeProvider.__doc__, name


def test_an_author_may_use_the_plain_words():
    class Own(FakeExampleCloud):
        def describe(self, server):
            raise AssertionError

        def answer(self, request):
            raise AssertionError

        def change(self, change):
            raise AssertionError

        def places(self):
            raise AssertionError

        def credentials(self):
            raise AssertionError

    with running(Own()) as fake:
        assert ask(fake, "/__kit__/world")[0] == 200
        assert ask(fake, LIST)[0] == 200


@pytest.mark.parametrize("name", ["_answer", "_describe", "_server", "_world"])
def test_a_private_name_of_the_stand_in_is_refused_at_the_start(name):
    taken = type("Taken", (FakeProvider,), {name: lambda self: None})
    with pytest.raises(SetupError, match=name):
        running(taken()).__enter__()


@pytest.mark.parametrize("name", ["page_limit", "scenario", "requests"])
def test_the_running_stand_in_refuses_new_attributes(name):
    with running(FakeExampleCloud()) as fake:
        with pytest.raises(AttributeError):
            setattr(fake, name, 30)
        if name == "page_limit":
            with pytest.raises(AttributeError, match="kit.fake.provider"):
                fake.page_limit = 30
        fake.provider.page_limit = 30


# -- the exact sign-in value ---------------------------------------------------


class Bearer(FakeProvider):
    accounts = ({"A_TOKEN": "made-up-token-1"}, {"A_TOKEN": "made-up-token-2"})
    credential_names = ("A_TOKEN",)
    authorization = "Bearer {A_TOKEN}"

    def routes(self, request, account):
        return FakeReply(200, {"account": account})


class Pair(Bearer):
    accounts = ({"A_USER": "someone", "A_PASSWORD": "password-123"},)
    credential_names = ("A_PASSWORD",)
    authorization = "Basic {A_USER}:{A_PASSWORD}"


def basic(pair: str) -> str:
    return "Basic " + base64.b64encode(pair.encode()).decode()


@pytest.mark.parametrize("sent, status", [
    ("Bearer made-up-token-1", 200), ("Token made-up-token-1", 401),
    ("made-up-token-1", 401), ("Bearer made-up-token-1x", 401),
    (basic("x:made-up-token-1"), 401),
])
def test_the_whole_header_is_compared(sent, status):
    with running(Bearer()) as fake:
        assert ask(fake, "/x", headers={"Authorization": sent})[0] == status
        second = ask(fake, "/x", token="made-up-token-2")
        assert json.loads(second[2]) == {"account": 1}


@pytest.mark.parametrize("sent, status", [
    (basic("someone:password-123"), 200), (basic("password-123:someone"), 401),
    (basic("other:password-123"), 401), ("Basic-ish someone:password-123", 401),
    ("Bearer someone:password-123", 401),
])
def test_the_pair_of_a_basic_sign_in_is_compared(sent, status):
    with running(Pair()) as fake:
        assert ask(fake, "/x", headers={"Authorization": sent})[0] == status


@pytest.mark.parametrize("template", ["Bearer {A_TOKNE}", "Basic {A_TOKEN}:{MORE}"])
def test_a_name_that_no_account_has_is_said_at_the_start(template):
    wrong = type("Wrong", (Bearer,), {"authorization": template})
    with pytest.raises(SetupError, match="authorization"):
        running(wrong()).__enter__()


# -- the faults of a power action ----------------------------------------------


class Tokens(FakeExampleCloud):
    """A sign-in request before the action, and a reply built after the call."""

    def routes(self, request, account):
        if request.path == "/token":
            return FakeReply(200, {"token": "short-lived"})
        if request.path == "/reboot":
            self.apply_power(account, "1000", "reboot")
            server = self.find(account, "1000")
            return FakeReply(202, {"state": server.state})
        return super().routes(request, account)


@pytest.mark.parametrize("method", ["POST", "GET"])
@pytest.mark.parametrize("name, status, done", [
    ("power_refused", 409, 0), ("power_error", 500, 1), ("power_slow", 202, 1),
])
def test_only_a_request_that_acts_is_touched(name, status, done, method):
    with running(Tokens()) as fake:
        fake.scenario(name, seconds=0.05)
        assert ask(fake, "/token", method, body=b"{}")[0] == 200
        assert ask(fake, "/reboot", method, body=b"{}")[0] == status
        assert len(fake.actions) == done
        assert ask(fake, LIST)[0] == 200


def test_a_slow_action_is_done_on_arrival():
    with running(Tokens()) as fake:
        fake.scenario("power_slow", seconds=30)
        sent = threading.Thread(
            target=lambda: ask(fake, "/reboot", "POST", body=b"{}"), daemon=True,
        )
        sent.start()
        until = time.monotonic() + 3
        while not fake.actions and time.monotonic() < until:
            time.sleep(0.02)
        assert len(fake.actions) == 1
        assert fake.requests[0]["status"] is None
        fake.provider._stopped.set()
        sent.join(5)


def test_an_action_applied_by_a_test_is_done_in_every_scenario():
    provider = FakeExampleCloud()
    with running(provider) as fake:
        fake.scenario("power_refused")
        assert provider.apply_power(0, "1000", "stop")
        assert fake.actions


def test_a_refused_route_that_catches_every_exception_is_still_refused():
    class Careless(FakeExampleCloud):
        def routes(self, request, account):
            try:
                self.apply_power(account, "1000", "stop")
            except Exception:
                pass
            return FakeReply(202, {})

    with running(Careless()) as fake:
        fake.scenario("power_refused")
        assert ask(fake, "/x", "POST", body=b"{}")[0] == 409
        assert fake.actions == []


class Polite(Tokens):
    """It refuses with status 200."""

    good_status_refusal = {"success": False}


@pytest.mark.parametrize("path, method", [("/token", "POST"), ("/anything", "GET")])
def test_the_scenario_refusal_answers_every_request(path, method):
    with running(Polite()) as fake:
        assert json.loads(ask(fake, "/__kit__/world")[2])["good_status_refusal"] is True
        fake.scenario("refusal")
        status, _headers, body = ask(fake, path, method, body=b"{}")
        assert (status, json.loads(body)) == (200, {"success": False})


@pytest.mark.parametrize("method", ["POST", "GET"])
def test_the_scenario_power_refusal_answers_only_the_action(method):
    with running(Polite()) as fake:
        fake.scenario("power_refusal")
        assert json.loads(ask(fake, "/token", method, body=b"{}")[2]) == {"token": "short-lived"}
        status, _headers, body = ask(fake, "/reboot", method, body=b"{}")
        assert (status, json.loads(body)) == (200, {"success": False})
        assert fake.actions == []


@pytest.mark.parametrize("name", ["refusal", "power_refusal"])
def test_a_refusal_scenario_needs_the_body_of_a_refusal(name):
    with running(FakeExampleCloud()) as fake:
        assert json.loads(ask(fake, "/__kit__/world")[2])["good_status_refusal"] is False
        with pytest.raises(ValueError, match="good_status_refusal"):
            fake.scenario(name)


def test_a_sign_in_is_not_delayed_by_a_slow_action():
    with running(Tokens()) as fake:
        fake.scenario("power_slow", seconds=30)
        started = time.monotonic()
        assert ask(fake, "/token", "POST", body=b"{}")[0] == 200
        assert time.monotonic() - started < 3


def test_the_stand_in_asks_for_no_computer_name(monkeypatch):
    """The answer can take half a minute, longer than `servonaut connector test` waits."""
    def looked_up(*_given):
        raise AssertionError("a name was looked up")

    for name in ("getfqdn", "gethostbyaddr"):
        monkeypatch.setattr(socket, name, looked_up)
    with running(FakeExampleCloud()) as fake:
        assert ask(fake, LIST)[0] == 200
