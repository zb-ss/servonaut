import base64
import contextlib
import email.utils
import hashlib
import hmac
import json
import socket
import sys
import threading
import time

import pytest
from conftest import Reply

from servonaut_connector import ProviderError, Server, basic, bearer, header, signed
from servonaut_connector._api import TEST_API, TEST_HOST_HEADER
from servonaut_connector._errors import SetupError

BASE = "https://api.acme.test/v1"


@pytest.fixture
def connector(make_connector, monkeypatch):
    monkeypatch.setenv("ACME_TOKEN", "tok-0123456789")
    return make_connector()


@pytest.fixture
def api(connector):
    return connector.api(BASE, auth=bearer("token"))


def fails(call) -> ProviderError:
    with pytest.raises(ProviderError) as caught:
        call()
    return caught.value


def test_a_request_goes_to_the_test_address_and_names_the_real_host(server, api):
    server.handle = lambda request: Reply(data={"ok": 1})
    assert api.get("/servers", region="a", skip=None) == {"ok": 1}
    seen = server.seen[0]
    assert (seen.path, seen.query) == ("/v1/servers", {"region": "a"})
    assert seen.headers[TEST_HOST_HEADER] == "api.acme.test"
    assert seen.headers["Authorization"] == "Bearer tok-0123456789"


def test_a_query_written_in_the_path_is_kept(server, api):
    server.handle = lambda request: Reply(data={})
    api.get("/servers?kind=vm")
    api.get("/servers?kind=vm", page=2)
    assert [r.query for r in server.seen] == [{"kind": "vm"}, {"kind": "vm", "page": "2"}]


@pytest.mark.parametrize("status, code", [
    (401, "auth_failed"), (403, "permission_denied"), (404, "not_found"), (409, "conflict"),
    (423, "conflict"), (429, "rate_limited"), (500, "provider_unavailable"),
    (503, "provider_unavailable"), (400, "internal"), (422, "internal"),
])
def test_status_to_code_with_fixed_words(server, api, status, code):
    server.handle = lambda request: Reply(status, {"error": "bad tok-0123456789 sig"})
    error = fails(lambda: api.get("/servers"))
    assert error.code == code
    assert "sig" not in error.message and "tok-" not in error.message


def test_the_author_can_add_to_the_table(server, connector):
    api = connector.api(BASE, codes={402: "permission_denied"})
    server.handle = lambda request: Reply(402)
    assert fails(lambda: api.get("/x")).code == "permission_denied"


def clock(value: str) -> str:
    """``@epoch+120`` and the like, as a moment from now."""
    if not value.startswith("@"):
        return value
    form, seconds = value[1:].split("+")
    moment = int(time.time()) + int(seconds)
    if form == "date":
        return email.utils.formatdate(moment, usegmt=True)
    return str(moment * 1000 if form == "millis" else moment)


@pytest.mark.parametrize("headers, options, seconds", [
    ({"Retry-After": "60"}, {}, 60),
    ({"Retry-After": "@date+90"}, {}, 90),
    ({"X-Reset": "@epoch+120"},
     {"retry_after": "X-Reset", "retry_after_is": "timestamp"}, 120),
    ({"X-Reset": "@millis+120"},
     {"retry_after": "X-Reset", "retry_after_is": "timestamp"}, 120),
    ({"X-Wait": "45"}, {"retry_after": "X-Wait"}, 45),
    ({"Retry-After": "30"}, {"retry_after": "X-Reset", "retry_after_is": "timestamp"}, 30),
])
def test_the_seconds_to_wait_are_read(server, connector, headers, options, seconds):
    api = connector.api(BASE, **options)
    headers = {name: clock(value) for name, value in headers.items()}
    server.handle = lambda request: Reply(429, headers=headers)
    error = fails(lambda: api.get("/x"))
    assert error.code == "rate_limited"
    assert error.retry_after_seconds == pytest.approx(seconds, abs=3)


@pytest.mark.parametrize("value", ["soon", "nan", "inf", "-1"])
def test_a_useless_header_gives_no_seconds(server, api, value):
    server.handle = lambda request: Reply(429, headers={"Retry-After": value})
    assert fails(lambda: api.get("/x")).retry_after_seconds is None


def test_after_a_long_limit_nothing_is_asked_before_its_time(server, api):
    server.handle = lambda request: Reply(429, headers={"Retry-After": "60"})
    fails(lambda: api.get("/x"))
    for call in (lambda: api.get("/y"), lambda: api.post("/y")):
        assert 55 < fails(call).retry_after_seconds <= 60
    assert len(server.seen) == 1


def test_a_short_wait_is_made_once_for_a_read(server, api):
    server.handle = lambda request: (
        Reply(429, headers={"Retry-After": "0.05"}) if len(server.seen) == 1 else Reply(data=1)
    )
    assert api.get("/x") == 1 and len(server.seen) == 2
    server.handle = lambda request: Reply(429, headers={"Retry-After": "0.05"})
    server.seen.clear()
    api._reset()
    assert fails(lambda: api.get("/x")).code == "rate_limited" and len(server.seen) == 2


def test_503_keeps_the_seconds(server, api):
    server.handle = lambda request: Reply(503, headers={"Retry-After": "7"})
    assert fails(lambda: api.get("/x")).retry_after_seconds == 7


@pytest.mark.parametrize("reply", [
    Reply(429, headers={"Retry-After": "0.01"}), Reply(500), Reply(503),
    Reply(307, headers={"Location": "/v1/other"}), Reply(302, headers={"Location": "/v1/other"}),
])
@pytest.mark.parametrize("method", ["post", "put", "patch", "delete"])
def test_a_changing_request_is_sent_once(server, api, reply, method):
    server.handle = lambda request: reply
    fails(lambda: getattr(api, method)("/servers/1"))
    assert len(server.seen) == 1


def test_a_slow_change_is_not_repeated(server, connector):
    api = connector.api(BASE, timeout=0.2)
    server.handle = lambda request: (time.sleep(0.5), Reply())[1]
    assert fails(lambda: api.post("/x")).code == "provider_unavailable"
    assert len(server.seen) == 1


def test_an_accepted_change_with_an_unreadable_answer_is_accepted(server, api):
    server.handle = lambda request: Reply(202, b"OK")
    assert api.post("/x", {"type": "reboot"}) is None
    assert json.loads(server.seen[0].body) == {"type": "reboot"}
    assert server.seen[0].headers["Content-Type"] == "application/json"


@pytest.mark.parametrize("body", [b"<html>maintenance</html>", b'{"servers": [', b"[" * 100_000])
def test_an_answer_that_is_not_json(server, api, body):
    server.handle = lambda request: Reply(200, body)
    assert fails(lambda: api.get("/x")).code == "provider_unavailable"


def test_an_empty_answer_is_never_an_empty_list(server, api):
    server.handle = lambda request: Reply(200, b"")
    assert api.get("/x") is None
    assert fails(lambda: list(api.items("/x", "servers"))).code == "internal"


def test_a_redirect_on_the_same_host_is_followed_and_signed_again(server, api):
    server.handle = lambda request: (
        Reply(302, headers={"Location": "/v1/new?a=1"}) if request.path == "/v1/x"
        else Reply(data=2)
    )
    assert api.get("/x") == 2
    assert server.seen[1].headers["Authorization"] == server.seen[0].headers["Authorization"]


@pytest.mark.parametrize("location", [
    "https://other.acme.test/v1/x", "http://127.0.0.1:1/x", "//other.acme.test/x",
])
def test_a_redirect_to_another_address_is_refused(server, api, location):
    server.handle = lambda request: Reply(302, headers={"Location": location})
    assert fails(lambda: api.get("/x")).code == "internal"
    assert len(server.seen) == 1


@pytest.mark.parametrize("path", [
    "https://other.acme.test/x", "http://api.acme.test/x", "//other.acme.test/x",
    "@other.acme.test/x", "/servers/../admin", "/servers/%2E%2E/admin",
    "https://api.acme.test:8443/x",
    "https://u:p@api.acme.test/x",  # leak-guard:allow, a made-up address
])
def test_a_path_cannot_leave_the_address(server, api, path):
    with pytest.raises((ProviderError, SetupError)):
        api.get(path)
    assert server.seen == []


def test_a_whole_address_of_the_same_host_is_accepted(server, api):
    server.handle = lambda request: Reply(data=1)
    assert api.get("https://api.acme.test/v1/x") == 1


@pytest.mark.parametrize("address", ["http://10.0.0.1:8000", "https://api.acme.test", "ftp://127.0.0.1"])
def test_the_test_address_must_be_on_this_computer(api, monkeypatch, address):
    monkeypatch.setenv(TEST_API, address)
    assert fails(lambda: api.get("/x")).code == "invalid_settings"


def test_without_the_test_variable_the_address_is_the_real_one(api):
    request, client = api._request("GET", api._url("/x", {}), None, None)
    assert str(request.url) == "https://api.acme.test/v1/x"
    assert TEST_HOST_HEADER not in request.headers and client.trust_env


def test_an_unreachable_api(api, monkeypatch):
    monkeypatch.setenv(TEST_API, "http://127.0.0.1:1")
    error = fails(lambda: api.get("/x"))
    assert (error.code, error.message) == ("provider_unavailable", "The API could not be reached.")


def test_an_answer_that_is_too_large_is_refused(server, api, monkeypatch):
    from servonaut_connector import _api

    monkeypatch.setattr(_api, "_MAX_ANSWER_BYTES", 1000)
    server.handle = lambda request: Reply(data="x" * 2000)
    assert fails(lambda: api.get("/x")).message == "The API's answer is too large."


def test_requests_per_second(server, connector):
    api = connector.api(BASE, requests_per_second=10)
    server.handle = lambda request: Reply(data=1)
    start = time.monotonic()
    for _ in range(4):
        api.get("/x")
    # Windows measures time in steps of about 16 ms.
    assert time.monotonic() - start >= 0.25


@pytest.mark.parametrize("auth, name, value", [
    (bearer("token"), "Authorization", "Bearer tok-0123456789"),
    (header("X-Api-Key", "token"), "X-Api-Key", "tok-0123456789"),
    (basic("url", "token"), "Authorization",
     "Basic " + base64.b64encode(b"someone:tok-0123456789").decode()),
])
def test_the_ways_to_sign_in(server, connector, monkeypatch, auth, name, value):
    monkeypatch.setenv("ACME_URL", "someone")
    server.handle = lambda request: Reply(data=1)
    connector.api(BASE, auth=auth).get("/x")
    assert server.seen[0].headers[name] == value


def test_a_credential_that_cannot_be_sent_is_named_without_its_value(server, api, monkeypatch):
    monkeypatch.setenv("ACME_TOKEN", "bad\ntoken-value")
    error = fails(lambda: api.get("/x"))
    assert error.code == "invalid_settings" and "API token" in error.message
    assert "token-value" not in error.message and server.seen == []


def test_a_signature_covers_query_and_body_and_is_hidden(server, connector, capsys):
    made = []

    def sign(request):
        text = "\n".join([request.method, request.path_and_query, request.body.decode()])
        made.append((request.host, request.url))
        request.headers["X-Signature"] = hmac.new(b"key", text.encode(), hashlib.sha256).hexdigest()

    server.handle = lambda request: Reply(data=1)
    api = connector.api(BASE, auth=signed(sign))
    api.post("/servers/1", {"a": 1}, force="yes")
    expected = hmac.new(
        b"key", b'POST\n/v1/servers/1?force=yes\n{"a": 1}', hashlib.sha256,
    ).hexdigest()
    assert server.seen[0].headers["X-Signature"] == expected
    assert made == [("api.acme.test", "https://api.acme.test/v1/servers/1?force=yes")]
    connector.log(f"signature {expected}")
    assert capsys.readouterr().err == "signature ***\n"


def test_fixed_headers_of_the_provider(server, connector):
    server.handle = lambda request: Reply(data=1)
    connector.api(BASE, headers={"Accept": "application/vnd.acme+json"}).get("/x")
    assert server.seen[0].headers["Accept"] == "application/vnd.acme+json"


@pytest.mark.parametrize("options", [
    {"retry_after_is": "minutes"}, {"retry_after_is": "time"}, {"codes": {402: "payment"}},
    {"timeout": 0}, {"timeout": None},
])
def test_wrong_options_are_said_at_start(connector, options):
    with pytest.raises(SetupError):
        connector.api(BASE, **options)


def test_the_seconds_reach_the_app_from_a_part_of_a_listing(server, connector):
    api = connector.api(BASE)
    server.handle = lambda request: Reply(429, headers={"Retry-After": "60"})

    def list_servers():
        for part in ("a", "b"):
            with connector.scope(part):
                api.get("/servers", region=part)
                yield Server(id=part)

    connector.list_servers(list_servers)
    answer, failed = connector._call("servonaut_list_servers", {})
    assert failed and answer["error"]["retry_after_seconds"] >= 59.9
    assert len(server.seen) == 1


def trickle(listener: socket.socket, step: float) -> None:
    """Send a whole answer a byte at a time, headers included."""
    client, _ = listener.accept()
    client.recv(65536)
    answer = b"HTTP/1.1 200 OK\r\nX-Padding: " + b"x" * 40 + b"\r\nContent-Length: 2\r\n\r\n{}"
    with client, contextlib.suppress(OSError):
        for byte in answer:
            client.sendall(bytes([byte]))
            time.sleep(step)


@pytest.mark.parametrize("method", ["get", "post"])
def test_a_server_that_trickles_is_given_up_in_time(connector, monkeypatch, method):
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        threading.Thread(target=trickle, args=(listener, 0.1), daemon=True).start()
        monkeypatch.setenv(TEST_API, f"http://127.0.0.1:{listener.getsockname()[1]}")
        api = connector.api(BASE, timeout=0.5)
        started = time.monotonic()
        error = fails(lambda: getattr(api, method)("/x"))
    assert time.monotonic() - started < 3
    assert error.message == "The API did not answer in time."


def test_the_time_limit_covers_the_wait_and_the_second_try(server, connector):
    api = connector.api(BASE, timeout=0.4, max_wait_seconds=10)
    server.handle = lambda request: Reply(429, headers={"Retry-After": "1"})
    started = time.monotonic()
    assert fails(lambda: api.get("/x")).code == "rate_limited"
    assert time.monotonic() - started < 0.4 and len(server.seen) == 1


@pytest.mark.parametrize("reply", [
    Reply(429, headers={"Retry-After": "99999999"}), Reply(503, headers={"Retry-After": "99999999"}),
])
def test_no_wait_is_remembered_longer_than_an_hour(server, api, reply):
    server.handle = lambda request: reply
    assert fails(lambda: api.get("/x")).retry_after_seconds == 3600
    if reply.status == 429:
        assert 3590 < fails(lambda: api.get("/x")).retry_after_seconds <= 3600


def test_the_limit_header_says_nothing_about_an_outage(server, connector):
    api = connector.api(BASE, retry_after="X-Reset", retry_after_is="timestamp")
    later = str(int(time.time()) + 3000)
    server.handle = lambda request: Reply(503, headers={"X-Reset": later})
    assert fails(lambda: api.get("/x")).retry_after_seconds is None
    server.handle = lambda request: Reply(503, headers={"X-Reset": later, "Retry-After": "7"})
    assert fails(lambda: api.get("/x")).retry_after_seconds == 7


@pytest.mark.parametrize("status", [302, 422, 429, 503])
def test_an_error_of_the_client_holds_the_status(server, api, status):
    server.handle = lambda request: Reply(status, {"error": "private words"})
    error = fails(lambda: api.post("/x"))
    assert error.status == status and "private" not in str(vars(error))


def test_an_error_of_the_authors_own_has_no_status():
    assert ProviderError("conflict", "No.").status is None


def test_a_form_encoded_body(server, api):
    server.handle = lambda request: Reply(data=1)
    api.post("/token", form={"grant_type": "client_credentials", "scope": "a b", "x": None})
    (seen,) = server.seen
    assert seen.body == b"grant_type=client_credentials&scope=a+b"
    assert seen.headers["Content-Type"] == "application/x-www-form-urlencoded"
    with pytest.raises(SetupError, match="either a body or form"):
        api.post("/token", {"a": 1}, form={"a": 1})


@pytest.mark.parametrize("proxy", ["socks5://127.0.0.1:9", "nonsense://127.0.0.1:9"])
def test_a_proxy_that_cannot_be_used_is_named(connector, monkeypatch, proxy):
    monkeypatch.setitem(sys.modules, "socksio", None)  # as if it were not installed
    monkeypatch.setenv("ALL_PROXY", proxy)
    error = fails(lambda: connector.api(BASE).get("/x"))
    assert error.code == "invalid_settings" and "ALL_PROXY" in error.message


def test_a_local_address_says_how_to_test(connector):
    with pytest.raises(SetupError, match="servonaut_connector.testing"):
        connector.api("http://127.0.0.1:8765/v1")


def limited(server, connector, headers, body=b"", **options):
    server.handle = lambda request: Reply(429, data=body, headers=headers)
    api = connector.api(BASE, max_wait_seconds=0, **options)
    return fails(lambda: api.get("/servers"))


@pytest.mark.parametrize("options", [
    {"retry_after": "X-Reset", "retry_after_is": "timestamp"},
    {"retry_after": lambda answer: 3000},
])
def test_retry_after_is_read_before_what_the_author_names(server, connector, options):
    headers = {"Retry-After": "29", "X-Reset": clock("timestamp")}
    error = limited(server, connector, headers, **options)
    assert error.retry_after_seconds == pytest.approx(29, abs=1)


def test_a_function_reads_the_answer(server, connector):
    seen = []

    def wait(answer):
        seen.append((answer.status, answer.headers["x-note"], answer.data))
        return answer.data["retry_after"]

    error = limited(
        server, connector, {"X-Note": "made up"}, b'{"retry_after": 7}', retry_after=wait,
    )
    assert error.retry_after_seconds == 7
    assert seen[0] == (429, "made up", {"retry_after": 7})


@pytest.mark.parametrize("function", [
    lambda answer: None, lambda answer: "7", lambda answer: -1, lambda answer: True,
    lambda answer: float("nan"), lambda answer: answer.data["missing"],
])
def test_a_function_that_says_nothing_leaves_the_limit(server, connector, function):
    error = limited(server, connector, {}, b"not json", retry_after=function)
    assert (error.code, error.retry_after_seconds) == ("rate_limited", None)


def test_the_function_is_asked_about_the_limit_only(server, connector):
    server.handle = lambda request: Reply(503)
    api = connector.api(BASE, retry_after=lambda answer: 1 / 0)
    assert fails(lambda: api.get("/servers")).code == "provider_unavailable"


def test_after_a_limit_without_a_time_the_provider_is_left_alone(server, api, monkeypatch):
    server.handle = lambda request: Reply(429)
    assert fails(lambda: api.get("/x")).retry_after_seconds is None
    held = fails(lambda: api.get("/x"))
    assert held.code == "rate_limited" and len(server.seen) == 1
    later = time.monotonic() + 6
    monkeypatch.setattr(time, "monotonic", lambda: later)
    server.handle = lambda request: Reply(data={})
    assert api.get("/x") == {}
