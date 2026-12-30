import base64
import json
import re
from pathlib import Path
from urllib.parse import quote, quote_plus

import pytest
from conftest import Reply, listing

from servonaut_connector import ProviderError, Server, basic, bearer, header, signed
from servonaut_connector._errors import SetupError
from servonaut_connector._scrub import Scrubber, scrubber

SECRET = 'S3cr+t/tok=en "x" 42?&'


def encodings(secret: str) -> list[str]:
    data = secret.encode()
    found = [
        secret, quote(secret, safe=""), quote_plus(secret), "",
        data.hex(), data.hex().upper(), json.dumps(secret)[1:-1],
    ]
    found[3] = re.sub("%[0-9A-F]{2}", lambda match: match.group().lower(), found[1])
    for encode in (base64.b64encode, base64.urlsafe_b64encode):
        found.append(encode(data).decode())
        found.append(encode(data).decode().rstrip("="))
    return found


@pytest.mark.parametrize("form", encodings(SECRET))
def test_every_encoded_form_is_removed(form):
    secrets = Scrubber()
    secrets.add(SECRET)
    assert secrets.clean(f"a {form} b") == "a *** b"


@pytest.mark.parametrize("before", ["", "u:", "us:", "user:"])
def test_base64_of_a_longer_text_with_the_secret_in_it(before):
    secrets = Scrubber()
    secrets.add("abcdefghijklmnop")
    encoded = base64.b64encode(f"{before}abcdefghijklmnop:tail".encode()).decode()
    cleaned = secrets.clean(encoded)
    assert "***" in cleaned and len(cleaned) < len(encoded) - 12


def test_each_line_of_a_key_file_and_a_secret_split_by_an_invisible_character():
    secrets = Scrubber()
    secrets.add("-----KEY-----\nfirstlineofkey\nsecondlineofkey\n")
    assert secrets.clean("got secondlineofkey here") == "got *** here"
    secrets.add("tokentoken")
    assert secrets.line("token\x00token", 100) == "***"


def everywhere() -> str:
    return " | ".join(encodings(SECRET))


def test_a_connector_that_repeats_the_secret_everywhere(make_connector, monkeypatch, capsys):
    monkeypatch.setenv("ACME_TOKEN", SECRET)
    connector = make_connector()

    def list_servers():
        connector.log(f"token is {everywhere()}")
        yield Server(id="1", name=everywhere(), region=SECRET, tags={SECRET: everywhere()})
        with connector.scope(SECRET):
            raise ProviderError("internal", everywhere())

    def state(server_id):
        raise ValueError(everywhere())

    def power(server_id, action):
        raise ProviderError("conflict", everywhere())

    connector.list_servers(list_servers)
    connector.server_state(state)
    connector.power(power)
    said = json.dumps([
        listing(connector),
        connector._call("servonaut_server_state", {"id": "1"}),
        connector._call("servonaut_power", {"id": "1", "action": "stop"}),
    ]) + capsys.readouterr().err
    for form in encodings(SECRET):
        assert form not in said
        assert json.dumps(form)[1:-1] not in said
    assert "***" in said


def test_an_exception_s_text_never_leaves(make_connector, capsys):
    connector = make_connector()

    def list_servers():
        raise KeyError("provider said: hunter2-private")

    connector.list_servers(list_servers)
    result = listing(connector)
    logged = capsys.readouterr().err
    assert result == {"error": {
        "code": "internal", "message": "The connector failed. Its log says where.",
    }}
    assert "KeyError at test_secrets.py, line" in logged
    assert "hunter2" not in logged + json.dumps(result)


def test_a_secret_in_a_server_id_leaves_that_server_out(make_connector, monkeypatch, capsys):
    secret = "tok-0123456789"
    monkeypatch.setenv("ACME_TOKEN", secret)
    connector = make_connector()
    connector.list_servers(lambda: [Server(id=f"srv-{secret}"), Server(id="2")])
    result = listing(connector)
    assert [item["id"] for item in result["servers"]] == ["2"]
    assert result["complete"] is False and "holds a secret" in result["problems"][0]["message"]
    assert secret not in json.dumps(result) + capsys.readouterr().err


def test_a_value_made_at_run_time(make_connector, capsys):
    connector = make_connector()
    assert connector.hide("session-abcdef") == "session-abcdef"
    connector.log("got session-abcdef")
    assert capsys.readouterr().err == "got ***\n"


def test_the_log_is_one_line_and_limited(make_connector, capsys):
    connector = make_connector()
    for number in range(200):
        connector.log(f"line\n{number}")
    lines = capsys.readouterr().err.splitlines()
    assert len(lines) == 61 and lines[0] == "line 0" and "left out" in lines[-1]


def refused(connector, message):
    def list_servers():
        raise ProviderError("auth_failed", message)

    connector.list_servers(list_servers)
    return listing(connector)["error"]["message"]


def test_a_saved_token_stays_hidden_after_a_restart(make_connector, monkeypatch, tmp_path):
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    session = "sess-A1b2C3d4E5f6G7h8"
    first = make_connector()
    first.save("session", session)
    assert session not in refused(first, f"refused {session}")
    fresh = Scrubber()
    for key, value in vars(fresh).items():  # a new process knows nothing yet
        setattr(scrubber, key, value)
    later = make_connector()
    assert later.load("session") == session
    assert refused(later, f"refused {session}") == "refused ***"


def test_load_of_nothing_and_of_a_file_that_is_no_text(make_connector, monkeypatch, tmp_path):
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    connector = make_connector()
    assert connector.load("session") is None
    (connector.home / "blob").write_bytes(b"\xff\xfe")
    assert connector.load("blob") is None


@pytest.mark.parametrize("name", ["", "../x", ".profile"])
def test_save_and_load_take_a_file_name(make_connector, monkeypatch, tmp_path, name):
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    connector = make_connector()
    for call in (lambda: connector.save(name, "x"), lambda: connector.load(name)):
        with pytest.raises(SetupError, match="plain file name"):
            call()


def test_bytes_are_hidden_too(make_connector, capsys):
    connector = make_connector()
    assert connector.hide(b"bytes-secret-0123") == b"bytes-secret-0123"
    raw = b"\xff\x00" + b"signature-bytes"
    connector.hide(raw)
    connector.log(f"bytes-secret-0123 {base64.b64encode(raw).decode()} {raw.hex()}")
    assert capsys.readouterr().err == "*** *** ***\n"


@pytest.mark.parametrize("value", [None, 5])
def test_hide_takes_a_value(make_connector, value):
    with pytest.raises(SetupError):
        make_connector().hide(value)


def test_the_key_of_a_setting_is_not_hidden(make_connector):
    connector = make_connector()
    with pytest.raises(SetupError, match=r"connector\.setting\('token'\)"):
        connector.hide("token")
    assert scrubber.clean("the token-service") == "the token-service"


def test_the_token_inside_a_signed_header_is_hidden(make_connector, server):
    session = "sess-Zz9Yy8Xx7Ww6Vv5Uu4"
    connector = make_connector()
    api = connector.api("https://api.acme.test", auth=signed(
        lambda request: request.headers.__setitem__("Authorization", f"Bearer {session}"),
    ))
    server.handle = lambda request: Reply(data={"note": f"token {session} expires"})
    connector.list_servers(lambda: [Server(id="1", name=api.get("/x")["note"])])
    assert listing(connector)["servers"][0]["name"] == "token *** expires"


@pytest.mark.parametrize("auth", [
    lambda value: bearer(value), lambda value: header("X-Key", value),
    lambda value: basic("token", value),
])
def test_a_value_given_as_a_setting_key_is_not_quoted(make_connector, auth):
    value = "hardcoded-token-987"
    with pytest.raises(SetupError) as caught:
        make_connector().api("https://api.acme.test", auth=auth(value))
    assert value not in str(caught.value) and "not its value" in str(caught.value)
