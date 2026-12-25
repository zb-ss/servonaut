import base64
import json
import re
from urllib.parse import quote, quote_plus

import pytest
from conftest import listing

from servonaut_connector import ProviderError, Server
from servonaut_connector._scrub import Scrubber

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


def test_a_secret_in_a_server_id_fails_the_listing(make_connector, monkeypatch):
    monkeypatch.setenv("ACME_TOKEN", SECRET)
    connector = make_connector()
    connector.list_servers(lambda: [Server(id=f"srv-{SECRET}")])
    assert listing(connector)["error"]["code"] == "internal"


def test_a_value_made_at_run_time(make_connector, capsys):
    connector = make_connector()
    assert connector.secret("session-abcdef") == "session-abcdef"
    connector.log("got session-abcdef")
    assert capsys.readouterr().err == "got ***\n"


def test_the_log_is_one_line_and_limited(make_connector, capsys):
    connector = make_connector()
    for number in range(200):
        connector.log(f"line\n{number}")
    lines = capsys.readouterr().err.splitlines()
    assert len(lines) == 61 and lines[0] == "line 0" and "left out" in lines[-1]
