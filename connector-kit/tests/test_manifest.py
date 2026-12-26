import base64
import json
import os
import tomllib
from pathlib import Path

import pytest
from conftest import MANIFEST

from servonaut_connector import ProviderError, Server, _manifest, bearer
from servonaut_connector._errors import SetupError


def test_settings_of_every_kind(make_connector, monkeypatch):
    connector = make_connector()
    monkeypatch.setenv("ACME_TOKEN", "tok-123456")
    monkeypatch.setenv("ACME_REGIONS", '["a","b"]')
    monkeypatch.setenv("ACME_DEBUG", "false")
    monkeypatch.setenv("ACME_URL", "https://panel.acme.test")
    assert connector.setting("token") == "tok-123456"
    assert connector.setting("regions") == ["a", "b"]
    assert connector.setting("debug") is False
    assert connector.setting("url") == "https://panel.acme.test"


def test_an_absent_optional_setting_is_none(make_connector):
    connector = make_connector()
    assert connector.setting("regions") is None
    assert connector.setting("debug") is None


def test_an_absent_required_setting_is_invalid_settings(make_connector):
    with pytest.raises(ProviderError) as caught:
        make_connector().setting("token")
    assert caught.value.code == "invalid_settings"


@pytest.mark.parametrize("name, value", [("ACME_REGIONS", "a,b"), ("ACME_DEBUG", "yes")])
def test_a_setting_in_the_wrong_form(make_connector, monkeypatch, name, value):
    monkeypatch.setenv(name, value)
    key = name.partition("_")[2].lower()
    with pytest.raises(ProviderError) as caught:
        make_connector().setting(key)
    assert caught.value.code == "invalid_settings"
    assert value not in caught.value.message


def test_an_undeclared_setting_is_an_error_at_once(make_connector):
    connector = make_connector()
    with pytest.raises(SetupError, match="not the key of a setting in connector.toml"):
        connector.setting("tokn")
    with pytest.raises(SetupError, match="not its value"):
        connector.api("https://api.acme.test", auth=bearer("tokn"))


@pytest.mark.parametrize("old, new, message", [
    ("contract = 1", "contract = 2", "speaks contract 1"),
    ('version = "1.2.3"', 'version = "1.2"', "'version'"),
    ('family = "acme"', 'family = "other"', "after the '/'"),
    ('env = "ACME_DEBUG"', 'env = "PATH"', "own variable name"),
    ('env = "ACME_DEBUG"', 'env = "SERVONAUT_X"', "own variable name"),
    ('kind = "bool"', 'kind = "int"', "kind"),
    ('hosts = ["api.acme.test"]', 'hosts = ["{token}"]', "url setting"),
    ('hosts = ["api.acme.test"]', 'hosts = ["127.0.0.1"]', "no IP address"),
    ('id = "community/acme"', 'id = "acme"', "community/acme"),
])
def test_a_manifest_mistake_names_the_field_and_the_file(make_connector, old, new, message):
    text = MANIFEST.format(capabilities='["list"]', hosts='["api.acme.test"]', extra="")
    with pytest.raises(SetupError, match=message) as caught:
        make_connector(manifest=text.replace(old, new))
    assert "connector.toml" in str(caught.value)


def test_a_missing_manifest_says_where_to_put_it(tmp_path):
    with pytest.raises(SetupError, match="next to the package's __init__.py"):
        _manifest.load(tmp_path)


def test_a_host_that_is_not_listed_refuses_to_start(make_connector):
    connector = make_connector()
    with pytest.raises(SetupError, match="evil.acme.test is not listed"):
        connector.api("https://evil.acme.test/v1")
    with pytest.raises(SetupError, match="https://"):
        connector.api("http://api.acme.test/v1")


def test_a_wrong_address_of_the_user_fails_the_call_not_the_start(make_connector, monkeypatch):
    monkeypatch.setenv("ACME_URL", "http://panel.acme.test")
    connector = make_connector(hosts=("{url}",))
    api = connector.api(connector.setting("url"))
    with pytest.raises(ProviderError) as caught:
        api.get("/servers")
    assert caught.value.code == "invalid_settings"


@pytest.mark.parametrize("fields, message", [
    ({"id": 5}, "str"),
    ({"id": "1", "state": "active"}, "connector.states"),
    ({"id": "1", "type": 3}, "type must be text"),
    ({"id": "1", "ssh_port": "22"}, "whole number"),
    ({"id": "1", "tags": ["web"]}, "tags"),
    ({"id": "1", "tags": {"a": 1}}, "tags"),
])
def test_a_wrong_server_fails_where_the_author_sees_it(fields, message):
    with pytest.raises(SetupError, match=message):
        Server(**fields)


def test_states_translate_and_each_unknown_word_is_logged_once(make_connector, capsys):
    state = make_connector().states({"active": "running"})
    words = ["active", "odd-word", "odd-word", "New State_2.0"]
    assert [state(word) for word in words] == ["running", "unknown", "unknown", "unknown"]
    logged = capsys.readouterr().err
    assert logged.count("'odd-word'") == 1 and logged.count("'New State_2.0'") == 1


def test_states_of_numbers_and_flags(make_connector, capsys):
    state = make_connector().states({1: "running", 0: "stopped"})
    assert [state(1), state(0), state(7)] == ["running", "stopped", "unknown"]
    assert "'7'" in capsys.readouterr().err
    flags = make_connector().states({True: "running", False: "stopped"})
    assert [flags(True), flags(False), flags([1])] == ["running", "stopped", "unknown"]


@pytest.mark.parametrize("word", ["x" * 41, "a<script>", "one\ntwo", "it's", "", None, 1.5, {}])
def test_a_status_that_is_not_a_plain_word_is_not_written(make_connector, capsys, word):
    state = make_connector().states({"active": "running"})
    assert state(word) == "unknown" and state("b!") == "unknown"
    logged = capsys.readouterr().err.splitlines()
    assert logged == [
        "connector.states does not list an unknown status that is not a plain word. "
        "It is shown as unknown."
    ]


@pytest.mark.parametrize("form", ["plain", "base64", "hex"])
def test_a_secret_as_status_word_is_not_written(make_connector, monkeypatch, capsys, form):
    secret = "tok-0123456789"
    monkeypatch.setenv("ACME_TOKEN", secret)
    word = {
        "plain": secret, "hex": secret.encode().hex(),
        "base64": base64.b64encode(secret.encode()).decode().rstrip("="),
    }[form]
    make_connector().states({})(word)
    logged = capsys.readouterr().err
    assert word not in logged and "not a plain word" in logged


def test_the_number_of_logged_words_is_limited(make_connector, capsys):
    state = make_connector().states({})
    for number in range(50):
        state(f"word{number}")
    assert len(capsys.readouterr().err.splitlines()) == 20
    with pytest.raises(SetupError):
        make_connector().states({"active": "online"})


def test_a_capability_without_its_function(make_connector):
    connector = make_connector()
    connector.list_servers(lambda: [])
    with pytest.raises(SetupError, match="@connector.server_state"):
        connector._check_handlers()


def test_save_writes_whole_files_into_the_private_folder(make_connector, monkeypatch, tmp_path):
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    connector = make_connector()
    assert not list(tmp_path.glob(".servonaut-connector"))  # only on first use
    path = connector.save("cache.json", "{}")
    folder = tmp_path / ".servonaut-connector" / "acme"
    assert path == folder / "cache.json" and path.read_text() == "{}"
    assert connector.save("cache.json", "new").read_bytes() == b"new"
    assert [item.name for item in folder.iterdir()] == ["cache.json"]
    for name in ("../x", "a/b", ".profile"):
        with pytest.raises(SetupError):
            connector.save(name, "x")


@pytest.mark.skipif(os.name == "nt", reason="Windows has no such modes")
def test_only_the_user_can_read_the_private_folder(make_connector, monkeypatch, tmp_path):
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    (tmp_path / ".servonaut-connector").mkdir(mode=0o755)
    path = make_connector().save("token", "t")
    modes = [item.stat().st_mode & 0o777 for item in (path, path.parent, path.parent.parent)]
    assert modes == [0o600, 0o700, 0o700]


@pytest.mark.skipif(os.name == "nt", reason="making a link needs a right on Windows")
@pytest.mark.parametrize("linked", [".servonaut-connector", ".servonaut-connector/acme"])
def test_a_link_in_place_of_the_private_folder_is_refused(
    make_connector, monkeypatch, tmp_path, linked,
):
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (tmp_path / linked).parent.mkdir(exist_ok=True)
    (tmp_path / linked).symlink_to(elsewhere, target_is_directory=True)
    with pytest.raises(SetupError, match="is a link or not a folder"):
        make_connector().save("token", "t")
    assert not list(elsewhere.rglob("token"))


VECTORS = json.loads((Path(__file__).parent / "data" / "manifest-vectors.json").read_bytes())


@pytest.mark.parametrize("case", VECTORS["cases"], ids=lambda case: case["name"])
def test_the_cases_of_the_format(tmp_path, case):
    data = base64.b64decode(case["toml"])
    (tmp_path / "connector.toml").write_bytes(data)
    expected = case["expect"]
    # The one difference: the format allows any contract, the helper speaks one.
    if expected["result"] == "valid" and tomllib.loads(data.decode())["contract"] != 1:
        expected = {"result": "refused", "field": "contract"}
    if expected["result"] == "valid":
        assert _manifest.load(tmp_path)
        return
    with pytest.raises(SetupError) as caught:
        _manifest.load(tmp_path)
    if "field" in expected:
        assert f"'{expected['field']}' is missing or not right" in str(caught.value)


@pytest.mark.parametrize("old, new, example", [
    ('version = "1.2.3"', 'version = "1.2"', '"1.0.0"'),
    ('family = "acme"\n', 'family = "other"\n', "after the '/'"),
    ('hosts = ["api.acme.test"]', 'hosts = []', '["api.acme.com"]'),
    ('env = "ACME_TOKEN"', 'env = "acme"', '"ACME_TOKEN"'),
])
def test_a_manifest_message_shows_an_example(make_connector, old, new, example):
    text = MANIFEST.format(capabilities='["list"]', hosts='["api.acme.test"]', extra="")
    with pytest.raises(SetupError) as caught:
        make_connector(manifest=text.replace(old, new))
    assert example in str(caught.value) and "matches" not in str(caught.value)
