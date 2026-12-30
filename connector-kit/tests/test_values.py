"""A provider's wrong values: what the user gets and what the author is told."""

import pytest
from conftest import listing

from servonaut_connector import ProviderError, Server
from servonaut_connector._errors import SetupError
from servonaut_connector.testing import FakeProvider, running
from servonaut_connector.testing.pytest_plugin import Kit

WRONG = [
    ("public_ip", "10.0.0.5/24"), ("public_ip", "fe80::1%eth0"), ("private_ip", "None"),
    ("hostname", "web_1.internal"), ("hostname", "a." * 200), ("ssh_username", "a b"),
    ("ssh_port", 0), ("ssh_port", 70000),
]


def listed(make_connector, *servers):
    connector = make_connector()
    connector.list_servers(lambda: list(servers))
    return connector, listing(connector)


@pytest.mark.parametrize("field, value", WRONG)
def test_a_wrong_value_is_left_out_and_logged_once(make_connector, capsys, field, value):
    bad = [Server(id=str(n), name="web", **{field: value}) for n in (1, 2)]
    _, result = listed(make_connector, *bad)
    assert result["complete"] and [field in item for item in result["servers"]] == [False, False]
    logged = capsys.readouterr().err.splitlines()
    assert len(logged) == 1 and field in logged[0] and str(value) not in logged[0]


@pytest.mark.parametrize("field, value", [
    ("public_ip", "9.9.9.9"), ("private_ip", "::1"), ("hostname", "Web-1.example.test."),
    ("ssh_username", "_adm.in-1"), ("ssh_port", 65535),
])
def test_a_right_value_stays(make_connector, capsys, field, value):
    _, result = listed(make_connector, Server(id="1", **{field: value}))
    assert result["servers"][0][field] == value and not capsys.readouterr().err


@pytest.mark.parametrize("field", ["public_ip", "hostname", "ssh_username", "type", "region"])
def test_an_empty_text_means_no_value(make_connector, capsys, field):
    _, result = listed(make_connector, Server(id="1", **{field: ""}))
    assert field not in result["servers"][0] and not capsys.readouterr().err


@pytest.mark.parametrize("field, limit", [("name", 255), ("type", 128), ("region", 128)])
def test_a_long_text_is_cut(make_connector, capsys, field, limit):
    _, result = listed(make_connector, Server(id="1", **{field: "x" * 9_000_000}))
    assert len(result["servers"][0][field]) == limit and "cut" in capsys.readouterr().err


BAD_IDS = ["", "x" * 513, "a\tb", "my server", "pool#3", "a%2Fb", "a/../b", "a?b", "a\x85b"]


@pytest.mark.parametrize("bad", BAD_IDS)
def test_a_server_with_a_bad_id_is_left_out_and_said(make_connector, bad):
    connector, result = listed(make_connector, Server(id=bad), Server(id="good"))
    assert [item["id"] for item in result["servers"]] == ["good"]
    assert result["complete"] is False
    (problem,) = result["problems"]
    assert problem["code"] == "internal" and problem["message"].startswith("1 server is not")
    connector.server_state(lambda id: "running")
    connector.power(lambda id, action: None)
    for call in (("servonaut_server_state", {}), ("servonaut_power", {"action": "stop"})):
        data, failed = connector._call(call[0], {"id": bad, **call[1]})
        assert failed and data["error"]["code"] == "not_found"


def test_left_out_servers_are_counted_over_all_pages(make_connector):
    servers = [Server(id=f"a {n}") if n % 2 else Server(id=str(n)) for n in range(1500)]
    _, result = listed(make_connector, *servers)
    assert result["pages"] > 1 and len(result["servers"]) == 750
    (problem,) = result["problems"]
    assert problem["message"].startswith("750 servers are not listed: their id ")


def test_an_id_that_is_listed_can_be_read(make_connector):
    connector, result = listed(make_connector, Server(id="zone/a.b:1"))
    connector.server_state(lambda id: "running")
    data = connector._call("servonaut_server_state", {"id": result["servers"][0]["id"]})[0]
    assert data == {"state": "running"}


def kit_of(make_connector, function, **options):
    connector = make_connector(capabilities=("list",))
    connector.list_servers(function)
    return connector, Kit(connector, None, **options)


@pytest.mark.parametrize("fields, said", [
    ({"public_ip": "10.0.0.5/24"}, "public_ip '10.0.0.5/24' is not an IP address"),
    ({"ssh_port": 0}, "ssh_port '0' is not a port"),
    ({"name": "x" * 300}, "name 'xxxx"),
    ({"id": "my server"}, "id 'my server' holds a space"),
])
def test_in_the_authors_tests_each_is_an_error(make_connector, fields, said):
    _, kit = kit_of(make_connector, lambda: [Server(**{"id": "7", "name": "db", **fields})])
    with pytest.raises(SetupError) as caught:
        kit.list_servers()
    assert said in str(caught.value) and str(caught.value).startswith("Server ")


def test_the_error_of_a_test_holds_no_secret(make_connector, monkeypatch):
    secret = 'tok"en-0123456789'
    monkeypatch.setenv("ACME_TOKEN", secret)
    _, kit = kit_of(make_connector, lambda: [Server(id="1", hostname=f"x {secret}")])
    with pytest.raises(SetupError) as caught:
        kit.list_servers()
    assert "0123456789" not in str(caught.value)


def typo():
    return [Server(id={}["nmae"])]


def test_a_mistake_in_the_authors_code_is_raised_in_tests(make_connector):
    _, kit = kit_of(make_connector, typo)
    with pytest.raises(KeyError, match="nmae"):
        kit.list_servers()


def test_a_provider_error_stays_an_answer_in_tests(make_connector):
    def refused():
        raise ProviderError("auth_failed", "No.")

    _, kit = kit_of(make_connector, refused)
    assert kit.list_servers()["error"]["code"] == "auth_failed"


def test_a_test_can_ask_for_the_answer_of_the_app(make_connector):
    _, kit = kit_of(make_connector, typo, show_errors=False)
    assert kit.list_servers()["error"]["code"] == "internal"


def test_the_kit_checks_the_functions_as_the_start_does(make_connector):
    connector = make_connector()
    connector.list_servers(lambda: [])
    with running(FakeProvider()) as fake, pytest.raises(SetupError, match="server_state"):
        Kit(connector, fake)
