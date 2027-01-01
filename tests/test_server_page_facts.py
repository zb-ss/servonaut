"""The server page's facts: fixed names, one table per kind of server, drawn literally."""

from __future__ import annotations

import pytest
from textual.content import Content

from servonaut.screens import _server_page_facts as facts
from servonaut.widgets.fleet_fields import FLEET_FIELDS

OTHER = {
    "id": "i-1", "name": "web-1", "type": "t3.micro", "region": "us-east-1",
    "public_ip": "1.1.1.1", "private_ip": "10.0.0.5",
}
OVH = {"id": "2", "is_ovh": True, "provider_type": "vps", "type": "vps-1", "ram_gb": 4, "os": "Debian"}
BY_HAND = {"id": "4", "is_custom": True, "provider": "Example", "group": "ci"}
SHARED = {"id": "5", "is_shared": True, "team_name": "Ops", "login_user": "deploy"}

_ROUTE = facts.Route(Content("Direct connection"), "1.1.1.1")


def _connection(row: dict, **extra: str) -> list:
    return facts.connection_facts(row, route=_ROUTE, credential="Automatic resolution", **extra)


def _values(found: list) -> dict:
    return {fact.id: str(getattr(fact.value, "plain", fact.value)) for fact in found}


def test_the_names_are_fixed() -> None:
    """A name stands for one fact for good: add names here, never rename or reuse one."""
    names = {
        kind: [[entry.id for entry in table] for table in tables]
        for kind, tables in facts._KINDS.items()
    }
    assert names == {
        "shared": [["team"], ["public_ip", "port", "team_login"]],
        "ovh": [["id", "type", "region", "os", "ram"], ["public_ip", "reverse_dns", "private_ip"]],
        "custom": [["id", "provider", "group"], ["public_ip", "port", "username"]],
        "other": [["id", "project", "type", "region"], ["public_ip", "private_ip", "hostname"]],
    }
    assert [fact.id for fact in _connection(OTHER)][-3:] == ["route", "target", "credential_source"]


def test_a_fact_the_server_list_has_too_has_the_same_name() -> None:
    names = {
        entry.id for tables in facts._KINDS.values() for table in tables for entry in table
    } | {"account"}
    assert names - {spec.id for spec in FLEET_FIELDS} == {"os", "ram", "reverse_dns"}


@pytest.mark.parametrize(("row", "identity", "connection"), [
    (
        OTHER,
        {"id": "i-1", "type": "t3.micro", "region": "us-east-1"},
        {"public_ip": "1.1.1.1", "private_ip": "10.0.0.5"},
    ),
    (
        OVH,
        {"id": "2", "type": "VPS — vps-1", "region": "-", "os": "Debian", "ram": "4 GB"},
        {"public_ip": "N/A", "private_ip": "N/A"},
    ),
    (
        BY_HAND,
        {"id": "4", "provider": "Example", "group": "ci"},
        {"public_ip": "N/A", "port": "22", "username": "root"},
    ),
    (SHARED, {"team": "Ops"}, {"public_ip": "N/A", "port": "22", "team_login": "deploy"}),
])
def test_the_facts_of_each_kind(row: dict, identity: dict, connection: dict) -> None:
    assert _values(facts.identity_facts(row)) == identity
    assert _values(_connection(row)) == {
        **connection, "route": "Direct connection", "target": "1.1.1.1",
        "credential_source": "Automatic resolution",
    }


def test_a_fact_without_a_value_or_stand_in_is_left_out() -> None:
    assert "project" not in _values(facts.identity_facts(OTHER))
    assert "reverse_dns" not in _values(_connection(OVH))
    assert _values(_connection(OVH, reverse_dns="vps.example"))["reverse_dns"] == "vps.example"
    assert _values(_connection(OTHER, hostname="web-1.example"))["hostname"] == "web-1.example"
    assert facts.account_fact(OTHER) is None
    assert facts.account_fact({**OTHER, "account_qualified": True, "account": "lab"}).value == "lab"


def test_a_label_may_depend_on_the_row_and_a_brief_fact_stays(monkeypatch: pytest.MonkeyPatch) -> None:
    extra = facts._Entry(
        "extra", lambda row: "Zone" if row.get("zoned") else "Area", lambda source: "north", brief=True,
    )
    identity, connection = facts._KINDS["other"]
    monkeypatch.setitem(facts._KINDS, "other", ((*identity, extra), connection))
    assert facts.identity_facts(OTHER)[-1].label == "Area"
    found = facts.identity_facts({**OTHER, "zoned": True})
    assert found[-1].label == "Zone" and found[-1].brief

    short = facts.identity_card(found, short=True).plain.splitlines()
    assert short == ["Identity", "Instance ID: i-1", "Type: t3.micro", "Zone: north"]
    assert "Region: us-east-1" in facts.identity_card(found, short=False).plain


def test_the_short_connection_card_is_the_target_and_the_credential() -> None:
    card = facts.network_card(_connection(OTHER), short=True).plain.splitlines()
    assert card == [
        "Network · SSH", "Target: 1.1.1.1 · Direct connection", "SSH credential: Automatic resolution",
    ]


def test_text_from_outside_is_drawn_literally() -> None:
    row = {"id": "[b]x[/b]", "is_custom": True, "group": "web-[b]1", "username": "a\\"}
    identity = facts.identity_card(facts.identity_facts(row), short=False).plain
    network = facts.network_card(_connection(row), short=False).plain
    assert "ID: [b]x[/b]" in identity and "Group: web-[b]1" in identity
    assert "Username: a\\" in network
