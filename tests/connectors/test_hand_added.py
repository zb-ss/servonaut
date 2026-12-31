"""Hand-added servers that a connector lists too: the pairs, and what is hidden."""

from __future__ import annotations

import json
import time

import pytest

from servonaut.config.manager import ConfigManager
from servonaut.config.schema import (
    ConnectorAccount,
    ConnectorProviderConfig,
    ConnectorsConfig,
    CustomServer,
    HiddenCustomServer,
)
from servonaut.connectors.hand_added import (
    dismissed_key,
    dismissed_parts,
    drop_hidden,
    find_pairs,
    hidden_custom_ids,
)
from servonaut.connectors.known_values import NAME, known_values
from servonaut.services.custom_server_service import CustomServerService

FAMILY = "example"


def custom(name="web-1", host="9.9.9.9", port=22, username="root", **extra):
    return {
        "id": f"custom-{name}", "name": name, "public_ip": host, "private_ip": host,
        "port": port, "username": username, "is_custom": True, "provider": "custom",
        **extra,
    }


def listed(name="web-1", server_id="example-1", family=FAMILY, **fields):
    row = {
        "id": server_id, "name": name, "provider": family, "public_ip": None,
        "private_ip": None, "hostname": None, "port": None, "username": None,
    }
    row.update(fields or {"public_ip": "9.9.9.9"})
    return row


def section(*hidden, enabled=True, family_on=True, dismissed=()):
    return ConnectorsConfig(
        enabled=enabled,
        providers=[ConnectorProviderConfig(FAMILY, family_on, [])],
        hidden_custom_servers=list(hidden),
        dismissed_matches=list(dismissed),
    )


def hidden_entry(name="web-1", server_id="example-1", family=FAMILY):
    return HiddenCustomServer(name, family, server_id)


def pairs(own, row, config=None):
    return find_pairs([own], [row], config or section())


@pytest.mark.parametrize("host, fields", [
    ("9.9.9.9", {"public_ip": "9.9.9.9"}),
    ("9.9.9.9", {"hostname": "9.9.9.9"}),
    ("Web.Example.COM.", {"hostname": "web.example.com"}),
    ("web.example.com", {"hostname": "WEB.example.com."}),
    ("2606:4700:4700::1111", {"public_ip": "2606:4700:4700:0:0:0:0:1111"}),
    ("[2606:4700:4700::1111]", {"public_ip": "2606:4700:4700::1111"}),
    ("::ffff:9.9.9.9", {"public_ip": "9.9.9.9"}),
    ("9.9.9.9", {"public_ip": "::ffff:909:909"}),
])
def test_the_same_address_in_any_form_is_a_pair(host, fields):
    assert len(pairs(custom(host=host), listed(name="other", **fields))) == 1


@pytest.mark.parametrize("host, fields", [
    ("9.9.9.9", {"public_ip": "1.1.1.1"}),
    ("web.example.com", {"hostname": "web.example.org"}),
    # No name is looked up.
    ("one.one.one.one", {"public_ip": "1.1.1.1"}),
    ("0.0.0.0", {"public_ip": "0.0.0.0"}),
    ("", {"hostname": ""}),
    # A sharp s is not "ss".
    ("stra\u00dfe.example.com", {"hostname": "strasse.example.com"}),
])
def test_other_addresses_are_no_pair(host, fields):
    assert pairs(custom(host=host), listed(**fields)) == []


@pytest.mark.parametrize("host", [
    "10.0.0.5", "192.168.1.9", "127.0.0.1", "100.64.0.7", "fd00::5", "fe80::1",
    "db", "db.internal", "db.local.", "10.5",
])
def test_a_private_address_also_needs_an_equal_name(host):
    row = {"hostname": host}
    assert pairs(custom("db", host), listed(name="other", **row)) == []
    assert pairs(custom("db", host), listed(name="", **row)) == []
    assert len(pairs(custom("db", host), listed(name=" DB ", **row))) == 1


@pytest.mark.parametrize("own, theirs, same", [
    (22, None, True), (22, 22, True), (2222, 2222, True), ("2222", 2222, True),
    (2222, None, False), (22, 2222, False), (0, None, False), (22, True, False),
    ("x", None, False), (22, "9" * 9000, False),
])
def test_ports_must_agree(own, theirs, same):
    found = pairs(custom(port=own), listed(public_ip="9.9.9.9", port=theirs))
    assert bool(found) is same


def test_a_pair_says_what_to_look_at():
    [pair] = pairs(custom(), listed(name="Web-1", private_ip="9.9.9.9"))
    assert (pair.name, pair.family, pair.server_id) == ("web-1", FAMILY, "example-1")
    assert (pair.matched, pair.port, pair.differences) == ("private_ip", 22, ())
    [pair] = pairs(custom(), listed(name="edge", public_ip="9.9.9.9", username="admin"))
    assert (pair.row_name, pair.row_username, pair.username) == ("edge", "admin", "root")
    assert pair.differences == ("name", "username")


@pytest.mark.parametrize("config", [
    section(enabled=False),
    section(family_on=False),
    ConnectorsConfig(),
    ConnectorsConfig(providers=[ConnectorProviderConfig("aws", True, [])]),
])
def test_only_the_rows_of_a_switched_on_connector_count(config):
    row = listed(public_ip="9.9.9.9")
    if config.providers and config.providers[0].family == "aws":
        row["provider"] = "aws"
    assert find_pairs([custom()], [row], config) == []


@pytest.mark.parametrize("flags", [{"is_shared": True}, {"is_custom": True}])
def test_a_team_row_or_another_hand_added_row_is_no_twin(flags):
    assert pairs(custom(), {**listed(public_ip="9.9.9.9"), **flags}) == []
    entry = section(hidden_entry())
    assert hidden_custom_ids([custom(), {**listed(), **flags}], entry) == set()


def test_keeping_both_skips_exactly_that_pair():
    rows = [listed(public_ip="9.9.9.9"), listed(server_id="example-2", public_ip="9.9.9.9")]
    config = section(dismissed=[dismissed_key("web-1", FAMILY, "example-1")])
    assert [p.server_id for p in find_pairs([custom()], rows, config)] == ["example-2"]


def test_no_name_can_imitate_another_pair():
    forged = 'a","example","example-1'
    assert dismissed_key(forged, "x", "y") != dismissed_key("a", "example", "example-1")
    for name in (forged, "a|b", "\ud800", "]"):
        assert dismissed_parts(dismissed_key(name, "x", "y")) == (name, "x", "y")


@pytest.mark.parametrize("text", ["", "{}", "[1,2,3]", '["a","b"]', "[" * 100_000])
def test_a_broken_dismissed_entry_is_nothing(text):
    assert dismissed_parts(text) is None


def test_hostile_rows_neither_crash_nor_pair():
    bad_rows = [
        {"provider": ["x"], "id": "example-1", "public_ip": "9.9.9.9"},
        {"provider": FAMILY, "id": 7, "public_ip": "9.9.9.9"},
        {"provider": FAMILY, "id": "x" * 100_000, "public_ip": "9.9.9.9"},
        *(listed(public_ip=value, hostname=value) for value in (
            None, 5, [], {"a": 1}, "x" * 10_000_000, "[", "%", "1" * 200,
        )),
        listed(public_ip="9.9.9.9", name=["web-1"], username={"a": 1}, port=[22]),
    ]
    config = section(hidden_entry())
    assert find_pairs([custom()], bad_rows, config) == []
    assert hidden_custom_ids([custom(), *bad_rows], config) == set()


def test_many_rows_cost_linear_time():
    rows = [listed(server_id=f"example-{i}", public_ip="9.9.9.9") for i in range(20_000)]
    own = [custom(f"web-{i}", port=2000 + i) for i in range(200)]
    started = time.process_time()
    assert find_pairs(own, rows, section()) == []
    assert hidden_custom_ids([*own, *rows], section(hidden_entry())) == set()
    assert time.process_time() - started < 5


def test_a_hidden_server_is_left_out_while_its_twin_is_listed():
    rows = [custom("db", "1.1.1.1"), custom(), listed(), custom("z", "8.8.8.8")]
    hidden = hidden_custom_ids(rows, section(hidden_entry()))
    assert hidden == {"custom-web-1"}
    assert drop_hidden(rows, hidden) == [rows[0], rows[2], rows[3]]
    assert find_pairs([custom()], [listed()], section(hidden_entry())) == []


@pytest.mark.parametrize("rows, config", [
    ([], section(hidden_entry())),
    ([listed(server_id="example-2")], section(hidden_entry())),
    ([listed(family="other")], section(hidden_entry())),
    ([listed()], section(hidden_entry(), enabled=False)),
    ([listed()], section(hidden_entry(), family_on=False)),
    # The hand-added entry, or the connector's server, is now another machine.
    ([listed(public_ip="1.1.1.1")], section(hidden_entry())),
    ([listed(public_ip="9.9.9.9", port=2222)], section(hidden_entry())),
])
def test_a_hidden_server_is_shown_again(rows, config):
    everything = [custom(), *rows]
    assert drop_hidden(everything, hidden_custom_ids(everything, config)) == everything


def test_the_shown_id_is_mapped_back():
    stand_in = custom("demo")
    assert drop_hidden([stand_in], {"custom-web-1"}, lambda _id: "custom-web-1") == []


def test_report_values_name_a_kept_pair():
    values = known_values({"dismissed_matches": [dismissed_key("shop-db", FAMILY, "example-9")]})
    assert (NAME, "shop-db") in values


@pytest.fixture
def manager(tmp_path):
    made = ConfigManager(str(tmp_path / "config.json"))
    config = made.get()
    config.custom_servers = [CustomServer("web-1", "9.9.9.9")]
    config.connectors.providers = [
        ConnectorProviderConfig(FAMILY, True, [ConnectorAccount(uid="a", label="one")]),
    ]
    made.save(config)
    return made


def stored(manager):
    return json.loads(manager._config_path.read_text())


def test_hide_and_show_again_write_only_the_list(manager):
    service = CustomServerService(manager)
    [pair] = find_pairs(service.list_as_instances(), [listed()], manager.get().connectors)
    before = stored(manager)
    service.hide(pair)
    service.hide(pair)
    after = stored(manager)
    assert after["custom_servers"] == before["custom_servers"]
    assert after["connectors"].pop("hidden_custom_servers") == [
        {"name": "web-1", "family": FAMILY, "server_id": "example-1"},
    ]
    before["connectors"].pop("hidden_custom_servers")
    assert after == before
    # Lookups go through every entry, hidden or not.
    assert [row["id"] for row in service.list_as_instances()] == ["custom-web-1"]
    service.show_again("web-1")
    assert stored(manager)["connectors"]["hidden_custom_servers"] == []


def test_keep_both_records_the_pair_and_unhides_it(manager):
    service = CustomServerService(manager)
    [pair] = find_pairs(service.list_as_instances(), [listed()], manager.get().connectors)
    service.hide(pair)
    service.keep_both(pair)
    service.keep_both(pair)
    saved = stored(manager)["connectors"]
    assert saved["dismissed_matches"] == [dismissed_key("web-1", FAMILY, "example-1")]
    assert saved["hidden_custom_servers"] == []


def test_a_change_keeps_what_another_process_wrote(manager):
    manager.get()
    other = ConfigManager(str(manager._config_path))
    config = other.get()
    config.connectors.providers[0].accounts.append(ConnectorAccount(uid="b", label="two"))
    other.save(config)
    manager.update_connectors(lambda s: s.dismissed_matches.append("x"))
    saved = stored(manager)["connectors"]
    assert [a["label"] for a in saved["providers"][0]["accounts"]] == ["one", "two"]
    assert saved["dismissed_matches"] == ["x"]


def test_a_failed_save_changes_nothing(manager, monkeypatch):
    def fail(*args, **kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(manager, "_save_locked", fail)
    with pytest.raises(OSError):
        manager.update_connectors(lambda s: s.dismissed_matches.append("x"))
    assert manager.get().connectors.dismissed_matches == []


def test_broken_entries_load(manager):
    data = stored(manager)
    data["connectors"]["hidden_custom_servers"] = [5, {"name": 3}, {"name": "w", "extra": 1}]
    data["connectors"]["dismissed_matches"] = [None, "ok", 4]
    manager._config_path.write_text(json.dumps(data))
    loaded = ConfigManager(str(manager._config_path)).get().connectors
    assert [e.name for e in loaded.hidden_custom_servers] == ["", "w"]
    assert loaded.dismissed_matches == ["ok"]
