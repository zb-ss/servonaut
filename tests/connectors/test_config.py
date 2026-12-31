"""The ``connectors`` config section, its limits and its labels."""

from __future__ import annotations

import json
import math
from dataclasses import asdict, fields, replace
from unittest.mock import MagicMock

import pytest

from servonaut.config.accounts import (
    all_account_refs,
    connector_account_problems,
    connector_account_refs,
)
from servonaut.config.manager import ConfigManager
from servonaut.config.schema import (
    AppConfig,
    ConnectorAccount,
    ConnectorProviderConfig,
    ConnectorsConfig,
    GCPAccount,
    HiddenCustomServer,
)
from servonaut.connectors import limits
from servonaut.connectors.limits import limits_from
from servonaut.connectors.transport import TransportLimits
from servonaut.services.config_sync_service import ConfigSyncService

_UID = "11111111-1111-1111-1111-111111111111"


def _account(**values) -> ConnectorAccount:
    defaults = {
        "uid": _UID, "label": "lab",
        "settings": {"region": "north", "panel_token": "made-up-in-settings"},
        "secrets": {"token": "made-up-token"},
        "paths": {"ca": "/opt/made-up/ca.pem"},
    }
    return ConnectorAccount(**{**defaults, **values})


def _config(*accounts, family: str = "examplecloud") -> AppConfig:
    provider = ConnectorProviderConfig(family=family, accounts=list(accounts))
    return AppConfig(connectors=ConnectorsConfig(providers=[provider]))


def _load(tmp_path, data: dict) -> AppConfig:
    path = tmp_path / "config.json"
    path.write_text(json.dumps({"version": AppConfig().version, **data}), encoding="utf-8")
    manager = ConfigManager(config_path=path)
    config = manager.load()
    assert manager.load_error is None
    return config


def _stored(tmp_path) -> dict:
    return json.loads((tmp_path / "config.json").read_text(encoding="utf-8"))


# -- loading and saving ---------------------------------------------------


def test_a_config_without_the_section_is_not_rewritten(tmp_path):
    path = tmp_path / "config.json"
    ConfigManager(config_path=path).save(AppConfig())
    data = _stored(tmp_path)
    del data["connectors"]
    text = json.dumps(data)
    path.write_text(text, encoding="utf-8")
    config = ConfigManager(config_path=path).load()
    assert config.connectors == ConnectorsConfig()
    assert path.read_text(encoding="utf-8") == text


def test_round_trip(tmp_path):
    config = _config(_account(allow_proxy_password=True))
    config.connectors.hidden_custom_servers = [HiddenCustomServer("web-1", "examplecloud", "7")]
    config.connectors.dismissed_matches = ["web-1"]
    config.connectors.max_tools = 8
    path = tmp_path / "config.json"
    ConfigManager(config_path=path).save(config)
    assert ConfigManager(config_path=path).load().connectors == config.connectors


@pytest.mark.parametrize("section", [
    None, 7, "text", [], {"providers": 5}, {"providers": "abc"},
    {"providers": [None, 3, "x"]},
    {"providers": [{"family": 4, "accounts": "none"}]},
    {"providers": [{"family": "examplecloud", "accounts": [1, {"settings": [], "secrets": 9}]}]},
    {"hidden_custom_servers": {"a": 1}, "dismissed_matches": "web-1"},
    {"new_key": 1, "providers": [{"new_key": 2, "accounts": [{"new_key": 3}]}]},
])
def test_broken_and_unknown_values_load(tmp_path, section):
    config = _load(tmp_path, {"theme": "mine", "connectors": section})
    assert config.theme == "mine", "the rest of the config is kept"
    for provider in config.connectors.providers:
        assert isinstance(provider.family, str)
        assert all(isinstance(a.secrets, dict) for a in provider.accounts)
    assert isinstance(config.connectors.dismissed_matches, list)


def test_broken_leaf_values_are_dropped():
    account = ConnectorAccount(
        uid=1, label=None, settings="x", secrets={"a": "b", "c": 2}, paths=[1],
    )
    assert asdict(account) == {
        "uid": "", "label": "", "settings": {}, "secrets": {"a": "b"}, "paths": {},
        "allow_proxy_password": False,
    }
    hidden = HiddenCustomServer(name=1, family=2, server_id=3)
    assert (hidden.name, hidden.family, hidden.server_id) == ("", "", "")
    section = ConnectorsConfig(dismissed_matches=["a", 1], providers=[None])
    assert section.dismissed_matches == ["a"] and section.providers == []


@pytest.mark.parametrize("value", ["true", "false", 1, 0, None, []])
def test_a_switch_that_is_not_a_boolean_is_off(value):
    assert ConnectorsConfig(enabled=value).enabled is False
    assert ConnectorsConfig(pass_proxy_settings=value).pass_proxy_settings is False
    assert ConnectorProviderConfig(enabled=value).enabled is False
    assert ConnectorAccount(allow_proxy_password=value).allow_proxy_password is False


def test_defaults_of_the_switches():
    assert ConnectorsConfig().enabled and ConnectorsConfig().pass_proxy_settings
    assert ConnectorProviderConfig().enabled
    assert ConnectorAccount().allow_proxy_password is False


def test_a_family_written_twice_keeps_all_accounts(tmp_path):
    entries = [{"family": "examplecloud", "accounts": [{"label": name}]} for name in ("a", "b")]
    config = _load(tmp_path, {"connectors": {"providers": entries}})
    (provider,) = config.connectors.providers
    assert [account.label for account in provider.accounts] == ["a", "b"]


def test_malformed_entries_are_not_logged(tmp_path, caplog):
    providers = [{"family": "examplecloud", "accounts": ["made-up-token"]}]
    _load(tmp_path, {"connectors": {"providers": providers}})
    assert "malformed" in caplog.text
    assert "made-up-token" not in caplog.text


# -- secrets --------------------------------------------------------------


def test_repr_shows_no_value():
    text = repr(_config(_account(label="lab")))
    assert "made-up" not in text and "north" not in text
    assert "panel_token" in text and "token" in text


def test_secret_values_follow_the_manifest():
    account = _account()
    assert account.secret_values(()) == ("made-up-token",)
    assert account.secret_values({"panel_token", "absent"}) == (
        "made-up-token", "made-up-in-settings",
    )


def test_without_a_manifest_every_value_is_secret():
    account = _account(settings={"region": "north", "zones": ["z1", "z2"], "on": True})
    assert account.secret_values(None) == (
        "north", "z1", "z2", "made-up-token", "/opt/made-up/ca.pem",
    )


def test_references_are_read_like_those_of_other_providers(tmp_path, monkeypatch, caplog):
    stored = tmp_path / "token"
    stored.write_text("from-a-file\n", encoding="utf-8")
    binary = tmp_path / "binary"
    binary.write_bytes(b"\xff\x81")  # text neither in UTF-8 nor in the Western Windows encoding
    monkeypatch.setenv("EXAMPLE_TOKEN", "from-the-environment")
    monkeypatch.delenv("EXAMPLE_UNSET", raising=False)
    account = ConnectorAccount(secrets={
        "a": "$EXAMPLE_TOKEN", "b": f"file:{stored}", "c": "$EXAMPLE_UNSET",
        "d": f"file:{tmp_path}/missing", "e": f"file:{binary}",
    })
    assert account.secret_values(()) == ("from-the-environment", "from-a-file")
    assert caplog.text == ""


# -- sync -----------------------------------------------------------------


def _sync(config: AppConfig):
    manager = MagicMock()
    manager.get.return_value = config
    manager._deserialize = ConfigManager.__new__(ConfigManager)._deserialize
    return ConfigSyncService(MagicMock(), manager), manager


def test_the_section_is_never_uploaded():
    service, _ = _sync(_config(_account()))
    payload = json.dumps(service._strip_sensitive(asdict(_config(_account()))))
    assert "connectors" not in json.loads(payload)
    assert "made-up" not in payload
    assert service.compute_local_hash() == _sync(AppConfig())[0].compute_local_hash()
    assert "connectors" not in service.diff(asdict(AppConfig()))


@pytest.mark.parametrize("local", [_config(_account()), AppConfig()])
def test_a_download_keeps_the_local_section(local):
    service, manager = _sync(local)
    remote = asdict(_config(_account(label="theirs"), family="other"))
    service.apply_remote_config(remote)
    (saved,), _ = manager.save.call_args
    assert saved.connectors == local.connectors


# -- limits ---------------------------------------------------------------


def test_defaults_pass_unchanged():
    result = limits_from(AppConfig())
    assert result.transport == TransportLimits()
    for name, (lowest, highest) in limits._BOUNDS.items():
        default = getattr(ConnectorsConfig(), name)
        assert lowest <= default <= highest, name
        assert type(getattr(result.transport if hasattr(result.transport, name) else result,
                            name)) is type(default), name


def test_every_number_of_the_section_has_bounds_and_is_read():
    switches = {"enabled", "providers", "hidden_custom_servers", "dismissed_matches",
                "pass_proxy_settings"}
    market = {f.name for f in fields(limits.MarketLimits)}
    assert set(limits._MARKET_BOUNDS) == market - {"market_enabled", "package_index_url"}
    assert set(limits._BOUNDS) == {f.name for f in fields(ConnectorsConfig)} - switches - market
    read = {f.name for f in fields(limits.HostLimits)} | {
        f.name for f in fields(TransportLimits)
    }
    assert read - {"transport"} == set(limits._BOUNDS) | {"pass_proxy_settings"}


def _value(config: AppConfig, name: str):
    result = limits_from(config)
    holder = result.transport if hasattr(result.transport, name) else result
    return getattr(holder, name)


@pytest.mark.parametrize("name", sorted(limits._BOUNDS))
def test_no_value_switches_a_limit_off(name):
    default = getattr(ConnectorsConfig(), name)
    lowest, highest = limits._BOUNDS[name]
    for broken in (0, -1, None, "10", True, [], math.nan, math.inf, -math.inf):
        config = AppConfig(connectors=ConnectorsConfig(**{name: broken}))
        assert _value(config, name) == default, broken
    for extreme, expected in ((10**400, highest), (1e-9, lowest)):
        if type(default) is int and type(extreme) is float:
            expected = default
        config = AppConfig(connectors=ConnectorsConfig(**{name: extreme}))
        assert _value(config, name) == expected, extreme


def test_contract_maximums_can_only_be_lowered():
    section = ConnectorsConfig(max_page_servers=501, max_cursor_chars=100, max_tools=65,
                               max_message_bytes=9 * 1024 * 1024)
    result = limits_from(AppConfig(connectors=section))
    assert (result.max_page_servers, result.max_cursor_chars, result.max_tools) == (500, 100, 64)
    assert result.transport.max_message_bytes == 8_388_608


def test_proxy_switch_is_passed_on():
    off = AppConfig(connectors=ConnectorsConfig(pass_proxy_settings=False))
    assert limits_from(off).pass_proxy_settings is False


# -- labels ---------------------------------------------------------------


def test_connector_accounts_are_listed_with_the_others():
    config = _config(_account(label="lab"), _account(label="spare"))
    refs = connector_account_refs(config)
    assert [(r.provider, r.label, r.primary) for r in refs] == [
        ("examplecloud", "lab", True), ("examplecloud", "spare", False),
    ]
    assert all_account_refs(config)[-2:] == refs
    assert connector_account_problems(config) == {}


@pytest.mark.parametrize("family", ["aws", "docker", "Bad Name", ""])
def test_a_family_no_connector_can_have_is_left_out(family):
    assert connector_account_refs(_config(_account(), family=family)) == []


@pytest.mark.parametrize("label", ["aws", "OVH", "hetzner-robot", "gcp", "azure", "custom", ""])
def test_labels_of_other_providers_are_refused(label):
    assert list(connector_account_problems(_config(_account(label=label)))) == [
        ("examplecloud", 0),
    ]


def test_labels_are_unique_across_providers():
    config = _config(_account(label="Prod"), _account(label="work"), _account(label="x"),
                     _account(label="X"))
    config.aws.label = "prod"
    config.gcp.enabled = True
    config.gcp.accounts = [GCPAccount(label="work")]
    assert sorted(connector_account_problems(config)) == [
        ("examplecloud", 0), ("examplecloud", 1), ("examplecloud", 3),
    ]


def test_labels_are_unique_across_connectors():
    config = _config(_account(label="shared-name"))
    config.connectors.providers.append(
        ConnectorProviderConfig("othercloud", accounts=[_account(label="shared-name")])
    )
    assert list(connector_account_problems(config)) == [("othercloud", 0)]


def test_a_connector_account_may_be_named_after_its_family():
    assert connector_account_problems(_config(_account(label="examplecloud"))) == {}


# -- a second writer ------------------------------------------------------


def _opened(tmp_path, config: AppConfig | None = None) -> ConfigManager:
    """The app: it has read the file, or found none."""
    path = tmp_path / "config.json"
    if config is not None:
        ConfigManager(config_path=path).save(config)
    manager = ConfigManager(config_path=path)
    manager.get()
    return manager


def _written_from_outside(tmp_path, config: AppConfig) -> None:
    outside = ConfigManager(config_path=tmp_path / "config.json")
    stored = outside.load()
    stored.connectors = config.connectors
    outside.save(stored)


def _labels_on_disk(tmp_path) -> list:
    providers = _stored(tmp_path)["connectors"]["providers"]
    return [account["label"] for item in providers for account in item["accounts"]]


def _save(manager: ConfigManager, how: str) -> None:
    """Each way the app writes the file."""
    config = manager.get()
    if how == "update":
        manager.update(default_username="made-up")
    elif how == "no lock":
        manager._save_without_identity_updates(config)
    elif how == "replaced":
        manager.save(replace(config, default_username="made-up"))
    else:
        config.default_username = "made-up"
        manager.save(config)


_WAYS = ["save", "update", "no lock", "replaced"]


@pytest.mark.parametrize("how", _WAYS)
@pytest.mark.parametrize("started_with", [None, AppConfig()], ids=["no file", "a file"])
def test_an_account_added_from_outside_stays(tmp_path, how, started_with):
    manager = _opened(tmp_path, started_with)
    _written_from_outside(tmp_path, _config(_account()))
    _save(manager, how)
    assert _labels_on_disk(tmp_path) == ["lab"]
    _save(manager, "save")  # what was taken over is what the app holds now
    assert _labels_on_disk(tmp_path) == ["lab"]


@pytest.mark.parametrize("how", _WAYS)
def test_an_account_removed_from_outside_stays_removed(tmp_path, how):
    manager = _opened(tmp_path, _config(_account()))
    _written_from_outside(tmp_path, AppConfig())
    _save(manager, how)
    assert _labels_on_disk(tmp_path) == []
    assert "made-up-token" not in (tmp_path / "config.json").read_text(encoding="utf-8")


def test_an_update_takes_the_outside_section_into_memory(tmp_path):
    manager = _opened(tmp_path, AppConfig())
    _written_from_outside(tmp_path, _config(_account()))
    _save(manager, "update")
    assert [a.label for p in manager.get().connectors.providers for a in p.accounts] == ["lab"]


def test_what_the_app_changed_wins(tmp_path):
    manager = _opened(tmp_path, _config(_account()))
    _written_from_outside(tmp_path, _config(_account(label="outside")))
    manager.get().connectors.providers[0].accounts[0].label = "mine"
    _save(manager, "save")
    assert _labels_on_disk(tmp_path) == ["mine"]


def test_a_reloaded_config_starts_from_what_it_read(tmp_path):
    manager = _opened(tmp_path, AppConfig())
    _written_from_outside(tmp_path, _config(_account()))
    manager.load()
    _written_from_outside(tmp_path, _config(_account(label="later")))
    _save(manager, "save")
    assert _labels_on_disk(tmp_path) == ["later"]


@pytest.mark.parametrize("damage", ["missing", "unreadable", "wrong type", "no section"])
def test_a_file_that_says_nothing_leaves_the_apps_section(tmp_path, damage):
    manager = _opened(tmp_path, _config(_account()))
    path = tmp_path / "config.json"
    if damage == "missing":
        path.unlink()
    elif damage == "unreadable":
        path.write_text("{not json", encoding="utf-8")
    else:
        data = _stored(tmp_path)
        if damage == "wrong type":
            data["connectors"] = ["made-up"]
        else:
            del data["connectors"]
        path.write_text(json.dumps(data), encoding="utf-8")
    _save(manager, "save")
    assert _labels_on_disk(tmp_path) == ["lab"]


def test_a_version_that_does_not_know_the_section_loads_the_file(tmp_path):
    """An older version meets ``connectors`` as any key it does not know."""
    ConfigManager(config_path=tmp_path / "config.json").save(
        replace(_config(_account()), default_username="made-up"),
    )
    data = _stored(tmp_path)
    data["a_section_of_a_newer_version"] = data.pop("connectors")
    loaded = _load(tmp_path, data)
    assert loaded.default_username == "made-up"
    assert loaded.connectors == ConnectorsConfig()
