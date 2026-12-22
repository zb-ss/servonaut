"""IP-ban configs are only offered for servers of a built-in provider."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from servonaut.config.schema import IPBanConfig
from servonaut.services.accounts.registry import UnknownAccountError
from servonaut.services.ip_ban_service import IPBanService
from tests._account_fixtures import build_registry

UNKNOWN_ROWS = [
    {"id": "vm-7", "name": "web-1", "provider": "examplecloud"},
    {"id": "vm-8"},
]


def _service(monkeypatch, *aws_accounts):
    registry, _ = build_registry(monkeypatch, aws={label: [] for label in aws_accounts})
    registry.config.ip_ban_configs = [
        IPBanConfig(name="waf-a", method="waf", ip_set_name="a"),
        IPBanConfig(name="waf-prod", method="waf", ip_set_name="p", account="prod"),
    ]
    config_manager = SimpleNamespace(get=lambda: registry.config)
    return IPBanService(config_manager, accounts=registry)


@pytest.mark.parametrize("row", UNKNOWN_ROWS, ids=["labelled", "unlabelled"])
@pytest.mark.parametrize("accounts", [("aws",), ("aws", "prod")], ids=["one", "several"])
def test_an_unrecognised_server_gets_no_config(monkeypatch, accounts, row):
    service = _service(monkeypatch, *accounts)

    with pytest.raises(UnknownAccountError, match="can protect"):
        service.configs_for_server(dict(row))


def test_an_unrecognised_server_is_refused_without_a_registry():
    service = IPBanService(SimpleNamespace(get=lambda: None))

    with pytest.raises(UnknownAccountError, match="web-1"):
        service.configs_for_server(dict(UNKNOWN_ROWS[0]))


@pytest.mark.parametrize("server", [
    None,
    {},
    {"id": "i-0123456789abcdef0"},
    {"id": "1", "is_hetzner": True},
    {"id": "2", "is_hetzner_robot": True},
    {"id": "vps-1", "is_ovh": True},
    {"id": "web-1", "is_custom": True, "provider": "examplecloud"},
    {"id": "i-0123456789abcdef0", "is_shared": True, "provider": "Example Team"},
], ids=["none", "empty", "aws", "hetzner", "robot", "ovh", "custom", "shared"])
def test_one_account_keeps_every_config_for_built_in_providers(monkeypatch, server):
    service = _service(monkeypatch, "aws")

    configs, account = service.configs_for_server(server)

    assert [config.name for config in configs] == ["waf-a", "waf-prod"]
    assert account == ""
