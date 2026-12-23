"""SSH hints of contract providers in connection resolution."""

from __future__ import annotations

import pytest

from servonaut.config.schema import AppConfig, ConnectionProfile, ConnectionRule
from servonaut.services.connection_service import (
    ConnectionService,
    hinted_login,
    server_connection,
)

from .contract_fakes import registered_fake  # noqa: F401


class Keys:
    def get_key_path(self, instance_id, account_default=None):
        return account_default

    def discover_key(self, key_name):
        return None


def _service(*rules: ConnectionRule) -> ConnectionService:
    config = AppConfig()
    config.connection_profiles = [ConnectionProfile(name="ops", username="ops")]
    config.connection_rules = list(rules)
    return ConnectionService.for_config(config)


def _rule(**conditions) -> ConnectionRule:
    return ConnectionRule(name="rule", match_conditions=conditions, profile_name="ops")


def _connect(row: dict, service: ConnectionService) -> tuple:
    result = server_connection(row, service, Keys(), "fallback")
    return result["host"], result["username"], result["port"]


def _contract_row(**fields) -> dict:
    return {
        "id": "examplecloud-202", "name": "web-1", "provider": "examplecloud",
        "public_ip": None, "private_ip": None, "hostname": "web-1.lab.example",
        "username": "deploy", "port": 2222, "key_name": "", **fields,
    }


def test_hints_supply_host_user_and_port(registered_fake) -> None:  # noqa: F811
    assert _connect(_contract_row(), _service()) == ("web-1.lab.example", "deploy", 2222)


def test_an_address_wins_over_the_host_name(registered_fake) -> None:  # noqa: F811
    row = _contract_row(public_ip="9.9.9.9")
    assert _connect(row, _service())[0] == "9.9.9.9"


def test_a_connection_rule_username_wins(registered_fake) -> None:  # noqa: F811
    service = _service(_rule(provider="examplecloud"))
    assert _connect(_contract_row(), service) == ("web-1.lab.example", "ops", 2222)


def test_without_hints_the_default_applies(registered_fake) -> None:  # noqa: F811
    row = _contract_row(hostname=None, username=None, port=None, public_ip="9.9.9.9")
    assert _connect(row, _service()) == ("9.9.9.9", "fallback", None)
    assert hinted_login(row, None) is None


PINNED = [
    ("ec2", {"id": "i-0123456789abcdef0", "public_ip": "9.9.9.9"},
     ("9.9.9.9", "fallback", None)),
    ("ec2 ignores row hints",
     {"id": "i-0123456789abcdef0", "username": "x", "port": 9, "hostname": "h.example"},
     ("", "fallback", None)),
    ("ovh", {"id": "vps-1", "is_ovh": True, "provider_type": "vps", "public_ip": "9.9.9.9",
             "port": 9}, ("9.9.9.9", "ubuntu", None)),
    ("hetzner", {"id": "1", "is_hetzner": True, "public_ip": "9.9.9.9", "username": "admin",
                 "port": 9}, ("9.9.9.9", "admin", None)),
    ("robot", {"id": "2", "is_hetzner_robot": True, "public_ip": "9.9.9.9", "port": 9},
     ("9.9.9.9", "root", None)),
    ("custom", {"id": "custom-web-1", "is_custom": True, "public_ip": "9.9.9.9",
                "username": "admin", "port": 2200}, ("9.9.9.9", "admin", 2200)),
    ("shared", {"id": "s-1", "is_shared": True, "public_ip": "9.9.9.9", "port": 2201},
     ("9.9.9.9", "fallback", 2201)),
]


@pytest.mark.parametrize("row,expected", [p[1:] for p in PINNED], ids=[p[0] for p in PINNED])
def test_the_built_in_rows_resolve_as_before(row, expected, registered_fake) -> None:  # noqa: F811
    assert _connect(row, _service()) == expected
