"""Local Robot config, credential isolation and no-op startup behavior."""

from __future__ import annotations

import json
import logging
from unittest.mock import Mock
from copy import deepcopy

import httpx
import pytest

from servonaut.config.accounts import (
    HETZNER, HETZNER_ROBOT, AccountRef, account_problems, all_account_refs,
    primary_label, primary_label_problems,
)
from servonaut.config.manager import ConfigManager
from servonaut.config.schema import CONFIG_VERSION, AppConfig, AWSAccount, HetznerRobotAccount, HetznerRobotConfig
from servonaut.services.accounts.registry import AccountRegistry, UnknownAccountError
from servonaut.services.hetzner_robot_api import ROBOT_API_URL_ENV, RobotConnection, RobotError
from servonaut.services.hetzner_robot_service import HetznerRobotService
from servonaut.utils.validation import validate_server_id


def test_robot_is_opt_in_and_does_not_change_legacy_account_refs(tmp_path):
    manager = ConfigManager(config_path=tmp_path / "config.json")
    config = manager.get()
    assert config.hetzner_robot.enabled is False
    assert [item.provider for item in all_account_refs(config)] == ["aws", "hetzner", "ovh"]
    registry = AccountRegistry(config)
    assert registry.fleet(HETZNER_ROBOT) is None
    with pytest.raises(UnknownAccountError, match="not configured"):
        registry.service(HETZNER_ROBOT)


@pytest.mark.parametrize("legacy_primary", [False, True])
def test_robot_opt_in_does_not_claim_legacy_account_labels(legacy_primary: bool) -> None:
    config = AppConfig()
    if legacy_primary:
        config.aws.label = "Hetzner-Robot"
    else:
        config.aws.accounts.append(AWSAccount(label="Hetzner-Robot", profile="existing"))
    config.aws.accounts.append(AWSAccount(label="hetzner-robot-2", profile="other"))
    before = all_account_refs(config)

    config.hetzner_robot.enabled = True

    assert account_problems(config) == {}
    assert primary_label(HETZNER_ROBOT, config) == "hetzner-robot-3"
    assert all_account_refs(config) == [*before, AccountRef(HETZNER_ROBOT, "hetzner-robot-3", True)]
    assert "using 'hetzner-robot-3' instead" in primary_label_problems(config)[0]


def test_robot_passwords_only_accept_protected_references_in_saved_config(tmp_path):
    manager = ConfigManager(config_path=tmp_path / "config.json")
    config = AppConfig(hetzner_robot=HetznerRobotConfig(
        enabled=True, username="$ROBOT_LOGIN_SOURCE", password="$ROBOT_PASSWORD_SOURCE",
        accounts=[HetznerRobotAccount(label="other", username="fixture-user", password="file:~/fixture-robot-pass")],
    ))
    manager.save(config)
    before = manager._config_path.read_bytes()
    saved = ConfigManager(config_path=tmp_path / "config.json").get()
    assert saved.hetzner_robot == config.hetzner_robot
    assert "$ROBOT_LOGIN_SOURCE" not in repr(saved)
    assert "$ROBOT_PASSWORD_SOURCE" not in repr(saved)
    broken = deepcopy(config)
    broken.hetzner_robot.accounts[0].password = "fixture-raw-password"
    with pytest.raises(ValueError, match="protected secret reference"):
        manager.save(broken)
    assert manager._config_path.read_bytes() == before


@pytest.mark.parametrize("version", [CONFIG_VERSION, 1])
def test_invalid_robot_password_is_ignored_during_other_saves(tmp_path, caplog, monkeypatch, version):
    path = tmp_path / "config.json"
    invalid = "fixture-rejected-password"
    path.write_text(json.dumps({
        "version": version,
        "hetzner_robot": {
            "enabled": True,
            "username": "fixture-primary-login",
            "password": invalid,
            "accounts": [
                {"label": "valid", "username": "fixture-secondary-login", "password": "$ROBOT_TEST_PWD"},
                {"label": "invalid", "username": "fixture-ignored-login", "password": invalid},
            ],
        },
    }))
    monkeypatch.setenv("ROBOT_TEST_PWD", "fixture-resolved-password")
    manager = ConfigManager(config_path=path)
    loaded = manager.get()
    assert loaded.hetzner_robot.password == ""
    assert [account.password for account in loaded.hetzner_robot.accounts] == ["$ROBOT_TEST_PWD", ""]
    assert [account.label for account in AccountRegistry(loaded).accounts(HETZNER_ROBOT)] == ["valid"]
    assert "Ignored an unprotected Robot password" in caplog.text
    assert invalid not in caplog.text

    manager.update(theme="textual-light")
    assert json.loads(path.read_text())["theme"] == "textual-light"
    assert invalid not in path.read_text()
    for backup in manager.list_backups():
        assert invalid not in backup["path"].read_text()


def test_wrong_robot_reference_has_no_cloud_fallback_and_keeps_paths_out_of_logs(tmp_path, caplog, monkeypatch):
    caplog.set_level(logging.INFO)  # as the app runs, whatever an earlier test left
    unresolved = tmp_path / "exclusive-robot-fixture-path"
    config = AppConfig(hetzner_robot=HetznerRobotConfig(
        enabled=True, username="robot-user", password=f"file:{unresolved}",
        accounts=[HetznerRobotAccount(label="robot-extra", username="robot-extra-user", password="$ROBOT_TEST_PWD")],
    ))
    config.hetzner.enabled = True
    config.hetzner.api_token = "fixture-cloud-value"
    monkeypatch.setenv("ROBOT_TEST_PWD", "fixture-robot-value")
    registry = AccountRegistry(config)
    assert registry.default_service(HETZNER) is not None
    assert registry.default_service(HETZNER_ROBOT) is None
    assert registry.accounts(HETZNER_ROBOT) == [AccountRef(HETZNER_ROBOT, "robot-extra", False)]
    assert "exclusive-robot-fixture-path" not in caplog.text
    assert "fixture-robot-value" not in caplog.text


def test_robot_rejects_non_loopback_http_before_connecting(monkeypatch):
    monkeypatch.setenv("ROBOT_TEST_PWD", "fixture-robot-value")
    monkeypatch.setenv(ROBOT_API_URL_ENV, "http://example.invalid")
    config = HetznerRobotConfig(enabled=True, username="robot-user", password="$ROBOT_TEST_PWD")
    with pytest.raises(RobotError, match="login references and API endpoint"):
        HetznerRobotService(config).validate_connection_settings()


def test_robot_fleet_identity_canonicalizes_endpoint_and_resolves_login(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    number = 9000000000000000000
    monkeypatch.setenv("ROBOT_TEST_PWD", "fixture-original-password")
    monkeypatch.setenv("ROBOT_TEST_LOGIN", "fixture-login")
    monkeypatch.setenv(ROBOT_API_URL_ENV, "https://ROBOT.example.invalid:443/v1/")
    config = HetznerRobotConfig(enabled=True, label="fixture..a", username="$ROBOT_TEST_LOGIN", password="$ROBOT_TEST_PWD")
    service = HetznerRobotService(config)
    original = validate_server_id(service.fleet_instance_id(number))
    assert original.startswith("hetzner-robot-v2-") and "fixture" not in original

    monkeypatch.setenv(ROBOT_API_URL_ENV, "https://robot.example.invalid/v1")
    monkeypatch.setenv("ROBOT_TEST_PWD", "fixture-rotated-password")
    config.label = "fixture__a"
    assert HetznerRobotService(config).fleet_instance_id(number) == original

    monkeypatch.setenv("ROBOT_TEST_LOGIN", "fixture-replacement-login")
    assert service.fleet_instance_id(number) != original
    monkeypatch.setenv("ROBOT_TEST_LOGIN", "fixture-login")
    monkeypatch.setenv(ROBOT_API_URL_ENV, "https://alternate.example.invalid/v1")
    assert service.fleet_instance_id(number) != original


@pytest.mark.parametrize("error, expected", [(httpx.ConnectError, "failed"), (httpx.ReadTimeout, "unknown")])
def test_robot_unsupported_outcome_distinguishes_pre_connect_failure(monkeypatch, error, expected):
    connection = RobotConnection("https://robot.example.invalid", "fixture", "fixture", 1.0)
    monkeypatch.setattr(httpx.Client, "request", Mock(side_effect=error("Mock transport failure")))
    receipt = {"status": "unknown"}
    HetznerRobotService._submit_reset(connection, 123, "sw", {}, receipt)
    assert receipt["status"] == expected
    if expected == "failed":
        assert receipt["submitted"] is False and receipt["reason"] == "request_not_sent"
    else:
        assert "submitted" not in receipt
