"""Google Cloud settings in the config file: loading, saving and labels."""

from __future__ import annotations

import json
from pathlib import Path

from servonaut.config.accounts import (
    AWS,
    GCP,
    HETZNER,
    PROVIDER_TITLES,
    PROVIDERS,
    all_account_refs,
    primary_label,
)
from servonaut.config.manager import ConfigManager
from servonaut.config.schema import (
    CONFIG_VERSION,
    AppConfig,
    AWSAccount,
    GCPAccount,
    GCPConfig,
    HetznerRobotAccount,
)


def _load(tmp_path: Path, gcp: object) -> AppConfig:
    path = tmp_path / "config.json"
    path.write_text(json.dumps({"version": CONFIG_VERSION, "gcp": gcp}), encoding="utf-8")
    return ConfigManager(str(path)).get()


def test_settings_of_an_earlier_release_load_with_the_new_defaults(tmp_path) -> None:
    config = _load(tmp_path, {
        "enabled": True,
        "project_ids": ["example-shop"],
        "credentials_path": "~/keys/reader.json",
        "zones": ["europe-west1-b"],
    })
    assert config.gcp == GCPConfig(
        enabled=True,
        project_ids=["example-shop"],
        credentials_path="~/keys/reader.json",
        zones=["europe-west1-b"],
    )
    assert (config.gcp.label, config.gcp.default_username, config.gcp.sign_in) == ("", "", "")
    assert config.gcp.accounts == []
    assert (
        config.gcp.request_timeout_seconds, config.gcp.sign_in_timeout_seconds,
        config.gcp.operation_wait_seconds, config.gcp.listing_timeout_seconds,
        config.gcp.page_size, config.gcp.max_parallel_projects,
    ) == (20.0, 30.0, 5.0, 60.0, 500, 4)


def test_accounts_load_as_accounts_and_survive_a_save(tmp_path) -> None:
    config = _load(tmp_path, {"accounts": [
        {"label": "lab", "project_ids": ["example-lab"], "sign_in": "key_file",
         "default_username": "deploy", "later_setting": 1},
    ]})
    account = GCPAccount(
        label="lab", project_ids=["example-lab"], sign_in="key_file",
        default_username="deploy",
    )
    assert config.gcp.accounts == [account]

    manager = ConfigManager(str(tmp_path / "config.json"))
    manager.save(manager.get())
    assert ConfigManager(str(tmp_path / "config.json")).get().gcp.accounts == [account]


def test_a_malformed_account_entry_is_dropped(tmp_path, caplog) -> None:
    config = _load(tmp_path, {"accounts": ["lab", {"label": "lab"}]})
    assert config.gcp.accounts == [GCPAccount(label="lab")]
    assert "gcp.accounts[0]" in caplog.text


def test_accounts_that_are_not_a_list_never_fail_the_load(tmp_path) -> None:
    config = _load(tmp_path, {"enabled": True, "accounts": 5})
    assert config.gcp.enabled is True
    assert config.gcp.accounts == []


def test_the_first_account_is_called_gcp_unless_named() -> None:
    config = AppConfig()
    assert primary_label(GCP, config) == "gcp"
    config.gcp.label = " shop "
    assert primary_label(GCP, config) == "shop"
    for unusable in ("a/b", "custom", "aws", 7):
        config.gcp.label = unusable
        assert primary_label(GCP, config) == "gcp", unusable


def test_the_first_account_never_takes_a_label_in_use() -> None:
    config = AppConfig()
    config.aws.label = "gcp"
    assert primary_label(AWS, config) == "gcp"
    assert primary_label(GCP, config) == "gcp-2"
    config.gcp.accounts = [GCPAccount(label="GCP-2")]
    assert primary_label(GCP, config) == "gcp-3"

    config = AppConfig()
    config.gcp.label = "Hetzner"
    config.gcp.accounts = [GCPAccount(label="gcp")]
    assert primary_label(HETZNER, config) == "hetzner"
    assert primary_label(GCP, config) == "gcp-2"


def test_a_configured_label_another_account_holds_is_not_used() -> None:
    config = AppConfig()
    config.gcp.label = "shop"
    config.aws.accounts = [AWSAccount(label="Shop", profile="shop")]
    assert primary_label(GCP, config) == "gcp"


def test_a_robot_account_keeps_its_label_only_while_robot_is_on() -> None:
    config = AppConfig()
    config.hetzner_robot.accounts = [HetznerRobotAccount(label="gcp")]
    assert primary_label(GCP, config) == "gcp"
    config.hetzner_robot.enabled = True
    assert primary_label(GCP, config) == "gcp-2"


def test_google_cloud_labels_stay_out_of_the_built_in_account_lists() -> None:
    config = AppConfig()
    config.gcp.enabled = True
    config.gcp.project_ids = ["example-shop"]
    assert "gcp" not in PROVIDERS
    assert "gcp" not in [ref.key for ref in all_account_refs(config)]
    assert "gcp" in PROVIDER_TITLES
