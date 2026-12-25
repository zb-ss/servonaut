"""The Azure config section across releases: loading, saving, broken values."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import List

import pytest

from servonaut.config.azure_accounts import azure_accounts
from servonaut.config.manager import ConfigManager, _coerce
from servonaut.config.schema import (
    CONFIG_VERSION,
    AppConfig,
    AzureAccount,
    AzureConfig,
)

SUB = "11111111-aaaa-bbbb-cccc-111111111111"  # leak-guard:allow, a made-up ID
PREVIEW = {"enabled": True, "subscription_ids": [SUB], "resource_groups": ["web-rg"]}


def _write(tmp_path: Path, azure: object, version: int = CONFIG_VERSION) -> Path:
    path = tmp_path / "config.json"
    path.write_text(json.dumps({"version": version, "azure": azure}), encoding="utf-8")
    return path


def _load(tmp_path: Path, azure: object) -> AppConfig:
    return ConfigManager(str(_write(tmp_path, azure))).get()


def test_preview_settings_load_with_the_new_defaults(tmp_path) -> None:
    config = _load(tmp_path, PREVIEW)
    assert config.azure == AzureConfig(**PREVIEW)
    assert config.azure.accounts == []
    assert (config.azure.label, config.azure.sign_in, config.azure.cloud) == ("", "", "public")
    assert (
        config.azure.request_timeout_seconds, config.azure.sign_in_timeout_seconds,
        config.azure.operation_wait_seconds, config.azure.listing_timeout_seconds,
        config.azure.state_settle_seconds, config.azure.page_size,
    ) == (20.0, 30.0, 5.0, 60.0, 120.0, 1000)


def test_loading_does_not_rewrite_the_file(tmp_path) -> None:
    path = _write(tmp_path, PREVIEW)
    before = (path.read_bytes(), path.stat().st_mtime_ns)
    ConfigManager(str(path)).get()
    assert (path.read_bytes(), path.stat().st_mtime_ns) == before
    assert list(tmp_path.glob("**/config-*.json")) == []


def test_an_older_schema_keeps_the_preview_settings(tmp_path) -> None:
    path = _write(tmp_path, PREVIEW, version=2)
    assert ConfigManager(str(path)).get().azure == AzureConfig(**PREVIEW)


def test_accounts_load_as_accounts_and_survive_a_save(tmp_path) -> None:
    config = _load(tmp_path, {"accounts": [
        {"label": "lab", "subscription_ids": [SUB], "sign_in": "client_secret",
         "client_secret": "$AZURE_SECRET", "later_setting": 1},
    ]})
    account = AzureAccount(
        label="lab", subscription_ids=[SUB], sign_in="client_secret",
        client_secret="$AZURE_SECRET",
    )
    assert config.azure.accounts == [account]

    manager = ConfigManager(str(tmp_path / "config.json"))
    manager.save(manager.get())
    assert ConfigManager(str(tmp_path / "config.json")).get().azure.accounts == [account]


def test_an_older_release_loads_the_new_section(tmp_path) -> None:
    """A release that knows only the preview fields drops the rest."""

    @dataclass
    class PreviewAzureConfig:
        enabled: bool = False
        subscription_ids: List[str] = field(default_factory=list)
        resource_groups: List[str] = field(default_factory=list)

    manager = ConfigManager(str(_write(tmp_path, PREVIEW)))
    config = manager.get()
    config.azure.label = "shop"
    config.azure.accounts = [AzureAccount(label="lab")]
    manager.save(config)
    saved = json.loads((tmp_path / "config.json").read_text(encoding="utf-8"))

    older = _coerce(PreviewAzureConfig, saved["azure"], "azure")
    assert older == PreviewAzureConfig(**PREVIEW)


def test_a_malformed_account_entry_is_dropped(tmp_path, caplog) -> None:
    config = _load(tmp_path, {"accounts": ["lab", {"label": "lab"}]})
    assert config.azure.accounts == [AzureAccount(label="lab")]
    assert "azure.accounts[0]" in caplog.text


@pytest.mark.parametrize("accounts", [5, "lab", {"label": "lab"}, None])
def test_accounts_that_are_not_a_list_never_fail_the_load(tmp_path, accounts) -> None:
    config = _load(tmp_path, {**PREVIEW, "accounts": accounts})
    assert config.azure.subscription_ids == [SUB]
    assert config.azure.accounts == []


@pytest.mark.parametrize("section", [5, "on", ["enabled"], True, None])
def test_a_section_that_is_not_an_object_reads_as_the_default(tmp_path, section) -> None:
    path = _write(tmp_path, section)
    path.write_text(json.dumps({
        "version": CONFIG_VERSION, "azure": section, "default_username": "kept",
    }), encoding="utf-8")
    config = ConfigManager(str(path)).get()
    assert config.azure == AzureConfig()
    assert config.default_username == "kept"


def test_broken_values_load_and_read_as_empty(tmp_path) -> None:
    config = _load(tmp_path, {
        "enabled": True, "subscription_ids": 5, "label": [], "accounts": [{"label": 9}],
    })
    assert [account.subscription_ids for account in azure_accounts(config)] == [()]


def test_a_dropped_key_is_named_without_its_value(tmp_path, caplog) -> None:
    _load(tmp_path, {"clientSecret": "not-a-real-secret-value"})
    assert "clientSecret" in caplog.text
    assert "not-a-real-secret-value" not in caplog.text
