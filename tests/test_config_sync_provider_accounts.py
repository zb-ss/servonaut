"""Config sync never uploads extra-account secrets and never loses accounts."""

from __future__ import annotations

import json
from dataclasses import asdict
from unittest.mock import AsyncMock, MagicMock

import pytest

from servonaut.config.azure_accounts import azure_accounts
from servonaut.config.manager import ConfigManager
from servonaut.config.schema import (
    CONFIG_VERSION,
    AppConfig,
    AWSAccount,
    GCPAccount,
    HetznerAccount,
    ObjectStorageConfig,
    OVHAccount,
)
from servonaut.services.config_sync_service import ConfigSyncService

SECRETS = ("hz-token-b", "hz-s3-ak", "hz-s3-sk", "ovh-ak-b", "ovh-as-b", "ovh-ck-b",
           "ovh-cid-b", "ovh-cs-b", "ovh-s3-ak", "ovh-s3-sk")


def _local_config() -> AppConfig:
    config = AppConfig()
    config.aws.accounts = [AWSAccount(label="prod", profile="prod")]
    config.hetzner.accounts = [
        HetznerAccount(
            label="staging",
            api_token="hz-token-b",
            object_storage=ObjectStorageConfig(access_key="hz-s3-ak", secret_key="hz-s3-sk"),
        )
    ]
    config.ovh.accounts = [
        OVHAccount(
            label="ca",
            application_key="ovh-ak-b",
            application_secret="ovh-as-b",
            consumer_key="ovh-ck-b",
            client_id="ovh-cid-b",
            client_secret="ovh-cs-b",
            object_storage=ObjectStorageConfig(access_key="ovh-s3-ak", secret_key="ovh-s3-sk"),
        )
    ]
    return config


def _service(local: AppConfig) -> tuple[ConfigSyncService, MagicMock]:
    manager = MagicMock()
    manager.get.return_value = local
    manager._deserialize.side_effect = lambda data: data
    api = MagicMock()
    api.post = AsyncMock()
    return ConfigSyncService(api, manager), manager


def test_no_extra_account_secret_is_uploaded():
    service, _ = _service(_local_config())
    stripped = service._strip_sensitive(asdict(_local_config()))
    text = json.dumps(stripped)
    for secret in SECRETS:
        assert secret not in text, secret
    # Everything that is not a secret still syncs.
    assert stripped["hetzner"]["accounts"][0]["label"] == "staging"
    assert stripped["aws"]["accounts"][0]["profile"] == "prod"
    assert stripped["ovh"]["accounts"][0]["endpoint"] == "ovh-eu"


def test_pull_keeps_local_secrets_of_accounts_matched_by_label():
    service, manager = _service(_local_config())
    remote = service._strip_sensitive(asdict(_local_config()))
    remote["hetzner"]["accounts"][0]["label"] = "STAGING"  # labels match case-insensitively
    remote["hetzner"]["accounts"][0]["default_username"] = "deploy"  # a synced change
    service.apply_remote_config(remote)

    saved = manager.save.call_args[0][0]
    staging = saved["hetzner"]["accounts"][0]
    assert staging["api_token"] == "hz-token-b"
    assert staging["object_storage"]["secret_key"] == "hz-s3-sk"
    assert staging["default_username"] == "deploy"
    ovh = saved["ovh"]["accounts"][0]
    assert (ovh["application_secret"], ovh["client_secret"]) == ("ovh-as-b", "ovh-cs-b")


def test_pull_never_overwrites_a_secret_the_remote_carries():
    service, manager = _service(_local_config())
    remote = asdict(_local_config())
    remote["hetzner"]["accounts"][0]["api_token"] = "$ROTATED"
    service.apply_remote_config(remote)
    assert manager.save.call_args[0][0]["hetzner"]["accounts"][0]["api_token"] == "$ROTATED"


def test_an_account_only_on_the_remote_arrives_without_secrets():
    service, manager = _service(_local_config())
    remote = service._strip_sensitive(asdict(_local_config()))
    remote["hetzner"]["accounts"].append({"label": "dev"})
    service.apply_remote_config(remote)
    accounts = manager.save.call_args[0][0]["hetzner"]["accounts"]
    assert [a["label"] for a in accounts] == ["staging", "dev"]
    assert "api_token" not in accounts[1]


def test_a_snapshot_from_before_accounts_existed_keeps_the_local_accounts():
    service, manager = _service(_local_config())
    remote = asdict(AppConfig())
    for provider in ("aws", "hetzner", "ovh"):
        remote[provider].pop("accounts")
    service.apply_remote_config(remote)

    saved = manager.save.call_args[0][0]
    assert saved["aws"]["accounts"][0]["label"] == "prod"
    assert saved["hetzner"]["accounts"][0]["api_token"] == "hz-token-b"
    assert saved["ovh"]["accounts"][0]["consumer_key"] == "ovh-ck-b"


def test_malformed_remote_accounts_do_not_break_the_pull():
    service, manager = _service(_local_config())
    remote = service._strip_sensitive(asdict(_local_config()))
    remote["hetzner"]["accounts"] = ["junk", {"no_label": True}, {"label": "staging"}]
    service.apply_remote_config(remote)
    accounts = manager.save.call_args[0][0]["hetzner"]["accounts"]
    assert accounts[2]["api_token"] == "hz-token-b"


def _gcp_config(first: tuple, extra: tuple) -> AppConfig:
    """Two Google Cloud accounts, each given as (label, key file path)."""
    config = AppConfig()
    config.gcp.label, config.gcp.credentials_path = first
    config.gcp.accounts = [GCPAccount(label=extra[0], credentials_path=extra[1])]
    return config


def _pulled_gcp(local: AppConfig, snapshot: AppConfig) -> dict:
    service, manager = _service(local)
    service.apply_remote_config(service._strip_sensitive(asdict(snapshot)))
    return manager.save.call_args[0][0]["gcp"]


def test_each_google_account_keeps_its_own_key_file_in_any_order():
    local = _gcp_config(("alpha", "/keys/alpha.json"), ("beta", "/keys/beta.json"))
    pulled = _pulled_gcp(local, _gcp_config(("Beta", ""), (" alpha ", "")))

    assert pulled["credentials_path"] == "/keys/beta.json"
    assert pulled["accounts"][0]["credentials_path"] == "/keys/alpha.json"


def test_a_renamed_google_account_gets_no_key_file():
    local = _gcp_config(("", "/keys/first.json"), ("beta", "/keys/beta.json"))
    pulled = _pulled_gcp(local, _gcp_config(("shop", ""), ("lab", "")))

    assert not pulled.get("credentials_path")
    assert not pulled["accounts"][0].get("credentials_path")


@pytest.mark.parametrize("gcp", [
    {"label": 7, "accounts": "none"},
    {"label": ["x"], "accounts": [None, {"label": {}}]},
])
def test_malformed_google_accounts_do_not_break_the_pull(gcp):
    local = _gcp_config(("", "/keys/first.json"), ("beta", "/keys/beta.json"))
    service, manager = _service(local)
    service.apply_remote_config({"gcp": gcp})

    assert "credentials_path" not in manager.save.call_args[0][0]["gcp"]


_AZURE_SUB = "11111111-1111-1111-1111-111111111111"
_AZURE_APP = {
    "subscription_ids": [_AZURE_SUB], "sign_in": "client_secret",
    "tenant_id": "example.onmicrosoft.com", "client_id": _AZURE_SUB,
}


def _pull_azure(tmp_path, local: dict, remote: dict) -> list:
    """The Azure accounts after *remote* is applied over *local*."""
    path = tmp_path / "config.json"
    path.write_text(json.dumps({"version": CONFIG_VERSION, "azure": local}), encoding="utf-8")
    manager = ConfigManager(str(path))
    snapshot = asdict(manager.load())
    snapshot["azure"] = remote
    ConfigSyncService(MagicMock(), manager).apply_remote_config(snapshot)
    return azure_accounts(manager.load())


def test_a_snapshot_from_an_older_release_keeps_the_app_registration(tmp_path):
    second = dict(_AZURE_APP, label="ops", client_secret="$OPS_SECRET")
    local = dict(_AZURE_APP, client_secret="$AZURE_SECRET", cloud="usgov", accounts=[second])
    old_fields = {"subscription_ids": [_AZURE_SUB], "resource_groups": []}
    remote = {"enabled": True, **old_fields, "accounts": [{"label": "OPS", **old_fields}]}

    accounts = _pull_azure(tmp_path, local, remote)

    for account, secret in zip(accounts, ("$AZURE_SECRET", "$OPS_SECRET"), strict=True):
        assert account.sign_in == "client_secret"
        assert account.tenant_id == "example.onmicrosoft.com"
        assert (account.client_id, account.client_secret) == (_AZURE_SUB, secret)
        assert account.cloud == "usgov"


def test_a_machine_sign_in_chosen_on_another_device_still_arrives(tmp_path):
    local = dict(_AZURE_APP, client_secret="$AZURE_SECRET")
    remote = {"subscription_ids": [_AZURE_SUB], "sign_in": "machine", "tenant_id": ""}

    (account,) = _pull_azure(tmp_path, local, remote)

    assert (account.sign_in, account.tenant_id, account.client_secret) == ("machine", "", "")


def test_an_empty_choice_from_another_device_keeps_the_app_registration(tmp_path):
    local = dict(_AZURE_APP, client_secret="$AZURE_SECRET")
    remote = {"subscription_ids": [_AZURE_SUB], "sign_in": "", "tenant_id": "", "client_id": ""}

    (account,) = _pull_azure(tmp_path, local, remote)

    assert (account.sign_in, account.tenant_id, account.client_id, account.client_secret) == (
        "client_secret", "example.onmicrosoft.com", _AZURE_SUB, "$AZURE_SECRET",
    )
