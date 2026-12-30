"""Google Cloud accounts in the account registry, as the app builds them."""

from __future__ import annotations

import asyncio
import functools
import subprocess

import pytest

from servonaut.config.schema import AppConfig, GCPAccount, OVHAccount
from servonaut.providers.contract import ErrorCode, ProviderError
from servonaut.screens._fleet_filter import provider_choices
from servonaut.services.accounts.registry import AccountRegistry
from servonaut.services.gcp import accounts, auth
from servonaut.services.gcp.backend import GcpBackend
from servonaut.services.gcp.errors import GcpError, GcpReason

from .contract_fakes import use_private_caches
from .gcp_api_fakes import LAB, SHOP, FakeTokens, seeded
from .gcp_fakes import user_login_info, write_json


@pytest.fixture(autouse=True)
def _private_caches(tmp_path, monkeypatch) -> None:
    use_private_caches(monkeypatch, tmp_path)
    monkeypatch.setattr(accounts, "sign_in_available", lambda: True)


@pytest.fixture
def cloud(monkeypatch):
    """A fake Compute Engine behind every backend; ``tokens`` sign in for all."""
    compute, tokens = seeded(), FakeTokens()
    monkeypatch.setattr(accounts, "GcpBackend", functools.partial(
        GcpBackend, tokens=tokens, transport=compute.transport,
    ))
    return compute, tokens


def _config(**gcp) -> AppConfig:
    config = AppConfig()
    for name, value in {"enabled": True, "project_ids": [SHOP], **gcp}.items():
        setattr(config.gcp, name, value)
    return config


def _service(registry: AccountRegistry, label: str = "gcp"):
    return registry.service("gcp", label)


def _list(service) -> list:
    return asyncio.run(service.fetch_instances_cached(force_refresh=True))


def _expired() -> GcpError:
    return GcpError(
        ErrorCode.AUTH_FAILED, "The login has expired.", reason=GcpReason.LOGIN_EXPIRED,
    )


@pytest.mark.parametrize("changes", [
    {"enabled": False},
    # Switched on before any project is named.
    {"project_ids": []},
])
def test_without_an_account_there_is_nothing_to_show(changes) -> None:
    registry = AccountRegistry(_config(**changes))

    assert registry.fleet("gcp") is None
    assert registry.configured_accounts("gcp") == []
    assert registry.registered_account_labels() == []
    assert "gcp" not in provider_choices(lambda family: registry.fleet(family) is not None)
    assert (registry.problems, registry.unavailable) == ([], {})


def test_two_accounts_list_and_cache_apart(cloud, tmp_path) -> None:
    registry = AccountRegistry(_config(
        accounts=[GCPAccount(label="lab", project_ids=[LAB])],
    ))
    fleet = registry.fleet("gcp")

    rows = asyncio.run(fleet.fetch_instances_cached(force_refresh=True))

    assert [ref.label for ref in registry.accounts("gcp")] == ["gcp", "lab"]
    assert "gcp" in provider_choices(lambda family: registry.fleet(family) is not None)
    assert sorted((row["account"], row["name"]) for row in rows) == [
        ("gcp", "db-1"), ("gcp", "web-1"), ("lab", "web-2"),
    ]
    assert all(row["provider"] == "gcp" and row["id"].startswith("gcp-") for row in rows)
    assert (tmp_path / "gcp_cache.gcp.json").is_file()
    assert (tmp_path / "gcp_cache.lab.json").is_file()


def test_an_expired_login_keeps_the_cached_servers(cloud) -> None:
    _compute, tokens = cloud
    service = _service(AccountRegistry(_config()))
    listed = _list(service)
    tokens.error = _expired()

    rows = _list(service)

    assert listed and rows == listed
    assert "The login has expired." in service.last_fetch_error


def test_an_expired_login_with_nothing_cached_is_an_error(cloud) -> None:
    _compute, tokens = cloud
    tokens.error = _expired()

    with pytest.raises(ProviderError) as caught:
        _list(_service(AccountRegistry(_config())))

    assert caught.value.code is ErrorCode.AUTH_FAILED


def test_a_missing_key_file_leaves_the_account_usable(tmp_path) -> None:
    missing = str(tmp_path / "no-such-key.json")
    registry = AccountRegistry(_config(sign_in="key_file", credentials_path=missing))

    assert registry.unavailable == {}
    with pytest.raises(ProviderError) as caught:
        _list(_service(registry))
    assert caught.value.code is ErrorCode.INVALID_SETTINGS
    assert "key file cannot be read" in str(caught.value)


def test_a_key_file_secret_is_removed_from_the_listing_error(cloud, tmp_path) -> None:
    _compute, tokens = cloud
    secret = user_login_info()["refresh_token"]
    path = write_json(tmp_path / "login.json", user_login_info())
    service = _service(AccountRegistry(_config(sign_in="key_file", credentials_path=path)))
    _list(service)
    tokens.error = GcpError(
        ErrorCode.AUTH_FAILED, f"Refused the token {secret}.", reason=GcpReason.KEY_REFUSED,
    )

    _list(service)

    assert "Refused the token" in service.last_fetch_error
    assert secret not in service.last_fetch_error


def test_without_the_sign_in_library_the_account_is_told_once(monkeypatch) -> None:
    def run_nothing(*args, **kwargs):
        pytest.fail("building the registry ran a program")

    monkeypatch.setattr(accounts, "sign_in_available", lambda: False)
    monkeypatch.setattr(auth, "install_hint", run_nothing)
    monkeypatch.setattr(subprocess, "Popen", run_nothing)

    registry = AccountRegistry(_config())

    reason = (
        "Google sign-in support is not installed. Open Settings, Google Cloud, "
        "for the install command."
    )
    assert registry.unavailable == {"gcp:gcp": reason}
    assert len(registry.problems) == 1 and reason in registry.problems[0]
    # No account to list from, so no failed listing at every start.
    assert registry.fleet("gcp") is None


def test_a_broken_section_of_another_provider_never_stops_the_registry(caplog) -> None:
    config = _config()
    config.ovh.enabled = False
    config.ovh.accounts = [OVHAccount(label="other", cloud_project_ids=None)]

    registry = AccountRegistry(config)

    assert registry.fleet("gcp") is None
    warnings = [r for r in caplog.records if "Google Cloud is not available" in r.getMessage()]
    assert len(warnings) == 1
