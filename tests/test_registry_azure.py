"""Azure as a registered provider: its accounts in the app, and nothing when off."""

from __future__ import annotations

import asyncio
import functools
from types import SimpleNamespace

import pytest

from servonaut import app as app_module
from servonaut.app import _configured_identities
from servonaut.config.schema import AppConfig, AzureAccount
from servonaut.mcp.tool_schemas import TOOL_SCHEMAS
from servonaut.providers.builtin import AZURE_DESCRIPTOR
from servonaut.providers.descriptors import accounts_source, descriptor_for, title_for
from servonaut.screens._fleet_filter import provider_choices
from servonaut.services.accounts.headless import usable_providers
from servonaut.services.accounts.registry import AccountRegistry
from servonaut.services.azure import accounts
from servonaut.services.azure.backend import AzureBackend
from servonaut.services.azure.mapping import SUBSCRIPTION_TAG

from .contract_fakes import use_private_caches
from .test_azure_backend import VM_ID, Azure
from .test_provider_builtin import _build, _loaded
from .azure_api_fakes import SUB, FakeTokens

# What only an Azure user should pay for.
_COSTLY = ("servonaut.services.azure", "azure.identity", "msal")


@pytest.fixture(autouse=True)
def _private_caches(tmp_path, monkeypatch) -> None:
    use_private_caches(monkeypatch, tmp_path)
    monkeypatch.setattr(accounts, "sign_in_available", lambda: True)


def _config(**azure) -> AppConfig:
    config = AppConfig()
    for name, value in {"enabled": True, "subscription_ids": [SUB], **azure}.items():
        setattr(config.azure, name, value)
    return config


def test_azure_is_registered_with_what_it_can_do() -> None:
    assert descriptor_for("azure") is AZURE_DESCRIPTOR
    assert title_for("azure") == "Azure"
    assert AZURE_DESCRIPTOR.capabilities == {
        "list", "state", "power.start", "power.stop", "power.reboot",
    }
    assert AZURE_DESCRIPTOR.project_tag == SUBSCRIPTION_TAG


@pytest.mark.parametrize("enabled", [False, None, "true", 1])
def test_only_a_real_true_switches_it_on(enabled) -> None:
    config = SimpleNamespace(azure=SimpleNamespace(enabled=enabled))

    assert list(accounts_source("azure")(config)) == []


@pytest.mark.parametrize("changes", [{"enabled": False}, {"subscription_ids": []}])
def test_without_an_account_there_is_nothing_to_show(changes) -> None:
    registry = AccountRegistry(_config(**changes))

    assert registry.fleet("azure") is None
    assert registry.registered_account_labels() == []
    assert "azure" not in provider_choices(lambda family: registry.fleet(family) is not None)
    assert (registry.problems, registry.unavailable) == ([], {})


def test_a_relay_advertises_azure_only_with_an_account() -> None:
    assert "azure" in usable_providers(AccountRegistry(_config()))
    assert "azure" not in usable_providers(AccountRegistry(_config(enabled=False)))


def test_a_listing_reaches_the_app_as_rows(monkeypatch) -> None:
    azure = Azure()
    monkeypatch.setattr(accounts, "AzureBackend", functools.partial(
        AzureBackend, tokens=FakeTokens(), transport=azure.transport(),
    ))
    registry = AccountRegistry(_config(
        accounts=[AzureAccount(label="lab", subscription_ids=[SUB])],
    ))

    rows = asyncio.run(registry.fleet("azure").fetch_instances_cached(force_refresh=True))

    assert [ref.label for ref in registry.accounts("azure")] == ["azure", "lab"]
    assert [(row["id"], row["provider"], row["account"]) for row in rows] == [
        (f"azure-{VM_ID}", "azure", "azure"),
    ]


def test_a_default_config_loads_nothing_of_azure(tmp_path) -> None:
    code = "\n".join(("import servonaut.app", _build()))

    assert _loaded(tmp_path, code, _COSTLY) == set()


def test_a_switched_on_config_does_load_its_modules(tmp_path) -> None:
    loaded = _loaded(tmp_path, _build(
        "config.azure.enabled = True",
        f"config.azure.subscription_ids = ['{SUB}']",
    ), _COSTLY)

    assert "servonaut.services.azure" in loaded
    # The sign-in library is for the first sign-in, not for building the account.
    assert "azure.identity" not in loaded and "msal" not in loaded


def _app(config: AppConfig) -> SimpleNamespace:
    return SimpleNamespace(config_manager=SimpleNamespace(get=lambda: config))


def test_demo_mode_hides_azure_values_only_while_it_is_on() -> None:
    assert SUB in _configured_identities(_app(_config()))
    assert SUB not in _configured_identities(_app(_config(enabled=False)))


def test_google_values_that_cannot_be_read_do_not_hide_azure_values(monkeypatch) -> None:
    def broken(_config):
        raise OSError("unreadable")

    monkeypatch.setattr(app_module, "_gcp_identities", broken)

    assert SUB in _configured_identities(_app(_config()))


def test_the_agent_tools_say_what_stop_does_on_azure() -> None:
    stop = TOOL_SCHEMAS["server_stop"]["description"]

    assert "deallocated" in stop and "disks still are" in stop and "temporary disk" in stop
    assert "do not send it again" in TOOL_SCHEMAS["server_reboot"]["description"]
