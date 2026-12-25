"""What the registration gets from the Azure config, and what is forgotten."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from servonaut.config.azure_accounts import azure_accounts
from servonaut.config.schema import AppConfig, AzureAccount, AzureConfig
from servonaut.services.azure import accounts
from servonaut.services.azure.errors import AzureError, AzureReason
from servonaut.services.azure.known_values import known_values
from servonaut.services.azure.locations import Place
from servonaut.services.cache_service import CacheService
from tests.azure_api_fakes import OTHER_SUB, SUB

TENANT = "11111111-1111-1111-1111-111111111111"


@pytest.fixture(autouse=True)
def _own_cache_folder(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(CacheService, "CACHE_PATH", tmp_path / "cache.json")


def config(*extra: AzureAccount, **changes: Any) -> AppConfig:
    values = {"enabled": True, "subscription_ids": [SUB], **changes}
    return AppConfig(azure=AzureConfig(accounts=list(extra), **values))


def second(**changes: Any) -> AzureAccount:
    values = {"label": "lab", "subscription_ids": [OTHER_SUB], **changes}
    return AzureAccount(**values)


def test_limits_come_from_the_config() -> None:
    limits = accounts.limits_from(config(
        request_timeout_seconds=7, state_settle_seconds=30, page_size=200,
    ))

    assert (limits.request_timeout_seconds, limits.state_settle_seconds) == (7.0, 30.0)
    assert limits.page_size == 200


def test_an_unusable_limit_gives_the_default() -> None:
    limits = accounts.limits_from(config(
        listing_timeout_seconds="soon", operation_wait_seconds=-1, page_size=5000,
    ))

    defaults = AzureConfig()
    assert limits.listing_timeout_seconds == defaults.listing_timeout_seconds
    assert limits.operation_wait_seconds == defaults.operation_wait_seconds
    assert limits.page_size == 1000


def test_nothing_is_registered_while_azure_is_off() -> None:
    assert accounts.provider_accounts(config(enabled=False)) == []


def test_each_account_is_registered_with_its_secret(monkeypatch) -> None:
    monkeypatch.setenv("MADE_UP_SECRET", "made-up-value")
    found = accounts.provider_accounts(config(second(
        sign_in="client_secret", tenant_id=TENANT, client_id=TENANT,
        client_secret="$MADE_UP_SECRET",
    )))

    assert [one.label for one in found] == ["azure", "lab"]
    assert set(found[1].secrets) == {"made-up-value", "$MADE_UP_SECRET"}
    assert found[1].backend()


def test_a_missing_library_concerns_machine_logins_only(monkeypatch) -> None:
    monkeypatch.setattr(accounts, "sign_in_available", lambda: False)
    machine_login, app = accounts.provider_accounts(config(second(
        sign_in="client_secret", tenant_id=TENANT, client_id=TENANT, client_secret="x",
    )))

    with pytest.raises(AzureError) as caught:
        machine_login.backend()
    assert caught.value.reason is AzureReason.SIGN_IN_PACKAGE_MISSING
    assert app.backend()


def test_a_later_account_does_not_list_an_earlier_ones_subscription() -> None:
    conf = config(second(subscription_ids=[SUB, OTHER_SUB]))
    first, later = azure_accounts(conf)

    assert accounts.backend_for(first, conf)._held == {}
    assert accounts.backend_for(later, conf)._held == {SUB: "azure"}


def _files(key: str) -> list:
    cache = accounts.account_file("azure_cache.json", key)
    return [
        cache, cache.with_name(cache.name + ".listing"),
        accounts.account_file("azure_locations.json", key),
    ]


def test_a_removed_account_loses_its_files() -> None:
    before = azure_accounts(config(second()))
    after = azure_accounts(config())
    for one in before:
        for path in _files(one.ref.key):
            path.write_text("{}", encoding="utf-8")

    accounts.forget_unlisted(before, after)

    assert not any(path.exists() for path in _files(before[1].ref.key))
    assert all(path.exists() for path in _files(before[0].ref.key))


def test_a_removed_subscription_loses_its_cached_servers() -> None:
    before = azure_accounts(config(subscription_ids=[SUB, OTHER_SUB]))
    after = azure_accounts(config())
    cache, record, locations = _files(before[0].ref.key)
    rows = [
        {"id": name, "tags": {"azure-subscription": subscription}}
        for name, subscription in (("kept", SUB), ("dropped", OTHER_SUB))
    ]
    cache.write_text(json.dumps({"instances": rows}), encoding="utf-8")
    record.write_text("{}", encoding="utf-8")

    accounts.forget_unlisted(before, after)

    kept = json.loads(cache.read_text(encoding="utf-8"))["instances"]
    assert [row["id"] for row in kept] == ["kept"] and not record.exists()


def test_a_backend_keeps_locations_in_the_account_file() -> None:
    conf = config()
    (only,) = azure_accounts(conf)

    accounts.backend_for(only, conf)._locations.add(TENANT, Place(SUB, "rg-a", "web-1"))

    assert accounts.account_file("azure_locations.json", only.ref.key).exists()


def test_known_values_are_ids_and_names_without_the_secret() -> None:
    found = known_values(config(second(
        sign_in="client_secret", tenant_id=TENANT, client_id=TENANT,
        client_secret="made-up-value", default_username="deploy",
        resource_groups=["shop-rg"],
    ), enabled=False))

    assert {SUB, OTHER_SUB, TENANT, "lab", "deploy", "shop-rg"} <= set(found)
    assert "made-up-value" not in found and len(found) == len(set(found))


@pytest.mark.parametrize("first, later, held", [
    (["shop"], ["lab"], False),
    (["shop", "web"], ["WEB"], True),
    ([], ["lab"], True),
    (["shop"], [], True),
])
def test_accounts_may_share_a_subscription_with_groups_of_their_own(
    first, later, held,
) -> None:
    conf = config(
        second(subscription_ids=[SUB], resource_groups=later), resource_groups=first,
    )
    _one, other = azure_accounts(conf)

    assert accounts.backend_for(other, conf)._held == ({SUB: "azure"} if held else {})


def test_an_account_that_lists_nothing_holds_nothing() -> None:
    conf = config(
        second(subscription_ids=[SUB]),
        second(label="qa", subscription_ids=[SUB], resource_groups=["qa"]),
        resource_groups=["shop"],
    )
    conf.azure.accounts[0].resource_groups = []
    _first, whole, last = azure_accounts(conf)

    assert accounts.backend_for(whole, conf)._held == {SUB: "azure"}
    assert accounts.backend_for(last, conf)._held == {}


@pytest.mark.parametrize("old, new, kept", [
    (["shop", "lab"], ["shop"], False),
    ([], ["shop"], False),
    (["shop"], ["lab"], False),
    (["shop"], ["SHOP", "lab"], True),
    (["shop"], [], True),
])
def test_narrowed_resource_groups_drop_the_cache(old, new, kept) -> None:
    before = azure_accounts(config(resource_groups=old))
    after = azure_accounts(config(resource_groups=new))
    cache, record, locations = _files(before[0].ref.key)
    for path in (cache, record, locations):
        path.write_text("{}", encoding="utf-8")

    accounts.forget_unlisted(before, after)

    assert (cache.exists(), record.exists()) == (kept, kept)
    assert locations.exists()
