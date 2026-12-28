"""The account registry and fleet with a registered contract provider."""

from __future__ import annotations

import asyncio
import os
import subprocess
import sys
from pathlib import Path

import pytest

from servonaut.config.schema import AppConfig, HetznerAccount, OVHAccount
from servonaut.providers.cached import CachedProvider
from servonaut.providers.descriptors import (
    ProviderAccount,
    ProviderDescriptor,
    register_provider,
    unregister_provider,
)
from servonaut.services.accounts import (
    ACCOUNT_KEY,
    QUALIFIED_KEY,
    AccountRegistry,
    AccountUnavailableError,
    row_provider,
)

from .contract_fakes import (
    FakeBackend,
    fake_provider,
    record,
    registered_fake,  # noqa: F401
    use_private_caches,
)


def _run(coro):
    return asyncio.run(coro)


@pytest.fixture(autouse=True)
def _private_caches(tmp_path, monkeypatch) -> None:
    use_private_caches(monkeypatch, tmp_path)


def _rows(registry: AccountRegistry):
    return _run(registry.fleet("examplecloud").fetch_instances_cached())


def test_both_accounts_are_listed_and_resolve(registered_fake, tmp_path) -> None:  # noqa: F811
    registry = AccountRegistry(AppConfig())
    assert [r.label for r in registry.accounts("examplecloud")] == ["prod", "lab"]
    assert [r.primary for r in registry.accounts("examplecloud")] == [True, False]
    assert registry.is_multi("examplecloud") and registry.has_multiple_accounts()

    rows = _rows(registry)
    assert [(r["provider"], r[ACCOUNT_KEY], r[QUALIFIED_KEY]) for r in rows] == [
        ("examplecloud", "prod", True), ("examplecloud", "lab", True),
    ]
    for row, label in zip(rows, ("prod", "lab")):
        assert row_provider(row) == "examplecloud"
        service = registry.service_for(row)
        assert isinstance(service, CachedProvider)
        assert service is registry.service("examplecloud", label)
        assert registry.account_for(row).label == label
    assert registry.default_service("examplecloud") is registry.service("examplecloud")
    assert registry.find_account("LAB").provider == "examplecloud"
    assert registry.account("examplecloud", "lab").title == "ExampleCloud · lab"
    assert sorted(p.name for p in tmp_path.glob("examplecloud_cache*")) == [
        "examplecloud_cache.lab.json", "examplecloud_cache.prod.json",
    ]


def test_an_account_that_moves_to_the_front_keeps_its_own_cache() -> None:
    with fake_provider() as provider:
        _run(AccountRegistry(AppConfig()).fleet("examplecloud").fetch_instances_cached())
        del provider.backends["prod"]
        # The registration reads this mapping, so "lab" is now the first account.
        registry = AccountRegistry(AppConfig())
        assert registry.account("examplecloud").label == "lab"
        cached = registry.fleet("examplecloud").get_cached_instances()
        assert [r["id"] for r in cached] == ["examplecloud-202"]


def test_an_account_without_a_tag_means_the_primary(registered_fake) -> None:  # noqa: F811
    registry = AccountRegistry(AppConfig())
    row = {"id": "examplecloud-101", "provider": "examplecloud"}
    assert registry.account_for(row).label == "prod"


def test_nothing_is_built_without_a_registration() -> None:
    registry = AccountRegistry(AppConfig())
    assert registry.accounts("examplecloud") == []
    assert registry.fleet("examplecloud") is None
    assert not registry.has_multiple_accounts()


def test_a_label_already_in_use_is_unavailable_and_found(
    registered_fake,  # noqa: F811
) -> None:
    config = AppConfig()
    config.hetzner.enabled = True
    config.hetzner.api_token = "token"
    config.hetzner.accounts = [HetznerAccount(label="lab", api_token="other")]
    registry = AccountRegistry(config)
    assert [r.label for r in registry.accounts("examplecloud")] == ["prod"]
    assert [r.label for r in registry.configured_accounts("examplecloud")] == ["prod", "lab"]
    # The existing account keeps the label.
    assert registry.find_account("lab", include_unavailable=True).provider == "hetzner"
    ref = registry.configured_accounts("examplecloud")[1]
    assert "already used" in registry.unavailable_reason(ref)
    with pytest.raises(AccountUnavailableError, match="ExampleCloud account 'lab'"):
        registry.account("examplecloud", "lab")
    fleet = registry.fleet("examplecloud")
    _run(fleet.fetch_instances_cached())
    assert fleet.last_fetch_error.startswith("lab: not available:")


def test_an_invalid_or_repeated_label_never_takes_over_an_account() -> None:
    servers = {"prod": [record("1", "web-1")], "PROD": [], "custom": []}
    with fake_provider(servers=servers):
        registry = AccountRegistry(AppConfig())
        assert [r.label for r in registry.accounts("examplecloud")] == ["prod"]
        assert [r.label for r in registry.configured_accounts("examplecloud")] == [
            "prod", "custom",
        ]
        assert registry.unavailable_reason(registry.accounts("examplecloud")[0]) is None
        assert any("'PROD'" in problem for problem in registry.problems)


def _raising_accounts(_config):
    raise RuntimeError("bad settings")


class _UnprintableError(Exception):
    def __str__(self) -> str:
        raise RuntimeError("no text")


def _unprintable_accounts(_config):
    raise _UnprintableError()


def _wrong_entry(_config):
    good = ProviderAccount("broken-main", FakeBackend, ("tok-123",))
    return [good, "tok-123"]


def _raising_secrets(_config):
    def secrets():
        yield "tok-123"
        raise RuntimeError("no more")

    return [ProviderAccount("broken-main", FakeBackend, secrets()), object()]


@pytest.mark.parametrize("accounts", [
    _raising_accounts, _unprintable_accounts, _wrong_entry, _raising_secrets,
    lambda _c: None, lambda _c: 5, lambda _c: "prod",
    lambda _c: [ProviderAccount(5, FakeBackend)],
])
def test_a_broken_provider_never_breaks_another(accounts, caplog) -> None:
    register_provider(
        ProviderDescriptor("brokencloud", "BrokenCloud", frozenset(("list",))),
        accounts=accounts,
    )
    try:
        with fake_provider():
            config = AppConfig()
            config.hetzner.enabled = True
            config.hetzner.api_token = "token"
            registry = AccountRegistry(config)
            assert registry.accounts("brokencloud") == []
            assert registry.configured_accounts("brokencloud") == []
            for provider in ("aws", "hetzner", "examplecloud"):
                assert registry.accounts(provider)
    finally:
        unregister_provider("brokencloud")
    assert "BrokenCloud is not available" in caplog.text
    assert "tok-123" not in caplog.text


@pytest.mark.parametrize("secrets", [None, 5, (None, 5), ("tok-123\n",)])
def test_odd_secrets_never_break_the_registry(secrets, caplog) -> None:
    def failing():
        raise RuntimeError("cannot start with tok-123")

    register_provider(
        ProviderDescriptor("brokencloud", "BrokenCloud", frozenset(("list",))),
        accounts=lambda _c: [
            ProviderAccount("broken-main", failing, secrets),
            ProviderAccount("broken-lab", FakeBackend, secrets),
        ],
    )
    try:
        registry = AccountRegistry(AppConfig())
        assert [r.label for r in registry.accounts("brokencloud")] == ["broken-lab"]
        assert registry.accounts("aws")
    finally:
        unregister_provider("brokencloud")
    if secrets == ("tok-123\n",):
        assert "tok-123" not in caplog.text + str(registry.problems) + str(registry.unavailable)


def test_a_failing_backend_factory_costs_only_its_account(caplog) -> None:
    working = {"lab": True}
    prod = FakeBackend([record("101", "web-1")])

    def lab():
        if not working["lab"]:
            raise RuntimeError("the lab settings are incomplete: tok-123")
        return FakeBackend([record("202", "web-2")])

    register_provider(
        ProviderDescriptor("examplecloud", "ExampleCloud", frozenset(("list",))),
        accounts=lambda _c: [
            ProviderAccount("prod", lambda: prod, ("tok-123",)),
            ProviderAccount("lab", lab),
        ],
    )
    try:
        registry = AccountRegistry(AppConfig())
        _run(registry.fleet("examplecloud").fetch_instances_cached())
        working["lab"] = False
        registry.rebuild(AppConfig())
        assert [r.label for r in registry.accounts("examplecloud")] == ["prod"]
        assert [r.label for r in registry.configured_accounts("examplecloud")] == ["prod", "lab"]
        ref = registry.configured_accounts("examplecloud")[1]
        assert registry.unavailable_reason(ref) == (
            "the lab settings are incomplete: <redacted>"
        )
        assert registry.problems == [
            "The ExampleCloud account 'lab' could not be set up: "
            "the lab settings are incomplete: <redacted>"
        ]
        cached = registry.fleet("examplecloud").get_cached_instances()
        assert [r["id"] for r in cached] == ["examplecloud-101"]
    finally:
        unregister_provider("examplecloud")
    assert "tok-123" not in caplog.text


def test_a_native_id_in_two_accounts_is_reported() -> None:
    servers = {
        "prod": [record("1", "web-1")],
        "lab": [record("1", "web-1-again"), record("2", "web-2")],
    }
    with fake_provider(servers=servers):
        fleet = AccountRegistry(AppConfig()).fleet("examplecloud")
        rows = _run(fleet.fetch_instances_cached())
        assert [(r["name"], r[ACCOUNT_KEY]) for r in rows] == [
            ("web-1", "prod"), ("web-2", "lab"),
        ]
        assert fleet.last_fetch_error == (
            "lab: 1 server has the same id as a server of prod and is not listed"
        )
        assert fleet.last_fetch_partial is True
        assert fleet.duplicate_accounts == {}


def test_several_repeated_ids_and_a_third_account() -> None:
    servers = {
        "prod": [record("1", "a"), record("2", "b")],
        "lab": [record("1", "a"), record("2", "b"), record("3", "c")],
        "spare": [record("3", "c"), record("4", "d")],
    }
    with fake_provider(servers=servers):
        fleet = AccountRegistry(AppConfig()).fleet("examplecloud")
        _run(fleet.fetch_instances_cached())
        assert fleet.last_fetch_error == (
            "lab: 2 servers have the same id as servers of prod and are not listed; "
            "spare: 1 server has the same id as a server of lab and is not listed"
        )


def test_the_same_account_twice_is_a_duplicate_not_a_repeat() -> None:
    servers = {"prod": [record("1", "a")], "lab": [record("1", "a")]}
    with fake_provider(servers=servers):
        fleet = AccountRegistry(AppConfig()).fleet("examplecloud")
        _run(fleet.fetch_instances_cached())
        assert fleet.duplicate_accounts == {"lab": "prod"}
        assert fleet.last_fetch_error is None


@pytest.mark.parametrize("change", [
    {"name": "lab-web"}, {"public_ip": "1.1.1.1"}, {"private_ip": "10.0.0.9"},
    {"hostname": "other.lab.example"},
])
def test_ids_numbered_per_account_are_repeats_not_a_duplicate(change) -> None:
    fields = {
        "name": "shop-web", "public_ip": "9.9.9.9", "private_ip": "10.0.0.1",
        "hostname": "web.lab.example",
    }
    servers = {
        "prod": [record("1", **fields), record("2", "shop-db")],
        "lab": [record("1", **{**fields, **change})],
    }
    with fake_provider(servers=servers):
        fleet = AccountRegistry(AppConfig()).fleet("examplecloud")
        _run(fleet.fetch_instances_cached())
        assert fleet.duplicate_accounts == {}
        assert fleet.last_fetch_error == (
            "lab: 1 server has the same id as a server of prod and is not listed"
        )
        assert fleet.last_fetch_partial is True


def test_servers_of_two_earlier_accounts_are_not_one_duplicate_account() -> None:
    servers = {
        "prod": [record("1", "a")],
        "lab": [record("2", "b")],
        "spare": [record("1", "a"), record("2", "b")],
    }
    with fake_provider(servers=servers):
        fleet = AccountRegistry(AppConfig()).fleet("examplecloud")
        _run(fleet.fetch_instances_cached())
        assert fleet.duplicate_accounts == {}
        assert fleet.last_fetch_partial is True


def test_built_in_fleets_do_not_report_repeats() -> None:
    config = AppConfig()
    config.hetzner.enabled = True
    config.hetzner.api_token = "token"
    config.hetzner.cache_path = str(Path("unused.json"))
    config.hetzner.accounts = [HetznerAccount(label="staging", api_token="other")]
    registry = AccountRegistry(config)
    fleet = registry.fleet("hetzner")

    class Listed:
        last_fetch_error = None
        last_fetch_partial = False

        def __init__(self, *ids):
            self.ids = ids

        async def fetch_instances_cached(self, force_refresh=False):
            return [{"id": i, "name": i} for i in self.ids]

    fleet.bindings[0].service = Listed("1")
    fleet.bindings[1].service = Listed("1", "2")
    assert [r["id"] for r in _run(fleet.fetch_instances_cached())] == ["1", "2"]
    assert (fleet.last_fetch_error, fleet.last_fetch_partial) == (None, False)


def test_rebuild_follows_the_registrations() -> None:
    backend = FakeBackend()
    registry = AccountRegistry(AppConfig())
    register_provider(
        ProviderDescriptor("examplecloud", "ExampleCloud", frozenset(("list",))),
        accounts=lambda _c: [ProviderAccount("prod", lambda: backend)],
    )
    try:
        assert registry.fleet("examplecloud") is None
        registry.rebuild(AppConfig())
        assert registry.fleet("examplecloud") is not None
    finally:
        unregister_provider("examplecloud")
    registry.rebuild(AppConfig())
    assert registry.fleet("examplecloud") is None


def test_a_broken_section_is_not_read_when_nothing_is_registered() -> None:
    config = AppConfig()
    config.ovh.enabled = False
    config.ovh.accounts = [OVHAccount(label="other", cloud_project_ids=None)]
    AccountRegistry(config)


def test_a_broken_section_never_stops_the_registry(
    registered_fake, caplog,  # noqa: F811
) -> None:
    config = AppConfig()
    config.ovh.enabled = False
    config.ovh.accounts = [OVHAccount(label="other", cloud_project_ids=None)]
    registry = AccountRegistry(config)
    assert registry.fleet("examplecloud") is None
    assert "ExampleCloud is not available" in caplog.text


def test_a_provider_without_accounts_is_skipped_before_anything_else(caplog) -> None:
    config = AppConfig()
    config.ovh.enabled = False
    # Reading every account label would fail on this section.
    config.ovh.accounts = [OVHAccount(label="other", cloud_project_ids=None)]
    register_provider(
        ProviderDescriptor("examplecloud", "ExampleCloud", frozenset(("list",))),
        accounts=lambda _c: [],
    )
    try:
        registry = AccountRegistry(config)
        assert registry.configured_accounts("examplecloud") == []
        assert registry.fleet("examplecloud") is None
    finally:
        unregister_provider("examplecloud")
    assert "ExampleCloud is not available" not in caplog.text


def test_a_provider_without_accounts_loads_no_account_code() -> None:
    script = """
import sys
from servonaut.config.schema import AppConfig
from servonaut.providers.descriptors import ProviderDescriptor, register_provider
from servonaut.services.accounts import AccountRegistry

register_provider(
    ProviderDescriptor("examplecloud", "ExampleCloud", frozenset(("list",))),
    accounts=lambda _c: [],
)
AccountRegistry(AppConfig())
assert "servonaut.providers.cached" not in sys.modules
"""
    env = dict(os.environ, PYTHONPATH=os.pathsep.join(path for path in sys.path if path))
    child = subprocess.run(
        [sys.executable, "-c", script], env=env, capture_output=True, text=True, timeout=120,
    )
    assert child.returncode == 0, child.stderr
