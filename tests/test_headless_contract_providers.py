"""Headless lookups (CLI, agent tools, relay) with a contract provider."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest

from servonaut.config.schema import AppConfig
from servonaut.providers.contract import ErrorCode, ProviderError
from servonaut.services.accounts import headless
from servonaut.utils.instance_resolver import (
    AmbiguousInstanceError,
    candidate_reference,
    resolve_unique,
)

from .contract_fakes import fake_provider, record, registered_fake  # noqa: F401


def _run(coro):
    return asyncio.run(coro)


def _custom() -> SimpleNamespace:
    return SimpleNamespace(list_as_instances=lambda: [])


def _fleet() -> headless.CachedFleet:
    return headless.CachedFleet.from_config(AppConfig(), _custom())


def test_registered_providers_follow_the_built_in_ones(registered_fake) -> None:  # noqa: F811
    assert headless.listed_providers() == (*headless.PROVIDERS, "gcp", "azure", "examplecloud")
    assert headless.lookup_order() == (*headless._LOOKUP_ORDER, "gcp", "azure", "examplecloud")
    registry = headless.AccountRegistry(AppConfig())
    error = headless.unknown_account_error(registry, "nope")
    assert "prod, lab" in str(error)


def test_checked_rows_list_and_cache_both_accounts(registered_fake) -> None:  # noqa: F811
    checked = _run(_fleet().checked_rows("web-1"))
    listed = [r for r in checked.rows if r.get("provider") == "examplecloud"]
    assert [r["account"] for r in listed] == ["prod", "lab"]
    assert not any("ExampleCloud" in note for note in checked.notes)
    # A later command reads the caches.
    fleet = _fleet()
    assert [r for r in fleet.instances() if r.get("provider") == "examplecloud"] == listed
    assert [b.list_calls for b in registered_fake.backends.values()] == [1, 1]


def test_qualified_and_shared_names(registered_fake) -> None:  # noqa: F811
    fleet = _fleet()
    rows = _run(fleet.checked_rows("web-1")).rows
    assert fleet.resolve("lab/web-1", rows)["id"] == "examplecloud-202"
    assert fleet.resolve("prod/web-1", rows)["id"] == "examplecloud-101"
    with pytest.raises(AmbiguousInstanceError) as caught:
        fleet.resolve("web-1", rows)
    assert "prod/web-1" in str(caught.value) and "lab/web-1" in str(caught.value)


def test_a_failed_listing_gets_a_note_with_the_title(registered_fake) -> None:  # noqa: F811
    registered_fake.backends["lab"].fail_with = ProviderError(
        ErrorCode.AUTH_FAILED, "Token refused.",
    )
    checked = _run(_fleet().checked_rows("web-1"))
    assert any(
        note.startswith("Note: ExampleCloud account 'lab' could not be listed (Token refused.")
        for note in checked.notes
    )


def test_the_directory_resolves_a_contract_server(registered_fake) -> None:  # noqa: F811
    registry = headless.AccountRegistry(AppConfig())
    inventories = {"examplecloud": registry.fleet("examplecloud")}
    directory = headless.InstanceDirectory(_custom(), lambda: inventories, lambda: registry)
    assert _run(directory.find("lab/web-1"))["id"] == "examplecloud-202"
    assert _run(directory.find("examplecloud-101"))["account"] == "prod"
    assert [r["id"] for r in _run(directory.all_instances())] == [
        "examplecloud-101", "examplecloud-202",
    ]
    with pytest.raises(AmbiguousInstanceError):
        _run(directory.find("web-1"))


_TAKEN = "examplecloud-101"


class _Aws:
    """The user's EC2 server, named like one of the provider's ids."""

    rows = [{"id": "i-0123456789abcdef0", "name": _TAKEN, "public_ip": "10.1.1.1"}]

    async def fetch_instances_cached(self, force_refresh=False):
        return list(self.rows)

    def get_cached_instances(self):
        return list(self.rows)


def _assert_both_offered(error: AmbiguousInstanceError) -> None:
    assert len(error.candidates) == 2
    for row in error.candidates:
        reference = candidate_reference(row, error.candidates)
        assert reference in str(error)
        assert resolve_unique(reference, error.candidates) is row


def test_the_directory_refuses_an_id_that_is_another_servers_name(
    registered_fake,  # noqa: F811
) -> None:
    registry = headless.AccountRegistry(AppConfig())
    inventories = {"aws": _Aws(), "examplecloud": registry.fleet("examplecloud")}
    directory = headless.InstanceDirectory(_custom(), lambda: inventories, lambda: registry)
    with pytest.raises(AmbiguousInstanceError) as caught:
        _run(directory.find(_TAKEN))
    _assert_both_offered(caught.value)


def test_checked_rows_still_reads_accounts_behind_a_provider_id(
    registered_fake,  # noqa: F811
) -> None:
    registered_fake.backends["lab"].servers = [record("202", _TAKEN)]
    registry = headless.AccountRegistry(AppConfig())
    _run(registry.service("examplecloud", "prod").fetch_instances_cached())
    fleet = headless.CachedFleet.from_registry(registry, _custom())
    checked = _run(fleet.checked_rows(_TAKEN))
    with pytest.raises(AmbiguousInstanceError) as caught:
        fleet.resolve(_TAKEN, checked.rows)
    _assert_both_offered(caught.value)


@pytest.mark.parametrize("account", ["", "prod"])
def test_a_provider_call_refuses_an_id_that_is_another_servers_name(
    registered_fake, account,  # noqa: F811
) -> None:
    registered_fake.backends["prod"].servers.append(record("303", _TAKEN))
    registry = headless.AccountRegistry(AppConfig())
    for reference in (_TAKEN, f"prod/{_TAKEN}"):
        with pytest.raises(AmbiguousInstanceError):
            _run(headless.resolve_provider_target(registry, "examplecloud", reference, account))


def test_a_left_out_record_is_a_note_not_a_failed_lookup(registered_fake) -> None:  # noqa: F811
    registered_fake.backends["lab"].servers.append(record("303", "db-1", state="active"))
    fleet = _fleet()
    checked = _run(fleet.checked_rows("lab/web-1"))
    assert fleet.resolve("lab/web-1", checked.rows)["id"] == "examplecloud-202"
    note = next(note for note in checked.notes if "ExampleCloud" in note)
    assert "was only partly listed (One ExampleCloud server was left out" in note


def test_a_provider_that_cannot_be_listed_hides_no_other(registered_fake) -> None:  # noqa: F811
    for backend in registered_fake.backends.values():
        backend.fail_with = ProviderError(ErrorCode.AUTH_FAILED, "Token refused.")
    registry = headless.AccountRegistry(AppConfig())
    fleet = registry.fleet("examplecloud")
    inventories = {"aws": _Aws(), "examplecloud": fleet}
    directory = headless.InstanceDirectory(_custom(), lambda: inventories, lambda: registry)
    assert _run(directory.all_instances()) == _Aws.rows
    assert "Token refused." in fleet.last_fetch_error


def test_a_provider_call_uses_the_providers_own_id(registered_fake) -> None:  # noqa: F811
    registry = headless.AccountRegistry(AppConfig())
    for reference in ("lab/web-1", "examplecloud-202"):
        target = _run(headless.resolve_provider_target(registry, "examplecloud", reference))
        assert (target.account.label, target.native_id) == ("lab", "202")


def test_a_repeated_id_is_reported_to_a_command_as_to_a_refresh() -> None:
    servers = {
        "prod": [record("7", "api")],
        "lab": [record("7", "db"), record("8", "cache")],
    }
    words = "lab: 1 server has the same id as a server of prod and is not listed"
    with fake_provider(servers=servers):
        fleet = _fleet()
        # The bare name first: it lists both accounts, the qualified one its own.
        for reference in ("db", "lab/db"):
            checked = _run(fleet.checked_rows(reference))
            assert fleet.resolve(reference, checked.rows) is None
            assert "Note: " + words in checked.notes
        assert not any(words in note for note in _run(fleet.checked_rows("prod/x")).notes)
