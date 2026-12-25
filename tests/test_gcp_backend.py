"""The Google Cloud backend: listing, finding a server, state and power."""

from __future__ import annotations

import asyncio
import logging
from types import SimpleNamespace

import httpx
import pytest

from servonaut.config.schema import AppConfig, GCPAccount
from servonaut.providers.cached import CachedProvider
from servonaut.providers.contract import ErrorCode, PowerAction
from servonaut.services.gcp import accounts
from servonaut.services.gcp.backend import GcpBackend
from servonaut.services.gcp.client import Location
from servonaut.services.gcp.errors import GcpError, GcpReason
from servonaut.services.gcp.locations import LocationStore
from tests.gcp_api_fakes import (
    API_OFF,
    DB_ID,
    LAB,
    LAB_ID,
    SHOP,
    UNAVAILABLE,
    WEB_ID,
    ZONE_B,
    ZONE_C,
    FakeTokens,
    backend,
    error_body,
    instance,
    limits,
    seeded,
    settings,
)
from tests.gcp_fakes import service_account_info, write_json


def _list(target):
    return asyncio.run(target.list_servers())


def _fail(target, coroutine_factory) -> GcpError:
    with pytest.raises(GcpError) as caught:
        asyncio.run(coroutine_factory(target))
    return caught.value


# ---------------------------------------------------------------------------
# Listing
# ---------------------------------------------------------------------------


def test_the_servers_of_every_project_are_merged() -> None:
    listing = _list(backend(seeded()))

    assert [server.id for server in listing.servers] == [WEB_ID, DB_ID, LAB_ID]
    assert listing.complete is True
    assert listing.problems == ()
    assert listing.servers[2].tags["gcp-project"] == LAB
    assert listing.servers[0].ssh_username == "deploy"


def test_a_definite_refusal_leaves_the_listing_complete() -> None:
    compute = seeded()
    compute.failures[LAB] = API_OFF

    listing = _list(backend(compute))

    assert [server.id for server in listing.servers] == [WEB_ID, DB_ID]
    assert listing.complete is True
    [problem] = listing.problems
    assert (problem.scope, problem.code) == (LAB, ErrorCode.INVALID_SETTINGS)
    assert problem.message == f"The Compute Engine API is not enabled in project {LAB}."


def test_an_invalid_project_id_is_a_definite_problem() -> None:
    listing = _list(backend(seeded(), SHOP, "Not A Project"))

    assert listing.complete is True
    assert [problem.scope for problem in listing.problems] == ["Project entry 2"]


SECRET = "Zz9~made.up-secret_value/not=an+id"


def test_a_rejected_id_is_in_no_problem_notice_log_line_or_cache(tmp_path, caplog) -> None:
    cache = tmp_path / "gcp_cache.json"
    provider = CachedProvider(
        "gcp", backend(seeded(), SHOP, SECRET), cache_path=cache, cache_ttl_seconds=3600,
        capabilities=frozenset(("list",)),
    )

    with caplog.at_level(logging.DEBUG):
        [problem] = _list(backend(seeded(), SHOP, SECRET)).problems
        asyncio.run(provider.fetch_instances_cached())

    assert "Project entry 2" in provider.last_fetch_error
    told = " ".join((
        problem.scope, problem.message, provider.last_fetch_error, caplog.text,
        cache.read_text(),
    ))
    assert SECRET not in told


def test_a_rejected_id_is_not_in_the_error_of_a_listing_or_a_search() -> None:
    listing = _fail(backend(seeded(), SECRET), lambda b: b.list_servers())
    search = _fail(backend(seeded(), SECRET), lambda b: b.server_state(WEB_ID))

    for error in (listing, search):
        assert error.code is ErrorCode.INVALID_SETTINGS
        assert SECRET not in f"{error.message} {error!r} {error.detail}"


def test_a_rejected_id_that_ran_out_of_time_is_named_by_its_place() -> None:
    compute = seeded()
    compute.slow = {SHOP}
    target = backend(
        compute, SHOP, SECRET, listing_timeout_seconds=0.2, max_parallel_projects=1,
    )

    error = _fail(target, lambda b: b.list_servers())

    assert SECRET not in error.message and SECRET not in str(error.detail)


@pytest.mark.parametrize("failure", [
    UNAVAILABLE,
    (429, {}),
    httpx.RemoteProtocolError("dropped"),
])
def test_a_project_without_an_answer_makes_the_listing_incomplete(failure) -> None:
    compute = seeded()
    compute.failures[LAB] = failure

    listing = _list(backend(compute))

    assert len(listing.servers) == 2
    assert listing.complete is False
    assert listing.problems[0].scope == LAB


def test_the_time_limit_returns_what_was_read() -> None:
    compute = seeded()
    compute.slow = {LAB}

    listing = _list(backend(compute, listing_timeout_seconds=0.3))

    assert len(listing.servers) == 2
    assert listing.complete is False


def test_nothing_read_in_time_is_a_failure() -> None:
    compute = seeded()
    compute.slow = {SHOP, LAB}

    error = _fail(backend(compute, listing_timeout_seconds=0.2), lambda b: b.list_servers())

    assert error.code is ErrorCode.PROVIDER_UNAVAILABLE


def test_every_project_failing_raises_the_first_failure() -> None:
    compute = seeded()
    compute.failures = {SHOP: API_OFF, LAB: UNAVAILABLE}

    error = _fail(backend(compute), lambda b: b.list_servers())

    assert error.reason is GcpReason.API_DISABLED


def test_an_empty_incomplete_listing_is_not_returned() -> None:
    """It would be shown in place of the cached servers."""
    compute = seeded()
    compute.projects[SHOP] = []
    compute.failures[LAB] = UNAVAILABLE

    error = _fail(backend(compute), lambda b: b.list_servers())

    assert error.code is ErrorCode.PROVIDER_UNAVAILABLE


def test_no_projects_is_a_settings_error() -> None:
    compute = seeded()
    target = GcpBackend(
        settings(), limits(), tokens=FakeTokens(), transport=compute.transport
    )

    error = _fail(target, lambda b: b.list_servers())

    assert error.reason is GcpReason.NO_PROJECTS
    assert compute.requests == []


def test_a_failed_sign_in_calls_nothing() -> None:
    compute = seeded()
    refused = GcpError(ErrorCode.AUTH_FAILED, "expired", reason=GcpReason.LOGIN_EXPIRED)

    error = _fail(backend(compute, tokens=FakeTokens(refused)), lambda b: b.list_servers())

    assert error is refused
    assert compute.requests == []


def test_unread_zones_are_problems() -> None:
    compute = seeded()
    compute.unreachable[SHOP] = [ZONE_C]

    listing = _list(backend(compute))

    assert listing.complete is False
    assert [problem.scope for problem in listing.problems] == [f"{SHOP}/{ZONE_C}"]


def test_servers_of_other_zones_are_left_out() -> None:
    listing = _list(backend(seeded(), zones=(ZONE_B,)))

    assert [server.id for server in listing.servers] == [WEB_ID, LAB_ID]


def test_unread_zones_that_were_not_asked_for_are_ignored() -> None:
    compute = seeded()
    compute.unreachable[SHOP] = [ZONE_C]

    listing = _list(backend(compute, zones=(ZONE_B,)))

    assert [server.id for server in listing.servers] == [WEB_ID, LAB_ID]
    assert listing.complete is True
    assert listing.problems == ()


def test_projects_are_listed_with_a_parallel_limit() -> None:
    compute = seeded()

    _list(backend(compute, max_parallel_projects=1))

    assert compute.most_active == 1


# ---------------------------------------------------------------------------
# Through the cache
# ---------------------------------------------------------------------------


def _cached(tmp_path, target) -> CachedProvider:
    return CachedProvider(
        "gcp", target, cache_path=tmp_path / "gcp_cache.json", cache_ttl_seconds=3600,
        capabilities=frozenset(("list", "state", "power.start")),
    )


def test_an_expired_login_shows_the_cached_servers(tmp_path) -> None:
    compute, tokens = seeded(), FakeTokens()
    provider = _cached(tmp_path, backend(compute, tokens=tokens))
    asyncio.run(provider.fetch_instances_cached(force_refresh=True))

    tokens.error = GcpError(
        ErrorCode.AUTH_FAILED, "The login has expired.", reason=GcpReason.LOGIN_EXPIRED
    )
    rows = asyncio.run(provider.fetch_instances_cached(force_refresh=True))

    assert [row["native_id"] for row in rows] == [WEB_ID, DB_ID, LAB_ID]
    assert provider.last_fetch_error == "The login has expired."


def test_a_definite_problem_is_saved_and_shown(tmp_path) -> None:
    compute = seeded()
    compute.failures[LAB] = API_OFF
    provider = _cached(tmp_path, backend(compute))

    asyncio.run(provider.fetch_instances_cached(force_refresh=True))

    assert len(provider.get_cached_instances()) == 2
    assert LAB in provider.last_fetch_error


# ---------------------------------------------------------------------------
# Finding a server
# ---------------------------------------------------------------------------


def test_a_listed_server_is_found_without_another_search() -> None:
    compute = seeded()
    target = backend(compute)
    _list(target)
    compute.requests.clear()

    state = asyncio.run(target.server_state(LAB_ID))

    assert state == "running"
    assert compute.paths() == [f"projects/{LAB}/zones/{ZONE_B}/instances/{LAB_ID}"]


def test_a_new_process_searches_then_remembers(tmp_path) -> None:
    compute, path = seeded(), tmp_path / "locations.json"
    target = backend(compute, locations=LocationStore(path))

    assert asyncio.run(target.server_state(LAB_ID)) == "running"
    assert any("aggregated" in item for item in compute.paths())

    compute.requests.clear()
    again = backend(compute, locations=LocationStore(path))
    asyncio.run(again.server_state(LAB_ID))

    assert not any("aggregated" in item for item in compute.paths())


def test_the_search_stops_at_the_first_hit() -> None:
    compute = seeded()
    compute.slow = {LAB}

    state = asyncio.run(backend(compute).server_state(WEB_ID))

    assert state == "running"


def test_an_outdated_place_is_searched_again(tmp_path) -> None:
    compute, path = seeded(), tmp_path / "locations.json"
    LocationStore(path).add({WEB_ID: Location(LAB, ZONE_C, WEB_ID)})

    state = asyncio.run(backend(compute, locations=LocationStore(path)).server_state(WEB_ID))

    assert state == "running"
    assert LocationStore(path).get(WEB_ID) == Location(SHOP, ZONE_B, WEB_ID)


def test_a_place_in_a_removed_project_is_not_used(tmp_path) -> None:
    compute, store = seeded(), LocationStore(tmp_path / "locations.json")
    store.add({LAB_ID: Location(LAB, ZONE_B, LAB_ID)})

    error = _fail(
        backend(compute, SHOP, locations=store), lambda b: b.server_state(LAB_ID)
    )

    assert error.reason is GcpReason.SERVER_NOT_FOUND
    assert not any(LAB in item for item in compute.paths())


@pytest.mark.parametrize("native", ["4700000000000000099", "web-1", "../1"])
def test_a_server_nobody_has_is_gone(native) -> None:
    error = _fail(backend(seeded()), lambda b: b.server_state(native))

    assert (error.code, error.reason) == (ErrorCode.NOT_FOUND, GcpReason.SERVER_NOT_FOUND)


def test_a_project_that_was_not_read_is_never_called_gone() -> None:
    compute = seeded()
    compute.failures[LAB] = UNAVAILABLE

    error = _fail(backend(compute), lambda b: b.server_state(LAB_ID))

    assert error.code is ErrorCode.PROVIDER_UNAVAILABLE


def test_the_failure_without_an_answer_is_the_one_reported() -> None:
    compute = seeded()
    compute.failures = {SHOP: API_OFF, LAB: UNAVAILABLE}

    error = _fail(backend(compute), lambda b: b.server_state(LAB_ID))

    assert error.reason is GcpReason.UNREACHABLE


def test_a_zone_that_was_not_read_is_never_called_gone() -> None:
    compute = seeded()
    compute.unreachable[SHOP] = [ZONE_C]

    error = _fail(backend(compute), lambda b: b.server_state(DB_ID))

    assert error.code is ErrorCode.PROVIDER_UNAVAILABLE


# ---------------------------------------------------------------------------
# Power
# ---------------------------------------------------------------------------


def _power(compute, action, native=WEB_ID, **changes):
    asyncio.run(backend(compute, **changes).power(native, action))
    return [
        request for request in compute.requests
        if request.method == "POST" and "operations" not in request.url.path
    ]


@pytest.mark.parametrize("action, method", [
    (PowerAction.STOP, "stop"),
    (PowerAction.REBOOT, "reset"),
    (PowerAction.START, "start"),
])
def test_power_calls(action, method) -> None:
    [call] = _power(seeded(), action)

    assert call.url.path.endswith(f"/instances/{WEB_ID}/{method}")
    # Stop must never say what may be discarded.
    assert call.url.query == b""
    assert call.content == b""


def test_starting_a_suspended_server_resumes_it() -> None:
    compute = seeded()
    compute.projects[SHOP] = [instance(WEB_ID, "web-1", status="SUSPENDED")]

    [call] = _power(compute, PowerAction.START)

    assert call.url.path.endswith("/resume")


def test_an_operation_that_ends_in_an_error_is_reported() -> None:
    compute = seeded()
    compute.operation_looks = 2
    compute.operation_error = {
        "code": "ZONE_RESOURCE_POOL_EXHAUSTED", "message": "The zone is full.\nTry later.",
    }

    error = _fail(backend(compute), lambda b: b.power(WEB_ID, PowerAction.START))

    assert (error.code, error.reason) == (ErrorCode.CONFLICT, GcpReason.REFUSED)
    assert error.message == "Google Cloud refused: The zone is full."


def test_an_operation_still_running_counts_as_accepted() -> None:
    compute = seeded()
    compute.operation_looks = 1000

    _power(compute, PowerAction.STOP, operation_wait_seconds=0.2)


def test_no_permission_to_watch_counts_as_accepted() -> None:
    compute = seeded()
    compute.operation_denied = True

    _power(compute, PowerAction.STOP)


def test_googles_refusal_of_a_power_call_is_shown() -> None:
    compute = seeded()
    compute.power_failure = (400, error_body("The VM has a local SSD.", "badRequest"))

    error = _fail(backend(compute), lambda b: b.power(WEB_ID, PowerAction.STOP))

    assert error.message == "Google Cloud refused: The VM has a local SSD."


# ---------------------------------------------------------------------------
# Accounts
# ---------------------------------------------------------------------------


def _config(**gcp) -> AppConfig:
    config = AppConfig()
    for name, value in {"enabled": True, "project_ids": [SHOP], **gcp}.items():
        setattr(config.gcp, name, value)
    return config


@pytest.fixture
def installed(monkeypatch):
    monkeypatch.setattr(accounts, "sign_in_available", lambda: True)


def test_switched_off_means_no_accounts(monkeypatch) -> None:
    monkeypatch.setattr(accounts, "gcp_accounts", lambda config: pytest.fail("read"))

    assert accounts.provider_accounts(_config(enabled=False)) == []
    assert accounts.provider_accounts(_config(enabled="yes")) == []


def test_every_account_with_its_secrets(tmp_path, installed) -> None:
    key = write_json(tmp_path / "key.json", service_account_info())
    config = _config(accounts=[
        GCPAccount(label="lab", project_ids=[LAB], sign_in="key_file", credentials_path=key),
    ])

    first, second = accounts.provider_accounts(config)

    assert (first.label, second.label) == ("gcp", "lab")
    assert first.secrets == ()
    assert service_account_info()["private_key"] in second.secrets
    assert second.backend().__class__.__name__ == "GcpBackend"


def test_a_missing_key_file_does_not_make_the_account_unavailable(installed) -> None:
    config = _config(sign_in="key_file", credentials_path="/nonexistent/key.json")

    [account] = accounts.provider_accounts(config)
    error = _fail(account.backend(), lambda b: b.list_servers())

    assert account.secrets == ()
    assert error.reason is GcpReason.KEY_FILE_UNREADABLE


def test_without_the_package_the_account_is_not_available(monkeypatch) -> None:
    monkeypatch.setattr(accounts, "sign_in_available", lambda: False)

    [account] = accounts.provider_accounts(_config())
    with pytest.raises(GcpError) as caught:
        account.backend()

    assert caught.value.reason is GcpReason.SIGN_IN_PACKAGE_MISSING
    assert str(caught.value) == (
        "Google sign-in support is not installed. Open Settings, Google Cloud, "
        "for the install command."
    )


def test_each_account_remembers_places_beside_its_cache(tmp_path, monkeypatch) -> None:
    from servonaut.services.cache_service import CacheService

    monkeypatch.setattr(CacheService, "CACHE_PATH", tmp_path / "cache.json")
    config = _config(label="Main")
    [settings] = accounts.gcp_accounts(config)

    store = accounts.backend_for(settings, config)._locations
    store.add({WEB_ID: Location(SHOP, ZONE_B, WEB_ID)})

    assert (tmp_path / "gcp_locations.main.json").is_file()


def test_unusable_limits_fall_back_to_the_defaults() -> None:
    block = SimpleNamespace(
        request_timeout_seconds=0, sign_in_timeout_seconds=float("inf"),
        operation_wait_seconds="5", listing_timeout_seconds=True,
        page_size=9000, max_parallel_projects=-1,
    )

    limits = accounts.limits_from(SimpleNamespace(gcp=block))

    assert limits.request_timeout_seconds == 20.0
    assert limits.sign_in_timeout_seconds == 30.0
    assert limits.operation_wait_seconds == 5.0
    assert limits.listing_timeout_seconds == 60.0
    assert (limits.page_size, limits.max_parallel_projects) == (500, 4)
