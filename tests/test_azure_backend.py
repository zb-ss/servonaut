"""The Azure backend: what a listing keeps and which machine an action reaches."""

from __future__ import annotations

import asyncio
import json
import logging
import time
from typing import Any, Dict, List, Optional

import httpx
import pytest

from servonaut.providers.cached import CachedProvider
from servonaut.providers.contract import ErrorCode, PowerAction
from servonaut.services.azure.backend import AzureBackend, AzureLimits
from servonaut.services.azure.errors import AzureError, AzureReason
from servonaut.services.azure.locations import AzureLocationStore, Place
from tests.azure_api_fakes import (
    ARM,
    OTHER_SUB,
    SUB,
    FakeTokens,
    answer,
    page,
    refusal,
    settings,
)

VM_ID = "11111111-1111-1111-1111-111111111111"
NEW_ID = "22222222-2222-2222-2222-222222222222"  # leak-guard:allow, a made-up ID


def limits(**changes: Any) -> AzureLimits:
    values: Dict[str, Any] = {
        "request_timeout_seconds": 5.0, "sign_in_timeout_seconds": 5.0,
        "operation_wait_seconds": 0.0, "listing_timeout_seconds": 30.0,
        "state_settle_seconds": 120.0, "page_size": 1000,
    }
    values.update(changes)
    return AzureLimits(**values)


def resource_id(subscription: str, group: str, name: str) -> str:
    return (
        f"/subscriptions/{subscription}/resourceGroups/{group}"
        f"/providers/Microsoft.Compute/virtualMachines/{name}"
    )


def row(
    name: str = "web-1", vm_id: str = VM_ID, subscription: str = SUB,
    group: str = "rg-a", state: str = "PowerState/running",
) -> Dict[str, Any]:
    return {
        "id": resource_id(subscription, group, name), "name": name, "vmId": vm_id,
        "subscriptionId": subscription, "resourceGroup": group,
        "location": "westeurope", "power": state,
    }


def machine(vm_id: str = VM_ID, state: str = "running") -> Dict[str, Any]:
    return {"properties": {
        "vmId": vm_id,
        "instanceView": {"statuses": [{"code": f"PowerState/{state}"}]},
    }}


class Azure:
    """A management API that answers by what is asked, and records it."""

    def __init__(self) -> None:
        self.rows: List[Dict[str, Any]] = [row()]
        self.subscriptions = {SUB: "Enabled", OTHER_SUB: "Enabled"}
        self.machines = {"web-1": machine()}
        self.groups = {"rg-a"}
        self.action: Any = None
        self.failing: Optional[httpx.Response] = None
        # Resource Graph refuses any query that names one of these.
        self.not_queryable: set = set()
        self.calls: List[str] = []
        self.bodies: List[bytes] = []

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self._handle)

    def posted(self) -> List[str]:
        return [
            call for call in self.calls
            if call.startswith("POST") and "ResourceGraph" not in call
        ]

    def _handle(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        self.calls.append(f"{request.method} {path}")
        self.bodies.append(request.content)
        if path == "/subscriptions":
            return answer(200, {"value": [
                {"subscriptionId": key, "state": state}
                for key, state in self.subscriptions.items()
            ]})
        if path.endswith("/providers/Microsoft.ResourceGraph/resources"):
            if self.not_queryable & set(json.loads(request.content)["subscriptions"]):
                return refusal(409, "ReadOnlyDisabledSubscription")
            return self.failing or page(self.rows)
        if path.endswith("/permissions"):
            group = path.split("/resourceGroups/")[1].split("/")[0]
            if group in self.groups:
                return answer(200, {"value": []})
            return refusal(404, "ResourceGroupNotFound")
        if request.method == "POST":
            return self.action or answer(200)
        found = self.machines.get(path.rsplit("/", 1)[-1])
        return refusal(404, "ResourceNotFound") if found is None else answer(200, found)


@pytest.fixture
def azure() -> Azure:
    return Azure()


@pytest.fixture
def store(tmp_path) -> AzureLocationStore:
    return AzureLocationStore(tmp_path / "locations.json")


def backend(
    azure: Azure, store: Optional[AzureLocationStore] = None,
    held: Optional[Dict[str, str]] = None, tokens: Any = None,
    bounds: Optional[AzureLimits] = None, **changes: Any,
) -> AzureBackend:
    return AzureBackend(
        settings(**changes), bounds or limits(), tokens=tokens or FakeTokens(),
        transport=azure.transport(), locations=store, held_elsewhere=held,
    )


def run(coroutine: Any) -> Any:
    return asyncio.run(coroutine)


def refused(coroutine: Any) -> AzureError:
    with pytest.raises(AzureError) as caught:
        run(coroutine)
    return caught.value


def test_a_listing_gives_the_servers_and_remembers_where_they_are(azure, store) -> None:
    listing = run(backend(azure, store).list_servers())

    assert listing.complete and listing.problems == ()
    assert [(server.id, server.name, server.state) for server in listing.servers] == [
        (VM_ID, "web-1", "running")
    ]
    assert store.get(VM_ID) == Place(SUB, "rg-a", "web-1")


def test_an_empty_answer_is_a_complete_listing(azure, store) -> None:
    store.add(VM_ID, Place(SUB, "rg-a", "web-1"))
    azure.rows = []

    listing = run(backend(azure, store).list_servers())

    assert listing.complete and listing.servers == ()
    assert store.get(VM_ID) is None


@pytest.mark.parametrize("state, code, queried", [
    (None, ErrorCode.PERMISSION_DENIED, False),
    ("Deleted", ErrorCode.CONFLICT, False),
    ("Warned", ErrorCode.CONFLICT, True),
    ("Disabled", ErrorCode.CONFLICT, True),
    ("Expired", ErrorCode.CONFLICT, True),
])
def test_an_unusable_subscription_leaves_a_complete_listing_with_a_problem(
    azure, state, code, queried
) -> None:
    if state is None:
        del azure.subscriptions[OTHER_SUB]
    else:
        azure.subscriptions[OTHER_SUB] = state

    listing = run(backend(azure, subscription_ids=(SUB, OTHER_SUB)).list_servers())

    assert listing.complete
    assert [server.id for server in listing.servers] == [VM_ID]
    assert [(p.scope, p.code) for p in listing.problems] == [(OTHER_SUB, code)]
    assert (OTHER_SUB.encode() in azure.bodies[-1]) is queried


@pytest.mark.parametrize("state", ["Enabled", "PastDue"])
def test_a_subscription_in_use_is_listed_without_a_problem(azure, state) -> None:
    azure.subscriptions[SUB] = state

    listing = run(backend(azure).list_servers())

    assert listing.problems == () and len(listing.servers) == 1


def test_a_refused_subscription_still_lets_the_listing_be_cached(azure, tmp_path) -> None:
    del azure.subscriptions[OTHER_SUB]
    cache = tmp_path / "azure_cache.json"
    provider = CachedProvider(
        "azure", backend(azure, subscription_ids=(SUB, OTHER_SUB)),
        cache_path=cache, cache_ttl_seconds=3600, capabilities=frozenset(("list",)),
    )

    first = run(provider.fetch_instances_cached())
    asked = len(azure.calls)
    second = run(provider.fetch_instances_cached())

    assert cache.exists() and len(azure.calls) == asked
    assert [row["name"] for row in first] == [row["name"] for row in second] == ["web-1"]
    assert provider.last_fetch_partial

    azure.failing = answer(503)
    stale = run(provider.fetch_instances_cached(force_refresh=True))

    assert [row["name"] for row in stale] == ["web-1"]


def test_no_readable_subscription_fails_the_listing(azure) -> None:
    azure.subscriptions = {}

    error = refused(backend(azure).list_servers())

    assert error.reason is AzureReason.NO_SUBSCRIPTION_ACCESS


def test_a_query_without_an_answer_fails_the_listing(azure, store) -> None:
    store.add(VM_ID, Place(SUB, "rg-a", "web-1"))
    azure.failing = answer(503)

    refused(backend(azure, store).list_servers())

    assert store.get(VM_ID) is not None


def test_a_failed_sign_in_fails_the_listing_and_logs_the_reason_only(azure, caplog) -> None:
    error = AzureError(
        ErrorCode.AUTH_FAILED, "text naming /srv/key", reason=AzureReason.INVALID_SECRET,
    )

    with caplog.at_level(logging.DEBUG, logger="servonaut"):
        refused(backend(azure, tokens=FakeTokens(error)).list_servers())

    assert azure.calls == []
    assert "invalid_secret" in caplog.text and "/srv/key" not in caplog.text


def test_an_unusable_subscription_is_reported_and_never_sent(azure) -> None:
    listing = run(backend(azure, subscription_ids=(SUB, "my-shop")).list_servers())

    assert listing.complete
    assert [(p.scope, p.code) for p in listing.problems] == [
        ("Subscription entry 2", ErrorCode.INVALID_SETTINGS)
    ]
    assert not any(b"my-shop" in body for body in azure.bodies)


@pytest.mark.parametrize("changes", [
    {"subscription_ids": ()},
    {"subscription_ids": ("my-shop",)},
    {"resource_groups": ("bad name'",)},
])
def test_settings_that_allow_no_query_fail_before_any_request(azure, changes) -> None:
    error = refused(backend(azure, **changes).list_servers())

    assert error.code is ErrorCode.INVALID_SETTINGS and azure.calls == []


def test_only_the_usable_groups_are_queried(azure) -> None:
    listing = run(backend(azure, resource_groups=("rg-a", "bad name'")).list_servers())

    assert [p.scope for p in listing.problems] == ["Resource group entry 2"]
    query = next(body for body in azure.bodies if b"query" in body)
    assert b"rg-a" in query and b"bad name" not in query
    assert not any("permissions" in call for call in azure.calls)


def test_a_group_that_does_not_exist_stops_the_listing(azure) -> None:
    error = refused(backend(azure, resource_groups=("rg-a", "rg-typo")).list_servers())

    assert error.code is ErrorCode.INVALID_SETTINGS
    assert "rg-typo does not exist" in error.message


def test_an_existing_empty_group_is_an_empty_listing(azure) -> None:
    azure.rows, azure.groups = [], {"rg-empty"}

    listing = run(backend(azure, resource_groups=("rg-empty",)).list_servers())

    assert listing.complete and listing.servers == ()


def test_a_group_may_sit_in_a_refused_subscription(azure) -> None:
    del azure.subscriptions[OTHER_SUB]
    azure.rows = []

    listing = run(backend(
        azure, subscription_ids=(SUB, OTHER_SUB), resource_groups=("rg-b",),
    ).list_servers())

    assert listing.complete


def test_rows_without_an_id_are_counted_and_repeats_dropped(azure) -> None:
    azure.rows = [row(), row(), row("web-2", vm_id=""), row("web-3", vm_id="")]

    listing = run(backend(azure).list_servers())

    assert len(listing.servers) == 1 and listing.complete
    (problem,) = listing.problems
    assert problem.scope == SUB and ": 2." in problem.message
    assert "web-2" not in problem.message


def test_a_subscription_of_an_earlier_account_is_reported_not_listed(azure) -> None:
    listing = run(backend(
        azure, held={OTHER_SUB: "main"}, subscription_ids=(SUB, OTHER_SUB),
    ).list_servers())

    assert listing.complete
    assert [p.scope for p in listing.problems] == [OTHER_SUB]
    assert "main" in listing.problems[0].message
    assert not any(OTHER_SUB.encode() in body for body in azure.bodies)


def test_an_account_with_only_held_subscriptions_lists_nothing(azure) -> None:
    listing = run(backend(azure, held={SUB: "main"}).list_servers())

    assert listing.complete and listing.servers == () and azure.calls == []


@pytest.mark.parametrize("age, state", [(10, "stopped"), (1000, "running")])
def test_a_server_just_acted_on_takes_its_state_from_the_machine(
    azure, store, age, state,
) -> None:
    store.add(VM_ID, Place(SUB, "rg-a", "web-1"))
    store.mark_acted(VM_ID, time.time() - age)
    azure.machines["web-1"] = machine(state="deallocated")

    listing = run(backend(azure, store).list_servers())

    assert listing.servers[0].state == state


def test_a_state_that_cannot_be_read_keeps_the_listed_one(azure, store) -> None:
    store.add(VM_ID, Place(SUB, "rg-a", "web-1"))
    store.mark_acted(VM_ID, time.time())
    azure.machines = {}

    listing = run(backend(azure, store).list_servers())

    assert listing.servers[0].state == "running"


def test_the_state_of_one_server_comes_from_the_machine(azure, store) -> None:
    azure.machines["web-1"] = machine(state="deallocating")

    assert run(backend(azure, store).server_state(VM_ID)) == "shutting-down"
    assert store.get(VM_ID) is not None


@pytest.mark.parametrize("action, verb", [
    (PowerAction.START, "start"), (PowerAction.STOP, "deallocate"),
    (PowerAction.REBOOT, "restart"),
])
def test_an_action_looks_the_machine_up_then_sends_once(azure, store, action, verb) -> None:
    store.add(VM_ID, Place(SUB, "rg-a", "web-1"))

    run(backend(azure, store).power(VM_ID, action))

    path = resource_id(SUB, "rg-a", "web-1")
    assert azure.calls == [f"GET {path}", f"POST {path}/{verb}"]
    assert VM_ID in store.acted_since(time.time() - 60)


def test_a_new_machine_under_the_same_name_is_not_touched(azure, store) -> None:
    store.add(VM_ID, Place(SUB, "rg-a", "web-1"))
    azure.machines["web-1"] = machine(NEW_ID)

    error = refused(backend(azure, store).power(VM_ID, PowerAction.STOP))

    assert error.reason is AzureReason.SERVER_NOT_FOUND and azure.posted() == []


def test_a_moved_machine_is_found_again(azure, store) -> None:
    store.add(VM_ID, Place(SUB, "rg-old", "gone"))
    azure.rows = [row("web-1")]

    run(backend(azure, store).power(VM_ID, PowerAction.START))

    assert azure.posted() == [f"POST {resource_id(SUB, 'rg-a', 'web-1')}/start"]
    assert store.get(VM_ID) == Place(SUB, "rg-a", "web-1")


def test_an_id_that_is_no_vm_id_is_not_searched_for(azure) -> None:
    error = refused(backend(azure).power("web-1", PowerAction.START))

    assert error.reason is AzureReason.SERVER_NOT_FOUND and azure.calls == []


@pytest.mark.parametrize("response", [refusal(409, "Conflict"), refusal(429, "TooManyRequests")])
def test_a_refused_action_is_not_sent_again(azure, store, response) -> None:
    azure.action = response

    refused(backend(azure, store).power(VM_ID, PowerAction.REBOOT))

    assert len(azure.posted()) == 1
    assert VM_ID in store.acted_since(time.time() - 60)


def test_an_action_still_running_after_the_wait_is_not_an_error(azure, store) -> None:
    azure.action = answer(202, azure_asyncoperation=f"{ARM}/subscriptions/{SUB}/operations/a")

    run(backend(azure, store).power(VM_ID, PowerAction.START))

    assert len(azure.posted()) == 1


@pytest.mark.parametrize("lost", [httpx.ReadTimeout, httpx.ConnectError])
def test_an_action_without_an_answer_says_the_outcome_is_unknown(azure, store, lost) -> None:
    def fail(request: httpx.Request) -> httpx.Response:
        if request.method == "POST":
            azure.calls.append(f"POST {request.url.path}")
            raise lost("gone")
        return azure._handle(request)

    store.add(VM_ID, Place(SUB, "rg-a", "web-1"))
    azure.transport = lambda: httpx.MockTransport(fail)

    error = refused(backend(azure, store).power(VM_ID, PowerAction.REBOOT))

    assert "not known whether the reboot worked" in error.message
    assert "again" not in error.message and len(azure.posted()) == 1
    assert VM_ID in store.acted_since(time.time() - 60)


def test_group_questions_without_an_answer_keep_to_the_limit_and_cost_no_listing(azure, store) -> None:
    async def slow(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/permissions"):
            await asyncio.sleep(0.2)
            return answer(200, {"value": []})
        return azure._handle(request)

    azure.transport = lambda: httpx.MockTransport(slow)
    store.add(VM_ID, Place(SUB, "rg-a", "web-1"))
    azure.rows = []

    started = time.monotonic()
    listing = run(backend(
        azure, store, bounds=limits(listing_timeout_seconds=0.5),
        resource_groups=tuple(f"g{number}" for number in range(8)),
    ).list_servers())

    assert listing.complete and listing.servers == ()
    assert ["could not be checked" in problem.message for problem in listing.problems] == [True]
    assert time.monotonic() - started < 1.2


@pytest.mark.parametrize("group", ["rg-a", "rg-empty"])
def test_a_group_once_seen_is_not_asked_about_again(azure, group) -> None:
    azure.groups = {group}
    azure.rows = [row()] if group == "rg-a" else []
    listed = backend(azure, resource_groups=(group,))
    run(listed.list_servers())
    azure.rows, azure.calls = [], []

    listing = run(listed.list_servers())

    assert listing.complete and listing.servers == ()
    assert not [call for call in azure.calls if call.endswith("/permissions")]


def test_a_listing_names_an_unusable_subscription_once(azure) -> None:
    del azure.subscriptions[OTHER_SUB]
    listed = backend(azure, subscription_ids=(SUB, OTHER_SUB))

    (problem,) = run(listed.list_servers()).problems

    assert problem.scope == OTHER_SUB and OTHER_SUB not in problem.message


def test_a_listing_without_any_readable_subscription_still_names_it(azure) -> None:
    azure.subscriptions = {}

    error = refused(backend(azure).list_servers())

    assert SUB in error.message


def test_a_rejected_value_is_in_no_problem_notice_or_log_line(
    azure, tmp_path, caplog
) -> None:
    secret = "Zz9~made.up-secret_value/not=an+id"
    provider = CachedProvider(
        "azure",
        backend(
            azure, subscription_ids=(SUB, secret), resource_groups=("rg-a", secret),
            held={secret: "ops"},
        ),
        cache_path=tmp_path / "azure_cache.json", cache_ttl_seconds=3600,
        capabilities=frozenset(("list",)),
    )
    listed = backend(
        azure, subscription_ids=(SUB, secret), resource_groups=("rg-a", secret),
        held={secret: "ops"},
    )

    with caplog.at_level(logging.DEBUG):
        problems = run(listed.list_servers()).problems
        run(provider.fetch_instances_cached())

    assert [problem.scope for problem in problems] == [
        "Subscription entry 2", "Resource group entry 2",
    ]
    told = " ".join([
        *(f"{problem.scope} {problem.message}" for problem in problems),
        provider.last_fetch_error, caplog.text,
        (tmp_path / "azure_cache.json").read_text(),
    ])
    assert "Subscription entry 2" in provider.last_fetch_error
    assert secret not in told


def test_a_query_refused_for_a_disabled_subscription_is_asked_again_without_it(azure) -> None:
    azure.subscriptions[OTHER_SUB] = "Disabled"
    azure.not_queryable = {OTHER_SUB}

    listing = run(backend(azure, subscription_ids=(SUB, OTHER_SUB)).list_servers())

    assert listing.complete and [server.id for server in listing.servers] == [VM_ID]
    (problem,) = listing.problems
    assert problem.scope == OTHER_SUB and "they are not shown" in problem.message
    assert len([call for call in azure.calls if "ResourceGraph" in call]) == 2


def test_a_query_refused_without_a_read_only_subscription_is_not_asked_again(azure) -> None:
    azure.not_queryable = {OTHER_SUB}

    refused(backend(azure, subscription_ids=(SUB, OTHER_SUB)).list_servers())

    assert len([call for call in azure.calls if "ResourceGraph" in call]) == 1


def test_a_group_that_cannot_be_checked_is_named_in_the_listing(azure) -> None:
    azure.rows = []
    azure.failing = None
    original = azure._handle

    def unanswered(request):
        if request.url.path.endswith("/permissions"):
            raise httpx.ConnectTimeout("no answer", request=request)
        return original(request)

    azure._handle = unanswered

    listing = run(backend(azure, resource_groups=("rg-typo",)).list_servers())

    assert listing.complete and listing.servers == ()
    (problem,) = listing.problems
    assert "could not be checked: rg-typo." in problem.message


@pytest.mark.parametrize("group, noted", [("rg-typo", True), ("rg-empty", False)])
def test_a_group_is_not_called_missing_while_a_subscription_is_left_out(
    azure, group, noted,
) -> None:
    del azure.subscriptions[OTHER_SUB]
    azure.rows = []
    azure.groups.add("rg-empty")

    listing = run(backend(
        azure, subscription_ids=(SUB, OTHER_SUB), resource_groups=(group,),
    ).list_servers())

    said = [p.message for p in listing.problems if "could not be checked" in p.message]
    assert bool(said) is noted


@pytest.mark.parametrize("header", ["Azure-AsyncOperation", "Location"])
def test_an_accepted_action_with_its_operation_elsewhere_is_no_failure(
    azure, store, header,
) -> None:
    azure.action = httpx.Response(202, headers={header: "https://example.invalid/operation"})

    run(backend(azure, store).power(VM_ID, PowerAction.STOP))

    assert [call.rsplit("/", 1)[-1] for call in azure.posted()] == ["deallocate"]
